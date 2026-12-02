"""loop — the hunt, driven by code.

Each turn the program (not the model) picks the row: a CANDIDATE first (it needs the disprove pass),
then the oldest OPEN/TESTING row. It asks the model one question about that row, checks the answer,
and runs it through the verbs. Findings come only from a passing oracle bundle that then survives an
independent reproduction (plus a re-scope control on api). The model cannot close, confirm or skip
anything the verbs would refuse.
"""
import json
import os
import time

from . import engine as E
from . import model as M
from . import prompts as P
from . import state as S
from . import ui


def probelog_path(target):
    return os.path.join(E.STATE_DIR, "%s.probelog.jsonl" % target)


def probelog(target, row_id=None):
    out = []
    try:
        with open(probelog_path(target)) as f:
            for ln in f:
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if row_id is None or r.get("row") == row_id:
                    out.append(r)
    except OSError:
        pass
    return out


def _log_probe(target, rec):
    os.makedirs(E.STATE_DIR, exist_ok=True)
    with open(probelog_path(target), "a") as f:
        f.write(json.dumps(rec) + "\n")


def _history_lines(entries, n=8):
    lines = []
    for i, e in enumerate(entries[-n:], 1):
        if e.get("kind") == "note":
            lines.append("#%d %s" % (i, e.get("text")))
            continue
        res = e.get("result") or {}
        brief = {k: res.get(k) for k in ("passed", "verdict", "oracle_note", "scope_refused", "bad_input",
                                          "blocked", "error", "next") if res.get(k) not in (None, "", False)}
        if res.get("signal"):
            brief["signal"] = res["signal"]
        lines.append("#%d why=%r args=%s -> %s" % (i, e.get("why", ""), json.dumps(P._redact(e.get("args"))),
                                                   json.dumps(brief)))
    return lines


def _entry(poc):
    """The parts of an `am`/`content` command that name the entry point (not the attacker input)."""
    import shlex
    from urllib.parse import urlsplit
    try:
        t = shlex.split(poc)
    except ValueError:
        return None
    if not t:
        return None
    ent = {"cmd": " ".join(t[:2])}
    for flag in ("-n", "-a"):
        if flag in t[:-1]:
            ent[flag] = t[t.index(flag) + 1]
    for flag in ("-d", "--uri"):
        if flag in t[:-1]:
            u = urlsplit(t[t.index(flag) + 1])
            ent[flag] = (u.scheme, u.netloc)
    ent["component"] = next((x for x in t[2:] if "/" in x and not x.startswith("-") and "://" not in x), None)
    return ent


def same_entry_problem(orig, ctrl):
    """None if `ctrl` fires the same entry point as `orig` with different input; else why not."""
    if ctrl.strip() == orig.strip():
        return "identical to the passing probe"
    a, b = _entry(orig), _entry(ctrl)
    if a is None or b is None:
        return "not a parseable single command"
    for k, v in a.items():
        if b.get(k) != v:
            return "changes the entry point (%s: %r -> %r)" % (k, v, b.get(k))
    return None


class Runner:
    def __init__(self, st, budget, model=None, per_row=4, max_rows=None, dry_run=False):
        self.st = st
        self.vst = S.verb_state(st)
        self.target = st["target"]
        self.surface = E.H._oracle_surface(self.vst)
        self.budget = budget
        self.model = model
        self.per_row = per_row
        self.max_rows = max_rows
        self.dry_run = dry_run
        self.skip = set()           # rows this run gave up on (kept as-is in the ledger)
        self.strikes = {}           # row -> consecutive model failures
        self.windows = {}           # row -> static window (read once per run)
        self.touched = set()
        self.findings = []
        self._cands = None

    # ------------------------------------------------------------------ row selection
    def next_row(self):
        _, header, rows = E.ledger(self.vst)
        if header is None:
            return None
        for r in rows:
            if r.get("status") == "CANDIDATE" and r["id"] not in self.skip:
                return r
        for r in rows:
            if r.get("status") in ("OPEN", "TESTING") and r["id"] not in self.skip:
                return r
        return None

    def run(self):
        ui.head("hunt · %s · %s · up to %d model calls" % (self.target, self.st["method"], self.budget.max_calls))
        try:
            while True:
                row = self.next_row()
                if row is None:
                    break
                if self.max_rows and len(self.touched) >= self.max_rows and row["id"] not in self.touched:
                    ui.note("row limit reached (--rows %d)" % self.max_rows)
                    break
                self.touched.add(row["id"])
                if row["status"] == "CANDIDATE":
                    self.disprove(row)
                else:
                    self.step(row)
                if self.dry_run:
                    break
        except M.ModelError as e:
            ui.warn(str(e))
        except KeyboardInterrupt:
            ui.warn("stopped. Resume with: rig run")
        return self.summary()

    # ------------------------------------------------------------------ one hunt step
    def _candidate(self, row):
        if self._cands is None:
            cands, err = E.H._load_candidates(self.vst)
            self._cands = cands or []
        return E.H._candidate_for_row(self._cands, row["id"], self.st.get("surface"))

    def _window(self, row, candidate):
        if row["id"] in self.windows:
            return self.windows[row["id"]]
        win = None
        if candidate:
            res = E.call("static_read", {"row": row["id"]}, self.vst)
            if res.get("ambiguous") and res.get("matches"):
                res = E.call("static_read", {"row": row["id"], "path": res["matches"][0]}, self.vst)
            win = res.get("window")
        self.windows[row["id"]] = win
        return win

    def step(self, row):
        rid = row["id"]
        past = probelog(self.target, rid)
        probes = [e for e in past if e.get("kind") == "probe"]
        left = self.per_row - len(probes)
        if left <= 0:
            return self.exhausted(row, probes)
        cand = self._candidate(row)
        window = self._window(row, cand)
        prompt = P.hunt_prompt(self.st, row, _history_lines(past), cand, window, left)
        if self.dry_run:
            ui.head("dry run — system prompt (shared by every row)")
            print(P.hunt_system(self.st))
            ui.head("dry run — the prompt the model would get for %s" % rid)
            print(prompt)
            return
        schema = P.hunt_schema(self.surface)
        try:
            with ui.thinking(rid):
                ans = M.ask("hunt:%s" % rid, P.hunt_system(self.st), prompt, schema, self.budget, self.model, self.target)
        except M.ModelError as e:
            if "budget reached" in str(e):
                raise
            n = self.strikes[rid] = self.strikes.get(rid, 0) + 1
            ui.row(rid, "warn", "model answer rejected (%s)" % e)
            if n >= 2:
                self.block(rid, "needs-human-step", "model gave no usable answer for this row twice; look at it by hand")
            return
        why = ans.get("why", "")
        for nr in ans.get("new_rows") or []:
            self.add_row(rid, nr)
        act = ans["action"]
        if act == "probe":
            self.probe(row, ans.get("probe") or {}, why, len(probes) + 1)
        elif act == "close_safe":
            res = E.call("record", {"row": rid, "status": "CLOSED-safe", "note": why}, self.vst)
            self._report(rid, "close_safe", res, why)
            if res.get("error"):
                self.refused(rid, "close_safe refused: " + res["error"])
        elif act == "static_fp":
            if not window:
                ui.row(rid, "warn", "static_fp refused: no source window")
                return self.refused(rid, "static_fp refused: no source window for this row")
            res = E.call("static_close", {"row": rid, "disposition": "static-FP", "note": why}, self.vst)
            self._report(rid, "static_fp", res, why)
            if res.get("error"):
                self.refused(rid, "static_fp refused: " + res["error"])
        elif act == "block":
            cat = ans.get("block_category")
            reason = ans.get("block_reason") or why
            if cat not in E.BLOCK_CATEGORIES:
                return self.refused(rid, "block refused: no valid block_category")
            self.block(rid, cat, reason)

    def refused(self, rid, text):
        """A refused action is fed back to the model next turn; twice in a row and the row is skipped."""
        _log_probe(self.target, {"kind": "note", "row": rid, "text": text})
        n = self.strikes[rid] = self.strikes.get(rid, 0) + 1
        if n >= 2:
            ui.row(rid, "warn", "skipped this run after repeated refused actions")
            self.skip.add(rid)

    def probe(self, row, model_args, why, n):
        rid = row["id"]
        allowed = E.probe_keys(self.surface)
        args = {k: v for k, v in model_args.items() if k in allowed}
        args["row"] = rid
        args["label"] = "%s-p%d" % (rid, n)
        if row.get("status") == "OPEN":
            E.call("record", {"row": rid, "status": "TESTING", "note": "probing"}, self.vst)
        res = E.call("probe", args, self.vst)
        self.strikes.pop(rid, None)
        _log_probe(self.target, {"kind": "probe", "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "row": rid,
                                 "why": why, "args": args, "result": res, "bundle": res.get("bundle")})
        self._report(rid, "probe", res, why, where=args.get("url") or args.get("poc") or args.get("klass"))
        if res.get("blocked"):
            self.block(rid, "needs-device", res.get("blocker") or "oracle reported the device/companion unavailable")
        elif res.get("passed") and res.get("bundle"):
            pf = E.call("propose_finding", {"row": rid, "bundle": res["bundle"]}, self.vst)
            if pf.get("error"):
                ui.row(rid, "warn", "propose refused: %s" % pf["error"])
            else:
                ui.row(rid, "cand", "candidate — disprove pass next")

    def exhausted(self, row, probes):
        rid = row["id"]
        ran = [e for e in probes if (e.get("result") or {}).get("bundle") and not (e.get("result") or {}).get("passed")]
        if ran:
            res = E.call("record", {"row": rid, "status": "CLOSED-safe",
                                    "note": "probe budget used (%d probes, none passed)" % len(probes)}, self.vst)
            self._report(rid, "close_safe", res, "probe budget used, none passed")
            if res.get("error"):
                self.skip.add(rid)
        else:
            self.block(rid, "needs-human-step",
                       "%d probe attempts produced no oracle result (refused or bad input); needs a look" % len(probes))

    def block(self, rid, category, reason):
        res = E.call("block", {"row": rid, "category": category, "reason": reason}, self.vst)
        self._report(rid, "block", res, "%s: %s" % (category, reason))
        if res.get("error"):
            self.skip.add(rid)

    def add_row(self, parent, nr):
        _, _, rows = E.ledger(self.vst)
        ids = {r["id"] for r in rows}
        k = 1
        while "%s.s%d" % (parent, k) in ids:
            k += 1
        rid = "%s.s%d" % (parent, k)
        res = E.call("enumerate", {"candidates": [{"id": rid, "where": nr.get("where", ""),
                                                   "technique": nr.get("technique", "")}]}, self.vst)
        if rid in (res.get("seeded") or []):
            ui.row(parent, "new", "%s: %s" % (rid, nr.get("technique", "")))

    # ------------------------------------------------------------------ disprove (§3.4)
    def disprove(self, row):
        rid = row["id"]
        cand_rel = (row.get("evidence") or "").strip()
        verdict, err = E.read_verdict(cand_rel)
        if err:
            ui.row(rid, "warn", "candidate bundle unreadable: %s — left as CANDIDATE" % err)
            self.skip.add(rid)
            return
        orig = next((e for e in reversed(probelog(self.target, rid))
                     if e.get("kind") == "probe" and e.get("bundle") == cand_rel), None)
        if orig is None:
            ui.row(rid, "warn", "CANDIDATE from outside the program (no recorded arguments) — confirm it by hand")
            self.skip.add(rid)
            return
        if self.dry_run:
            ui.note("%s  would run the disprove pass (reproduce%s)" % (
                rid, " + re-scope control" if self.surface == "api" else ""))
            return
        base = {k: v for k, v in orig["args"].items() if k not in ("row", "label")}
        ui.row(rid, "verify", "independent reproduction")
        rep = self._fire(rid, dict(base), "reproduce", "disprove: reproduce")
        confirm = {"row": rid, "candidate_bundle": cand_rel, "reproduce_bundle": rep.get("bundle") or ""}
        if not rep.get("bundle"):
            ui.warn("%s  reproduction produced no bundle (%s) — left as CANDIDATE"
                    % (rid, rep.get("error") or rep.get("oracle_note")))
            self.skip.add(rid)
            return
        if self.surface in ("api", "android"):
            ctrl_args, why = self._control(row, base, verdict)
            if ctrl_args is None:
                self.block_candidate(rid, why)
                return
            ui.row(rid, "verify", "%s" % ( "re-scope control (A's own object)" if self.surface == "api"
                                          else "negative control (attacker input removed)"))
            ctl = self._fire(rid, ctrl_args, "control", "disprove: control — " + why)
            if not ctl.get("bundle") or ctl.get("blocked"):
                self.block_candidate(rid, "control did not run (%s)"
                                     % (ctl.get("error") or ctl.get("blocker") or ctl.get("oracle_note")))
                return
            confirm["control_bundle"] = ctl["bundle"]
        res = E.call("confirm_finding", confirm, self.vst)
        if res.get("error"):
            ui.row(rid, "warn", "confirm refused: %s" % res["error"])
            self.skip.add(rid)
        elif res.get("survived"):
            sev = (res.get("vrt") or {}).get("severity")
            ui.row(rid, "find", "survived the disprove pass — %s floor (%s)" % (sev, res.get("verdict")))
            self.findings.append(rid)
        else:
            ui.row(rid, "refute", "refuted, closed safe: %s" % "; ".join(res.get("refutations") or []))

    def _control(self, row, base, verdict):
        """Ask the model for the control, then hold it to the same entry point. Returns (args, why) or
        (None, reason). Only the URL (api) or the poc (android) may change; everything else is reused."""
        rid = row["id"]
        if self.surface == "android" and not base.get("poc"):
            return None, "original probe used a companion/frida PoC; build the negative control by hand"
        try:
            with ui.thinking(rid):
                ans = M.ask("disprove:%s" % rid, P.SYSTEM_DISPROVE[self.surface],
                        P.disprove_prompt(self.st, row, base, verdict, self.surface), P.DISPROVE_SCHEMA,
                        self.budget, self.model, self.target)
        except M.ModelError as e:
            if "budget reached" in str(e):
                raise
            return None, "model gave no usable control: %s" % e
        key = "control_url" if self.surface == "api" else "control_poc"
        val = (ans.get(key) or "").strip()
        if not val:
            return None, ans.get("cannot") or "no control proposed"
        if self.surface == "android":
            bad = same_entry_problem(base["poc"], val)
            if bad:
                return None, "proposed control rejected: %s" % bad
        args = dict(base)
        args["url" if self.surface == "api" else "poc"] = val
        return args, ans.get("why", "")

    def block_candidate(self, rid, reason):
        """A CANDIDATE is held by the gate: block can't move it. Leave it, tell the human what's missing."""
        _log_probe(self.target, {"kind": "note", "row": rid, "text": "disprove blocked: " + reason})
        E.event(self.target, "DISPROVE-HELD row=%s reason=%s" % (rid, reason[:120]))
        ui.row(rid, "warn", "disprove needs you: %s (row stays CANDIDATE)" % reason)
        self.skip.add(rid)

    def _fire(self, rid, args, tag, why):
        args["row"] = rid
        args["label"] = "%s-%s" % (rid, tag)
        res = E.call("probe", args, self.vst)
        _log_probe(self.target, {"kind": "verify", "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "row": rid,
                                 "why": why, "args": args, "result": res, "bundle": res.get("bundle")})
        return res

    # ------------------------------------------------------------------ output
    def _report(self, rid, act, res, why, where=None):
        if res.get("error"):
            ui.row(rid, "warn", "%s refused: %s" % (act, res["error"]))
            return
        if act == "probe":
            if res.get("scope_refused"):
                ui.row(rid, "scope", "SCOPE-REFUSED  %s" % (where or ""))
            elif res.get("bad_input"):
                ui.row(rid, "bad", "bad input  %s" % (where or ""))
            elif res.get("blocked"):
                ui.row(rid, "block", "probe blocked: %s" % res.get("blocker"))
            else:
                passed = res.get("passed")
                verdict = str(res.get("verdict") or "")
                ui.row(rid, "pass" if passed else "probe", "%s  %s %s  %s" % (
                    (where or "")[:60], ui.color("dim", "→"),
                    ui.color("green", verdict[:70]) if passed else ui.color("dim", verdict[:70]),
                    ui.color("dim", "[%s/%s]" % (res.get("probe_count"), res.get("cap")))))
        else:
            ui.row(rid, {"close_safe": "safe", "static_fp": "safe", "block": "block"}.get(act, "note"), "%s — %s" % (act, why))

    def summary(self):
        _, header, rows = E.ledger(self.vst)
        tally = {}
        for r in rows or []:
            tally[r.get("status")] = tally.get(r.get("status"), 0) + 1
        return {"tally": tally, "findings": self.findings, "skipped": sorted(self.skip),
                "model_calls": self.budget.used, "list_price_usd": round(self.budget.cost, 4),
                "blocked": [(r["id"], r.get("result", "")) for r in rows or [] if r.get("status") == "BLOCKED"],
                "candidates": [r["id"] for r in rows or [] if r.get("status") == "CANDIDATE"],
                "open": [r["id"] for r in rows or [] if r.get("status") in ("OPEN", "TESTING")]}
