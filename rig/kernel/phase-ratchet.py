#!/usr/bin/env python3
"""phase-ratchet.py — UserPromptExpansion hook. THE HUMAN RATCHET.

Fires when the user types a phase slash command (/arm /hunt /method /begin /release /disarm).
It runs on the user-typed-command expansion path — which the model cannot drive — so this is the
ONE place the engagement phase advances. The model can never trigger it.

Reads the hook JSON on stdin; if command_name is a phase lever it validates the transition against
the current .phase, enforces fail-closed preconditions, writes the new phase + the guard markers
the existing hooks read (.active-target / .active-skill / .active-hunt), and returns
additionalContext telling the model the new phase and what it may do. An illegal transition or a
failed precondition injects a refusal as context and leaves the phase unchanged. Never crashes the
prompt; never escalates on error.
"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phaselib as P

LEVERS = set(P.TRANSITIONS)


def out(additional=None, block=None):
    o = {}
    if block:
        o["decision"] = "block"
        o["reason"] = block
    hso = {"hookEventName": "UserPromptExpansion"}
    if additional:
        hso["additionalContext"] = additional
    o["hookSpecificOutput"] = hso
    print(json.dumps(o))
    sys.exit(0)


def _write(path, data):
    try:
        with open(path, "w") as f:
            f.write(data)
    except OSError:
        pass


def _rm(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _nonempty(path):
    try:
        with open(path) as f:
            for ln in f:
                s = ln.strip()
                if s and not s.startswith("#"):
                    return True
    except OSError:
        pass
    return False


def _scope_summary(path, n=12):
    lines = []
    try:
        with open(path) as f:
            for ln in f:
                s = ln.strip()
                if s and not s.startswith("#"):
                    lines.append("  + " + s)
                    if len(lines) >= n:
                        break
    except OSError:
        return "  (no scope.txt yet — write it during ARMED prep)"
    return "\n".join(lines) if lines else "  (scope.txt empty)"


def _arm_hunt(ledger_rel, sess):
    ah = os.path.join(P.HOOKS_DIR, ".active-hunt")
    data = ledger_rel + "\n"
    if sess:
        data += "owner=%s\n" % sess
    _write(ah, data)
    _rm(ah + ".state")


def _disarm_hunt():
    ah = os.path.join(P.HOOKS_DIR, ".active-hunt")
    _rm(ah)
    _rm(ah + ".state")


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        sys.exit(0)
    if payload.get("expansion_type") != "slash_command":
        sys.exit(0)
    cmd = (payload.get("command_name") or "").strip().lower().lstrip("/")
    args = (payload.get("command_args") or "").strip()
    sess = (payload.get("session_id") or "").strip() or None

    st = P.load()
    cur = st.get("phase", "DISARMED")

    # Collapse the method path: typing a method-skill name directly (e.g. /android-oversecured-method)
    # while in HUNT/METHOD is treated exactly like `/method <that-skill>`, so there is one behaviour and
    # no way to "load the method" without ratcheting. Outside HUNT/METHOD, let the skill load normally.
    if cmd not in LEVERS:
        if cmd in P.SURFACE and cur in ("HUNT", "METHOD"):
            args = (cmd + " " + args).strip()   # keep any explicit surface: /web-xss-hunting webv2
            cmd = "method"
        else:
            sys.exit(0)

    allowed_from, _new = P.TRANSITIONS[cmd]
    if allowed_from is not None and cur not in allowed_from:
        hint = (" The phase file failed its integrity check (claimed %s, signature %s) — it was not written "
                "by the ratchet. Type /disarm (or /arm <target>) to reset." % (st.get("claimed"), st.get("integrity"))
                if cur == P.TAMPERED else "")
        out(additional="[kernel] /%s refused: phase is %s, requires one of %s. Phase unchanged. "
                       "Do not advance the phase yourself.%s" % (cmd, cur, sorted(allowed_from), hint))
    if cmd == "begin" and cur == "ARMED" and not st.get("resume"):
        out(additional="[kernel] /begin refused: phase is ARMED. /begin from ARMED only RESUMES a hunt that a new "
                       "session downgraded; this one was not. Type /hunt, then /method <skill>, then /begin. "
                       "Phase unchanged.")

    repo = P.REPO
    rel = lambda p: os.path.join(repo, p)

    if cmd == "arm":
        target = args.split()[0] if args else None
        if not target:
            out(additional="[kernel] /arm needs a target name (e.g. /arm example-target). Phase unchanged.")
        if not os.path.isdir(rel("targets/%s" % target)):
            out(additional="[kernel] /arm refused: no such target 'targets/%s'. Onboard it first with "
                           "/load-new-target, then /arm. Phase unchanged." % target)
        _write(rel(".active-target"), target + "\n")          # engage scope-guard
        _rm(os.path.join(P.HOOKS_DIR, ".active-skill"))         # clear stale method
        _disarm_hunt()                                          # clear stale Stop-hook arming
        P.save({"phase": "ARMED", "target": target, "method": None, "surface": None, "owner": sess})
        P.event(target, "ARM target=%s owner=%s" % (target, sess))
        out(additional=("[kernel] PHASE=ARMED · target=%s. Scope-guard engaged. RED LIGHT — every probe is "
                        "blocked until the human types /begin. Now do LOCAL prep only: read the scope / RoE / "
                        "RESUME under targets/%s, enumerate the attack surface from local data, and seed the "
                        "coverage ledger with OPEN rows. Then STOP and wait for the human to type /hunt. Do not "
                        "probe; do not advance the phase.\nin-scope:\n%s"
                        % (target, target, _scope_summary(rel("targets/%s/scope.txt" % target)))))

    if cmd == "hunt":
        target = st.get("target")
        if not target or not os.path.isdir(rel("targets/%s" % target)):
            out(additional="[kernel] /hunt refused: no armed target. Type /arm <target> first. Phase unchanged.")
        if not _nonempty(rel("targets/%s/scope.txt" % target)):
            out(additional="[kernel] /hunt refused: targets/%s/scope.txt is missing or empty — define scope "
                           "during ARMED prep first. Phase unchanged." % target)
        st["phase"] = "HUNT"
        st.pop("resume", None)
        P.save(st)
        P.event(target, "HUNT")
        out(additional=("[kernel] PHASE=HUNT · target=%s. Ask the human WHICH METHOD to use "
                        "(%s) and wait — they "
                        "set it by typing /<method> (e.g. /web-xss-hunting), optionally /<method> <surface> if "
                        "the target's ledger uses a non-default surface name. Do not pick it yourself. Still RED "
                        "LIGHT." % (target, " / ".join(P.METHODS))))

    if cmd == "method":
        target = st.get("target")
        parts = args.split()
        method = parts[0] if parts else None
        if not target:
            out(additional="[kernel] /method refused: no armed target. Phase unchanged.")
        if not method or method not in P.SURFACE or not os.path.isdir(rel("skills/%s" % method)):
            out(additional="[kernel] /method refused: unknown method '%s'. Known: %s. Phase unchanged."
                           % (method, ", ".join(P.METHODS)))
        # The method must also be a REGISTERED skill — a SKILL.md reachable under the active skills dir
        # (the repo skill symlinked in), not merely a directory in the repo. Otherwise the phase goes
        # green on a surface whose discipline never loaded into the model (the 2026-11 agentic drift:
        # the oracle got "bypassed" because the skill's scope-gate/OOB-marker rules were never in
        # context). isfile() follows the symlink, so a missing OR dangling link fails here, loud.
        cfg = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude")
        if not os.path.isfile(os.path.join(cfg, "skills", method, "SKILL.md")):
            out(additional="[kernel] /method refused: '%s' is not a REGISTERED skill — %s/skills/%s/SKILL.md "
                           "is missing or a dangling link, so its method discipline would not load and the "
                           "oracle could be bypassed. Register it (symlink the repo skill into the skills dir, "
                           "as its siblings are) and start a NEW session, then /method again. Phase unchanged."
                           % (method, cfg, method))
        # Surface defaults to the method's map entry, but a target may name its surface differently
        # (e.g. example-target's web ledger is LEDGER-webv2.tsv). Allow an explicit override: /<method> <surface>.
        surface = parts[1] if len(parts) > 1 else P.surface_for(method)
        if not (surface and surface[0].isalnum() and all(c.isalnum() or c in "-_" for c in surface)):
            out(additional="[kernel] /method refused: bad surface '%s' (alphanumeric, - and _ only). "
                           "Phase unchanged." % surface)
        st["phase"] = "METHOD"
        st["method"] = method
        st["surface"] = surface
        st.pop("resume", None)
        P.save(st)
        _write(os.path.join(P.HOOKS_DIR, ".active-skill"), method + "\n")
        P.event(target, "METHOD method=%s surface=%s" % (method, surface))
        out(additional=("[kernel] PHASE=METHOD · method=%s · surface=%s. Load that skill and finish prep: make "
                        "sure targets/%s/LEDGER-%s.tsv exists and is seeded with OPEN rows. Then STOP and wait "
                        "for the human to type /begin. Still RED LIGHT." % (method, surface, target, surface)))

    if cmd == "begin":
        target = st.get("target")
        method = st.get("method")
        surface = st.get("surface")
        if not (target and method):
            out(additional="[kernel] /begin refused: target+method not both set. Phase unchanged.")
        if not _nonempty(rel("targets/%s/scope.txt" % target)):
            out(additional="[kernel] /begin refused: scope.txt empty. Phase unchanged.")
        ledger_rel = P.ledger_rel(target, surface)
        if not os.path.exists(rel(ledger_rel)):
            out(additional="[kernel] /begin refused: ledger %s does not exist — seed it during METHOD prep "
                           "first. Phase unchanged." % ledger_rel)
        resumed = st.pop("resume", None)
        st["phase"] = "RUNNING"
        st["owner"] = sess
        P.save(st)
        _arm_hunt(ledger_rel, sess)                             # arm the ledger-guard Stop hook
        P.event(target, "BEGIN ledger=%s owner=%s%s" % (ledger_rel, sess, " resumed" if resumed else ""))
        out(additional=("[kernel] PHASE=RUNNING · GREEN LIGHT. The HUNT-LOOP is live and the Stop hook is armed "
                        "on %s. Work the oldest OPEN row: ONE fired probe, capture the real result to the row, "
                        "route a candidate through the evidence rig. The session will not end while any row is "
                        "OPEN/TESTING. Report LAST, in a separate session. Do not advance the phase." % ledger_rel))

    if cmd == "release":
        target = st.get("target")
        st["phase"] = "REPORT"
        st.pop("resume", None)
        P.save(st)
        _disarm_hunt()
        P.event(target, "RELEASE")
        out(additional=("[kernel] PHASE=REPORT. Hunt disarmed, Stop hook released. Write VRT reports from the "
                        "evidence bundles — one vuln class per report, impact first. No probing in this phase."))

    if cmd == "disarm":
        target = st.get("target")
        _rm(rel(".active-target"))
        _rm(os.path.join(P.HOOKS_DIR, ".active-skill"))
        _disarm_hunt()
        P.save({"phase": "DISARMED", "target": None, "method": None, "surface": None})
        P.event(target, "DISARM")
        out(additional="[kernel] PHASE=DISARMED. All markers cleared; guards stood down. Ordinary session.")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        # Never wedge the prompt. Fail-closed on escalation: an error simply means the phase
        # does not advance.
        sys.exit(0)
