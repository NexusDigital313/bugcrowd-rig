"""rig — the hunter rig as a program.

  rig status                      phase, target, ledger tally, usage
  rig arm <target>                pick the engagement (targets/<target>/ must exist)
  rig method <method> [surface]   pick the method (and ledger surface, if not the default)
  rig scan                        android: run engine/run.sh, seed the ledger from its candidates
  rig begin                       go green and start the hunt loop
  rig run                         resume the hunt loop (phase RUNNING)
  rig release                     end the hunt; move to REPORT
  rig report [--row ID]           draft reports from evidence + a skeptical triage pass
  rig disarm                      back to DISARMED
  rig ledger | rig log | rig methods | rig doctor
  rig / rig console               interactive rig > prompt

Only you advance the phase, because only you run these commands. The model never runs anything.
"""
import argparse
import fcntl
import json
import os
import shutil
import subprocess
import sys
import time

from . import engine as E
from . import model as M
from . import state as S
from . import ui


def _nonempty(path):
    try:
        with open(path) as f:
            return any(ln.strip() and not ln.strip().startswith("#") for ln in f)
    except OSError:
        return False


def _transition(cmd, st):
    allowed, _ = S.TRANSITIONS[cmd]
    if allowed is not None and st["phase"] not in allowed:
        ui.err("`rig %s` needs phase %s; it is %s." % (cmd, " or ".join(sorted(allowed)), st["phase"]))
        sys.exit(2)


def _ledger_rel(st):
    return "targets/%s/LEDGER-%s.tsv" % (st["target"], st["surface"])


# ------------------------------------------------------------------------------ phase commands
def cmd_arm(a):
    st = S.load()
    _transition("arm", st)
    if not os.path.isdir(E.target_dir(a.target)):
        ui.err("no such target: targets/%s" % a.target)
        sys.exit(2)
    st = S.save({"phase": "ARMED", "target": a.target, "method": None, "surface": None, "begin_ts": None})
    E.event(a.target, "ARM target=%s" % a.target)
    ui.setting("PHASE", ui.phase("ARMED"))
    ui.setting("TARGET", a.target)
    if not _nonempty(os.path.join(E.target_dir(a.target), "scope.txt")):
        ui.warn("targets/%s/scope.txt is missing or empty — write it before `rig begin`." % a.target)
    ui.note("next: rig method <method>   (rig methods lists them)")


def cmd_method(a):
    st = S.load()
    _transition("method", st)
    if a.method not in E.SURFACE:
        ui.err("unknown method %r. Known: %s" % (a.method, ", ".join(E.METHODS)))
        sys.exit(2)
    if not os.path.isfile(os.path.join(E.REPO, "skills", a.method, "SKILL.md")):
        ui.err("skills/%s/SKILL.md is missing." % a.method)
        sys.exit(2)
    surface = a.surface or E.SURFACE[a.method]
    if not (surface[0].isalnum() and all(c.isalnum() or c in "-_" for c in surface)):
        ui.err("bad surface %r (letters, digits, - and _ only)" % surface)
        sys.exit(2)
    st.update(phase="METHOD", method=a.method, surface=surface)
    S.save(st)
    E.event(st["target"], "METHOD method=%s surface=%s" % (a.method, surface))
    ui.setting("PHASE", ui.phase("METHOD"))
    ui.setting("METHOD", a.method)
    ui.setting("SURFACE", surface)
    if not os.path.exists(os.path.join(E.REPO, _ledger_rel(st))):
        ui.warn("%s does not exist yet — seed it before `rig begin`." % _ledger_rel(st))
    ui.note("next: rig begin")


def cmd_scan(a):
    """Local prep: the static engine reads decompiled code on disk only (no device, no network). With an
    android method armed, its candidates seed the ledger; otherwise it only runs the engine."""
    st = S.load()
    if st["phase"] not in ("ARMED", "METHOD"):
        ui.err("`rig scan` runs during prep (ARMED or METHOD); phase is %s." % st["phase"])
        sys.exit(2)
    t = st["target"]
    cmd = ["sh", os.path.join(E.REPO, "engine", "run.sh"), t]
    if a.no_flowdroid:
        cmd.append("--no-flowdroid")
    ui.head("engine · %s" % t)
    r = subprocess.run(cmd, cwd=E.REPO)
    if r.returncode != 0:
        ui.err("engine/run.sh exited %d" % r.returncode)
        sys.exit(1)
    latest = os.path.join(E.target_dir(t), "engine", "latest", "candidates.json")
    if not os.path.isfile(latest):
        ui.err("engine wrote no candidates.json")
        sys.exit(1)
    oracle = E.SURFACE.get(st.get("method") or "")
    if oracle != "android":
        ui.note("candidates at %s. Seeding needs an android method: rig method android-oversecured-method"
                % os.path.relpath(latest, E.REPO))
        return
    dest = os.path.join(E.target_dir(t), "candidates.json")      # where the static-read verb looks
    shutil.copyfile(latest, dest)
    surface = st["surface"]
    seed = [sys.executable, os.path.join(E.REPO, "rig", "android", "seed-ledger.py"),
            "--candidates", dest, "--ledger", os.path.join(E.REPO, _ledger_rel(st)),
            "--surface", surface, "--prefix", surface[:3], "--min-confidence", a.min_confidence]
    r = subprocess.run(seed, cwd=E.REPO)
    if r.returncode != 0:
        ui.err("seed-ledger.py exited %d" % r.returncode)
        sys.exit(1)
    E.event(t, "SCAN candidates=%s seeded=%s" % (os.path.relpath(dest, E.REPO), _ledger_rel(st)))
    _, header, rows = E.ledger(S.verb_state(st))
    n = sum(1 for r in rows or [] if r.get("status") in ("OPEN", "TESTING"))
    if n:
        ui.good("%d open rows in %s  → rig begin" % (n, _ledger_rel(st)))
    else:
        ui.warn("no open rows. Lower the bar with --min-confidence low, or add rows by hand.")


def cmd_begin(a):
    st = S.load()
    _transition("begin", st)
    tdir = E.target_dir(st["target"])
    if not _nonempty(os.path.join(tdir, "scope.txt")):
        ui.err("targets/%s/scope.txt is missing or empty." % st["target"])
        sys.exit(2)
    if not os.path.exists(os.path.join(E.REPO, _ledger_rel(st))):
        ui.err("%s does not exist — seed it first." % _ledger_rel(st))
        sys.exit(2)
    resumed = st["phase"] == "RUNNING"
    if not resumed:
        st.update(phase="RUNNING", begin_ts=time.strftime("%Y-%m-%dT%H:%M:%S"))
        S.save(st)
        E.event(st["target"], "BEGIN ledger=%s" % _ledger_rel(st))
    ui.setting("PHASE", ui.phase("RUNNING") + ("  (resumed)" if resumed else ""))
    if a.no_run:
        ui.note("loop not started. Start it with: rig run")
        return
    cmd_run(a)


def cmd_run(a):
    st = S.load()
    if st["phase"] != "RUNNING":
        ui.err("`rig run` needs phase RUNNING; it is %s. (rig begin)" % st["phase"])
        sys.exit(2)
    os.makedirs(E.STATE_DIR, exist_ok=True)
    lock = open(os.path.join(E.STATE_DIR, "run.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        ui.err("another `rig run` is already going.")
        sys.exit(2)
    from . import loop
    budget = M.Budget(a.max_calls)
    if not a.dry_run and not a.no_device_check and E.SURFACE.get(st.get("method") or "") == "android":
        if not _adb_device():
            ui.err("no adb device attached: every android probe would block. Connect the phone or boot the "
                   "emulator, or pass --no-device-check to triage rows statically anyway.")
            sys.exit(2)
    r = loop.Runner(st, budget, model=a.model, per_row=a.per_row, max_rows=a.rows, dry_run=a.dry_run)
    out = r.run()
    if a.dry_run:
        return
    _print_summary(out)


def _adb_device():
    if not shutil.which("adb"):
        return False
    try:
        out = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return any(ln.strip().endswith("\tdevice") for ln in out.splitlines()[1:])


def _print_summary(out):
    t = out["tally"]
    ui.section("Hunt summary")
    ui.table(["Status", "Rows"], [[ui._c(ui.STATUS_COLOR.get(k, "0"), k), t[k]]
                                  for k in ui.STATUS_ORDER if t.get(k)])
    print("   " + ui.bar(t, 40))
    print()
    ui.info("model: %d calls · list-price equivalent $%.4f — billed to your plan, not charged"
            % (out["model_calls"], out["list_price_usd"]))
    if out["findings"]:
        ui.good("new findings: %s  → rig release, then rig report" % ", ".join(out["findings"]))
    for rid, why in out["blocked"]:
        ui.warn("BLOCKED %s — %s" % (rid, why[:90]))
    if out["candidates"]:
        ui.warn("CANDIDATE (needs you): %s" % ", ".join(out["candidates"]))
    if out["open"]:
        ui.info("still open: %s  → rig run" % ", ".join(out["open"][:15]))
    elif out["candidates"] or out["blocked"]:
        ui.info("nothing more the program can do on its own; the rows above need you.")
    else:
        ui.good("ledger drained. rig release when ready.")


def cmd_release(a):
    st = S.load()
    _transition("release", st)
    st["phase"] = "REPORT"
    S.save(st)
    E.event(st["target"], "RELEASE")
    ui.setting("PHASE", ui.phase("REPORT"))
    ui.note("next: rig report")


def cmd_report(a):
    st = S.load()
    if st["phase"] != "REPORT":
        ui.err("`rig report` needs phase REPORT; it is %s. (rig release)" % st["phase"])
        sys.exit(2)
    from . import report
    budget = M.Budget(a.max_calls)
    try:
        report.run(st, budget, model=a.model, only=a.row)
    except M.ModelError as e:
        ui.err(str(e))
        sys.exit(1)


def cmd_disarm(a):
    st = S.load()
    S.save(dict(S.DEFAULT))
    if st.get("target"):
        E.event(st["target"], "DISARM")
    ui.setting("PHASE", ui.phase("DISARMED"))


# ------------------------------------------------------------------------------ read-only commands
def cmd_status(a):
    st = S.load()
    if getattr(a, "banner", True):
        ui.banner(len(E.METHODS), len(set(E.SURFACE.values())))
    ui.section("Engagement")
    rows = [["PHASE", ui.phase(st["phase"]), "who may advance it: you, by command"],
            ["TARGET", st.get("target") or "-", "targets/<name>/ with scope.txt"],
            ["METHOD", st.get("method") or "-", "the hunt method (rig methods)"],
            ["SURFACE", st.get("surface") or "-", "ledger surface"]]
    ledger_line = None
    if st.get("target") and st.get("surface"):
        _, header, lrows = E.ledger(S.verb_state(st))
        if header is None:
            rows.append(["LEDGER", "none", _ledger_rel(st)])
        else:
            tally = {}
            for r in lrows:
                tally[r.get("status")] = tally.get(r.get("status"), 0) + 1
            rows.append(["LEDGER", "%d rows" % len(lrows), _ledger_rel(st)])
            ledger_line = (tally, ui.legend(tally) if ui._TTY else ui.bar(tally))
        try:
            with open(os.path.join(E.STATE_DIR, "%s.probes.json" % st["target"])) as f:
                pc = json.load(f)
            if pc.get("begin_ts") == st.get("begin_ts"):
                rows.append(["PROBES", ui.meter(pc.get("count", 0), E.H.PROBE_CAP), "engagement rate cap"])
        except (OSError, ValueError):
            pass
    if st.get("target"):
        u = M.usage_summary(st["target"])
        rows.append(["MODEL", "%d calls" % u["calls"], "%s in / %s out tokens · list price $%.2f"
                     % (_k(u["tokens_in"]), _k(u["tokens_out"]), u["list_price_usd"])])
    ui.table(["Name", "Current Setting", "Description"], rows)
    if ledger_line:
        print("   " + ui.bar(ledger_line[0], 40) + ("   " + ledger_line[1] if ui._TTY else ""))
        print()
    nxt = {"DISARMED": "rig arm <target>", "ARMED": "rig method <method>", "METHOD": "rig scan  /  rig begin",
           "RUNNING": "rig run", "REPORT": "rig report"}.get(st["phase"])
    if nxt:
        ui.info("next: " + ui.color("cyan", nxt))


def _k(n):
    return "%.1fk" % (n / 1000) if n >= 1000 else str(n)


def cmd_console(a):
    """An interactive `rig >` prompt that runs the same commands."""
    import shlex
    try:
        import readline  # noqa: F401  (history + line editing)
        hist = os.path.join(E.STATE_DIR, "console_history")
        try:
            readline.read_history_file(hist)
        except OSError:
            pass
    except ImportError:
        readline = None
        hist = None
    cmd_status(a)
    print()
    ui.info("type a command (status, arm, method, scan, begin, run, ledger, log, release, report, disarm), "
            "help, or exit")
    while True:
        st = S.load()
        tgt = st.get("target")
        prompt = ui.color("bold", "rig") + (" (" + ui.color("red", tgt) + ":" + ui.phase(st["phase"]) + ")"
                                            if tgt else "") + " > "
        try:
            line = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("exit", "quit"):
            break
        if line in ("help", "?"):
            line = "--help"
        if line.startswith("rig "):
            line = line[4:]
        try:
            argv = shlex.split(line)
        except ValueError as e:
            ui.err(str(e))
            continue
        if argv and argv[0] == "console":
            continue
        if argv and argv[0] == "status":
            argv.append("--no-banner")
        try:
            main(argv)
        except SystemExit:
            pass
        except KeyboardInterrupt:
            print()
    if readline and hist:
        try:
            os.makedirs(E.STATE_DIR, exist_ok=True)
            readline.write_history_file(hist)
        except OSError:
            pass


def cmd_ledger(a):
    st = S.load()
    if not (st.get("target") and st.get("surface")):
        ui.err("no target+surface armed.")
        sys.exit(2)
    _, header, rows = E.ledger(S.verb_state(st))
    if header is None:
        ui.err("no ledger at %s" % _ledger_rel(st))
        sys.exit(2)
    for r in rows:
        if a.status and r.get("status") != a.status:
            continue
        print("%-12s %-15s %-40s %s" % (r.get("id"), r.get("status"), (r.get("technique") or "")[:40],
                                       (r.get("result") or "")[:80]))


def cmd_log(a):
    st = S.load()
    t = a.target or st.get("target")
    if not t:
        ui.err("no target.")
        sys.exit(2)
    try:
        with open(os.path.join(E.target_dir(t), "events.log")) as f:
            lines = f.readlines()
    except OSError:
        lines = []
    sys.stdout.writelines(lines[-a.n:])


def cmd_methods(a):
    for m in E.METHODS:
        print("%-30s %s" % (m, E.SURFACE[m]))


def cmd_doctor(a):
    ok = True
    exe = shutil.which(M.base_cmd()[0])
    if not exe:
        ui.err("claude not on PATH")
        ok = False
    else:
        v = subprocess.run(M.base_cmd() + ["--version"], capture_output=True, text=True).stdout.strip()
        h = subprocess.run(M.base_cmd() + ["--help"], capture_output=True, text=True).stdout
        # --system-prompt-file works but is not listed in --help, so it is not checked here
        need = ["--tools", "--json-schema", "--setting-sources", "--strict-mcp-config",
                "--disable-slash-commands", "--no-session-persistence"]
        miss = [f for f in need if f not in h]
        if miss:
            ui.err("claude %s lacks %s — update Claude Code" % (v, ", ".join(miss)))
            ok = False
        else:
            ui.good("claude %s has every flag the rig uses" % v)
    if os.environ.get("ANTHROPIC_API_KEY"):
        ui.warn("ANTHROPIC_API_KEY is set in your shell. The rig strips it from model calls so they bill "
                "your plan, not the API.")
    missing = [m for m in E.METHODS if not os.path.isfile(os.path.join(E.REPO, "skills", m, "SKILL.md"))]
    if missing:
        ui.warn("method text missing for: %s" % ", ".join(missing))
    else:
        ui.good("method text present for all %d methods" % len(E.METHODS))
    ui.note("repo: %s · state: %s" % (E.REPO, S.FILE))
    sys.exit(0 if ok else 1)


# ------------------------------------------------------------------------------ argparse
def main(argv=None):
    ap = argparse.ArgumentParser(prog="rig", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", metavar="command")

    def loop_opts(p):
        p.add_argument("--max-calls", type=int, default=int(os.environ.get("RIG_MAX_CALLS", "60")),
                       help="model calls allowed this run (default 60)")
        p.add_argument("--model", default=None, help="model alias (default $RIG_MODEL or opus)")
        p.add_argument("--per-row", type=int, default=4, help="probes allowed per row (default 4)")
        p.add_argument("--rows", type=int, default=None, help="stop after this many rows")
        p.add_argument("--dry-run", action="store_true", help="print the next prompt; call nothing")
        p.add_argument("--no-device-check", action="store_true",
                       help="android: run even with no adb device attached")

    p = sub.add_parser("status", help="phase, target, ledger tally, usage")
    p.add_argument("--no-banner", dest="banner", action="store_false")
    p.set_defaults(fn=cmd_status)
    sub.add_parser("console", help="interactive rig > prompt").set_defaults(fn=cmd_console)
    p = sub.add_parser("arm", help="pick the engagement target")
    p.add_argument("target")
    p.set_defaults(fn=cmd_arm)
    p = sub.add_parser("method", help="pick the hunt method")
    p.add_argument("method")
    p.add_argument("surface", nargs="?")
    p.set_defaults(fn=cmd_method)
    p = sub.add_parser("scan", help="android: run the static engine and seed the ledger")
    p.add_argument("--no-flowdroid", action="store_true", help="semgrep paths only (fast)")
    p.add_argument("--min-confidence", choices=["low", "medium", "high"], default="medium")
    p.set_defaults(fn=cmd_scan)
    p = sub.add_parser("begin", help="go green and start the hunt loop")
    loop_opts(p)
    p.add_argument("--no-run", action="store_true", help="go green but do not start the loop")
    p.set_defaults(fn=cmd_begin)
    p = sub.add_parser("run", help="resume the hunt loop")
    loop_opts(p)
    p.set_defaults(fn=cmd_run)
    sub.add_parser("release", help="end the hunt; move to REPORT").set_defaults(fn=cmd_release)
    p = sub.add_parser("report", help="draft reports + skeptical triage pass")
    p.add_argument("--row")
    p.add_argument("--model", default=None)
    p.add_argument("--max-calls", type=int, default=20)
    p.set_defaults(fn=cmd_report)
    sub.add_parser("disarm", help="back to DISARMED").set_defaults(fn=cmd_disarm)
    p = sub.add_parser("ledger", help="print the ledger")
    p.add_argument("--status")
    p.set_defaults(fn=cmd_ledger)
    p = sub.add_parser("log", help="tail the event log")
    p.add_argument("-n", type=int, default=30)
    p.add_argument("--target")
    p.set_defaults(fn=cmd_log)
    sub.add_parser("methods", help="list methods").set_defaults(fn=cmd_methods)
    sub.add_parser("doctor", help="check claude, flags, method text").set_defaults(fn=cmd_doctor)

    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        if sys.stdin.isatty() and sys.stdout.isatty():
            return cmd_console(a)
        cmd_status(a)
        print()
        ap.print_help()
        return
    a.fn(a)


if __name__ == "__main__":
    main()
