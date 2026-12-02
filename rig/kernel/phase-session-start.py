#!/usr/bin/env python3
"""phase-session-start.py — SessionStart hook. A new or resumed HUNT session must never inherit a hot
RUNNING authorization (external review: crash mid-RUNNING / resume). On such a start, downgrade
RUNNING -> ARMED, keep target/method/surface, mark it resumable and disarm the Stop hook: the human
re-authorizes with ONE /begin (decision 3). Sessions placed outside the repo (another project, either
account, `claude -p` elsewhere) leave the phase alone — they cannot use another session's RUNNING
anyway (phase-guard's owner check). Other phases are left intact. Fail-open; never blocks startup.
"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phaselib as P


def heal_skills():
    """Re-register every repo skill (method skills + phase levers) into the account skills dirs.
    A lever/method that is not registered silently fails to resolve (/arm -> "unknown command") or
    arms a surface with no discipline, so relink on every session start. Idempotent; fail-open."""
    try:
        import subprocess
        repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        subprocess.run(["sh", os.path.join(repo, "bin", "link-skills.sh")], timeout=20,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except BaseException:
        pass


def hook_payload():
    """SessionStart stdin: {"source": "startup"|"resume"|"clear"|"compact", "session_id", "cwd",
    "transcript_path", ...}. 'compact' is the SAME live session continuing after a context compaction —
    NOT a new or resumed session — so a RUNNING authorization legitimately persists through it.
    Fail-open to {} (treated as a real start that cannot be placed -> a hunt session)."""
    try:
        raw = sys.stdin.read()
        p = json.loads(raw) if raw.strip() else {}
        return p if isinstance(p, dict) else {}
    except BaseException:
        return {}


def main():
    heal_skills()
    payload = hook_payload()
    src = payload.get("source", "")
    st = P.load()
    downgraded = False
    # Only a genuinely new/resumed HUNT session sheds a hot RUNNING authorization. A mid-session
    # compaction keeps it; a session outside the repo is not part of the hunt and leaves it alone.
    if (st.get("phase") == "RUNNING" and src != "compact"
            and P.hunt_session(payload, owner=st.get("owner"))):
        st["phase"] = "ARMED"
        st["resume"] = True
        P.save(st)
        downgraded = True
        ah = os.path.join(P.HOOKS_DIR, ".active-hunt")
        for p in (ah, ah + ".state"):
            try:
                os.remove(p)
            except OSError:
                pass
        P.event(st.get("target"), "SESSION-START downgrade RUNNING->ARMED resumable (one /begin re-authorizes)")
    st = P.load()
    cur = st.get("phase", "DISARMED")
    if downgraded:
        msg = ("[kernel] phase=ARMED (a hot RUNNING was downgraded at session start; a new session never "
               "inherits it). The human can type /begin to resume method=%s on %s, or /hunt then /method to "
               "change method. RED LIGHT until then; do not advance the phase."
               % (st.get("method"), P.ledger_rel(st.get("target"), st.get("surface"))))
    elif cur == P.TAMPERED:
        msg = ("[kernel] phase=TAMPERED: rig/kernel/.phase claims %s but failed its integrity check, so it was "
               "not written by the ratchet. Everything is RED (no network, no hunt verbs). Tell the human; "
               "they reset it with /disarm or /arm <target>." % st.get("claimed"))
    elif cur == "RUNNING":
        msg = ("[kernel] phase=RUNNING, owned by another session. This session is not part of that hunt and "
               "cannot use its authorization.")
    else:
        msg = "[kernel] phase=%s." % cur
    try:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": msg,
        }}))
    except Exception:
        pass
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        sys.exit(0)
