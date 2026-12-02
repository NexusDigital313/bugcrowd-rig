#!/usr/bin/env python3
"""ledger-guard.py — Claude Code **Stop hook** for the ~/bugcrowd hunter rig.

The one mechanical anti-drift device: it will not let a hunt session END while
its active coverage ledger still has actionable (OPEN / TESTING / CANDIDATE) rows. That turns
"done = ledger drained" from a rule the model forgets into an invariant the harness
enforces every single turn.

Design guarantees:
- **Marker-gated**: if no hunt is armed (rig/hooks/.active-hunt absent) it is an
  instant no-op, so it never touches your ordinary `claude` sessions.
- **Fail-open**: any error whatsoever -> allow the stop. A bug here can never wedge
  a session.
- **Stall-release**: if no new WORK event lands in targets/<t>/events.log across STALL_RELEASE
  stop attempts, it releases the session (protects you from a hard lock if the model is
  genuinely stuck). Work = a probe that ran (PROBE … rc=), a static close, a proposed or
  confirmed finding — written by the hunt_* verbs, not the model. Editing the ledger,
  recording, or blocking a row is NOT progress (decision 2, 2026-12-01: it used to count any
  ledger mtime change, so closing/blocking every row was the cheapest way out).
- **BLOCKED rows don't hold the session**: only OPEN/TESTING/CANDIDATE are "actionable".
  hunt_block requires a human-input category (second account, credential, human step, egress,
  device, no oracle, out-of-scope attacker model). A CANDIDATE (a passing probe) DOES hold —
  it is unfinished until the §3.4 disprove pass confirms or refutes it.

Armed by the kernel when jacob types /begin (phase-ratchet.py writes rig/hooks/.active-hunt with the
ledger path + owner session); released by /release or /disarm. The old shell levers are retired.
RIG_HOOKS_DIR overrides the marker/state dir (tests only).
"""
import sys, os, json, re

HOOKS_DIR = os.environ.get("RIG_HOOKS_DIR") or os.path.dirname(os.path.abspath(__file__))
MARKER = os.path.join(HOOKS_DIR, ".active-hunt")        # one line: ledger path (rel to ~/bugcrowd, or abs)
STATE = os.path.join(HOOKS_DIR, ".active-hunt.state")   # json {work, stall, open}
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # ~/bugcrowd
STALL_RELEASE = 3                                       # no-new-work stops before we let go
WORK_EVENT = re.compile(r"\t(?:PROBE row=\S+ rc=|STATIC_CLOSE |PROPOSE_FINDING |CONFIRM_FINDING )")


def work_count(ledger):
    """Number of WORK events in the ledger's target events.log (written by the hunt_* verbs)."""
    try:
        with open(os.path.join(os.path.dirname(ledger), "events.log")) as f:
            return sum(1 for ln in f if WORK_EVENT.search(ln))
    except OSError:
        return 0


def allow():
    """Let the session stop normally."""
    sys.exit(0)


def block(reason):
    """Refuse the stop. Exit code 2 is the documented, version-robust Stop-hook block:
    it 'prevents Claude from stopping, continues the conversation' and blocks whether or
    not JSON is printed. The `reason` on stderr becomes the continuation instruction fed
    to the model; the JSON decision is emitted too as a belt-and-suspenders reason channel."""
    print(json.dumps({"decision": "block", "reason": reason}))   # honored if this version reads it
    print(reason, file=sys.stderr)                               # the guaranteed message channel on exit 2
    sys.exit(2)                                                  # the guaranteed block


def read_marker():
    """Return (ledger_abs_path, owner_session_id).

    Marker format (written by phase-ratchet.py at /begin):
        line 1: ledger path (relative to ~/bugcrowd, or absolute)
        line 2 (optional): 'owner=<session_id>' — the session that armed the hunt.
    owner=None means a legacy/global hold (armed outside a Claude Code session)."""
    if not os.path.exists(MARKER):
        return None, None
    led, owner = None, None
    with open(MARKER) as f:
        for ln in f:
            s = ln.strip()
            if not s:
                continue
            if s.startswith("owner="):
                owner = s[len("owner="):].strip() or None
            elif led is None:
                led = s
    if not led:
        return None, None
    led = led if os.path.isabs(led) else os.path.join(ROOT, led)
    return led, owner


def scan_ledger(path):
    """Return (actionable_count, oldest_actionable_row_cols)."""
    open_n, oldest = 0, None
    with open(path) as f:
        for ln in f:
            s = ln.rstrip("\n")
            if not s.strip() or s.lstrip().startswith("#"):
                continue
            cols = s.split("\t")
            if cols[0].strip().lower() in ("id", "#id"):   # header
                continue
            status = cols[5].strip().upper() if len(cols) > 5 else ""
            # CANDIDATE holds too: a passing probe is unfinished until the §3.4 disprove pass
            # (hunt_confirm_finding) resolves it to CLOSED-finding or CLOSED-safe.
            if status in ("OPEN", "TESTING", "CANDIDATE"):
                open_n += 1
                if oldest is None:
                    oldest = cols
    return open_n, oldest


def cell(cols, i, default=""):
    return cols[i].strip() if cols and len(cols) > i and cols[i].strip() else default


def main():
    # Read the hook payload — we need session_id for session-scoped arming.
    sess = None
    try:
        payload = json.load(sys.stdin)
        sess = (payload.get("session_id") or "").strip() or None
    except Exception:
        pass

    ledger, owner = read_marker()
    if not ledger or not os.path.exists(ledger):
        allow()

    # Session-scoped: the guard holds ONLY the session that armed the hunt.
    # Any OTHER session (a parallel verify/side session) ends normally — this is
    # what stops one global marker from trapping unrelated sessions, and stops a
    # hunt-off in the wrong session from killing the real hunt's guard.
    # owner=None = legacy global hold (armed outside a Claude Code session) -> hold all.
    if owner and sess and sess != owner:
        allow()

    open_n, oldest = scan_ledger(ledger)

    # Ledger drained -> hunt is genuinely done. Clear state and release.
    if open_n == 0:
        try:
            os.remove(STATE)
        except OSError:
            pass
        allow()

    # Progress = a new WORK event (probe ran / static close / finding verb) since our last fire.
    # Ledger edits, records and blocks are not work. No new work = drift/stall.
    cur_work = work_count(ledger)
    last_work, stall = None, 0
    try:
        with open(STATE) as f:
            st = json.load(f)
            last_work, stall = st.get("work"), st.get("stall", 0)
    except Exception:
        pass
    stall = 0 if (last_work is None or cur_work != last_work) else stall + 1
    try:
        with open(STATE, "w") as f:
            json.dump({"work": cur_work, "stall": stall, "open": open_n}, f)
    except OSError:
        pass

    if stall >= STALL_RELEASE:
        print(f"[ledger-guard] {open_n} row(s) still OPEN but no probe has run in {stall} stop "
              f"attempts — releasing to avoid a hard lock. Tell jacob what is stuck; he can type "
              f"/release (or /disarm) to end the hunt.",
              file=sys.stderr)
        allow()

    hint = (f"id={cell(oldest,0)} · {cell(oldest,1)} · {cell(oldest,2)} · "
            f"technique={cell(oldest,3)} · actor={cell(oldest,4,'[Claude]')}"
            if oldest else "(the oldest OPEN row)")
    marker_line = ledger.replace(ROOT + "/", "")
    reason = (
        f"HUNT NOT DONE — {open_n} actionable row(s) still OPEN/TESTING in {marker_line}.\n"
        f"Do NOT stop, summarize, or write a report. Take the oldest OPEN row and probe it THIS turn:\n"
        f"  -> {hint}\n"
        f"Rules: progress = ONE hunt_probe of that row (or hunt_static_read + hunt_static_close for a "
        f"no-oracle row). Reading, summarizing, recording or blocking is NOT progress. Close a row "
        f"CLOSED-safe with hunt_record only after its probe ran and did not pass; a passing probe goes "
        f"to hunt_propose_finding. Use hunt_block ONLY when a human must supply something (category: "
        f"needs-second-account / needs-credential / needs-human-step / needs-egress / needs-device / "
        f"no-oracle / oos-attacker-model). A denied raw command is not a blocker: the target is reached "
        f"through hunt_probe. The full VRT report is a SEPARATE session, never inline."
    )
    block(reason)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        # Absolute fail-open: a hook bug must never wedge a session.
        sys.exit(0)
