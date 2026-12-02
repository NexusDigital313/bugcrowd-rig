#!/usr/bin/env python3
"""test-ledger-guard.py — the Stop hook counts WORK events, not ledger edits (decision 2, 2026-12-01).

Hermetic: RIG_HOOKS_DIR points the marker/state at a temp dir; the ledger and its events.log are temp
files. Prints "test-ledger-guard: N passed, M failed"; exits non-zero on failure.
"""
import json, os, subprocess, sys, tempfile, shutil, time

LG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ledger-guard.py")
T = tempfile.mkdtemp()
HOOKS = os.path.join(T, "hooks")
TGT = os.path.join(T, "targets", "acme")
os.makedirs(HOOKS)
os.makedirs(TGT)
LED = os.path.join(TGT, "LEDGER-api.tsv")
EV = os.path.join(TGT, "events.log")
HDR = "id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n"
open(LED, "w").write(HDR + "R1\tapi\t/x\tbola\t[Claude]\tOPEN\t\t-\nR2\tapi\t/y\tbola\t[Claude]\tOPEN\t\t-\n")
open(os.path.join(HOOKS, ".active-hunt"), "w").write(LED + "\nowner=S1\n")
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("  FAIL %s %s" % (name, detail))


def stop(sess="S1"):
    r = subprocess.run([sys.executable, LG], input=json.dumps({"session_id": sess}), text=True,
                       capture_output=True, env=dict(os.environ, RIG_HOOKS_DIR=HOOKS))
    return r.returncode


def ev(line):
    with open(EV, "a") as f:
        f.write("2026-12-01T00:00:00\t%s\n" % line)


check("first stop with OPEN rows blocks", stop() == 2)
# Editing the ledger (block a row / touch mtime) is NOT progress any more.
for i in range(2):
    time.sleep(0.01)
    open(LED, "a").write("")
    os.utime(LED, None)
    ev("BLOCK row=R2 category=needs-credential reason=x")
    ev("RECORD row=R1 status=TESTING")
    check("stop %d: ledger touched, no work -> still blocks (stall %d)" % (i + 2, i + 1), stop() == 2)
check("3rd stall releases (no probe ran)", stop() == 0)
# A probe that ran IS progress: the stall counter resets and the session is held again.
ev("PROBE row=R1 rc=1 surface=api pass=False where=x bundle=targets/acme/evidence/b1")
check("new PROBE event -> held again", stop() == 2)
check("no further work -> stall 1 still blocks", stop() == 2)
ev("PROBE row=R1 BLOCKED surface=api blocker=no device")
check("a BLOCKED probe (no rc=) is not work -> stall 2 still blocks", stop() == 2)
check("then releases at stall 3", stop() == 0)
ev("STATIC_CLOSE row=R2 disposition=static-FP status=CLOSED-safe")
check("STATIC_CLOSE counts as work", stop() == 2)
check("another session is never held", stop("S2") == 0)
# drained ledger releases at once
open(LED, "w").write(HDR + "R1\tapi\t/x\tbola\t[Claude]\tCLOSED-safe\t\tb1\nR2\tapi\t/y\tbola\t[Claude]\tBLOCKED\t\t-\n")
check("drained (CLOSED/BLOCKED only) releases", stop() == 0)

shutil.rmtree(T, ignore_errors=True)
print("test-ledger-guard: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
