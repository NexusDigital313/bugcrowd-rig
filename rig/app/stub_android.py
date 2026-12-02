#!/usr/bin/env python3
"""stub_android — stands in for prove-android.py in the selftest (no device).

Passes when the poc carries an attacker value (evil.test / benign.test) and not NOMARK, so a negative
control that drops the input comes back NOT-REPRODUCED.
"""
import json
import os
import sys
import time

argv = sys.argv[1:]


def opt(n):
    return argv[argv.index(n) + 1] if n in argv else None


poc = opt("--poc") or ""
target = opt("--target") or "_scratch"
name = opt("--name") or "poc"
d = os.path.join(os.environ["RIG_REPO"], "targets", target, "evidence",
                 "%s-%s" % (name, time.strftime("%H%M%S-%f")))
os.makedirs(d, exist_ok=True)
hit = "NOMARK" not in poc and ("evil.test" in poc or "benign.test" in poc)
with open(os.path.join(d, "verdict.json"), "w") as f:
    json.dump({"tool": "stub-android", "pass": hit, "verdict": "PASS" if hit else "NOT-REPRODUCED",
               "status": "PASS" if hit else "NOT-REPRODUCED"}, f)
print("evidence bundle -> %s" % d)
sys.exit(0 if hit else 1)
