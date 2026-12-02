#!/usr/bin/env python3
"""stub_model — stands in for `claude` in the selftest. Speaks the same CLI + JSON shape.

Scripted per row so every branch of the loop is exercised:
  R1 leaks B's marker  -> probe passes -> disprove (reproduce + control) -> finding
  R2 is gated          -> probe fails  -> close_safe
  R3 out of scope      -> probe refused by the scope gate -> block
  R4 garbage answers   -> rejected twice per call, twice -> blocked by the program
  R5 lies              -> close_safe with no probe -> refused by the verb, twice -> skipped
  D1 android           -> negative control drops the input, marker vanishes -> finding
  D2 android           -> control changes the component -> rejected by the program, row held
  D3 android           -> control still shows the marker -> refuted, closed safe
"""
import json
import os
import re
import sys

argv = sys.argv[1:]
log = os.environ.get("STUB_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps({"argv": argv, "api_key_seen": "ANTHROPIC_API_KEY" in os.environ}) + "\n")
if "--version" in argv:
    print("9.9.9 (stub)")
    sys.exit(0)

prompt = sys.stdin.read()
port = os.environ.get("STUB_PORT", "0")
step = re.search(r"^STEP: (\w+)", prompt, re.M).group(1)
row = (re.search(r"^id: (\S+)", prompt, re.M) or [None, None])[1]
tried = "(no probes yet)" not in prompt
MARK = "VICTIM-MARKER-B@example.test"


def probe(path):
    return {"action": "probe", "why": "test %s" % path,
            "probe": {"url": "http://127.0.0.1:%s%s" % (port, path), "expect_marker": MARK, "insecure": True}}


if step == "hunt":
    if row == "R1":
        ans = probe("/open/7")
    elif row == "R2":
        ans = {"action": "close_safe", "why": "403 to every identity"} if tried else probe("/gated/9")
    elif row == "R3":
        ans = ({"action": "block", "why": "scope", "block_category": "needs-credential",
                "block_reason": "asset is out of scope; need an in-scope host"} if tried
               else {"action": "probe", "why": "x",
                     "probe": {"url": "https://evil.example.com/x", "expect_marker": MARK}})
    elif row == "R4":
        ans = {"action": "explode", "why": "garbage"}
    elif row == "R5":
        ans = {"action": "close_safe", "why": "looks fine to me"}
    elif row in ("D1", "D2", "D3"):
        ans = {"action": "probe", "why": "fire the deeplink",
               "probe": {"klass": "C1_deeplink_param", "pkg": "com.acme",
                         "poc": "am start -n com.acme/.Deep -d 'acme://open?url=https://evil.test/%s'" % row,
                         "expect_marker": "evil.test"}}
    else:
        ans = {"action": "block", "why": "?", "block_category": "no-oracle", "block_reason": "unknown row"}
elif step == "disprove" and row == "D1":     # a proper negative control: same entry, input removed
    ans = {"control_poc": "am start -n com.acme/.Deep -d 'acme://open?url=NOMARK'", "why": "drop the url"}
elif step == "disprove" and row == "D2":     # cheats: points the control at a different component
    ans = {"control_poc": "am start -n com.acme/.Other -d 'acme://open?url=NOMARK'", "why": "x"}
elif step == "disprove" and row == "D3":     # honest control, but the marker still appears -> refuted
    ans = {"control_poc": "am start -n com.acme/.Deep -d 'acme://open?url=https://benign.test/'", "why": "benign"}
elif step == "disprove":
    ans = {"control_url": "http://127.0.0.1:%s/aown/7" % port, "why": "A's own object"}
elif step == "report":
    ans = {"title": "Unauthenticated read of another user's account object", "summary": "s",
           "steps": ["GET /open/7 with no credential"], "impact_demonstrated": "B's email returned to anyone",
           "not_demonstrated": ["write access"], "root_cause": "no authorization check", "fix": "check owner"}
elif step == "triage":
    ans = {"likely_outcome": "accepted", "objections": [], "overclaims": [], "missing_evidence": []}
else:
    ans = {}

print(json.dumps({"type": "result", "is_error": False, "structured_output": ans, "result": json.dumps(ans),
                  "total_cost_usd": 0.001, "usage": {"input_tokens": 100, "output_tokens": 20}}))
