#!/usr/bin/env python3
"""Stands in for `claude` in the selftest: same flags in, same JSON shape out."""
import json
import os
import sys

argv = sys.argv[1:]
system = open(argv[argv.index("--system-prompt-file") + 1]).read()
prompt = sys.stdin.read()
log = os.environ.get("STUB_LOG")
if log:
    with open(log, "a") as f:
        f.write(json.dumps({"tools_empty": argv[argv.index("--tools") + 1] == "",
                            "api_key_seen": "ANTHROPIC_API_KEY" in os.environ,
                            "has_history": "PAST OUTCOMES" in prompt and '"accepted"' in prompt}) + "\n")
if system.startswith("You write"):
    ans = {"title": "Any logged-in user can read another user's profile", "summary": "s",
           "steps": ["Log in as bob", "GET /api/users/1001"], "impact": "alice's email is returned to bob",
           "not_demonstrated": ["write access"], "fix": "check that the caller owns the profile"}
else:
    ans = {"likely_outcome": "accepted", "objections": ["say how ids are enumerated"]}
print(json.dumps({"type": "result", "is_error": False, "structured_output": ans, "total_cost_usd": 0.001}))
