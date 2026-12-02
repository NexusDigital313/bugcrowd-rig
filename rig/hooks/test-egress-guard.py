#!/usr/bin/env python3
"""Regression test for the egress gates (phase-guard + scope-guard).

Proves the hole that let a whole engagement's recon bypass rig/scope-gate/scope.py is closed:
an interpreter doing its own HTTP (python … urllib / socket, node fetch, …) is now recognised as
network egress by BOTH hooks — red-light-gated by phase-guard and scope-checked by scope-guard —
exactly like curl. Exit 0 = all pass. Run standalone or from bin/smoke-test.sh.
"""
import json, subprocess, tempfile, os, sys
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PG = os.path.join(REPO, "rig/kernel/phase-guard.py")
SG = os.path.join(REPO, "rig/hooks/scope-guard.py")
tmp = tempfile.mkdtemp(); PHASE = os.path.join(tmp, "phase")
P = F = 0
def chk(cond, label):
    global P, F
    if cond: P += 1
    else: F += 1; print("  FAIL:", label)
def run(script, cmd, sess=None, env=None):
    payload = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": REPO}
    if sess: payload["session_id"] = sess
    e = dict(os.environ); e.update(env or {})
    return subprocess.run(["python3", script], input=json.dumps(payload),
                          capture_output=True, text=True, env=e).stdout
den = lambda o: '"permissionDecision": "deny"' in o
ask = lambda o: '"permissionDecision": "ask"' in o
# phase-guard trusts only a SIGNED phase (phaselib): sign with a throwaway key.
os.environ["RIG_PHASE_KEY"] = os.path.join(tmp, "phase.key")
sys.path.insert(0, os.path.join(REPO, "rig/kernel")); import phaselib as _PL
mkphase = lambda ph: open(PHASE, "w").write(json.dumps(_PL.sign({"phase": ph, "owner": "S1"})))
pe = {"RIG_PHASE_FILE": PHASE, "RIG_PHASE_KEY": os.environ["RIG_PHASE_KEY"]}
# a throwaway target with a known scope/oos for the scope-guard cases
tgt = os.path.join(REPO, "targets", "_egress_selftest")
os.makedirs(tgt, exist_ok=True)
open(os.path.join(tgt, "scope.txt"), "w").write("in.example.test\n")
open(os.path.join(tgt, "oos.txt"), "w").write("oos.example.test\n")
se = {"BUGCROWD_TARGET": "_egress_selftest"}
try:
    mkphase("ARMED")
    chk(den(run(PG, 'python3 -c "import socket"', "S1", pe)), "phase-guard: python socket denied at ARMED")
    chk(den(run(PG, "python3 -c \"import urllib.request as u; u.urlopen('http://in.example.test/')\"", "S1", pe)), "phase-guard: python urllib denied at ARMED")
    chk(den(run(PG, 'node -e "fetch(\'http://in.example.test/\')"', "S1", pe)), "phase-guard: node fetch+url denied at ARMED")
    chk(den(run(PG, 'curl http://in.example.test/', "S1", pe)), "phase-guard: curl denied at ARMED")
    chk(not den(run(PG, 'python3 - <<EOF\nopen("x","a").write("y")\nEOF', "S1", pe)), "phase-guard: non-net python allowed at ARMED")
    mkphase("RUNNING")
    chk(den(run(PG, 'curl http://127.0.0.1/', "S1", pe)), "phase-guard: owner raw net Bash DENIED at RUNNING (verbs only)")
    chk(not den(run(PG, 'git status', "S1", pe)), "phase-guard: owner local shell green at RUNNING")
    chk(den(run(PG, 'dig x.exfil.example', "S1", pe)), "phase-guard: owner DNS egress denied at RUNNING")
    chk(den(run(PG, 'python3 -c "import socket"', "S2", pe)), "phase-guard: non-owner python net denied at RUNNING")
    chk(den(run(SG, "python3 -c \"import urllib.request as u; u.urlopen('https://oos.example.test/x')\"", env=se)), "scope-guard: python urllib -> OOS DENIED")
    chk(not den(run(SG, "python3 -c \"import urllib.request as u; u.urlopen('https://in.example.test/x')\"", env=se)), "scope-guard: python urllib -> in-scope allowed")
    chk(den(run(SG, 'curl https://oos.example.test/x', env=se)), "scope-guard: curl -> OOS denied")
    # A script FILE is read, not trusted by name (handoff 01, finding 2): a real local-only script is
    # not a probe; a script the guard cannot read is UNVERIFIABLE and asks during an engagement.
    local_py = os.path.join(tmp, "analyze_local.py")
    open(local_py, "w").write("import json, sys\nprint(len(json.load(open(sys.argv[1]))))\n")
    chk(not ask(run(SG, 'python3 %s x.json' % local_py, env=se)), "scope-guard: non-net python script not a probe")
    chk(ask(run(SG, 'python3 %s/missing_script.py' % tmp, env=se)), "scope-guard: unreadable script -> ASK in engagement")
    chk(ask(run(SG, 'python3 -c "import socket; socket.create_connection((HOST,443))"', env=se)), "scope-guard: hostless net cmd -> ASK in engagement")
finally:
    import shutil; shutil.rmtree(tmp, ignore_errors=True); shutil.rmtree(tgt, ignore_errors=True)
print(f"egress-guard test: {P} passed, {F} failed")
sys.exit(1 if F else 0)
