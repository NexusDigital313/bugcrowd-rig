#!/usr/bin/env python3
"""run-eval.py — score a method skill against known-vulnerable targets (regression + rot detector).

Runs each case through the rig verifier and asserts the expected execution outcome.
A green run means the skill's payloads still fire; a red case means the technique, a tool,
or the browser drifted — investigate before trusting the skill.

Usage:
  run-eval.py --cases <skill>/eval/cases.json [--base http://127.0.0.1:8899]
"""
import argparse, json, subprocess, sys, urllib.parse, pathlib

RIG = pathlib.Path(__file__).resolve().parents[1]
VERIFY = RIG / 'verify' / 'verify-web.js'

def run_case(base, c):
    if c.get('setup'):
        subprocess.run(c['setup'], shell=True)
    payload = c.get('payload', '')
    if c.get('hash'):
        url = base + c['path']
        args = ['node', str(VERIFY), url, '--hash', urllib.parse.quote(payload, safe=''), '--name', 'eval-' + c['name']]
    elif c.get('param'):
        url = base + c['path'] + '?' + c['param'] + '=' + urllib.parse.quote(payload, safe='')
        args = ['node', str(VERIFY), url, '--name', 'eval-' + c['name']]
    else:
        url = base + c['path']
        args = ['node', str(VERIFY), url, '--name', 'eval-' + c['name']]
    v = subprocess.run(args, capture_output=True, text=True)
    try:
        verdict = json.loads(v.stdout.strip().splitlines()[-1])
    except Exception:
        return (False, 'verify-error', (v.stderr or v.stdout)[:120])
    executed = bool(verdict.get('executed'))
    dialogs = verdict.get('dialogs') or []
    msg = dialogs[0].get('message') if dialogs else None
    ok = executed == c.get('expect_executed', True)
    if ok and c.get('expect_msg'):
        ok = c['expect_msg'] in (msg or '')
    return (ok, f"executed={executed}", f"msg={msg!r}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cases', required=True)
    ap.add_argument('--base', default='http://127.0.0.1:8899')
    a = ap.parse_args()
    cases = json.load(open(a.cases))
    print(f"XSS skill eval — {len(cases)} cases vs {a.base}\n")
    npass = 0
    for c in cases:
        ok, d1, d2 = run_case(a.base, c)
        print(f"  [{'PASS' if ok else 'FAIL'}] {c['name']:<26} {d1:<14} {d2}")
        npass += ok
    print(f"\nscore: {npass}/{len(cases)}   ({'GREEN' if npass == len(cases) else 'REGRESSION — investigate'})")
    sys.exit(0 if npass == len(cases) else 1)

if __name__ == '__main__':
    main()
