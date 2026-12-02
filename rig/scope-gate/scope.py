#!/usr/bin/env python3
"""Scope gate — hard ENTRY precondition for any active step against a target.
Exit 0 + 'scope confirmed: <asset>' ONLY when the asset is in-scope and not out-of-scope.
Practice/local targets are auto green-light. Everything else defaults to RED (stop).
Usage: scope.py <url-or-host> [--scope FILE] [--oos FILE]
"""
import sys, argparse
from urllib.parse import urlparse

PRACTICE = ('localhost', '127.0.0.1', '::1')

def host_of(a):
    if '://' not in a:
        a = 'http://' + a
    return (urlparse(a).hostname or '').lower()

def load(f):
    try:
        return [l.strip().lower() for l in open(f) if l.strip() and not l.startswith('#')]
    except FileNotFoundError:
        return None

def match(host, pat):
    pat = pat.lower()
    if pat.startswith('*.'):
        base = pat[2:]
        return host == base or host.endswith('.' + base)
    return host == pat

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('asset')
    ap.add_argument('--scope')
    ap.add_argument('--oos')
    a = ap.parse_args()
    host = host_of(a.asset)
    if not host:
        print(f"RED: cannot parse a host from {a.asset!r}"); sys.exit(2)
    if host in PRACTICE or host.endswith('.localhost'):
        print(f"GREEN (practice/local): {a.asset}"); sys.exit(0)
    scope = load(a.scope) if a.scope else None
    oos = load(a.oos) if a.oos else []
    if scope is None:
        print(f"RED: no scope file for live host {host!r}. A live target needs an explicit in-scope list.")
        print("     Provide --scope targets/<name>/scope.txt (one host or *.wildcard per line).")
        sys.exit(2)
    if oos and any(match(host, p) for p in oos):
        print(f"RED: {host} matches an OUT-OF-SCOPE entry. Do not touch."); sys.exit(2)
    if any(match(host, p) for p in scope):
        print(f"scope confirmed: {a.asset}"); sys.exit(0)
    print(f"RED: {host} is not in the in-scope list. Do not touch."); sys.exit(2)

if __name__ == '__main__':
    main()
