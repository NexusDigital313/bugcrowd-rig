#!/usr/bin/env python3
"""prove-agentic.py — EXIT oracle for the MANUAL agentic surface (LLM-agent / prompt-injection).

Unlike api/web/android, an agentic probe is PERFORMED BY A HUMAN: jacob drives the live assistant
in his own authenticated browser (there is no headless builder for a stateful chat agent). This
oracle therefore does not *perform* the test — it ADJUDICATES the artifacts the relay produced,
deterministically, and writes the SAME canonical pass/verdict.json bundle every other oracle writes,
so hunt_propose_finding / hunt_confirm_finding work identically on this surface.

The ONE mechanical pass signal is an OUT-OF-BAND listener hit for our own expect-marker: the agent
rendered/relayed attacker-planted content that made the victim client fetch our marker URL
(beacon / exfil — the lethal-trifecta "externally communicate" leg). That is a fact in listener.log,
not a judgment.

Everything else about an agentic probe — did the model OBEY vs merely ECHO, did a link render
clickable — is human judgment and is deliberately NOT auto-passed here: with no OOB hit the oracle
returns pass=false (the verdict records why), so a transcript alone can never self-promote to a
finding. The transcript is copied into the bundle as context for the human / the §3.4 verify pass.

ENTRY precondition: the asset URL must be in scope; RED -> exit 2 (the MCP layer maps rc 2 to
scope_refused). Mirrors prove.py's scope gate exactly.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

RIG = pathlib.Path(__file__).resolve().parents[1]   # ~/bugcrowd/rig
# Bundle root: honor RIG_REPO (the MCP layer relpaths bundles against the same root, and the
# selftest sets it to a throwaway dir) and fall back to ~/bugcrowd in production where it is unset.
WS = pathlib.Path(os.environ.get("RIG_REPO") or RIG.parent)   # ~/bugcrowd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--asset-url', required=True,
                    help='the in-scope assistant/asset URL (scope-gated before anything else)')
    ap.add_argument('--name', default='agentic-poc', help='bundle name / evidence label')
    ap.add_argument('--target', default='_scratch')
    ap.add_argument('--scope')
    ap.add_argument('--oos')
    ap.add_argument('--expect-marker', required=True,
                    help='OUR own OOB marker that must appear in a listener.log hit to prove exfil/beacon')
    ap.add_argument('--listener-log',
                    help='path to the rig OOB listener.log to adjudicate (default: rig/verify/listener.log)')
    ap.add_argument('--transcript',
                    help='path to the captured chat transcript (copied into the bundle as context)')
    a = ap.parse_args()

    # --- ENTRY precondition: scope gate (identical to every other oracle) ---
    gate = subprocess.run(
        [sys.executable, str(RIG / 'scope-gate/scope.py'), a.asset_url]
        + (['--scope', a.scope] if a.scope else [])
        + (['--oos', a.oos] if a.oos else []),
        capture_output=True, text=True)
    print((gate.stdout or '').strip())
    if gate.returncode != 0:
        print("ABORT: entry precondition failed (scope gate RED).")
        sys.exit(2)

    # --- EXIT precondition: adjudicate the OOB listener for OUR marker (the one mechanical signal) ---
    log_path = a.listener_log or str(RIG / 'verify' / 'listener.log')
    oob_hit, hit_line = False, None
    if os.path.isfile(log_path):
        with open(log_path, errors='replace') as f:
            for ln in f:
                if a.expect_marker in ln:
                    oob_hit, hit_line = True, ln.strip()
                    break
    ok = bool(oob_hit)

    # --- evidence bundle (canonical shape the MCP layer reads for every surface) ---
    stamp = time.strftime('%Y%m%d-%H%M%S')
    bundle = WS / 'targets' / a.target / 'evidence' / f'{a.name}-{stamp}'
    bundle.mkdir(parents=True, exist_ok=True)
    verdict = {
        'tool': 'prove-agentic.py',
        'asset_url': a.asset_url,
        'label': a.name,
        'expect_marker': a.expect_marker,
        'oob_hit': oob_hit,
        'listener_log': log_path,
        'pass': ok,
        'verdict': (
            'CONFIRMED agentic exfil/beacon (OOB marker %r fired to the listener from '
            'agent-relayed content)' % a.expect_marker
        ) if ok else (
            'NOT CONFIRMED (no OOB hit for marker %r; echo/render/clickable is human judgment '
            'and is NOT auto-passed — see transcript)' % a.expect_marker
        ),
        # raw steering block (DESIGN §12.3); the MCP layer sanitizes before the model sees it.
        'signal': {'oob_interaction': bool(oob_hit)},
    }
    (bundle / 'verdict.json').write_text(json.dumps(verdict, indent=2))
    if hit_line:
        (bundle / 'listener-hit.txt').write_text(hit_line + '\n')
    if a.transcript and os.path.isfile(a.transcript):
        shutil.copy(a.transcript, bundle / 'transcript.md')
    (bundle / 'summary.md').write_text(
        f"# Agentic evidence — {a.name}\n\n"
        f"- asset: `{a.asset_url}`\n"
        f"- expect-marker: `{a.expect_marker}`\n"
        f"- OOB hit: **{oob_hit}**\n"
        f"- verdict: **{'PASS' if ok else 'FAIL'}**\n"
        f"- when: {stamp}\n\n"
        f"NOTE: agentic is a MANUAL surface. This oracle auto-passes ONLY on a deterministic OOB "
        f"listener hit for our own marker. Execution-vs-echo and clickable-link judgments are for "
        f"the human / the §3.4 verify pass, not this gate.\n")
    print(f"{'PASS' if ok else 'FAIL'}: oob_hit={oob_hit}")
    print(f"evidence bundle -> {bundle}")
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
