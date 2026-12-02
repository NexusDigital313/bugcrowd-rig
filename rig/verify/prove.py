#!/usr/bin/env python3
"""prove.py — the rig 'sandwich': scope-gate (ENTRY) -> verify (EXIT) -> evidence bundle.

A finding does not exist without a bundle, and the gate refuses to verify an out-of-scope
target. This is the one command a spoke's terminal step calls.

Usage:
  prove.py <url> [--hash FRAG] [--name LABEL] [--target NAME]
           [--scope FILE] [--oos FILE] [--expect STR]
"""
import argparse, subprocess, json, sys, os, shutil, time, pathlib

RIG = pathlib.Path(__file__).resolve().parents[1]   # ~/bugcrowd/rig
WS  = RIG.parent                                     # ~/bugcrowd


def status_class(code):
    """HTTP status int -> the signal enum (_STATUS_CLASS). Surfaces a WAF 403 / origin 5xx directly."""
    try:
        n = int(code)
    except (TypeError, ValueError):
        return None
    return "%dxx" % (n // 100) if 100 <= n < 600 else "other"


def content_type_class(ct):
    """Raw Content-Type -> the signal enum (_CONTENT_TYPE)."""
    if not isinstance(ct, str):
        return None
    c = ct.lower()
    if "json" in c:                                      return "json"
    if "html" in c:                                      return "html"
    if "xml" in c:                                       return "xml"
    if "x-www-form-urlencoded" in c or "form-data" in c: return "form"
    if c.startswith("text/"):                            return "text"
    if c.startswith(("image/", "video/", "audio/", "application/octet-stream")): return "binary"
    return "other"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('url')
    ap.add_argument('--hash')
    ap.add_argument('--name', default='poc')
    ap.add_argument('--target', default='_scratch')
    ap.add_argument('--scope')
    ap.add_argument('--oos')
    ap.add_argument('--expect', help='substring expected in the dialog message (e.g. the domain)')
    ap.add_argument('--header', action='append', default=[],
                    help="extra HTTP header 'Name: Value' passed to the verifier (repeatable; e.g. program traffic-ID header)")
    a = ap.parse_args()

    # --- ENTRY precondition: scope gate ---
    gate = subprocess.run(
        [sys.executable, str(RIG / 'scope-gate/scope.py'), a.url]
        + (['--scope', a.scope] if a.scope else [])
        + (['--oos', a.oos] if a.oos else []),
        capture_output=True, text=True)
    print(gate.stdout.strip())
    if gate.returncode != 0:
        print("ABORT: entry precondition failed (scope gate RED)."); sys.exit(2)

    # --- EXIT precondition: reproduce headlessly ---
    # Settle wait: default 8000ms (override via RIG_WEB_WAIT) so async/SPA search
    # results (e.g. "results for <term>") render + any reflected payload fires
    # before the screenshot. The old 1500ms default screenshots skeleton loaders.
    cmd = ['node', str(RIG / 'verify/verify-web.js'), a.url, '--name', a.name,
           '--wait', os.environ.get('RIG_WEB_WAIT', '8000')]
    if a.hash:
        cmd += ['--hash', a.hash]
    # The expect-marker doubles as the reflection canary: verify-web.js reports whether it came back,
    # in what context, and which specials survived next to it — Phase 1-2 recon, not proof.
    if a.expect:
        cmd += ['--canary', a.expect]
    for h in a.header:
        cmd += ['--header', h]
    v = subprocess.run(cmd, capture_output=True, text=True)
    try:
        verdict = json.loads(v.stdout.strip().splitlines()[-1])
    except Exception:
        print("verify failed:\n", v.stdout, v.stderr); sys.exit(1)

    executed = verdict.get('executed')
    dialogs = verdict.get('dialogs') or []
    msg = dialogs[0].get('message') if dialogs else None
    ok = bool(executed) and (a.expect in (msg or '') if a.expect else True)

    # --- evidence bundle ---
    stamp = time.strftime('%Y%m%d-%H%M%S')
    bundle = WS / 'targets' / a.target / 'evidence' / f'{a.name}-{stamp}'
    bundle.mkdir(parents=True, exist_ok=True)
    # canonical pass/verdict so every oracle's bundle reads the same to the MCP layer (DESIGN §3.4)
    verdict['pass'] = bool(ok)
    verdict['verdict'] = 'PASS' if ok else 'FAIL'
    # raw steering block (DESIGN §12.3) — the MCP layer sanitizes before the model sees it. Every key
    # below maps to a whitelisted SIGNAL_FIELDS slot; none widens the bounded channel (header_flags are
    # presence bools, not names/values; status/content-type are enums; reflected_context is an enum).
    #   oob_interaction  = our OWN payload actually executed (the proof bit).
    #   reflected_context/status_class/content_type/header_flags = RECON: what the response looked like,
    #     so the next probe can be steered. Recon NEVER enters §3.4 — it only shapes the next probe.
    sig = {'oob_interaction': bool(executed)}
    rc = verdict.get('reflected_context')              # populated by verify-web.js when --canary was given
    if isinstance(rc, str):
        sig['reflected_context'] = rc
    sc = status_class(verdict.get('http_status'))
    if sc:
        sig['status_class'] = sc
    cc = content_type_class(verdict.get('content_type_raw'))
    if cc:
        sig['content_type'] = cc
    sh = verdict.get('security_headers')
    if isinstance(sh, dict):                           # 7 fixed presence bools; sanitize_signal re-clamps
        sig['header_flags'] = sh
    verdict['signal'] = sig
    (bundle / 'verdict.json').write_text(json.dumps(verdict, indent=2))
    shot = verdict.get('screenshot')
    if shot and os.path.exists(shot):
        shutil.copy(shot, bundle / 'screenshot.png')
    refl = verdict.get('reflection') or {}
    (bundle / 'summary.md').write_text(
        f"# Evidence — {a.name}\n\n"
        f"- URL: `{a.url}`\n- hash: `{a.hash}`\n- executed: **{executed}**\n"
        f"- dialog message: `{msg}`\n- verdict: **{'PASS' if ok else 'FAIL'}**\n"
        f"- http status: `{verdict.get('http_status')}`\n"
        f"- reflected: **{refl.get('context', 'n/a')}**"
        f"{' · specials survived: `' + ''.join(refl.get('specials_survived') or []) + '`' if refl.get('specials_survived') else ''}"
        f"{' · source: ' + str(refl.get('source')) if refl.get('source') else ''}\n"
        f"- CSP: `{verdict.get('csp')}`\n- when: {stamp}\n")
    print(f"{'PASS' if ok else 'FAIL'}: executed={executed} dialog={msg!r}")
    print(f"evidence bundle -> {bundle}")
    sys.exit(0 if ok else 1)

if __name__ == '__main__':
    main()
