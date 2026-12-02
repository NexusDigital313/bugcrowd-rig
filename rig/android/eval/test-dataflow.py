#!/usr/bin/env python3
"""test-dataflow.py — hermetic tests for the v3 path engine (dataflow.py + correlate.py --paths).

Inputs are committed: the write-up fixture SOURCES (eval/corpus/writeups/src + AndroidManifest.xml) and
a FlowDroid result of the fixture APK (eval/corpus/writeups/fx.flowdroid.xml), so no APK build and no
FlowDroid run are needed. semgrep runs live (skipped, not failed, if it is not installed).

Asserts, per Toshin class: the positive is a HIGH lead with basis=path, and its safe twin carries no HIGH
lead at all. Plus parser unit checks for the three FlowDroid filters.
"""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ANDROID = HERE.parent
FX = HERE / 'corpus' / 'writeups'
sys.path.insert(0, str(ANDROID))
import importlib.util
spec = importlib.util.spec_from_file_location('dataflow', ANDROID / 'dataflow.py')
df = importlib.util.module_from_spec(spec); spec.loader.exec_module(df)

# (class, positive file, safe twin file)  -- twin None = class has no twin in the fixture set
PAIRS = [
    ('C_webview_auth_leak', 'AuthWebActivity.java', 'SafeAuthWebActivity.java'),
    ('C_webview_auth_leak', 'CookieActivity.java', None),
    ('C_share_stream', 'ShareActivity.java', 'ShareTextActivity.java'),
    ('C_launchanywhere', 'FxAuthenticator.java', 'SafeAuthenticator.java'),
    ('C_provider_call', 'CallProvider.java', 'SafeCallProvider.java'),
    ('C_calling_pkg_trust', 'TrustCallerActivity.java', 'VerifyCallerActivity.java'),
    ('C_setresult_intent', 'ResultActivity.java', 'SafeResultActivity.java'),
    ('C5_intent_redirect', 'ProxyActivity.java', 'SafeProxyActivity.java'),
    ('C4_webview_file', 'WebActivity.java', 'SafeWebActivity.java'),
    ('C9_provider_traversal', 'FilesProvider.java', 'SafeFilesProvider.java'),
    ('C_provider_sqli', 'SqlProvider.java', 'SafeSqlProvider.java'),
    ('C_provider_proxy', 'ProxyProvider.java', 'SafeProxyProvider.java'),
    ('C6_implicit_pick', 'PickActivity.java', None),
    ('C_intent_scheme', 'IntentWebClient.java', 'SafeWebClient.java'),
]

passed = failed = 0


def check(ok, msg):
    global passed, failed
    print(f"  [{'PASS' if ok else 'FAIL'}] {msg}")
    passed += bool(ok); failed += (not ok)


def main():
    td = Path(tempfile.mkdtemp(prefix='test-dataflow-', dir=os.environ.get('TMPDIR')))
    try:
        S, K, P, C = (str(td / f) for f in ('s.json', 'k.json', 'p.json', 'c.json'))
        java = FX / 'src'
        run = lambda *a: subprocess.run([sys.executable, *map(str, a)], capture_output=True, text=True)
        run(ANDROID / 'surface-map.py', FX / 'AndroidManifest.xml', '--target-sdk', '34', '--json', S)
        run(ANDROID / 'sink-scan.py', java, '--app-pkg', 'com.fx', '--no-ext', '--json', K)

        # --- parser unit checks on the committed FlowDroid XML (no semgrep) ---
        tree = df.Tree(java); surf = df.Surface(S, tree)
        paths, st = df.parse_flowdroid(FX / 'fx.flowdroid.xml', tree, surf)
        files = {(p['class_id'], Path(p['source']['file']).name) for p in paths}
        print('flowdroid parser')
        check(st['dropped']['arg_position'] >= 1 and ('C_provider_sqli', 'SafeSqlProvider.java') not in files,
              'arg-position: taint in rawQuery bind-args (SafeSqlProvider) is dropped')
        check(st['dropped']['narrowed_intent'] >= 1 and ('C_setresult_intent', 'SafeResultActivity.java') not in files,
              'setResult: a narrowed getStringExtra (SafeResultActivity) is dropped')
        check(('C_setresult_intent', 'ResultActivity.java') in files, 'setResult: whole getIntent() (ResultActivity) is kept')
        pick = [p for p in paths if p['class_id'] == 'C6_implicit_pick']
        check(bool(pick) and len(pick[0]['hops']) >= 3 and all(h.get('line') for h in pick[0]['hops']),
              'cross-method path (onActivityResult -> cacheIt -> openInputStream) has a file:line per hop')

        have_sg = shutil.which('semgrep') is not None
        r = run(ANDROID / 'dataflow.py', 'run', '--java', java, '--surface', S, '--out', P,
                '--fd-xml', FX / 'fx.flowdroid.xml', *([] if have_sg else ['--no-semgrep']))
        if r.returncode != 0:
            check(False, f'dataflow.py run: {r.stderr[-400:]}')
            return
        run(ANDROID / 'correlate.py', '--surface', S, '--sinks', K, '--pkg', 'com.fx', '--paths', P, '--json', C)
        cands = json.load(open(C))['candidates']
        base = lambda c: Path(c.get('anchor_file') or '').name
        print('per-class positive + safe twin' + ('' if have_sg else '  (semgrep missing: semgrep-only classes skipped)'))
        sg_only = {'C_launchanywhere', 'C_provider_call', 'C_calling_pkg_trust', 'C_provider_sqli', 'C_intent_scheme'}
        for cid, pos, twin in PAIRS:
            if not have_sg and cid in sg_only:
                continue
            hit = [c for c in cands if c['class_id'] == cid and base(c) == pos and c['confidence'] == 'high']
            check(bool(hit) and hit[0].get('basis') == 'path' and hit[0].get('paths'),
                  f"{cid:<22} positive {pos} -> high, basis=path")
            if twin:
                leak = [f"{c['class_id']}" for c in cands if base(c) == twin and c['confidence'] == 'high']
                check(not leak, f"{cid:<22} twin {twin} -> no high lead {leak or ''}")
        sdk = [c for c in cands if c['class_id'] == 'C_sdk_exported']
        check(len(sdk) == 1 and sdk[0]['component'] == 'com.thirdparty.sdk.SdkDeepLinkActivity' and sdk[0]['basis'] == 'fact',
              'C_sdk_exported: exactly the third-party exported activity, as a manifest fact')
        # finding 7 gate: only a PASS + frida bundle for this exact lead promotes it
        med = next((c for c in cands if c['confidence'] in ('medium', 'low') and c['class_id'] != 'C_sdk_exported'), None)
        if med:
            ev = td / 'evidence'
            key = f"{med['class_id']}@{med['anchor_file']}"
            for name, v in (('nofrida', {'status': 'PASS', 'frida': False, 'lead_key': key}),
                            ('fail', {'status': 'FAIL', 'frida': True, 'lead_key': key}),
                            ('other', {'status': 'PASS', 'frida': True, 'lead_key': 'C5_intent_redirect@x/Other.java'})):
                (ev / name).mkdir(parents=True); (ev / name / 'verdict.json').write_text(json.dumps(v))
            C2 = str(td / 'c2.json')
            run(ANDROID / 'correlate.py', '--surface', S, '--sinks', K, '--pkg', 'com.fx', '--paths', P, '--evidence', ev, '--json', C2)
            m2 = next(c for c in json.load(open(C2))['candidates'] if f"{c['class_id']}@{c['anchor_file']}" == key)
            check(m2['confidence'] == med['confidence'], f'frida gate: PASS-without-frida / FAIL / other-lead bundles do not promote {key}')
            (ev / 'good').mkdir(); (ev / 'good' / 'verdict.json').write_text(json.dumps({'status': 'PASS', 'frida': True, 'lead_key': key}))
            run(ANDROID / 'correlate.py', '--surface', S, '--sinks', K, '--pkg', 'com.fx', '--paths', P, '--evidence', ev, '--json', C2)
            m3 = next(c for c in json.load(open(C2))['candidates'] if f"{c['class_id']}@{c['anchor_file']}" == key)
            check(m3['confidence'] == 'high' and m3['basis'].endswith('+frida') and m3.get('evidence'),
                  f'frida gate: a PASS frida bundle for {key} promotes it to high (+evidence)')
        low = [c for c in cands if c['confidence'] == 'low']
        check(all(c.get('basis') == 'pattern' for c in low), 'every LOW lead is regex-only (basis=pattern)')
    finally:
        shutil.rmtree(td, ignore_errors=True)
    print(f"\n==== {passed} passed, {failed} failed ====")
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
