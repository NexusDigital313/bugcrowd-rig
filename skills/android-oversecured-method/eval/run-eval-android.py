#!/usr/bin/env python3
"""run-eval-android.py — regression + coverage eval for android-oversecured-method vs OVAA.

Web run-eval.py is hardwired to verify-web.js; Android needs its own runner with two tiers:
  --tier static  : run the rig/android engine on OVAA source and assert every one of the 18
                   known bugs' expected class appears as a candidate (no device needed). This
                   is the direct "did we enumerate every angle" measurement.
  --tier dynamic : fire the adb-reachable PoCs (+ companion subset) via prove-android.py against
                   OVAA booted on the AVD; assert each produces a PASS bundle. Rot detector for
                   the toolchain. Skips (does not fail) cleanly when no device is attached.

Usage:
  run-eval-android.py [--tier static|dynamic|all] [--cases eval/cases.json]
"""
import sys, os, json, argparse, subprocess, tempfile, pathlib, shutil

HERE = pathlib.Path(__file__).resolve().parent
SKILL = HERE.parent
WS = SKILL.parents[1]                      # ~/bugcrowd  (skills/<name>/eval -> skills -> ~/bugcrowd)
RIG = WS / 'rig'
ANDROID = RIG / 'android'


def run_static(cases, dataflow=False):
    src = cases['source']
    manifest = WS / src['manifest']; java = WS / src['java']; res = WS / src['res']
    tsdk = str(src.get('target_sdk', 28))
    td = tempfile.mkdtemp(prefix='ovaa-eval-')
    S, K, C = (os.path.join(td, f) for f in ('surface.json', 'sinks.json', 'candidates.json'))
    subprocess.run([sys.executable, str(ANDROID / 'surface-map.py'), str(manifest),
                    '--target-sdk', tsdk, '--pkg', cases['package'], '--json', S],
                   capture_output=True)
    subprocess.run([sys.executable, str(ANDROID / 'sink-scan.py'), str(java),
                    '--res', str(res), '--no-ext', '--app-pkg', cases['package'], '--json', K], capture_output=True)
    extra = []
    if dataflow:
        # v3: real source->sink paths (FlowDroid baseline XML of the OVAA debug APK + semgrep on the source tree)
        P = os.path.join(td, 'paths.json')
        fdx = ANDROID / 'dataflow' / 'baseline-ovaa-debug.flowdroid.xml'
        r = subprocess.run([sys.executable, str(ANDROID / 'dataflow.py'), 'run', '--java', str(java), '--surface', S,
                            '--fd-xml', str(fdx), '--out', P], capture_output=True, text=True)
        print('dataflow: ' + (r.stdout.splitlines()[0] if r.stdout else r.stderr[-300:]) + '\n')
        extra = ['--paths', P]
    subprocess.run([sys.executable, str(ANDROID / 'correlate.py'), '--surface', S,
                    '--sinks', K, '--pkg', cases['package'], '--json', C] + extra, capture_output=True)
    cands = json.load(open(C))['candidates']
    shutil.rmtree(td, ignore_errors=True)

    def anchored(expect_class, expect_file):
        for c in cands:
            if os.path.basename(c.get('anchor_file') or '') == expect_file and (expect_class is None or c['class_id'] == expect_class):
                return c
        return None

    npass = 0; rows = cases['static_coverage']
    print(f"STATIC coverage (per-file anchored) — {len(rows)} OVAA bugs\n")
    for r in rows:
        hit = anchored(r.get('expect_class'), r['expect_file'])
        ok = hit is not None
        npass += ok
        where = (f"{hit['sink_refs'][0]} [{hit['confidence']}{'/' + hit['basis'] if hit.get('basis') else ''}]"
                 if hit else "NOT FOUND in expected file")
        cls = r.get('expect_class') or '(any/gadget)'
        print(f"  [{'PASS' if ok else 'FAIL'}] bug {r['bug']:>2}  {r['name']:<34} {cls:<22} -> {where}")

    # negative control: benign files must NOT be high-confidence findings
    neg = cases.get('negative_control', [])
    hi_anchors = {os.path.basename(c['anchor_file']) for c in cands if c.get('confidence') == 'high'}
    leaks = [f for f in neg if f in hi_anchors]
    neg_ok = not leaks
    print(f"\nnegative control ({len(neg)} benign files): "
          f"{'PASS — none flagged high-confidence' if neg_ok else 'FAIL — false positives: ' + ', '.join(leaks)}")

    hi = sum(1 for c in cands if c.get('confidence') == 'high')
    prec = hi / len(cands) if cands else 0
    allok = (npass == len(rows)) and neg_ok
    print(f"\nstatic score: {npass}/{len(rows)} anchored   precision(high/total)={hi}/{len(cands)}={prec:.0%}   "
          f"{'GREEN' if allok else 'REGRESSION / overfit — investigate'}")
    return allok


def _adb(*a):
    return subprocess.run(['adb', *a], capture_output=True, text=True)


def _ensure_login_state():
    """Put OVAA into its NORMAL logged-in state (realistic victim precondition).
    Uses root in the lab; on a real target this is reached via a UI login, not root."""
    xml = ("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n"
           "  <string name=\"email\">victim@ovaa.test</string>\n"
           "  <string name=\"password\">S3cr3tMarker_RIG</string>\n"
           "  <string name=\"login_url\">http://127.0.0.1/</string>\n</map>\n")
    with open('/tmp/login_data_eval.xml', 'w') as f:
        f.write(xml)
    _adb('push', '/tmp/login_data_eval.xml', '/data/local/tmp/login_data_eval.xml')
    _adb('shell', 'cp /data/local/tmp/login_data_eval.xml '
         '/data/data/oversecured.ovaa/shared_prefs/login_data.xml && '
         'chown u0_a`dumpsys package oversecured.ovaa | grep userId= | head -1 | sed "s/.*userId=//" | sed "s/ .*//"`:'
         'u0_a`dumpsys package oversecured.ovaa | grep userId= | head -1 | sed "s/.*userId=//" | sed "s/ .*//"` '
         '/data/data/oversecured.ovaa/shared_prefs/login_data.xml 2>/dev/null')
    _adb('shell', 'am force-stop oversecured.ovaa')


def _ensure_companion():
    apk = '/tmp/evil-c5/app/build/outputs/apk/debug/app-debug.apk'
    if os.path.exists(apk):
        return apk
    env = dict(os.environ, ANDROID_HOME='/opt/homebrew/share/android-commandlinetools',
               JAVA_HOME='/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home')
    subprocess.run([sys.executable, str(ANDROID / 'companion' / 'gen-companion.py'),
                    '--class', 'C5_intent_redirect', '--victim-pkg', 'oversecured.ovaa',
                    '--component', 'oversecured.ovaa.activities.LoginActivity', '--out', '/tmp/evil-c5'],
                   capture_output=True)
    subprocess.run(['./gradlew', 'assembleDebug'], cwd='/tmp/evil-c5', env=env, capture_output=True)
    return apk if os.path.exists(apk) else None


def run_dynamic(cases):
    prove = RIG / 'verify' / 'prove-android.py'
    dev = subprocess.run(['adb', 'devices'], capture_output=True, text=True).stdout
    if not [l for l in dev.splitlines()[1:] if '\tdevice' in l]:
        print("DYNAMIC — no adb device attached; skipping (not a failure)."); return True
    if 'oversecured.ovaa' not in _adb('shell', 'pm', 'list', 'packages').stdout:
        print("DYNAMIC — OVAA not installed on the device; skipping. Build+install it first."); return True

    rows = cases['dynamic_poc']
    auto = [r for r in rows if r.get('automatable')]
    inter = [r for r in rows if not r.get('automatable')]
    npass = 0
    print(f"DYNAMIC PoC — {len(auto)} automatable cases vs OVAA on device\n")
    for r in auto:
        for cmd in r.get('setup', []):
            if cmd == 'LOGIN_STATE':
                _ensure_login_state()
            else:
                _adb('shell', cmd)
        args = list(r['prove'])
        if r['class'] == 'C5_intent_redirect':
            apk = _ensure_companion()
            if not apk:
                print(f"  [SKIP] bug {r['bug']:>2}  companion build unavailable (SDK/gradle)"); continue
        _adb('shell', 'am', 'force-stop', 'oversecured.ovaa')
        _adb('shell', 'am', 'force-stop', 'rig.companion')
        rc = subprocess.run([sys.executable, str(prove), *args,
                             '--target', '_coldeval', '--name', f"eval-ovaa-bug{r['bug']}"],
                            capture_output=True, text=True)
        ok = rc.returncode == 0 and 'PASS' in rc.stdout
        npass += ok
        print(f"  [{'PASS' if ok else 'FAIL'}] bug {r['bug']:>2}  {r['class']:<24} {r['mode']}")
    print(f"\ndynamic score: {npass}/{len(auto)} automatable   "
          f"{'GREEN' if npass == len(auto) else 'check device/OVAA/toolchain'}")
    if inter:
        print(f"\ninteractive (NOT auto-proven, never faked):")
        for r in inter:
            print(f"  [MANUAL] bug {r['bug']:>2}  {r['class']}  — {r['honesty']}")
    return npass == len(auto)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tier', choices=['static', 'dynamic', 'all'], default='static')
    ap.add_argument('--cases', default=str(HERE / 'cases.json'))
    ap.add_argument('--dataflow', action='store_true', help='static tier with real source->sink paths (correlate --paths)')
    a = ap.parse_args()
    cases = json.load(open(a.cases))
    ok = True
    if a.tier in ('static', 'all'):
        ok = run_static(cases, a.dataflow) and ok
    if a.tier in ('dynamic', 'all'):
        print(); ok = run_dynamic(cases) and ok
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
