#!/usr/bin/env python3
"""stress-test.py — drive the Android engine through ugly/degenerate inputs real APKs will throw.

Goal: every input terminates CLEANLY — valid candidates, an honest 'blind/pivot', or a caught
error — never a crash, hang, or false green. Pins the two correctness fixes: targetSdk>=31 export
semantics, and framework-blindness detection.

Run: stress-test.py   (exit 0 = all robust)
"""
import os, sys, json, tempfile, subprocess, pathlib, shutil

RIG_ANDROID = pathlib.Path(__file__).resolve().parents[1]   # rig/android
SM = RIG_ANDROID / 'surface-map.py'
SK = RIG_ANDROID / 'sink-scan.py'
CO = RIG_ANDROID / 'correlate.py'
PF = RIG_ANDROID / 'preflight.py'
PASS = []; FAIL = []


def ok(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  — {detail}" if detail and not cond else ''))


def run(args):
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True, timeout=120)


def manifest(apps='', sdk=None, perms=''):
    sdkxml = f'<uses-sdk android:targetSdkVersion="{sdk}"/>' if sdk else ''
    return ('<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.t">\n'
            f'  {sdkxml}{perms}\n  <application>\n{apps}\n  </application>\n</manifest>\n')


def surface(mf, sdk=None):
    td = tempfile.mkdtemp()
    mp = os.path.join(td, 'AndroidManifest.xml'); open(mp, 'w').write(mf)
    jp = os.path.join(td, 'surface.json')
    args = [SM, mp, '--pkg', 'com.t', '--json', jp]
    if sdk: args += ['--target-sdk', str(sdk)]
    r = run(args)
    data = json.load(open(jp)) if os.path.exists(jp) else None
    shutil.rmtree(td, ignore_errors=True)
    return r, data


IF = '<intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>'

print("STRESS — degenerate inputs must terminate cleanly\n")

r, d = surface(manifest(f'    <activity android:name=".A">{IF}</activity>', sdk=33))
own = [c for c in (d['components'] if d else []) if c.get('own')]
ok('sdk33 implicit activity is NOT exported', r.returncode == 0 and len(own) == 0, f"got {len(own)} exported")

r, d = surface(manifest(f'    <activity android:name=".A">{IF}</activity>', sdk=29))
own = [c for c in (d['components'] if d else []) if c.get('own')]
ok('sdk29 implicit activity IS exported', r.returncode == 0 and len(own) == 1, f"got {len(own)}")

r, d = surface(manifest(f'    <activity android:name=".A" android:exported="true">{IF}</activity>', sdk=33))
own = [c for c in (d['components'] if d else []) if c.get('own')]
ok('sdk33 explicit exported=true counts', r.returncode == 0 and len(own) == 1)

r, d = surface(manifest('    <provider android:name=".P" android:authorities="a" android:exported="false" android:grantUriPermissions="true"/>', sdk=33))
grant = [c for c in (d['components'] if d else []) if c.get('grant_chain_reachable')]
ok('grant-chain provider surfaced even when exported=false', r.returncode == 0 and len(grant) == 1)

r, d = surface('<manifest <<< broken', sdk=30)
ok('malformed manifest fails cleanly (non-zero, no hang)', r.returncode != 0 or d is None)

r, d = surface('<?xml version="1.0"?><manifest package="com.t"/>')
ok('no <application> -> empty surface, exit 0', r.returncode == 0 and d is not None and len(d['components']) == 0)

td = tempfile.mkdtemp()
os.makedirs(os.path.join(td, 'apk', 'assets')); open(os.path.join(td, 'apk', 'assets', 'index.android.bundle'), 'w').write('//hermes')
os.makedirs(os.path.join(td, 'jadx')); pj = os.path.join(td, 'pf.json')
run([PF, '--apk-dir', os.path.join(td, 'apk'), '--java', os.path.join(td, 'jadx'), '--pkg', 'com.t', '--json', pj])
pd = json.load(open(pj)) if os.path.exists(pj) else {}
ok('react-native detected + flagged blind', pd.get('blind') and any(t['type'] == 'react-native' for t in pd.get('app_types', [])))
shutil.rmtree(td, ignore_errors=True)

td = tempfile.mkdtemp()
os.makedirs(os.path.join(td, 'apk', 'assets', 'flutter_assets')); os.makedirs(os.path.join(td, 'jadx')); pj = os.path.join(td, 'pf.json')
run([PF, '--apk-dir', os.path.join(td, 'apk'), '--java', os.path.join(td, 'jadx'), '--pkg', 'com.t', '--json', pj])
pd = json.load(open(pj)) if os.path.exists(pj) else {}
ok('flutter detected + flagged blind', pd.get('blind') and any(t['type'] == 'flutter' for t in pd.get('app_types', [])))
shutil.rmtree(td, ignore_errors=True)

td = tempfile.mkdtemp()
sj = os.path.join(td, 's.json'); kj = os.path.join(td, 'k.json'); cj = os.path.join(td, 'c.json')
json.dump({'package': 'com.t', 'own_prefix': 'com.t', 'components': [], 'deeplinks': [], 'permissions': []}, open(sj, 'w'))
json.dump({'tree': 't', 'total': 0, 'by_class': {}, 'hits': []}, open(kj, 'w'))
r = run([CO, '--surface', sj, '--sinks', kj, '--pkg', 'com.t', '--json', cj])
cd = json.load(open(cj)) if os.path.exists(cj) else None
ok('correlate on empty input -> 0 candidates, exit 0', r.returncode == 0 and cd is not None and cd['count'] == 0)
shutil.rmtree(td, ignore_errors=True)

td = tempfile.mkdtemp()
libdir = os.path.join(td, 'sources', 'androidx', 'core'); os.makedirs(libdir)
open(os.path.join(libdir, 'X.java'), 'w').write('class X { void f(){ loadUrl(u); getParcelableExtra("x"); } }')
kj = os.path.join(td, 'k.json')
r = run([SK, td, '--no-ext', '--app-pkg', 'com.t', '--json', kj])
kd = json.load(open(kj)) if os.path.exists(kj) else None
ok('app-pkg scope excludes library-only tree', r.returncode == 0 and kd is not None and kd['total'] == 0)
shutil.rmtree(td, ignore_errors=True)

print(f"\n==== {len(PASS)} passed, {len(FAIL)} failed ====")
sys.exit(0 if not FAIL else 1)
