#!/usr/bin/env python3
"""test-correlate.py — fixture tests for correlate.py lead attribution (handoff 02, findings 2 + 3).

finding 2: a deeplink lead must name the deeplink activity that actually holds the sink,
           not deeplinks[0].
finding 3: obfuscated apps reuse basenames (a.java) across packages; leads must not merge across
           packages, and must attach to the component whose FQCN matches the sink's file path.

Hermetic: builds surface.json + sinks.json in a tmp dir and runs correlate.py.
Run: test-correlate.py   (exit 0 = all pass)
"""
import json, os, subprocess, sys, tempfile, pathlib

CO = pathlib.Path(__file__).resolve().parents[1] / 'correlate.py'
PASS, FAIL = [], []


def ok(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  — {detail}" if detail and not cond else ''))


def run(surface, sinks):
    td = tempfile.mkdtemp()
    s, k, c = (os.path.join(td, n) for n in ('surface.json', 'sinks.json', 'cand.json'))
    json.dump(surface, open(s, 'w')); json.dump(sinks, open(k, 'w'))
    r = subprocess.run([sys.executable, str(CO), '--surface', s, '--sinks', k, '--json', c],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        print(r.stderr)
    return json.load(open(c))['candidates'] if os.path.exists(c) else []


def comp(name, typ='activity', exported=True):
    return {'name': name, 'type': typ, 'exported_raw': 'true' if exported else 'false'}


def hit(cid, path, line, api='x'):
    return {'class_id': cid, 'class_name': cid, 'source': 'grep', 'file': path, 'line': line,
            'api': api, 'snippet': ''}


print("correlate attribution fixtures\n")

# ---- finding 2: deeplink lead names the activity that holds the sink ----
surface = {'package': 'com.t', 'components': [comp('com.t.HomeActivity'), comp('com.t.WebActivity')],
           'deeplinks': [{'scheme': 'app', 'host': 'home', 'path': None, 'component': 'com.t.HomeActivity'},
                         {'scheme': 'app', 'host': 'web', 'path': '/open', 'component': 'com.t.WebActivity'}]}
sinks = {'hits': [hit('C1_deeplink_param', '/src/com/t/WebActivity.java', 12, 'getQueryParameter')]}
c = run(surface, sinks)
ok('F2: one lead for the WebActivity sink', len(c) == 1, f'{len(c)} leads')
ok('F2: lead source is app://web/open (WebActivity), not deeplinks[0]',
   bool(c) and c[0]['source'] == 'app://web/open', c[0]['source'] if c else '-')
ok('F2: lead names the owning component', bool(c) and c[0].get('component') == 'com.t.WebActivity',
   c[0].get('component') if c else '-')

# a sink in a non-deeplink file must not be pinned to an unrelated deeplink
sinks = {'hits': [hit('C1_deeplink_param', '/src/com/t/util/Parser.java', 5, 'getQueryParameter')]}
c = run(surface, sinks)
ok('F2: helper-file sink is not attributed to deeplinks[0]',
   bool(c) and c[0]['source'] not in ('app://home', 'app://web/open'), c[0]['source'] if c else '-')

# ---- finding 3: obfuscated basename reuse ----
surface = {'package': 'com.t',
           'components': [comp('com.t.a.a'), comp('com.t.b.a', exported=False)], 'deeplinks': []}
sinks = {'hits': [hit('C5_intent_redirect', '/src/com/t/a/a.java', 10, 'startActivity'),
                  hit('C5_intent_redirect', '/src/com/t/b/a.java', 20, 'startActivity')]}
c = run(surface, sinks)
ok('F3: same basename in two packages -> two leads, not merged', len(c) == 2, f'{len(c)} leads')
by_file = {x['sink_refs'][0]: x for x in c}
a = next((x for x in c if 'com/t/a/a.java' in x['sink_refs'][0]), None)
b = next((x for x in c if 'com/t/b/a.java' in x['sink_refs'][0]), None)
ok('F3: sink_refs carry the package path, not just "a.java"', bool(a) and bool(b),
   str([x['sink_refs'] for x in c]))
ok('F3: com.t.a.a (exported) sink is high', bool(a) and a['confidence'] == 'high',
   a['confidence'] if a else '-')
ok('F3: com.t.b.a (not exported) sink is not high', bool(b) and b['confidence'] != 'high',
   b['confidence'] if b else '-')

# a library class with the same basename as an exported component must not attach to it
surface = {'package': 'com.t', 'components': [comp('com.t.MainActivity')], 'deeplinks': []}
sinks = {'hits': [hit('C5_intent_redirect', '/src/com/lib/MainActivity.java', 3, 'startActivity')]}
c = run(surface, sinks)
ok('F3: com/lib/MainActivity.java does not attach to com.t.MainActivity',
   bool(c) and c[0]['confidence'] != 'high', c[0]['confidence'] if c else '-')

print(f"\n==== {len(PASS)} passed, {len(FAIL)} failed ====")
sys.exit(1 if FAIL else 0)
