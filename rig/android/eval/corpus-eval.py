#!/usr/bin/env python3
"""corpus-eval.py — recall / precision of the Android engine on the NON-OVAA corpus (handoff 02, finding 4).

Runs the same pipeline enumerate.sh runs (surface-map -> sink-scan -> correlate [--paths]) on each app in
eval/corpus/corpus.json, offline, into a temp dir (no ledger, no armed-skill marker needed), then scores:

  recall_any   positives with a candidate of an accepted class anchored in the labelled file (any confidence)
  recall_high  same, but the candidate is HIGH
  precision    high candidates that match a positive label / all high candidates
  twin_fp      negative (safe-twin) files that carry ANY high candidate

Unlabeled apps (example-target) report candidate counts by confidence and class only.

Usage:
  corpus-eval.py [--apps writeups,insecurebank] [--paths-dir DIR] [--save before.json] [--compare before.json]
  --paths-dir: if set, passes <DIR>/<app>.paths.json to correlate.py --paths when that file exists.
"""
import argparse, json, os, pathlib, shutil, subprocess, sys, tempfile, collections

HERE = pathlib.Path(__file__).resolve().parent
ANDROID = HERE.parent
WS = ANDROID.parents[1]
CORPUS = HERE / 'corpus' / 'corpus.json'


def run_dataflow(app, S, td, fd_xml=None, no_fd=False):
    out = os.path.join(td, 'paths.json')
    cmd = [sys.executable, str(ANDROID / 'dataflow.py'), 'run', '--java', str(WS / app['java']), '--surface', S, '--out', out]
    apk = WS / app['apk'] if app.get('apk') else None
    if fd_xml:
        cmd += ['--fd-xml', fd_xml]
    elif apk and apk.exists() and not no_fd:
        cmd += ['--apk', str(apk)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"corpus-eval: dataflow failed on {app['name']}:\n{r.stderr[-2000:]}")
    print('  ' + r.stdout.splitlines()[0][:300])
    return out


def run_engine(app, paths_file=None, ext=False, dataflow=False, fd_xml=None, no_fd=False):
    td = tempfile.mkdtemp(prefix=f"corpus-{app['name']}-")
    S, K, C = (os.path.join(td, f) for f in ('surface.json', 'sinks.json', 'candidates.json'))
    man = WS / app['manifest']; java = WS / app['java']; res = WS / app['res']
    for p in (man, java):
        if not p.exists():
            raise SystemExit(f"corpus-eval: {app['name']}: missing {p} (build/decompile it first; see corpus.json 'about')")
    cmd = [sys.executable, str(ANDROID / 'surface-map.py'), str(man), '--pkg', app['package'], '--json', S]
    if app.get('target_sdk'):
        cmd += ['--target-sdk', str(app['target_sdk'])]
    subprocess.run(cmd, capture_output=True, check=True)
    surf = json.load(open(S))                       # same scoping as enumerate.sh: inferred own namespaces
    own = ','.join(surf.get('own_prefixes') or [app['package']])
    cmd = [sys.executable, str(ANDROID / 'sink-scan.py'), str(java), '--res', str(res),
           '--app-pkg', own, '--json', K]
    if not ext:
        cmd.append('--no-ext')
    subprocess.run(cmd, capture_output=True, check=True)
    cmd = [sys.executable, str(ANDROID / 'correlate.py'), '--surface', S, '--sinks', K,
           '--pkg', app['package'], '--json', C]
    if dataflow and not paths_file:
        paths_file = run_dataflow(app, S, td, fd_xml, no_fd)
    if paths_file:
        cmd += ['--paths', str(paths_file)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"corpus-eval: correlate failed on {app['name']}:\n{r.stderr[-2000:]}")
    cands = json.load(open(C))['candidates']
    shutil.rmtree(td, ignore_errors=True)
    return cands


def _base(p):
    return os.path.basename(p or '')


def matches(label, c):
    if c['class_id'] not in label['class']:
        return False
    if label.get('component'):
        return (c.get('component') or '').endswith(label['component'])
    return _base(c.get('anchor_file')) == label['file']


def score(app, cands):
    pos, neg = app['positives'], set(app['negatives'])
    rows = []
    for lab in pos:
        hits = [c for c in cands if matches(lab, c)]
        hi = [c for c in hits if c['confidence'] == 'high']
        near = sorted({c['class_id'] for c in cands if _base(c.get('anchor_file')) == lab['file']} - set(lab['class']))
        rows.append({'id': lab['id'], 'file': lab['file'], 'class': lab['class'][0],
                     'any': bool(hits), 'high': bool(hi),
                     'conf': (hi or hits or [{}])[0].get('confidence'),
                     'basis': (hi or hits or [{}])[0].get('basis'), 'near': near})
    high = [c for c in cands if c['confidence'] == 'high']
    tp_high = [c for c in high if any(matches(l, c) for l in pos)]
    twin_fp = sorted({_base(c.get('anchor_file')) for c in high} & neg)
    return {
        'n_pos': len(pos), 'recall_any': sum(r['any'] for r in rows), 'recall_high': sum(r['high'] for r in rows),
        'n_high': len(high), 'tp_high': len(tp_high), 'n_cands': len(cands),
        'precision': (len(tp_high) / len(high)) if high else None,
        'twin_fp': twin_fp, 'rows': rows,
        'fp_high': sorted(f"{c['class_id']}@{_base(c.get('anchor_file'))}" for c in high if c not in tp_high),
    }


def counts(cands):
    by_conf = collections.Counter(c['confidence'] for c in cands)
    by_class = collections.Counter((c['class_id'], c['confidence']) for c in cands)
    by_basis = collections.Counter(c.get('basis', '(none)') for c in cands)
    return {'n_cands': len(cands), 'by_conf': dict(by_conf), 'by_basis': dict(by_basis),
            'by_class': {f"{k[0]}|{k[1]}": v for k, v in sorted(by_class.items())}}


def pct(a, b):
    return f"{a}/{b} ({a / b:.0%})" if b else f"{a}/{b}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--apps', help='comma list (default: all)')
    ap.add_argument('--paths-dir', help='dir holding <app>.paths.json from dataflow.py')
    ap.add_argument('--ext', action='store_true', help='include semgrep/mobsfscan enrichment in sink-scan')
    ap.add_argument('--save', help='write results JSON here')
    ap.add_argument('--compare', help='earlier --save JSON to diff against')
    ap.add_argument('-v', '--verbose', action='store_true')
    ap.add_argument('--dataflow', action='store_true', help='run dataflow.py per app (FlowDroid if an APK exists + semgrep)')
    ap.add_argument('--fd-xml', action='append', default=[], help='app=flowdroid.xml: reuse a FlowDroid result')
    ap.add_argument('--no-flowdroid', action='append', default=[], help='app name: semgrep-only for this app')
    a = ap.parse_args()

    corpus = json.load(open(CORPUS))
    want = set(a.apps.split(',')) if a.apps else None
    prev = json.load(open(a.compare)) if a.compare else {}
    out = {}
    for app in corpus['apps']:
        if want and app['name'] not in want:
            continue
        pf = None
        if a.paths_dir:
            cand = pathlib.Path(a.paths_dir) / f"{app['name']}.paths.json"
            pf = cand if cand.exists() else None
        fdx = dict(x.split('=', 1) for x in a.fd_xml).get(app['name'])
        print(f"\n=== {app['name']}  ({app['package']})  paths={'yes' if (pf or a.dataflow) else 'no'}")
        cands = run_engine(app, pf, a.ext, a.dataflow, fdx, app['name'] in a.no_flowdroid)
        if app.get('unlabeled'):
            res = counts(cands); out[app['name']] = res
            print(f"  candidates: {res['n_cands']}   by confidence: {res['by_conf']}   by basis: {res['by_basis']}")
            p = prev.get(app['name'])
            if p:
                print(f"  before: {p['n_cands']} candidates, {p['by_conf']}")
            if a.verbose:
                for k, v in res['by_class'].items():
                    print(f"    {k:<40} {v}")
            continue
        res = score(app, cands); out[app['name']] = res
        for r in res['rows']:
            mark = 'HIGH' if r['high'] else ('any ' if r['any'] else 'MISS')
            extra = f"  [{r['conf']}{'/' + r['basis'] if r['basis'] else ''}]" if r['any'] else ''
            near = f"  near: {','.join(r['near'])}" if (not r['any'] and r['near']) else ''
            print(f"  [{mark}] {r['id']:<4} {r['class']:<24} {r['file']:<30}{extra}{near}")
        prec = f"{res['tp_high']}/{res['n_high']} ({res['precision']:.0%})" if res['precision'] is not None else 'n/a (no high leads)'
        print(f"  recall any={pct(res['recall_any'], res['n_pos'])}  high={pct(res['recall_high'], res['n_pos'])}"
              f"   precision(high)={prec}   twin FP={len(res['twin_fp'])} {res['twin_fp'] or ''}   candidates={res['n_cands']}")
        if a.verbose and res['fp_high']:
            print(f"  unlabelled high leads: {', '.join(res['fp_high'])}")
        p = prev.get(app['name'])
        if p and 'recall_any' in p:
            pp = f"{p['precision']:.0%}" if p.get('precision') is not None else 'n/a'
            print(f"  before: recall any={p['recall_any']}/{p['n_pos']} high={p['recall_high']}/{p['n_pos']}"
                  f"  precision={pp}  twin FP={len(p['twin_fp'])}  candidates={p['n_cands']}")
    if a.save:
        json.dump(out, open(a.save, 'w'), indent=1)
        print(f"\nsaved -> {a.save}")


if __name__ == '__main__':
    main()
