#!/usr/bin/env python3
"""seed-ledger.py — turn candidates.json into OPEN rows in targets/<name>/LEDGER-android.tsv.

Idempotent: existing ids (or identical class+source rows) are not duplicated; new candidates are
appended as OPEN. This hands the ledger-guard Stop hook a complete, mechanically-derived coverage
set, so no enumerated angle can be silently skipped. Schema matches the rig:
  id  surface  target  technique  actor  status  result  evidence

v3 (handoff 02): LOW leads (regex-only flow classes, no source->sink path) are NOT seeded by default --
they stay in candidates.json as places to look. --min-confidence low seeds them too. A path lead's
result column carries its path (entry -> source file:line -> ... -> sink file:line).
"""
import json, argparse, os

HEADER = "id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--candidates', required=True)
    ap.add_argument('--ledger', required=True, help='targets/<name>/LEDGER-<surface>.tsv')
    ap.add_argument('--prefix', default='and', help='row id prefix (default: and)')
    ap.add_argument('--surface', default='android', help='ledger surface column (default: android)')
    ap.add_argument('--min-confidence', choices=['low', 'medium', 'high'], default='medium',
                    help='seed leads at/above this confidence (default medium: low = regex-only, unproven)')
    args = ap.parse_args()

    cand = json.load(open(args.candidates))['candidates']

    existing_ids, existing_keys, lines = set(), set(), []
    if os.path.exists(args.ledger):
        for ln in open(args.ledger):
            lines.append(ln.rstrip('\n'))
            cols = ln.rstrip('\n').split('\t')
            if cols and cols[0].strip().lower() not in ('id', '#id', ''):
                existing_ids.add(cols[0].strip())
                if len(cols) > 2:
                    existing_keys.add((cols[1].strip(), cols[2].strip(), cols[3].strip()[:40]))
    if not lines:
        lines = [HEADER]

    rank = {'low': 0, 'medium': 1, 'high': 2}
    added = skipped = 0
    for c in cand:
        if rank.get(c.get('confidence', 'medium'), 1) < rank[args.min_confidence]:
            skipped += 1
            continue
        rid = f"{args.prefix}-{c['id']}"
        technique = f"{c['class_id']}: {c['class']} | {c.get('recipe', '')}"
        key = (args.surface, c['source'], technique[:40])
        if rid in existing_ids or key in existing_keys:
            continue
        actor = '[Claude+device]' if c.get('poc_mode') == 'companion' else '[Claude]'
        refs = ','.join(c.get('sink_refs', []))
        result = (f"sink_refs={refs}; " if refs else "") + f"impact={c.get('impact', '-')}"
        if c.get('paths'):
            p0 = c['paths'][0]
            hops = ' -> '.join(f"{h['file'].split('/')[-1]}:{h['line']}" for h in p0['hops'] if h.get('file'))
            result += f"; basis=path({p0['engine']}): {p0['entry'].get('component')} => {hops}"
        elif c.get('basis'):
            result += f"; basis={c['basis']}"
        row = '\t'.join([rid, args.surface, c['source'], technique, actor, 'OPEN', result, '-'])
        lines.append(row)
        existing_ids.add(rid)
        added += 1

    os.makedirs(os.path.dirname(args.ledger) or '.', exist_ok=True)
    with open(args.ledger, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    print(f"seeded {added} new OPEN row(s) -> {args.ledger}  (total rows now: {len(lines)-1})"
          + (f"; {skipped} below --min-confidence {args.min_confidence} left in candidates.json" if skipped else ''))


if __name__ == '__main__':
    main()
