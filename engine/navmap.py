#!/usr/bin/env python3
"""navmap.py: deeplink routing map from Jetpack Navigation graphs (res/navigation/*.xml).

Why: wrappers like pairip hide the exported activities' onCreate, so the engine sees no
entry->sink path and only reports library sinks. The navigation graphs still list every
deeplink URI, its query parameters, and the Fragment it opens. That Fragment is
normally plain (visible) code, so this lists where to start reading by hand.

Usage: navmap.py <apktool_res_dir> [--surface surface.json] [--json out.json]
"""
import argparse, glob, json, os, re, sys
import xml.etree.ElementTree as ET

A = '{http://schemas.android.com/apk/res/android}'
APP = '{http://schemas.android.com/apk/res-auto}'
# parameter names that usually carry something an attacker controls and the app trusts
RISKY = re.compile(r'(token|code|secret|url|uri|link|redirect|email|id$|Id$|peer|file|path|transfer|invite|handle|accept|decline|action|reference)', re.I)
STATEFUL = re.compile(r'(should|accept|decline|handle|enable|disable|on$|-on|confirm|delete|remove|claim)', re.I)


def walk(node, graph_file, out, parent_args=None):
    for child in node:
        tag = child.tag
        if tag in ('fragment', 'dialog', 'activity', 'navigation', 'composable'):
            dest = child.get(A + 'name') or child.get(A + 'id') or '?'
            args = [{'name': a.get(A + 'name'), 'type': a.get(APP + 'argType'),
                     'default': a.get(A + 'defaultValue')}
                    for a in child.findall('argument')]
            for dl in child.findall('deepLink'):
                uri = dl.get(APP + 'uri') or ''
                params = re.findall(r'[?&]([^=&]+)=\{([^}]+)\}', uri)
                risky = [p for p, _ in params if RISKY.search(p)]
                out.append({'uri': uri, 'host': re.sub(r'^[a-z]+://([^/?]+).*', r'\1', uri),
                            'destination': dest, 'graph': os.path.basename(graph_file),
                            'params': [p for p, _ in params], 'risky_params': risky,
                            'state_changing_hint': bool(STATEFUL.search(uri)),
                            'arguments': args})
            walk(child, graph_file, out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('res')
    ap.add_argument('--surface', help='surface.json from surface-map.py: flags exported deeplink hosts with no nav route')
    ap.add_argument('--json')
    a = ap.parse_args()

    routes = []
    for f in sorted(glob.glob(os.path.join(a.res, 'navigation*', '*.xml'))):
        try:
            walk(ET.parse(f).getroot(), f, routes)
        except ET.ParseError as e:
            print(f'skip {f}: {e}', file=sys.stderr)

    exported_hosts = set()
    if a.surface and os.path.exists(a.surface):
        txt = open(a.surface).read()
        exported_hosts = set(re.findall(r'"host":\s*"([^"]+)"', txt))
    nav_hosts = {r['host'] for r in routes}
    unrouted = sorted(exported_hosts - nav_hosts)

    # rank: state-changing + risky params first
    routes.sort(key=lambda r: (-(2 * r['state_changing_hint'] + len(r['risky_params'])), r['uri']))
    print(f'== navmap: {len(routes)} deeplink routes in {len(nav_hosts)} hosts ==')
    for r in routes:
        flag = ('STATE ' if r['state_changing_hint'] else '      ') + ('RISKY ' if r['risky_params'] else '      ')
        print(f"  {flag}{r['uri']}\n        -> {r['destination']}  [{r['graph']}]"
              + (f"  risky={','.join(r['risky_params'])}" if r['risky_params'] else ''))
    if exported_hosts:
        print(f'\n== exported deeplink hosts with NO nav route ({len(unrouted)}): handled in code (may be wrapper-hidden) ==')
        print('  ' + ' '.join(unrouted))
    if a.json:
        json.dump({'routes': routes, 'unrouted_exported_hosts': unrouted}, open(a.json, 'w'), indent=1)


if __name__ == '__main__':
    main()
