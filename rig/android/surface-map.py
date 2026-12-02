#!/usr/bin/env python3
"""surface-map.py — enumerate the Android attack SURFACE (sources) from a manifest.

Generalized from targets/example-target/parse_manifest.py (no hardcoded package). Reads a decoded
AndroidManifest.xml (apktool output) OR an app source manifest, computes effective-exported,
flags implicit pre-31 exports + weak custom permissions + grantUri providers + BROWSABLE
deeplinks, and emits machine-readable JSON (for correlate.py) plus a human table.

Usage:
  surface-map.py <AndroidManifest.xml | apktool_dir> [--pkg com.x] [--json surface.json]
"""
import sys, os, json, argparse, xml.etree.ElementTree as ET

A = '{http://schemas.android.com/apk/res/android}'
TAGS = ['activity', 'activity-alias', 'service', 'receiver', 'provider']


def a(el, name, d=None):
    return el.get(A + name, d)


def resolve_manifest(p):
    if os.path.isdir(p):
        cand = os.path.join(p, 'AndroidManifest.xml')
        if os.path.exists(cand):
            return cand
        raise SystemExit(f"no AndroidManifest.xml in {p}")
    return p


def filters(el):
    out = []
    for f in el.findall('intent-filter'):
        acts = [a(x, 'name') for x in f.findall('action')]
        cats = [a(x, 'name') for x in f.findall('category')]
        datas = []
        for d in f.findall('data'):
            parts = {k: a(d, k) for k in ('scheme', 'host', 'port', 'path', 'pathPrefix',
                                          'pathPattern', 'mimeType') if a(d, k)}
            if parts:
                datas.append(parts)
        out.append({'actions': [x for x in acts if x], 'categories': [c for c in cats if c],
                    'data': datas,
                    'browsable': 'android.intent.category.BROWSABLE' in cats})
    return out


def resolve_name(name, pkg):
    """Resolve a manifest component name to fully-qualified form (Android rules):
    leading '.' or no dot at all => package-relative; otherwise already absolute.
    Without this, a real app using relative names (.MainActivity) is misread as library code."""
    if not name:
        return name
    if name.startswith('.'):
        return (pkg or '') + name
    if '.' not in name:
        return ((pkg + '.') if pkg else '') + name
    return name


# Namespaces that are never "the app" even when the Application/launcher class lives there.
LIB_NS = ('android.', 'androidx.', 'com.google.', 'com.facebook.', 'kotlin.', 'kotlinx.', 'io.flutter.',
          'com.facebook.react.', 'org.apache.', 'com.squareup.', 'com.braze.', 'com.appsflyer.',
          'com.adjust.', 'com.onesignal.', 'zendesk.', 'com.zendesk.', 'io.branch.', 'com.amplitude.')


def namespace(fqcn, depth=2):
    parts = fqcn.split('.')
    return '.'.join(parts[:depth]) if len(parts) > depth else ''


def infer_own_prefixes(pkg, app_el, root_el, extra=None):
    """applicationId is NOT always the code namespace (example-target: com.example.transit vs com.example.transit.*), and
    treating the real code as 'library' silently empties the primary attack surface. Own =
    the manifest package + the namespace of the Application class and of the launcher activity
    (unless that namespace is a known SDK) + any --own overrides."""
    own = [x for x in ([pkg] + list(extra or [])) if x]
    names = []
    if app_el is not None and a(app_el, 'name'):
        names.append(resolve_name(a(app_el, 'name'), pkg))
    if app_el is not None:
        for tag in ('activity', 'activity-alias'):
            for el in app_el.findall(tag):
                for f in el.findall('intent-filter'):
                    acts = {a(x, 'name') for x in f.findall('action')}
                    cats = {a(x, 'name') for x in f.findall('category')}
                    if 'android.intent.action.MAIN' in acts and 'android.intent.category.LAUNCHER' in cats:
                        names.append(resolve_name(a(el, 'targetActivity') or a(el, 'name') or '', pkg))
    for n in names:
        ns = namespace(n)
        if ns and not any((ns + '.').startswith(l) for l in LIB_NS) and not any(ns.startswith(o) for o in own):
            own.append(ns)
    return own


def is_own(name, own_prefix):
    prefixes = own_prefix if isinstance(own_prefix, (list, tuple)) else [own_prefix]
    prefixes = [p for p in prefixes if p]
    return (not prefixes) or any(name.startswith(p) for p in prefixes)


def exported_effective(el, fl, target_sdk):
    """Return (is_exported, is_implicit).
    Explicit android:exported wins. Absent: a component with an intent-filter is exported
    only on targetSdk < 31 (the old implicit default); on 31+ the OS requires explicit
    exported, so an absent attr means NOT exported — counting it would be a false source.
    target_sdk None (e.g. a source manifest) is treated as pre-31 (conservative: keep it)."""
    exp = a(el, 'exported')
    if exp is not None:
        return exp == 'true', False                      # explicit
    if len(fl) == 0:
        return False, False                              # no filter, no explicit -> private
    implicit_ok = (target_sdk is None) or (target_sdk < 31)
    return implicit_ok, True                             # implicit only matters pre-31


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('manifest')
    ap.add_argument('--pkg', help='app package prefix for own-vs-library split (default: manifest package)')
    ap.add_argument('--target-sdk', type=int, help='override targetSdk (source manifests lack it)')
    ap.add_argument('--own', help='extra own-code namespaces, comma list (when inference misses one)')
    ap.add_argument('--json', help='write surface.json here')
    args = ap.parse_args()

    mpath = resolve_manifest(args.manifest)
    root = ET.parse(mpath).getroot()
    app = root.find('application')
    pkg = root.get('package') or args.pkg or ''   # source manifests (AGP namespace) lack package=
    own_prefixes = infer_own_prefixes(args.pkg or pkg, app, root,
                                      [x.strip() for x in (args.own or '').split(',') if x.strip()])
    own_prefix = own_prefixes[0] if own_prefixes else ''

    sdk_el = root.find('uses-sdk')
    target_sdk = args.target_sdk
    if target_sdk is None and sdk_el is not None:
        ts = a(sdk_el, 'targetSdkVersion')
        target_sdk = int(ts) if ts and ts.isdigit() else None
    if target_sdk is None:
        # apktool moves <uses-sdk> out of the decoded manifest into apktool.yml; without this every
        # decoded APK read as targetSdk=None (pre-31 implicit-export rules -> false sources).
        yml = os.path.join(os.path.dirname(os.path.abspath(mpath)), 'apktool.yml')
        if os.path.exists(yml):
            import re as _re
            m = _re.search(r"targetSdkVersion:\s*'?(\d+)", open(yml, errors='replace').read())
            target_sdk = int(m.group(1)) if m else None

    out = {'package': pkg, 'target_sdk': target_sdk, 'own_prefix': own_prefix, 'own_prefixes': own_prefixes,
           'permissions': [], 'components': [], 'deeplinks': []}
    # app-level manifest flags (whole-app config classes: backup/debuggable/cleartext) for correlate's
    # manifest-config pass — bug-bounty-relevant facts the java sink scan can't see.
    out['app_flags'] = {
        'allowBackup': a(app, 'allowBackup'),
        'debuggable': a(app, 'debuggable'),
        'usesCleartextTraffic': a(app, 'usesCleartextTraffic'),
        'networkSecurityConfig': a(app, 'networkSecurityConfig'),
    } if app is not None else {}

    for p in root.findall('permission'):
        pl = a(p, 'protectionLevel', 'normal') or 'normal'
        out['permissions'].append({'name': a(p, 'name'), 'protectionLevel': pl,
                                   'weak': ('signature' not in pl)})

    seen_dl = set()
    if app is not None:
        for tag in TAGS:
            for el in app.findall(tag):
                name = resolve_name(a(el, 'name') or '', pkg)
                fl = filters(el)
                exp, implicit = exported_effective(el, fl, target_sdk)
                if not exp:
                    continue
                comp = {
                    'type': tag, 'name': name,
                    'own': is_own(name, own_prefixes),
                    'exported_raw': a(el, 'exported'),
                    'exported_implicit': implicit,
                    'permission': a(el, 'permission'),
                    'filters': fl,
                }
                if tag == 'activity' or tag == 'activity-alias':
                    comp['taskAffinity'] = a(el, 'taskAffinity')      # task-hijack (StrandHogg) inputs
                    comp['launchMode'] = a(el, 'launchMode')
                if tag == 'provider':
                    comp['authorities'] = a(el, 'authorities')
                    comp['grantUriPermissions'] = a(el, 'grantUriPermissions') == 'true'
                    comp['readPermission'] = a(el, 'readPermission')
                    comp['writePermission'] = a(el, 'writePermission')
                    comp['path_permissions'] = [
                        {k: a(pp, k) for k in ('path', 'pathPrefix', 'pathPattern',
                                               'permission', 'readPermission', 'writePermission')
                         if a(pp, k)} for pp in el.findall('path-permission')]
                out['components'].append(comp)
                for f in fl:
                    if f['browsable']:
                        for d in f['data']:
                            if d.get('scheme'):
                                key = (d.get('scheme'), d.get('host'),
                                       d.get('pathPrefix') or d.get('path') or d.get('pathPattern'))
                                if key not in seen_dl:
                                    seen_dl.add(key)
                                    out['deeplinks'].append({'scheme': d.get('scheme'),
                                                             'host': d.get('host'),
                                                             'path': key[2], 'component': name})

    # also catch exported=false providers with grantUriPermissions (grant-chain reachable)
    if app is not None:
        for el in app.findall('provider'):
            if a(el, 'exported') == 'false' and a(el, 'grantUriPermissions') == 'true':
                out['components'].append({
                    'type': 'provider', 'name': resolve_name(a(el, 'name') or '', pkg),
                    'own': is_own(resolve_name(a(el, 'name') or '', pkg), own_prefixes),
                    'exported_raw': 'false', 'exported_implicit': False,
                    'grant_chain_reachable': True,
                    'authorities': a(el, 'authorities'),
                    'grantUriPermissions': True,
                    'readPermission': a(el, 'readPermission'),
                    'writePermission': a(el, 'writePermission'),
                    'permission': None, 'filters': [],
                    'path_permissions': [
                        {k: a(pp, k) for k in ('path', 'pathPrefix', 'pathPattern',
                                               'permission', 'readPermission', 'writePermission')
                         if a(pp, k)} for pp in el.findall('path-permission')]})

    if args.json:
        with open(args.json, 'w') as f:
            json.dump(out, f, indent=2)

    # human table
    print(f"package: {pkg}   targetSdk={target_sdk}   own={','.join(own_prefixes)}")
    weak = [p for p in out['permissions'] if p['weak']]
    print(f"\n### CUSTOM PERMISSIONS ({len(out['permissions'])}, {len(weak)} weak)")
    for p in out['permissions']:
        print(f"  {p['name']}  protectionLevel={p['protectionLevel']}" + ('  <== WEAK' if p['weak'] else ''))
    own = [c for c in out['components'] if c.get('own')]
    lib = [c for c in out['components'] if not c.get('own')]
    print(f"\n### OWN EXPORTED / GRANT-REACHABLE COMPONENTS ({len(own)}) — PRIMARY ATTACK SURFACE")
    for c in own:
        gate = f" permission={c['permission']}" if c.get('permission') else " [NO PERMISSION GATE]"
        note = ''
        if c.get('exported_implicit'):
            note = f" (exported IMPLICIT — verify targetSdk<31; current={target_sdk})"
        if c.get('grant_chain_reachable'):
            note = " (exported=false + grantUriPermissions — grant-chain reachable)"
        print(f"  [{c['type']}] {c['name']}\n      exported={c.get('exported_raw')}{note}{gate}")
        if c['type'] == 'provider':
            print(f"      authorities={c.get('authorities')} grant={c.get('grantUriPermissions')} "
                  f"read={c.get('readPermission')} write={c.get('writePermission')}")
            for pp in c.get('path_permissions', []):
                print(f"      path-permission: {pp}")
        for f in c.get('filters', []):
            if f['actions']:
                print(f"      action: {', '.join(f['actions'])}")
            for d in f['data']:
                print(f"      data: {d}")
            if f['browsable']:
                print(f"      *** BROWSABLE deeplink (web-reachable) ***")
    print(f"\n### DEEPLINKS ({len(out['deeplinks'])})")
    for d in out['deeplinks']:
        print(f"  {d['scheme']}://{d['host'] or ''}{d['path'] or ''}  ({d['component']})")
    print(f"\n### LIBRARY/3P EXPORTED ({len(lib)}) — scan for surprises")
    for c in lib:
        print(f"  [{c['type']}] {c['name']}  exported={c.get('exported_raw')} perm={c.get('permission') or 'NONE'}")


if __name__ == '__main__':
    main()
