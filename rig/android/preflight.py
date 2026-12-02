#!/usr/bin/env python3
"""preflight.py — detect the app's build type BEFORE the Java source->sink engine runs.

Toshin's method reads decompiled *Java*. If the app is React Native / Flutter / Hermes / Xamarin /
Cordova / Unity, the real logic lives in JS bundles, Dart, .NET or native .so — so a Java scan that
finds little must NOT be read as "no bug." It must say "method partially blind here, pivot," which
is an honest 'no bug in THIS surface, move on', not a false green.

Usage: preflight.py --apk-dir <apktool_out> --java <jadx_tree> [--pkg com.x] [--json out]
"""
import os, re, json, argparse

MARKERS = [
    # (app_type, note, [path substrings under apk-dir], [class-path substrings under jadx])
    ('react-native', 'JS logic in assets/index.android.bundle (maybe Hermes bytecode) — pivot to the JS bundle + native modules',
     ['assets/index.android.bundle'], ['com/facebook/react/']),
    ('hermes', 'Hermes bytecode bundle — decompile with hermes-dec (tools/hermes-dec), then read the JS',
     ['lib/arm64-v8a/libhermes.so', 'lib/armeabi-v7a/libhermes.so'], []),
    ('flutter', 'Dart logic in libapp.so/flutter_assets — Java surface is a thin shim; pivot to Dart/native',
     ['assets/flutter_assets/', 'lib/arm64-v8a/libflutter.so'], ['io/flutter/']),
    ('xamarin', '.NET assemblies — pivot to assemblies/*.dll (decompile with ilspy)',
     ['assemblies/', 'lib/arm64-v8a/libmonodroid.so'], []),
    ('cordova', 'web app in assets/www — pivot to the HTML/JS + plugin bridge',
     ['assets/www/'], ['org/apache/cordova/']),
    ('unity', 'Unity app — logic in il2cpp/assets/bin/Data — Java surface minimal',
     ['lib/arm64-v8a/libunity.so', 'assets/bin/Data/'], []),
]


def exists_any(base, subs):
    return [s for s in subs if os.path.exists(os.path.join(base, s))]


def jadx_has(java_root, subs):
    hits = []
    for s in subs:
        p = os.path.join(java_root, 'sources', *s.split('/'))
        if os.path.isdir(p) or os.path.exists(p):
            hits.append(s)
        else:  # fall back to a bounded walk
            for dp, _, _ in os.walk(java_root):
                if ('/' + s) in (dp + '/'):
                    hits.append(s); break
    return hits


def count_pkg_java(java_root, pkg):
    if not pkg:
        return None
    pp = '/' + pkg.replace('.', '/') + '/'
    n = 0
    for dp, _, fns in os.walk(java_root):
        if pp in dp + '/':
            n += sum(1 for f in fns if f.endswith(('.java', '.kt')))
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--apk-dir', required=True)
    ap.add_argument('--java', required=True)
    ap.add_argument('--pkg')
    ap.add_argument('--json')
    a = ap.parse_args()

    detected = []
    for app_type, note, paths, classes in MARKERS:
        if (a.apk_dir and exists_any(a.apk_dir, paths)) or (a.java and jadx_has(a.java, classes)):
            detected.append({'type': app_type, 'note': note})

    pkg_java = count_pkg_java(a.java, a.pkg)
    # blindness: a cross-platform framework present, or almost no app-package Java to read
    blind = bool(detected) or (pkg_java is not None and pkg_java < 5)
    out = {'app_types': detected or [{'type': 'native-java', 'note': 'standard Java/Kotlin app — full method applies'}],
           'pkg_java_files': pkg_java, 'blind': blind}
    if a.json:
        json.dump(out, open(a.json, 'w'), indent=2)

    print("== preflight ==")
    for d in out['app_types']:
        print(f"  app-type: {d['type']} — {d['note']}")
    print(f"  app-package Java/Kotlin files: {pkg_java}")
    if blind:
        print("  *** METHOD PARTIALLY BLIND: the Java source->sink scan under-covers this app. "
              "A thin/empty Java result here means 'no bug in the Java surface', NOT 'no bug'. Pivot per note above. ***")
    return out


if __name__ == '__main__':
    main()
