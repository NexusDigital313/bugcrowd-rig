#!/usr/bin/env python3
"""sink-scan.py — find dangerous SINKS in a decompiled/source Android tree, tagged by vuln class.

Design: a reliable built-in regex pass (works with zero external deps) is the core; semgrep
(mobile/java rules) and mobsfscan are run as ENRICHMENT when installed and merged in. Every hit
is normalized to {class_id, class_name, file, line, api, snippet}. class_id maps to the 13
vuln classes in android-oversecured-method/SKILL.md.

Usage:
  sink-scan.py <java_tree_or_src_dir> [--res RES_DIR] [--json sinks.json]
"""
import sys, os, re, json, argparse, subprocess, shutil

# class_id -> (label, [(api_tag, compiled_regex), ...])  over .java text
RULES = {
    'C1_deeplink_param':  ('deeplink param read -> sink', [
        ('getQueryParameter', re.compile(r'getQueryParameter\s*\(')),
        ('getData', re.compile(r'\.getData\s*\(\s*\)')),
    ]),
    'C3_weak_host':       ('weak host/URL validation', [
        ('endsWith', re.compile(r'\.(endsWith|startsWith|contains)\s*\(')),
        ('getHost', re.compile(r'\.getHost\s*\(')),
    ]),
    'C4_webview_file':    ('WebView local-file / JS bridge', [
        ('setJavaScriptEnabled', re.compile(r'setJavaScriptEnabled\s*\(\s*true')),
        ('setAllowFileAccessFromFileURLs', re.compile(r'setAllowFileAccessFromFileURLs\s*\(\s*true')),
        ('setAllowUniversalAccessFromFileURLs', re.compile(r'setAllowUniversalAccessFromFileURLs\s*\(\s*true')),
        ('addJavascriptInterface', re.compile(r'addJavascriptInterface\s*\(')),
        ('loadUrl', re.compile(r'\.loadUrl\s*\(')),
        ('loadData', re.compile(r'\.loadData(WithBaseURL)?\s*\(')),
        ('shouldInterceptRequest', re.compile(r'shouldInterceptRequest\s*\(')),
        ('WebResourceResponse', re.compile(r'new\s+WebResourceResponse\s*\(')),
        ('ACAO-wildcard', re.compile(r'Access-Control-Allow-Origin.{0,12}\*')),
        ('shouldOverrideUrlLoading', re.compile(r'shouldOverrideUrlLoading\s*\(')),
        ('Intent.parseUri', re.compile(r'Intent\.parseUri\s*\(')),
        ('onShowFileChooser', re.compile(r'onShowFileChooser\s*\(')),
        ('setAllowFileAccess', re.compile(r'setAllowFileAccess\s*\(\s*true')),
    ]),
    'C5_intent_redirect': ('intent redirection (confused deputy)', [
        ('getParcelableExtra->startActivity', re.compile(r'startActivity\w*\s*\(\s*\(?\s*Intent')),
        ('getParcelableExtraIntent', re.compile(r'getParcelableExtra\s*\([^)]*\)\s*;?')),
    ]),
    'C6_implicit_pick':   ('implicit-intent interception / result trust', [
        ('startActivityForResult', re.compile(r'startActivityForResult\s*\(')),
        ('ACTION_PICK', re.compile(r'ACTION_PICK|ACTION_GET_CONTENT')),
        ('openInputStream(data', re.compile(r'openInputStream\s*\(')),
    ]),
    'C7_insecure_bcast':  ('insecure/spoofable broadcast', [
        ('sendBroadcast', re.compile(r'sendBroadcast\s*\(')),
    ]),
    'C8_deser_extras':    ('(de)serialization of extras', [
        ('getSerializableExtra', re.compile(r'getSerializableExtra\s*\(')),
        ('getExtras().get', re.compile(r'getExtras\s*\(\s*\)\s*\.\s*get\s*\(')),
        ('readObject', re.compile(r'\breadObject\s*\(')),
        ('createFromParcel', re.compile(r'createFromParcel\s*\(')),
        ('Class.forName(parcel', re.compile(r'Class\.forName\s*\(')),
    ]),
    'C9_provider_traversal': ('content-provider path traversal', [
        ('openFile', re.compile(r'public\s+ParcelFileDescriptor\s+openFile|\bopenFile\s*\(')),
        ('getLastPathSegment', re.compile(r'getLastPathSegment\s*\(')),
        ('new File(getPath', re.compile(r'new\s+File\s*\([^)]*(getPath|getLastPathSegment|uri)')),
    ]),
    'C_file_io':          ('attacker-path file I/O', [
        ('new File', re.compile(r'new\s+File\s*\(')),
        ('openFileOutput', re.compile(r'openFileOutput\s*\(')),
        ('FileOutputStream', re.compile(r'new\s+FileOutputStream\s*\(')),
    ]),
    'C11_dyn_load':       ('dynamic code loading / man-in-the-disk', [
        ('DexClassLoader', re.compile(r'DexClassLoader|PathClassLoader|InMemoryDexClassLoader')),
        ('System.load', re.compile(r'System\.load(Library)?\s*\(')),
        ('createPackageContext', re.compile(r'createPackageContext\s*\(')),
        ('CONTEXT_IGNORE_SECURITY', re.compile(r'CONTEXT_(IGNORE_SECURITY|INCLUDE_CODE)')),
    ]),
    'C_cmd':              ('command / native exec', [
        ('Runtime.exec', re.compile(r'Runtime\.getRuntime\s*\(\s*\)\.exec|ProcessBuilder')),
    ]),
    'C_provider_sqli':       ('ContentProvider SQL injection', [
        ('rawQuery', re.compile(r'rawQuery\s*\(')),
        ('selection-concat', re.compile(r'(query|update|delete)\s*\([^;]*selection')),
        ('SQLiteQueryBuilder', re.compile(r'SQLiteQueryBuilder|appendWhere\s*\(')),
        ('UriMatcher', re.compile(r'UriMatcher')),
    ]),
    'C_provider_openfile':   ('provider openFile/openAssetFile traversal', [
        ('openAssetFile', re.compile(r'open(Asset|TypedAsset)?File(Helper)?\s*\(')),
        ('getPathSegments', re.compile(r'getPathSegments\s*\(')),
        ('uri-query-redirect', re.compile(r'Uri\.parse\s*\(\s*\w+\.getQueryParameter')),
    ]),
    'C_pendingintent':       ('insecure/mutable PendingIntent', [
        ('PendingIntent.get', re.compile(r'PendingIntent\.get(Activity|Broadcast|Service)\s*\(')),
        ('FLAG_MUTABLE', re.compile(r'FLAG_MUTABLE')),
        ('empty-base-intent', re.compile(r'new\s+Intent\s*\(\s*\)')),
    ]),
    'C_uri_grant_flags':     ('URI-permission grant flags (grant-chain primitive)', [
        ('FLAG_GRANT', re.compile(r'FLAG_GRANT_(READ|WRITE|PERSISTABLE|PREFIX)_URI_PERMISSION')),
        ('grantUriPermission', re.compile(r'grantUriPermission\s*\(')),
    ]),
    'C_local_webserver':     ('embedded web-server path traversal', [
        ('NanoHTTPD', re.compile(r'NanoHTTPD|\.serve\s*\(')),
        ('substring-path', re.compile(r'new\s+File(InputStream)?\s*\([^)]*substring')),
    ]),
    'C12_crypto':         ('hardcoded key / weak crypto', [
        ('SecretKeySpec', re.compile(r'new\s+SecretKeySpec\s*\(')),
        ('AES/ECB', re.compile(r'"AES/ECB|"AES"|"DES"|"RC4|/ECB/')),
        ('static-IV', re.compile(r'new\s+IvParameterSpec\s*\(\s*(new\s+byte|"|\{)')),
        ('Cipher.getInstance', re.compile(r'Cipher\.getInstance\s*\(')),
    ]),
    # --- added 2026-11 (external cross-check vs the Oversecured corpus + Android bug-bounty catalog) ---
    'C_trustall_tls':     ('accept-all TLS trust / hostname verifier (MITM)', [
        ('X509TrustManager', re.compile(r'implements\s+X509TrustManager|new\s+X509TrustManager')),
        ('ALLOW_ALL_HOSTNAME', re.compile(r'ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier')),
        ('trustAllCerts', re.compile(r'trustAllCerts|TrustAll|getInsecure\s*\(')),
        ('setHostnameVerifier', re.compile(r'setHostnameVerifier\s*\(')),
    ]),
    'C_webview_ssl':      ('WebView ignores SSL errors (proceed -> MITM)', [
        ('onReceivedSslError', re.compile(r'onReceivedSslError')),
        ('handler.proceed', re.compile(r'\b\w*\.proceed\s*\(\s*\)')),
    ]),
    'C_zipslip':          ('zip path traversal (ZipSlip -> arbitrary write)', [
        ('getNextEntry', re.compile(r'getNextEntry\s*\(')),
        ('ZipInputStream', re.compile(r'ZipInputStream|new\s+ZipFile|TarArchiveInputStream')),
        ('file-from-entryname', re.compile(r'new\s+File\s*\([^;{]*\.getName\s*\(\s*\)')),
    ]),
    'C_world_perm':       ('world-readable/writable storage mode', [
        ('MODE_WORLD', re.compile(r'MODE_WORLD_(READABLE|WRITEABLE)')),
    ]),
    'C_mitd':             ('man-in-the-disk (load code/data from external storage)', [
        ('load-from-external', re.compile(r'(DexClassLoader|PathClassLoader|System\.load\w*)\s*\([^;{]*(getExternal|/sdcard|Environment\.getExternal)')),
        ('read-external-exec', re.compile(r'(getExternalStorage\w*|getExternalFilesDir|getExternalCacheDir)\s*\([^;{]*\)[^;{]*(\.dex|\.apk|\.so|\.jar)')),
    ]),
    'C_log_leak':         ('sensitive data written to logs', [
        ('Log.sensitive', re.compile(r'Log\.[dveiw]\s*\([^;{]*(password|passwd|token|secret|credential|session|api[_-]?key|authorization)', re.I)),
    ]),
    'C_clipboard':        ('sensitive data via clipboard', [
        ('ClipboardManager', re.compile(r'setPrimaryClip\s*\(|ClipData\.newPlainText\s*\(|getPrimaryClip\s*\(')),
    ]),
    # --- batch 2 (2026-11): more precise exploitable classes ---
    'C_webview_debug':    ('WebView remote debugging enabled', [
        ('setWebContentsDebuggingEnabled', re.compile(r'setWebContentsDebuggingEnabled\s*\(\s*true')),
    ]),
    'C_fragment_injection': ('Fragment injection (PreferenceActivity)', [
        ('PreferenceActivity', re.compile(r'extends\s+PreferenceActivity')),
        ('isValidFragment', re.compile(r'isValidFragment\s*\(')),
        ('Fragment.instantiate', re.compile(r'Fragment\.instantiate\s*\(')),
    ]),
    'C_firebase_open':    ('exposed Firebase/cloud endpoint', [
        ('firebase-url', re.compile(r'[a-z0-9.-]+\.firebaseio\.com|firebasedatabase\.app|[a-z0-9.-]+\.appspot\.com|firebasestorage\.googleapis\.com', re.I)),
    ]),
    'C_insecure_random':  ('predictable randomness for security values', [
        ('setSeed', re.compile(r'\.setSeed\s*\(')),
        ('Random-for-secret', re.compile(r'(key|token|iv|nonce|salt|secret|password|otp)\w*\s*=\s*[^;=]*new\s+Random\b', re.I)),
    ]),
    'C_sticky_broadcast': ('sticky broadcast (leak/spoof)', [
        ('sendStickyBroadcast', re.compile(r'(send|remove)StickyBroadcast(AsUser)?\s*\(')),
    ]),
    'C_insecure_biometric': ('bypassable biometric auth (no CryptoObject)', [
        ('deviceCredentialAllowed', re.compile(r'setDeviceCredentialAllowed\s*\(\s*true')),
        ('BiometricPrompt', re.compile(r'BiometricPrompt\.Builder|FingerprintManager')),
    ]),
}

SECRET_RES = [
    ('C13_leftover_creds', 'plaintext creds/URL in resources',
     re.compile(r'https?://[^\s"<]*:[^\s"<]*@|password|passwd|secret|api[_-]?key|token', re.I)),
]


LIB_HINTS = ('/androidx/', '/android/support/', '/com/google/', '/kotlin/', '/kotlinx/',
             '/org/apache/', '/okhttp3/', '/okio/', '/retrofit2/', '/com/squareup/',
             '/io/reactivex/', '/dagger/', '/javax/', '/org/jetbrains/')

def walk_java(root, app_pkg=None):
    # app_pkg: comma list of own namespaces (surface.json own_prefixes). jadx puts R8's root-package
    # (fully obfuscated) classes in defpackage/ -- that is app code too, so it is always in scope.
    pkgpaths = (['/' + p.strip().replace('.', '/') + '/' for p in app_pkg.split(',') if p.strip()]
                + ['/defpackage/']) if app_pkg else None
    root = os.path.abspath(root)
    for dp, _, fns in os.walk(root):
        # Match skip/scope rules against the path INSIDE the tree only: an absolute-path test
        # silently emptied any target that itself lives under a build/ (or similarly named) dir.
        rel = '/' + os.path.relpath(dp, root).replace(os.sep, '/').lstrip('.') + '/'
        rel = rel.replace('//', '/')
        if '/build/' in rel or '/.git/' in rel:
            continue
        if pkgpaths and not any(rel.startswith(pp) for pp in pkgpaths):
            continue
        if not pkgpaths and any(h in rel for h in LIB_HINTS):
            continue
        for fn in fns:
            if fn.endswith(('.java', '.kt')):
                yield os.path.join(dp, fn)


def grep_pass(root, app_pkg=None):
    hits = []
    for path in walk_java(root, app_pkg):
        try:
            lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
        except Exception:
            continue
        for i, ln in enumerate(lines, 1):
            for cid, (label, rules) in RULES.items():
                for tag, rx in rules:
                    if rx.search(ln):
                        hits.append({'class_id': cid, 'class_name': label, 'source': 'grep',
                                     'file': path, 'line': i, 'api': tag, 'snippet': ln.strip()[:200]})
    return hits


UI_RES_DIRS = ('drawable', 'layout', 'anim', 'animator', 'color', 'mipmap', 'menu', 'navigation', 'font',
               'transition', 'interpolator')
_STR = re.compile(r'<(?:string|item)\b[^>]*\bname="([^"]+)"[^>]*>([^<]*)<')
_SECRET_NAME = re.compile(r'pass(word|wd)?|secret|api[_-]?key|token|credential|auth', re.I)
_USERINFO = re.compile(r'https?://[^\s"<:/@]+:[^\s"<@/]+@')


def looks_like_secret(line):
    """C13 precision: a credential VALUE, not a UI label. 'Change Password', android:hint="Password",
    @drawable/avd_hide_password are labels/ids; a userinfo URL or a token-like value under a secret-ish name is not."""
    if _USERINFO.search(line):
        return True
    m = _STR.search(line)
    if not m:
        return False
    name, val = m.group(1), m.group(2).strip()
    if not _SECRET_NAME.search(name) or not val or ' ' in val or val.startswith(('@', '?')):
        return False
    return len(val) >= 8 and bool(re.search(r'\d', val)) and bool(re.search(r'[A-Za-z]', val))


def grep_res(res_dir):
    hits = []
    if not res_dir or not os.path.isdir(res_dir):
        return hits
    for dp, _, fns in os.walk(res_dir):
        for fn in fns:
            if not fn.endswith(('.xml', '.json', '.properties', '.txt')):
                continue
            if fn in ('public.xml', 'ids.xml', 'attrs.xml', 'dimens.xml', 'colors.xml'):
                continue  # resource-id tables -> name-based false positives, not secrets
            path = os.path.join(dp, fn)
            try:
                lines = open(path, encoding='utf-8', errors='replace').read().splitlines()
            except Exception:
                continue
            ui = os.path.basename(dp).split('-')[0] in UI_RES_DIRS
            for i, ln in enumerate(lines, 1):
                for cid, label, rx in SECRET_RES:
                    if not ui and rx.search(ln) and looks_like_secret(ln):
                        hits.append({'class_id': cid, 'class_name': label, 'source': 'grep-res',
                                     'file': path, 'line': i, 'api': 'resource', 'snippet': ln.strip()[:200]})
            # wide FileProvider paths
            if fn == 'provider_paths.xml' or 'provider' in fn:
                for i, ln in enumerate(lines, 1):
                    if re.search(r'path\s*=\s*"(/|\.|)"', ln):
                        hits.append({'class_id': 'C10_wide_fileprovider',
                                     'class_name': 'over-broad FileProvider path',
                                     'source': 'grep-res', 'file': path, 'line': i,
                                     'api': 'provider_paths', 'snippet': ln.strip()[:200]})
    return hits


def run_mobsfscan(root):
    if not shutil.which('mobsfscan'):
        return []
    try:
        r = subprocess.run(['mobsfscan', '--json', root], capture_output=True, text=True, timeout=600)
        data = json.loads(r.stdout or '{}')
    except Exception:
        return []
    hits = []
    for rule, info in (data.get('results') or {}).items():
        for f in (info.get('files') or []):
            hits.append({'class_id': 'EXT_mobsfscan', 'class_name': rule, 'source': 'mobsfscan',
                         'file': f.get('file_path'), 'line': (f.get('match_lines') or [0])[0],
                         'api': rule, 'snippet': (info.get('metadata', {}).get('description') or '')[:200]})
    return hits


def run_semgrep(root):
    if not shutil.which('semgrep'):
        return []
    try:
        # --no-git-ignore: decompiled trees are gitignored, and semgrep otherwise scans only git-tracked files
        # (this enrichment silently returned 0 targets on every jadx tree). State files -> tmp (sandbox).
        d = os.path.join(os.environ.get('TMPDIR', '/tmp'), 'rig-semgrep'); os.makedirs(d, exist_ok=True)
        env = dict(os.environ, SEMGREP_LOG_FILE=os.path.join(d, 'log'), SEMGREP_USER_LOG_FILE=os.path.join(d, 'ulog'),
                   SEMGREP_SETTINGS_FILE=os.path.join(d, 'settings.yml'), SEMGREP_VERSION_CACHE_PATH=os.path.join(d, 'vc'))
        r = subprocess.run(['semgrep', '--config', 'p/mobsf', '--config', 'p/java', '--no-git-ignore',
                            '--json', '--quiet', root],
                           capture_output=True, text=True, timeout=900, env=env)
        data = json.loads(r.stdout or '{}')
    except Exception:
        return []
    hits = []
    for res in (data.get('results') or []):
        hits.append({'class_id': 'EXT_semgrep', 'class_name': res.get('check_id'), 'source': 'semgrep',
                     'file': res.get('path'), 'line': res.get('start', {}).get('line'),
                     'api': res.get('check_id', '').split('.')[-1],
                     'snippet': (res.get('extra', {}).get('lines') or '').strip()[:200]})
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tree')
    ap.add_argument('--res', help='resources dir for leftover-secret / FileProvider scan')
    ap.add_argument('--json')
    ap.add_argument('--no-ext', action='store_true', help='skip semgrep/mobsfscan enrichment')
    ap.add_argument('--app-pkg', help='own namespaces, comma list: scope the scan to these subtrees + defpackage/ (drops bundled libraries)')
    args = ap.parse_args()

    hits = grep_pass(args.tree, args.app_pkg)
    hits += grep_res(args.res or os.path.join(args.tree, '..', 'res'))
    if not args.no_ext:
        hits += run_mobsfscan(args.tree)
        hits += run_semgrep(args.tree)

    by_class = {}
    for h in hits:
        by_class.setdefault(h['class_id'], 0)
        by_class[h['class_id']] += 1

    out = {'tree': args.tree, 'root': os.path.abspath(args.tree), 'total': len(hits), 'by_class': by_class, 'hits': hits}
    if args.json:
        json.dump(out, open(args.json, 'w'), indent=2)
    print(f"sink hits: {len(hits)}")
    for cid in sorted(by_class):
        print(f"  {cid:<26} {by_class[cid]}")


if __name__ == '__main__':
    main()
