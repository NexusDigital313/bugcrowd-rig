#!/usr/bin/env python3
"""dataflow.py — real source->sink PATHS for the Android engine (handoff 02, finding 1).

Two engines, merged into one paths.json that correlate.py --paths consumes:

  flowdroid  inter-procedural taint on the APK (Soot). Seeds = IPC getters (sources-sinks.txt).
             Strong: follows getIntent() through helpers/fields (OVAA onActivityResult -> FileUtils).
             Weak: cannot seed framework-method PARAMETERS (provider selection/call(), WebViewClient
             url, authenticator options); heavy on big apps. Output is filtered here:
               - arg-position check: the tainted value must reach the dangerous argument
                 (rawQuery's SQL string, not its bind-args array)
               - setResult counts only when the WHOLE getIntent() flows, with no get*Extra narrowing
  semgrep    intra-method taint over the decompiled/java tree (dataflow/taint-rules.yml, generated
             from SPEC below). Seeds framework-method parameters too; runs on any tree (no APK needed),
             and is the fallback when FlowDroid cannot finish on a big obfuscated app.

Every path: entry component (from surface.json) -> source (file:line) -> hops (file:line) -> sink (file:line),
a class_id chosen from the sink API (+ entry kind), and a confidence that comes from the path:
  high   entry component is exported / a deeplink target / an exported provider
  medium entry is a non-exported component or not a component (helper, callback, library class)

Usage:
  dataflow.py run   --java TREE --surface surface.json --out paths.json [--apk APK] [--cache DIR]
                    [--no-flowdroid] [--no-semgrep] [--fd-timeout SEC] [--cg SPARK|CHA] [--fd-xml XML]
  dataflow.py rules [--out taint-rules.yml]           # regenerate the semgrep rule file
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
DF = HERE / 'dataflow'
SPEC_FILE = DF / 'sources-sinks.txt'
RULES_FILE = DF / 'taint-rules.yml'
FD_JAR = Path(os.environ.get('FLOWDROID_JAR', str(Path.home() / 'tools/flowdroid/soot-infoflow-cmd-2.13.0-jar-with-dependencies.jar')))
PLATFORMS = Path(os.environ.get('ANDROID_HOME', str(Path.home() / 'Library/Android/sdk'))) / 'platforms'
DEFAULT_CACHE = HERE.parents[1] / '.cache' / 'flowdroid'

# ---------------------------------------------------------------- sink API -> (class, dangerous arg positions)
# positions: indices of invoke args that must carry the taint; 'any' = any arg.
FD_SINKS = {
    ('android.webkit.WebView', 'loadUrl', 1): ('C4_webview_file', [0]),
    ('android.webkit.WebView', 'loadUrl', 2): ('C_webview_auth_leak', [0]),
    ('android.webkit.WebView', 'loadDataWithBaseURL', 5): ('C4_webview_file', [0, 1]),
    ('android.webkit.WebView', 'evaluateJavascript', 2): ('C4_webview_file', [0]),
    ('android.webkit.CookieManager', 'setCookie', 2): ('C_webview_auth_leak', [0]),
    ('*', 'startActivity', 1): ('C5_intent_redirect', [0]),
    ('*', 'startActivityForResult', 2): ('C5_intent_redirect', [0]),
    ('*', 'startService', 1): ('C5_intent_redirect', [0]),
    ('*', 'sendBroadcast', 1): ('C5_intent_redirect', [0]),
    ('android.app.Activity', 'setResult', 2): ('C_setresult_intent', [1]),
    ('java.io.File', '<init>', 1): ('C_file_io', 'any'),
    ('java.io.File', '<init>', 2): ('C_file_io', 'any'),
    ('java.io.FileOutputStream', '<init>', 1): ('C_file_io', [0]),
    ('java.io.FileInputStream', '<init>', 1): ('C_file_io', [0]),
    ('java.io.FileWriter', '<init>', 2): ('C_file_io', [0]),
    ('android.os.ParcelFileDescriptor', 'open', 2): ('C_file_io', [0]),
    ('android.content.ContentResolver', 'openInputStream', 1): ('C_share_stream', [0]),
    ('android.content.ContentResolver', 'query', 5): ('C_provider_proxy', [0]),
    ('android.database.sqlite.SQLiteDatabase', 'rawQuery', 2): ('C_provider_sqli', [0]),
    ('android.database.sqlite.SQLiteDatabase', 'execSQL', 1): ('C_provider_sqli', [0]),
    ('android.content.Intent', 'parseUri', 2): ('C_intent_scheme', [0]),
    ('java.lang.Runtime', 'exec', 1): ('C_cmd', [0]),
    ('java.lang.ProcessBuilder', '<init>', 1): ('C_cmd', [0]),
    ('dalvik.system.DexClassLoader', '<init>', 4): ('C11_dyn_load', [0]),
    ('java.lang.System', 'load', 1): ('C11_dyn_load', [0]),
    ('android.telephony.SmsManager', 'sendTextMessage', 5): ('C_sms_send', [0, 2]),
    ('android.os.Bundle', 'putParcelable', 2): ('C_launchanywhere', [1]),
}
INTENT_OBJECT_SOURCES = {'getIntent', 'getParcelableExtra', 'getParcelable', 'getParcelableArrayListExtra'}
URI_ONLY_SOURCES = {'getPath', 'getLastPathSegment', 'getPathSegments', 'getQueryParameter'}
NARROWING = re.compile(r'<android\.(content\.Intent|os\.Bundle): [^>]* (get\w*Extra|getData|getDataString|getString|getParcelable|getExtras)\(')

SIG = re.compile(r'<([\w.$]+): ([\w.$\[\]]+) ([\w$<>]+)\(([^)]*)\)>')
INVOKE = re.compile(r'(?:(\w+invoke)\s+)?(?:([\w$#]+)\.)?<([\w.$]+): [\w.$\[\]]+ ([\w$<>]+)\(([^)]*)\)>\((.*)\)\s*$')


def parse_sig(s):
    m = SIG.search(s or '')
    if not m:
        return None
    cls, ret, name, params = m.groups()
    return {'class': cls, 'name': name, 'params': [p for p in params.split(',') if p]}


def split_args(s):
    out, depth, cur, q = [], 0, '', False
    for ch in s:
        if ch == '"':
            q = not q
        if not q and ch == ',' and depth == 0:
            out.append(cur.strip()); cur = ''; continue
        if not q and ch in '([':
            depth += 1
        if not q and ch in ')]':
            depth -= 1
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


# ---------------------------------------------------------------- source tree index (FQCN -> file, line finding)
class Tree:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self._renamed = None
        self._lines = {}

    def file_for(self, fqcn):
        outer = fqcn.split('$')[0]
        rel = outer.replace('.', '/') + '.java'
        for cand in (rel, 'defpackage/' + rel if '.' not in outer else None):
            if cand and (self.root / cand).exists():
                return self.root / cand
        # jadx renames some classes (case clashes, invalid names): look up "renamed from" markers.
        if self._renamed is None:
            self._renamed = {}
            rx = re.compile(r'/\* renamed from: ([\w.$]+) \*/')
            for p in self.root.rglob('*.java'):
                try:
                    head = p.read_text(errors='replace')[:4000]
                except Exception:
                    continue
                for m in rx.finditer(head):
                    self._renamed.setdefault(m.group(1), p)
        return self._renamed.get(outer) or self._renamed.get(outer.split('.')[-1])

    def lines(self, path):
        if path not in self._lines:
            try:
                self._lines[path] = path.read_text(errors='replace').splitlines()
            except Exception:
                self._lines[path] = []
        return self._lines[path]

    def rel(self, path):
        try:
            return str(Path(path).resolve().relative_to(self.root))
        except Exception:
            return str(path)

    def method_span(self, path, mname):
        """(start, end) 1-based line span of the first declaration of mname, by brace matching."""
        L = self.lines(path)
        name = mname if mname not in ('<init>', '<clinit>') else Path(path).stem
        decl = re.compile(r'^\s*(?:@\w+\s+)*(?:(?:public|private|protected|static|final|synchronized|native|abstract)\s+)*'
                          r'(?:[\w.$<>\[\], ?]+\s+)?' + re.escape(name) + r'\s*\([^;]*$')
        for i, ln in enumerate(L):
            if decl.match(ln) and not ln.strip().startswith(('return', 'new ', '//')):
                depth, seen = 0, False
                for j in range(i, len(L)):
                    depth += L[j].count('{') - L[j].count('}')
                    seen = seen or '{' in L[j]
                    if seen and depth <= 0:
                        return i + 1, j + 1
                return i + 1, len(L)
        return None

    def locate(self, fqcn, mname, callee=None, callee_cls=None, after=0, hint=None):
        """file:line for a statement: the line in method mname that calls callee (first at/after `after`)."""
        path = self.file_for(fqcn)
        if not path:
            return None, None
        span = self.method_span(path, mname)
        L = self.lines(path)
        if hint and 0 < hint <= len(L) and (not span or span[0] <= hint <= span[1]) and \
                (not callee or callee in L[hint - 1] or callee == '<init>'):
            return self.rel(path), hint
        if not span:
            return self.rel(path), hint
        lo, hi = span
        if callee:
            pat = (re.compile(r'new\s+' + re.escape((callee_cls or '').split('.')[-1].split('$')[-1]) + r'\s*\(')
                   if callee == '<init>' else re.compile(r'\b' + re.escape(callee) + r'\s*\('))
            for start in (max(lo, after), lo):
                for k in range(start, hi + 1):
                    if pat.search(L[k - 1]):
                        return self.rel(path), k
        return self.rel(path), lo


# ---------------------------------------------------------------- surface lookups
class Surface:
    def __init__(self, path, tree=None):
        self.tree = tree
        self._hosts = {}
        s = json.load(open(path)) if path else {}
        self.pkg = s.get('package') or ''
        self.comps = {c['name']: c for c in s.get('components', [])}
        self.deeplink_comps = {d.get('component') for d in s.get('deeplinks', [])}

    def owner(self, fqcn):
        outer = fqcn.split('$')[0]
        return self.comps.get(outer) or self.comps.get(fqcn)

    def host(self, fqcn):
        """A non-component class (WebViewClient, AbstractAccountAuthenticator, helper) is reached through
        the component that instantiates it: `new IntentWebClient(this)` in an activity, `new FxAuthenticator(..)`
        in the bound authenticator service. One hop, component files only (cheap on 30k-file trees)."""
        outer = fqcn.split('$')[0]
        if outer in self._hosts:
            return self._hosts[outer]
        found = None
        if self.tree:
            simple = outer.split('.')[-1]
            rx = re.compile(r'new\s+(?:[\w.]+\.)?' + re.escape(simple) + r'\s*\(')
            for name in self.comps:
                f = self.tree.file_for(name)
                if f and f.exists() and any(rx.search(l) for l in self.tree.lines(f)):
                    found = self.comps[name]
                    if found.get('exported_raw') == 'true' or found.get('exported_implicit'):
                        break
        self._hosts[outer] = found
        return found

    def entry(self, fqcn):
        c = self.owner(fqcn)
        via = None
        if not c:
            c = self.host(fqcn)
            via = fqcn.split('$')[0] if c else None
        if not c:
            return {'component': None, 'type': None, 'reach': 'not-a-component'}, 'medium'
        exported = c.get('exported_raw') == 'true' or c.get('exported_implicit')
        reach = ('deeplink' if c['name'] in self.deeplink_comps else
                 'exported' if exported else
                 'grant-chain' if c.get('grant_chain_reachable') else 'internal')   # grant-chain: needs another bug first
        conf = 'high' if reach in ('deeplink', 'exported') and not c.get('permission') else 'medium'
        e = {'component': c['name'], 'type': c.get('type'), 'reach': reach,
             'permission': c.get('permission'), 'own': c.get('own')}
        if via:
            e['via'] = via                      # entry reaches the sink class through `new <via>(...)`
        return e, conf


# validation that usually kills a file-path lead (checklist item 2, automated as a MARKER, never a silent drop)
FILE_VALIDATORS = re.compile(r'getCanonical(Path|File)\s*\(|URLEncoder\.encode\s*\(|\.normalize\s*\(\s*\)|'
                             r'FilenameUtils\.getName\s*\(|\.getName\s*\(\s*\)\s*\)|contains\s*\(\s*"\.\."')
FILE_CLASSES = {'C_file_io', 'C9_provider_traversal', 'C_provider_call'}


def mark_validation(tree, p):
    """If the sink's method also canonicalizes/encodes the path, the lead is probably validated: drop it one
    confidence level and say why (the hunter still sees it, with the reason)."""
    if p['class_id'] not in FILE_CLASSES or not p['sink'].get('file'):
        return p
    path = tree.root / p['sink']['file']
    mname = p['sink']['method'].split('.')[-1]
    span = tree.method_span(path, mname) if path.exists() else None
    L = tree.lines(path) if path.exists() else []
    lo, hi = span if span else (max(1, (p['sink']['line'] or 1) - 25), min(len(L), (p['sink']['line'] or 1) + 25))
    hits = sorted({m.group(0).strip('( ') for k in range(lo, hi + 1) if k - 1 < len(L)
                   for m in [FILE_VALIDATORS.search(L[k - 1])] if m})
    if hits:
        p['validated'] = hits
        p['confidence'] = {'high': 'medium', 'medium': 'low'}.get(p['confidence'], p['confidence'])
    return p


def refine_class(cid, entry, source_api, src_method):
    if cid == 'C_file_io' and entry.get('type') == 'provider':
        return 'C9_provider_traversal'
    if cid == 'C_share_stream' and src_method == 'onActivityResult':
        return 'C6_implicit_pick'
    return cid


# ---------------------------------------------------------------- FlowDroid
def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def strip_resources(apk, out):
    with zipfile.ZipFile(apk) as zi, zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zo:
        for it in zi.infolist():
            n = it.filename
            if n == 'resources.arsc' or n.startswith(('res/', 'META-INF/')):
                continue
            zo.writestr(it, zi.read(n))


def run_flowdroid(apk, cache, timeout, cg, log):
    cache.mkdir(parents=True, exist_ok=True)
    key = f"{sha256(apk)[:16]}-{cg}-{hashlib.sha256(SPEC_FILE.read_bytes()).hexdigest()[:8]}"
    xml = cache / f"{key}.xml"
    meta = cache / f"{key}.json"
    if xml.exists():
        return xml, json.load(open(meta)) if meta.exists() else {'cached': True}
    if not FD_JAR.exists():
        return None, {'error': f'FlowDroid jar missing: {FD_JAR}'}
    tmp = Path(tempfile.mkdtemp(prefix='fd-'))
    stats = {'apk': str(apk), 'cg': cg, 'attempts': []}
    for variant in ('as-is', 'resources-stripped'):
        target = apk
        if variant == 'resources-stripped':
            target = tmp / 'nores.apk'; strip_resources(apk, target)
        out = tmp / 'out.xml'
        cmd = ['java', f"-Xmx{os.environ.get('FD_XMX', '10g')}", f"-Djava.io.tmpdir={tmp}", '-jar', str(FD_JAR),
               '-a', str(target), '-p', str(PLATFORMS), '-s', str(SPEC_FILE), '-o', str(out),
               '-pr', 'PRECISE', '-ol', '-d', '-dt', str(timeout), '-ct', str(min(300, timeout)), '-rt', '120',
               '-cg', cg]
        if cg == 'CHA':
            cmd += ['-ca', 'FAST']
        t0 = time.time()
        with open(log, 'a') as lf:
            lf.write(f"\n### {variant}: {' '.join(cmd)}\n"); lf.flush()
            try:
                subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, timeout=timeout * 3 + 600)
            except subprocess.TimeoutExpired:
                lf.write('\n### wall-clock timeout\n')
        dt = round(time.time() - t0, 1)
        txt = Path(log).read_text(errors='replace')[-200000:]
        ok = out.exists() and out.stat().st_size > 0
        stats['attempts'].append({'variant': variant, 'seconds': dt, 'ok': ok})
        if ok:
            shutil.copy(out, xml); stats['ok_variant'] = variant
            json.dump(stats, open(meta, 'w'), indent=1)
            shutil.rmtree(tmp, ignore_errors=True)
            return xml, stats
        if 'res1 is not zero' not in txt and 'resources.arsc' not in txt.lower():
            break                                   # not a resource-parse failure: stripping will not help
    shutil.rmtree(tmp, ignore_errors=True)
    stats['error'] = 'flowdroid produced no results (see log)'
    return None, stats


def parse_flowdroid(xml, tree, surf):
    root = ET.parse(xml).getroot()
    paths, dropped = [], {'arg_position': 0, 'narrowed_intent': 0, 'unknown_sink': 0}
    state = root.get('TerminationState')
    for res in root.iter('Result'):
        sk = res.find('Sink')
        sdef = parse_sig(sk.get('MethodSourceSinkDefinition'))
        smeth = parse_sig(sk.get('Method'))
        stmt = sk.get('Statement') or ''
        if not sdef or not smeth:
            continue
        key = (sdef['class'], sdef['name'], len(sdef['params']))
        spec = FD_SINKS.get(key) or FD_SINKS.get(('*', sdef['name'], len(sdef['params'])))
        if not spec:
            dropped['unknown_sink'] += 1; continue
        cid, positions = spec
        m = INVOKE.search(stmt.split(' = ', 1)[-1])
        args = split_args(m.group(6)) if m else []
        ap = sk.find('AccessPath')
        tainted = ap.get('Value') if ap is not None else None
        if positions != 'any' and tainted is not None and args:
            if not any(i < len(args) and args[i] == tainted for i in positions):
                dropped['arg_position'] += 1; continue
        if cid == 'C_launchanywhere' and (not args or args[0] != '"intent"'):
            dropped['arg_position'] += 1; continue
        for src in res.iter('Source'):
            sdef_src = parse_sig(src.get('MethodSourceSinkDefinition'))
            msrc = parse_sig(src.get('Method'))
            if not sdef_src or not msrc:
                continue
            elems = list(src.iter('PathElement'))
            if cid == 'C_setresult_intent':
                if sdef_src['name'] != 'getIntent' or any(NARROWING.search(e.get('Statement') or '') for e in elems[1:]):
                    dropped['narrowed_intent'] += 1; continue
            if cid == 'C5_intent_redirect' and sdef_src['name'] not in INTENT_OBJECT_SOURCES:
                # an Intent the app built itself (explicit target) that merely carries a tainted extra is not
                # redirection (Facebook CustomTabActivity pattern); the Intent OBJECT must come from outside
                dropped['app_built_intent'] = dropped.get('app_built_intent', 0) + 1; continue
            entry, conf = surf.entry(msrc['class'])
            if not entry['component']:
                # a helper method holding the source: attribute to a component on the path if any
                for e in elems:
                    em = parse_sig(e.get('Method'))
                    if em and surf.owner(em['class']):
                        entry, conf = surf.entry(em['class']); break
            if not entry['component'] and sdef_src['name'] in URI_ONLY_SOURCES and sdef_src['class'] == 'android.net.Uri':
                conf = 'low'                    # a Uri of unknown origin in non-component code: not shown to be attacker input
                entry = dict(entry, reach='unknown-origin-uri')
            fcid = refine_class(cid, entry, sdef_src['name'], msrc['name'])
            hops, last = [], {}
            for e in elems:
                em = parse_sig(e.get('Method')); es = e.get('Statement') or ''
                if not em:
                    continue
                im = INVOKE.search(es.split(' = ', 1)[-1])
                callee, ccls = (im.group(4), im.group(3)) if im else (None, None)
                f, ln = tree.locate(em['class'], em['name'], callee, ccls, after=last.get(em['class'] + em['name'], 0))
                if ln:
                    last[em['class'] + em['name']] = ln
                hop = {'method': f"{em['class']}.{em['name']}", 'file': f, 'line': ln,
                       'stmt': (f"{callee}()" if callee else es[:80])}
                if not hops or (hops[-1]['file'], hops[-1]['line'], hops[-1]['stmt']) != (hop['file'], hop['line'], hop['stmt']):
                    hops.append(hop)
            sf, sl = tree.locate(msrc['class'], msrc['name'], sdef_src['name'], sdef_src['class'],
                                 hint=int(src.get('LineNumber') or 0) or None)
            kf, kl = tree.locate(smeth['class'], smeth['name'], sdef['name'], sdef['class'],
                                 hint=int(sk.get('LineNumber') or 0) or None)
            paths.append({
                'class_id': fcid, 'engine': 'flowdroid', 'confidence': conf, 'entry': entry,
                'source': {'api': f"{sdef_src['class'].split('.')[-1]}.{sdef_src['name']}", 'method': f"{msrc['class']}.{msrc['name']}",
                           'file': sf, 'line': sl},
                'sink': {'api': f"{sdef['class'].split('.')[-1]}.{sdef['name']}", 'method': f"{smeth['class']}.{smeth['name']}",
                         'file': kf, 'line': kl},
                'hops': hops,
            })
    return paths, {'termination': state, 'dropped': dropped}


# ---------------------------------------------------------------- semgrep taint
IPC_SOURCES = [
    'getIntent()', '$I.getData()', '$I.getDataString()', '$I.getExtras()', '$I.getClipData()',
    '$I.getStringExtra(...)', '$I.getParcelableExtra(...)', '$I.getParcelableArrayListExtra(...)',
    '$I.getSerializableExtra(...)', '$I.getBundleExtra(...)', '$I.getCharSequenceExtra(...)',
    '$U.getQueryParameter(...)', '$U.getLastPathSegment()', '$U.getPathSegments()', '$U.getEncodedPath()',
]
# an attacker INTENT OBJECT (not any Bundle: a dialog/savedInstanceState Bundle.getParcelable is not IPC)
INTENT_ONLY = ['getIntent()', '$I.getParcelableExtra(...)', '$I.getExtras().getParcelable(...)',
               '$I.getBundleExtra(...).getParcelable(...)']
# rules where an app-built Intent (factory/constructor fed a tainted extra) must NOT count: calls don't propagate
SAFE_FUNCTIONS_RULES = {'ipc-intent-redirect', 'ipc-setresult-intent'}
ENTRY_PARAMS = [  # (method declaration pattern, the param metavar that is attacker-controlled)
    ('$R onNewIntent(Intent $P) { ... }', '$P'),
    ('$R onReceive(Context $C, Intent $P) { ... }', '$P'),
    ('$R onStartCommand(Intent $P, ...) { ... }', '$P'),
    ('$R onHandleIntent(Intent $P) { ... }', '$P'),
]
PROVIDER_URI = [('$R query(Uri $P, ...) { ... }', '$P'), ('$R insert(Uri $P, ...) { ... }', '$P'),
                ('$R update(Uri $P, ...) { ... }', '$P'), ('$R delete(Uri $P, ...) { ... }', '$P')]
PROVIDER_OPENFILE = [('$R openFile(Uri $P, ...) { ... }', '$P'), ('$R openAssetFile(Uri $P, ...) { ... }', '$P'),
                     ('$R openTypedAssetFile(Uri $P, ...) { ... }', '$P')]
PROVIDER_SQL_PARAMS = [('$R query(Uri $U, String[] $PR, String $P, String[] $A, String $O) { ... }', '$P'),
                       ('$R query(Uri $U, String[] $P, String $S, String[] $A, String $O) { ... }', '$P'),
                       ('$R query(Uri $U, String[] $PR, String $S, String[] $A, String $P) { ... }', '$P'),
                       ('$R update(Uri $U, ContentValues $V, String $P, String[] $A) { ... }', '$P'),
                       ('$R delete(Uri $U, String $P, String[] $A) { ... }', '$P')]
PROVIDER_CALL = [('$R call(String $P, String $Q, Bundle $X) { ... }', '$Q'),
                 ('$R call(String $P, String $Q, Bundle $X) { ... }', '$X'),
                 ('$R call(String $A, String $P, String $Q, Bundle $X) { ... }', '$Q'),
                 ('$R call(String $A, String $P, String $Q, Bundle $X) { ... }', '$X')]
WEBVIEW_URL = [('$R shouldOverrideUrlLoading(WebView $V, String $P) { ... }', '$P'),
               ('$R shouldOverrideUrlLoading(WebView $V, WebResourceRequest $P) { ... }', '$P'),
               ('$R shouldInterceptRequest(WebView $V, String $P) { ... }', '$P'),
               ('$R shouldInterceptRequest(WebView $V, WebResourceRequest $P) { ... }', '$P')]
AUTH_OPTIONS = [('$R addAccount(AccountAuthenticatorResponse $A, String $B, String $C, String[] $D, Bundle $P) { ... }', '$P'),
                ('$R getAuthToken(AccountAuthenticatorResponse $A, Account $B, String $C, Bundle $P) { ... }', '$P'),
                ('$R updateCredentials(AccountAuthenticatorResponse $A, Account $B, String $C, Bundle $P) { ... }', '$P'),
                ('$R confirmCredentials(AccountAuthenticatorResponse $A, Account $B, Bundle $P) { ... }', '$P')]
ON_RESULT = [('$R onActivityResult(int $A, int $B, Intent $P) { ... }', '$P')]

FILE_SINKS = ['new File($X, ...)', 'new File($Y, $X)', 'new FileInputStream($X)', 'new FileOutputStream($X, ...)',
              'new FileWriter($X, ...)', 'ParcelFileDescriptor.open($X, ...)']
STREAM_SINKS = ['$R.openInputStream($X)', '$R.openFileDescriptor($X, ...)', '$R.openAssetFileDescriptor($X, ...)']
_NOT_RESOLVER = ['$A.getContentResolver().$M(...)', '$A.getContext().getContentResolver().$M(...)',
                 'getContentResolver().$M(...)', '(ContentResolver $CR).$M(...)']
SQL_SINKS = ['$D.rawQuery($X, ...)', '$D.execSQL($X, ...)', '$D.appendWhere($X)'] + [
    {'pattern': q, 'not': _NOT_RESOLVER} for q in
    ('$D.query($T, $C, $X, ...)', '$D.query($B, $T, $C, $X, ...)', '$D.update($T, $V, $X, ...)', '$D.delete($T, $X, ...)')]
EXEC_SINKS = ['Runtime.getRuntime().exec($X, ...)', 'new ProcessBuilder($X, ...)']
LOAD_SINKS = ['new DexClassLoader($X, ...)', 'System.load($X)', 'System.loadLibrary($X)']
INTENT_SINKS = ['startActivity($X, ...)', '$C.startActivity($X, ...)', 'startActivityForResult($X, ...)',
                '$C.startActivityForResult($X, ...)', '$C.startService($X)', 'startService($X)',
                '$C.sendBroadcast($X, ...)', 'sendBroadcast($X, ...)']

# rule id -> (class_id, message, sources[(decl, param)] or plain source patterns, sinks, extra)
SPEC = [
    ('ipc-webview-load', 'C4_webview_file', 'IPC input -> WebView.loadUrl', IPC_SOURCES, ENTRY_PARAMS,
     ['$W.loadUrl($X)', '$W.loadDataWithBaseURL($X, ...)', '$W.evaluateJavascript($X, ...)']),
    ('ipc-webview-auth', 'C_webview_auth_leak', 'IPC input -> loadUrl(url, authHeaders) / setCookie(url)',
     IPC_SOURCES, ENTRY_PARAMS, ['$W.loadUrl($X, $H)', '$M.setCookie($X, ...)']),
    ('ipc-intent-redirect', 'C5_intent_redirect', 'attacker Intent -> startActivity/Service/Broadcast',
     INTENT_ONLY, ENTRY_PARAMS, INTENT_SINKS),
    ('ipc-setresult-intent', 'C_setresult_intent', 'whole incoming Intent reflected via setResult',
     ['getIntent()'], [], ['setResult($C, $X)', '$A.setResult($C, $X)']),
    ('ipc-file', 'C_file_io', 'IPC input -> file path', IPC_SOURCES, ENTRY_PARAMS, FILE_SINKS),
    ('ipc-share-stream', 'C_share_stream', 'attacker Uri (EXTRA_STREAM/data) -> openInputStream',
     IPC_SOURCES, ENTRY_PARAMS, STREAM_SINKS),
    ('result-stream', 'C6_implicit_pick', 'onActivityResult data -> openInputStream / file', [], ON_RESULT,
     STREAM_SINKS + FILE_SINKS),
    ('ipc-sqli', 'C_provider_sqli', 'IPC/provider input -> SQL string', IPC_SOURCES, ENTRY_PARAMS + PROVIDER_SQL_PARAMS, SQL_SINKS),
    ('provider-proxy', 'C_provider_proxy', 'provider/IPC uri -> ContentResolver.query/open (proxy)',
     ['Uri.parse($U.getQueryParameter(...))'] + IPC_SOURCES, PROVIDER_URI + ENTRY_PARAMS,
     ['$R.query($X, ...)', '$R.insert($X, ...)', '$R.update($X, ...)', '$R.delete($X, ...)']),
    ('provider-openfile', 'C9_provider_traversal', 'provider openFile uri -> file path', [], PROVIDER_OPENFILE, FILE_SINKS),
    ('provider-call', 'C_provider_call', 'ContentProvider.call() args -> dangerous sink', [], PROVIDER_CALL,
     FILE_SINKS + SQL_SINKS + INTENT_SINKS + ['$W.loadUrl($X, ...)']),
    ('webview-intent-scheme', 'C_intent_scheme', 'WebView/IPC url -> Intent.parseUri',
     IPC_SOURCES, WEBVIEW_URL + ENTRY_PARAMS, ['Intent.parseUri($X, ...)']),
    ('webview-intercept-file', 'C4_webview_file', 'shouldInterceptRequest url -> local file', [],
     [d for d in WEBVIEW_URL if 'Intercept' in d[0]], FILE_SINKS + ['$A.open($X, ...)']),
    ('authenticator-key-intent', 'C_launchanywhere', 'authenticator options -> KEY_INTENT (LaunchAnywhere)',
     [], AUTH_OPTIONS, ['$B.putParcelable("intent", $X)', '$B.putParcelable(AccountManager.KEY_INTENT, $X)']),
    ('ipc-exec', 'C_cmd', 'IPC input -> command exec', IPC_SOURCES, ENTRY_PARAMS + PROVIDER_CALL, EXEC_SINKS),
    ('ipc-dynload', 'C11_dyn_load', 'IPC input -> code loading path', IPC_SOURCES, ENTRY_PARAMS, LOAD_SINKS),
    ('calling-package-trust', 'C_calling_pkg_trust',
     'caller identity checked by string compare (spoofable referrer / prefix match, not a signature check)',
     ['getCallingPackage()', '$A.getCallingPackage()', 'getCallingActivity()', '$A.getCallingActivity()',
      'getReferrer()', '$A.getReferrer()'], [],
     [{'pattern': '$X.$CMP(...)', 'regex': ('$CMP', '^(startsWith|endsWith|contains|matches|equals|equalsIgnoreCase|indexOf)$')}]),
    ('ipc-sms', 'C_sms_send', 'IPC input -> SmsManager.sendTextMessage', IPC_SOURCES, ENTRY_PARAMS,
     ['$M.sendTextMessage($X, ...)', '$M.sendTextMessage($A, $B, $X, ...)']),
]
def _src_block(plain, params):
    out = [{'pattern': p} for p in plain]
    for decl, var in params:
        out.append({'patterns': [{'pattern-inside': decl}, {'pattern': var}]})
    return out


def _sink(s):
    if isinstance(s, str):
        s = {'pattern': s}
    pats = [{'pattern': s['pattern']}]
    pats += [{'pattern-not': n} for n in s.get('not', [])]
    if s.get('regex'):
        pats.append({'metavariable-regex': {'metavariable': s['regex'][0], 'regex': s['regex'][1]}})
    pats.append({'focus-metavariable': '$X'})
    return {'patterns': pats}


def build_rules():
    rules = []
    for rid, cid, msg, plain, params, sinks in SPEC:
        rules.append({
            'id': rid, 'mode': 'taint', 'languages': ['java'], 'severity': 'WARNING', 'message': msg,
            'metadata': {'class_id': cid},
            'pattern-sources': _src_block(plain, params),
            'pattern-sinks': [_sink(s) for s in sinks],
        })
        if rid in SAFE_FUNCTIONS_RULES:
            rules[-1]['options'] = {'taint_assume_safe_functions': True}
        if cid == 'C_setresult_intent':      # narrowing an extra out of the Intent is not reflecting it
            rules[-1]['pattern-sanitizers'] = [{'patterns': [{'pattern': '$I.$GET(...)'},
                                                             {'metavariable-regex': {'metavariable': '$GET',
                                                                                     'regex': r'^get\w*(Extra|Extras|Data|DataString)$'}}]}]
    return {'rules': rules}


def dump_yaml(obj, ind=0):
    """Tiny YAML emitter (no PyYAML dependency); strings always quoted."""
    sp = '  ' * ind
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{sp}{k}:"); out.append(dump_yaml(v, ind + 1))
            else:
                out.append(f"{sp}{k}: {_scalar(v)}")
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, dict) and v:
                inner = dump_yaml(v, ind + 1).splitlines()
                out.append(f"{sp}- {inner[0].lstrip()}"); out.extend(inner[1:])
            elif isinstance(v, list):
                out.append(f"{sp}-"); out.append(dump_yaml(v, ind + 1))
            else:
                out.append(f"{sp}- {_scalar(v)}")
    return '\n'.join(out)


def _scalar(v):
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, (int, float)):
        return str(v)
    if v == [] or v == {}:
        return '[]' if v == [] else '{}'
    return json.dumps(str(v))


def write_rules(out=RULES_FILE):
    Path(out).write_text('# GENERATED by rig/android/dataflow.py rules -- edit SPEC there, not this file.\n'
                         + dump_yaml(build_rules()) + '\n')
    return out


def semgrep_env():
    d = Path(tempfile.gettempdir()) / 'rig-semgrep'
    d.mkdir(exist_ok=True)
    env = dict(os.environ, SEMGREP_LOG_FILE=str(d / 'log'), SEMGREP_SETTINGS_FILE=str(d / 'settings.yml'),
               SEMGREP_VERSION_CACHE_PATH=str(d / 'vc'), SEMGREP_USER_LOG_FILE=str(d / 'ulog'),
               SEMGREP_ENABLE_VERSION_CHECK='0', SEMGREP_SEND_METRICS='off')
    return env


def fqcn_of(tree, rel):
    p = rel[:-5] if rel.endswith('.java') else rel
    p = p[len('defpackage/'):] if p.startswith('defpackage/') else p
    return p.replace('/', '.')


def enclosing_method(tree, path, line):
    L = tree.lines(path)
    rx = re.compile(r'^\s*(?:@\w+\s+)*(?:(?:public|private|protected|static|final|synchronized)\s+)*[\w.$<>\[\], ?]+\s+(\w+)\s*\([^;]*$')
    for k in range(min(line, len(L)), 0, -1):
        m = rx.match(L[k - 1])
        if m and m.group(1) not in ('if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'synchronized'):
            return m.group(1)
    return '?'


SRC_API = re.compile(r'\b(getIntent|getData|getDataString|getExtras|getClipData|get\w*Extra|getQueryParameter|'
                     r'getLastPathSegment|getPathSegments|getEncodedPath|getCallingPackage|getCallingActivity|'
                     r'getReferrer|getParcelable)\s*\(')


def locate_source(tree, path, sink_line):
    """semgrep OSS JSON carries no dataflow trace: find the source ourselves -- the nearest source-API call at or
    above the sink inside the enclosing method; else the method declaration (a tainted framework PARAMETER)."""
    L = tree.lines(path)
    rx = re.compile(r'^\s*(?:@\w+\s+)*(?:(?:public|private|protected|static|final|synchronized)\s+)*[\w.$<>\[\], ?]+\s+(\w+)\s*\(')
    start = 1
    for k in range(min(sink_line, len(L)), 0, -1):
        m = rx.match(L[k - 1])
        if m and m.group(1) not in ('if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'synchronized'):
            start = k; break
    for k in range(min(sink_line, len(L)), start - 1, -1):
        m = SRC_API.search(L[k - 1])
        if m:
            return k, f"{m.group(1)}()", L[k - 1].strip()[:80]
    return start, '(param)', L[start - 1].strip()[:80] if L else ''


def run_semgrep(tree, surf, include=None, timeout=1800):
    if not shutil.which('semgrep'):
        return [], {'error': 'semgrep not installed'}
    write_rules()
    # --no-git-ignore + the repo-root .semgrepignore: decompiled trees are gitignored / under build/, and
    # semgrep otherwise scans only git-tracked files (silently 0 targets on every jadx tree).
    cmd = ['semgrep', 'scan', '--config', str(RULES_FILE), '--json', '--quiet', '--metrics=off', '--no-git-ignore',
           '--disable-version-check', '--dataflow-traces', '--timeout', '20', '--max-target-bytes', '2000000',
           '-j', str(max(1, (os.cpu_count() or 4) - 2))]
    for inc in include or []:
        cmd += ['--include', inc]
    t0 = time.time()
    r = subprocess.run(cmd + [str(tree.root)], capture_output=True, text=True, env=semgrep_env(), timeout=timeout)
    try:
        data = json.loads(r.stdout or '{}')
    except Exception:
        return [], {'error': f'semgrep output unparsable: {r.stderr[-500:]}'}
    paths = []
    for res in data.get('results', []):
        cid = res.get('extra', {}).get('metadata', {}).get('class_id')
        f = Path(res['path']); rel = tree.rel(f)
        cls = fqcn_of(tree, rel)
        meth = enclosing_method(tree, f, res['start']['line'])
        entry, conf = surf.entry(cls)
        tr = res.get('extra', {}).get('dataflow_trace') or {}
        hops = []

        def _loc(node):
            # semgrep trace nodes: ["CliLoc", [{"start":..}, "content"]] or nested call traces
            if isinstance(node, list) and len(node) == 2 and node[0] == 'CliLoc':
                loc = node[1][0]
                return loc.get('start', {}).get('line'), (node[1][1] or '').strip()[:80]
            if isinstance(node, list) and len(node) == 2 and node[0] == 'CliCall':
                return _loc(node[1][0])
            return None, None

        sl, stxt = _loc(tr.get('taint_source'))
        L = tree.lines(f)
        _txt = lambda n: (L[n - 1].strip()[:80] if n and 0 < n <= len(L) else '')
        src_api = None
        if not sl:
            sl, src_api, stxt = locate_source(tree, f, res['start']['line'])
        else:
            stxt = _txt(sl) or stxt
        sink_txt = _txt(res['start']['line'])
        for iv in tr.get('intermediate_vars') or []:
            il = iv.get('location', {}).get('start', {}).get('line')
            hops.append({'method': f"{cls}.{meth}", 'file': rel, 'line': il, 'stmt': _txt(il) or iv.get('content', '')[:80]})
        src_line = sl or res['start']['line']
        src_method = meth
        fcid = cid
        if cid == 'C_share_stream' and src_method == 'onActivityResult':
            fcid = 'C6_implicit_pick'
        if cid == 'C_file_io' and entry.get('type') == 'provider':
            fcid = 'C9_provider_traversal'
        paths.append({
            'class_id': fcid, 'engine': 'semgrep', 'rule': res['check_id'].split('.')[-1], 'confidence': conf,
            'entry': entry,
            'source': {'api': src_api or stxt or '(param)', 'method': f"{cls}.{src_method}", 'file': rel, 'line': src_line},
            'sink': {'api': sink_txt, 'method': f"{cls}.{meth}",
                     'file': rel, 'line': res['start']['line']},
            'hops': [{'method': f"{cls}.{src_method}", 'file': rel, 'line': src_line, 'stmt': stxt or '(param)'}]
                    + hops + [{'method': f"{cls}.{meth}", 'file': rel, 'line': res['start']['line'],
                               'stmt': sink_txt}],
        })
    return paths, {'seconds': round(time.time() - t0, 1), 'results': len(data.get('results', [])),
                   'errors': len(data.get('errors', []))}


# ---------------------------------------------------------------- main
def dedup(paths):
    seen, out = {}, []
    for p in paths:
        k = (p['class_id'], p['sink']['file'], p['sink']['line'], p['source']['file'], p['source']['line'])
        if k in seen:
            continue
        seen[k] = 1; out.append(p)
    for i, p in enumerate(out, 1):
        p['id'] = f"P{i:03d}"
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('run')
    r.add_argument('--java', required=True); r.add_argument('--surface', required=True)
    r.add_argument('--out', required=True); r.add_argument('--apk')
    r.add_argument('--fd-xml', help='use this FlowDroid XML instead of running FlowDroid')
    r.add_argument('--cache', default=str(DEFAULT_CACHE))
    r.add_argument('--no-flowdroid', action='store_true'); r.add_argument('--no-semgrep', action='store_true')
    r.add_argument('--fd-timeout', type=int, default=900)
    r.add_argument('--cg', default='SPARK', choices=['SPARK', 'CHA', 'RTA', 'VTA'])
    r.add_argument('--include', action='append', help='semgrep --include glob (repeatable)')
    w = sub.add_parser('rules'); w.add_argument('--out', default=str(RULES_FILE))
    a = ap.parse_args()

    if a.cmd == 'rules':
        print(write_rules(a.out)); return

    tree = Tree(a.java); surf = Surface(a.surface, tree)
    paths, stats = [], {}
    if not a.no_flowdroid and (a.fd_xml or a.apk):
        xml = Path(a.fd_xml) if a.fd_xml else None
        if not xml:
            log = Path(a.out).with_suffix('.flowdroid.log')
            xml, st = run_flowdroid(Path(a.apk), Path(a.cache), a.fd_timeout, a.cg, log)
            if not xml and a.cg == 'SPARK':          # SPARK dies on some SDK bytecode (VarNode boolean): CHA fallback
                st['spark'] = dict(st)
                xml, st2 = run_flowdroid(Path(a.apk), Path(a.cache), a.fd_timeout, 'CHA', log)
                st.update(st2); st['fallback'] = 'CHA'
            stats['flowdroid'] = st
        if xml:
            fp, fst = parse_flowdroid(xml, tree, surf)
            paths += fp; stats.setdefault('flowdroid', {}).update(fst, paths=len(fp))
    if not a.no_semgrep:
        sp, sst = run_semgrep(tree, surf, a.include)
        paths += sp; stats['semgrep'] = dict(sst, paths=len(sp))
    paths = [mark_validation(tree, p) for p in dedup(paths)]
    json.dump({'tree': str(tree.root), 'stats': stats, 'paths': paths}, open(a.out, 'w'), indent=1)
    by = {}
    for p in paths:
        by.setdefault((p['class_id'], p['confidence']), 0); by[(p['class_id'], p['confidence'])] += 1
    print(f"paths: {len(paths)}   {json.dumps(stats)}")
    for (c, conf), n in sorted(by.items()):
        print(f"  {c:<26} {conf:<6} {n}")


if __name__ == '__main__':
    main()
