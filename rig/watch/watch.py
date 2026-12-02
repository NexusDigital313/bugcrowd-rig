#!/usr/bin/env python3
"""Daily change watch: in-scope JS bundles + Play Store app versions.

  watch.py run [target...]      check now (what launchd calls)
  watch.py confirm <target>     scope confirmed: allow web fetches for this target
  watch.py username <name>      Bugcrowd username (example-target's required header)
  watch.py status               what is enabled
  watch.py install | uninstall  daily launchd job (10:00)

Passive: GETs only, <=1 req/s. Every target URL (redirects included) must be https,
listed in targets/<t>/scope.txt and absent from oos.txt. Web fetches stay off per
target until `confirm`. APK checks only touch play.google.com.
"""
import datetime, gzip, hashlib, json, os, plistlib, re, subprocess, sys, time
import urllib.error, urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("WATCH_ROOT") or os.path.dirname(os.path.dirname(HERE))
LABEL = "local.bugcrowd.watch"
PLIST = os.path.expanduser("~/Library/LaunchAgents/%s.plist" % LABEL)
PLAY = "https://play.google.com/store/apps/details?hl=en_US&gl=US&id="
MAX_BYTES = 25 * 1024 * 1024
MAX_SCRIPTS = 150
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) bugcrowd-change-watch"


class OutOfScope(Exception):
    pass


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(path + ".tmp", path)


def settings_path():
    return os.path.join(ROOT if os.environ.get("WATCH_ROOT") else HERE, "local.json")


# --- scope ------------------------------------------------------------------
def patterns(path):
    try:
        with open(path) as f:
            return [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        return []


def match(host, pat):
    if pat.startswith("*."):
        return host == pat[2:] or host.endswith(pat[1:])
    return host == pat


def in_scope(target, url):
    u = urlsplit(url)
    host = (u.hostname or "").rstrip(".")
    if u.scheme != "https" or u.port not in (None, 443):
        return False
    # path exclusion the host lists cannot express (example-target RoE: suspended)
    if target == "example-target" and "/self-service-" in u.path:
        return False
    base = os.path.join(ROOT, "targets", target)
    if any(match(host, p) for p in patterns(os.path.join(base, "oos.txt"))):
        return False
    return any(match(host, p) for p in patterns(os.path.join(base, "scope.txt")))


# --- fetching ---------------------------------------------------------------
class _Redirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed):
        self.allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.allowed(newurl):
            raise OutOfScope("redirect to %s" % newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(url, headers, allowed):
    """-> (final_url, body bytes). Raises on any HTTP / network / scope error."""
    if not allowed(url):
        raise OutOfScope(url)
    time.sleep(1.0)
    req = urllib.request.Request(url, headers=dict({"User-Agent": UA, "Accept-Encoding": "gzip"}, **headers))
    with urllib.request.build_opener(_Redirect(allowed)).open(req, timeout=30) as r:
        body = r.read(MAX_BYTES + 1)
        if r.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        if len(body) > MAX_BYTES:
            raise ValueError("response over %d bytes" % MAX_BYTES)
        return r.geturl(), body


# --- JS ---------------------------------------------------------------------
class _Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.srcs, self.inline, self._in = [], [], False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.srcs.append(a["src"])
            else:
                self._in = True
        elif tag == "link" and a.get("href"):
            rel = (a.get("rel") or "").lower()
            if rel == "modulepreload" or (rel == "preload" and a.get("as") == "script"):
                self.srcs.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._in = False

    def handle_data(self, data):
        if self._in:
            self.inline.append(data)


# quoted URLs and paths: the part of a minified bundle worth diffing
_STRING = re.compile(r"""["'`]((?:https?://|wss?://|/)[A-Za-z0-9_\-./{}$:?=&%]{3,200}|"""
                     r"""(?:api|v[0-9]|graphql|rest)/[A-Za-z0-9_\-./{}$:?=&%]{2,200})["'`]""")


def endpoints(text):
    return set(_STRING.findall(text))


def stem(url):
    """Bundle name without its build hash, so main.3f9a1c.js == main.77b0de.js."""
    u = urlsplit(url)
    name = re.sub(r"[.\-_](?=[A-Za-z0-9_]*\d)[A-Za-z0-9_]{6,}(?=\.)", "", u.path)
    return u.netloc + name


def snapshot_page(target, page, headers, get):
    """-> (snapshot, skipped off-scope script URLs). All-or-nothing: a transient
    failure raises, so a half-fetched page never reads as 'bundles removed'."""
    allowed = lambda url: in_scope(target, url)
    final, body = get(page, headers, allowed)
    parser = _Scripts()
    parser.feed(body.decode("utf-8", "replace"))
    bundles, skipped, found = {}, [], set()
    for text in parser.inline:
        found |= endpoints(text)
    urls = sorted({urljoin(final, s).split("#")[0] for s in parser.srcs})
    if len(urls) > MAX_SCRIPTS:
        raise ValueError("%d scripts, over the %d cap" % (len(urls), MAX_SCRIPTS))
    for url in urls:
        if not allowed(url):
            skipped.append(url)
            continue
        try:
            _, js = get(url, headers, allowed)
        except urllib.error.HTTPError as e:
            if e.code not in (404, 410):
                raise
            bundles[url] = "HTTP %d" % e.code
            continue
        except OutOfScope:
            skipped.append(url)
            continue
        bundles[url] = hashlib.sha256(js).hexdigest()
        found |= endpoints(js.decode("utf-8", "replace"))
    if not bundles:
        raise ValueError("no in-scope script files (bot wall, empty page, or off-scope CDN)")
    return {"bundles": bundles, "endpoints": sorted(found)}, skipped


def diff_page(old, new):
    o, n = old["bundles"], new["bundles"]
    old_stems = {stem(u): u for u in o}
    new_stems = {stem(u): u for u in n}
    out = []
    # A changed hash on the same stem is a rebuild, not an add + remove. Several
    # chunks can share a stem, so compare the sets of content hashes per stem.
    for s in sorted(set(old_stems) | set(new_stems)):
        before = sorted(h for u, h in o.items() if stem(u) == s)
        after = sorted(h for u, h in n.items() if stem(u) == s)
        if before == after:
            continue
        kind = "new bundle" if not before else "removed bundle" if not after else "changed bundle"
        out.append("- %s: `%s`" % (kind, new_stems.get(s) or old_stems[s]))
    for label, items in (("added", set(new["endpoints"]) - set(old["endpoints"])),
                         ("removed", set(old["endpoints"]) - set(new["endpoints"]))):
        if items:
            out += ["", "**Strings %s (%d)**" % (label, len(items)), "```"]
            out += sorted(items)[:300] + ["```"]
    return out


# --- app versions -----------------------------------------------------------
def play_version(html):
    m = re.search(r'\[\[\["(\d+(?:\.\d+)+[^"\\]{0,30})"\]\]', html)
    return m.group(1) if m else None


def local_version(rel):
    if not rel:
        return None
    try:
        with open(os.path.join(ROOT, rel)) as f:
            m = re.search(r"versionName:\s*['\"]?(?:app )?([^'\"\n]+)", f.read())
    except FileNotFoundError:
        return None
    return m.group(1).strip() if m else None


# --- run --------------------------------------------------------------------
def notify(title, text):
    script = "on run a\ndisplay notification (item 2 of a) with title (item 1 of a)\nend run"
    subprocess.run(["osascript", "-e", script, title, text], check=False)


def run_target(target, cfg, local, get=http_get, now=None):
    """-> (change sections, new errors, report path or None)."""
    base = os.path.join(ROOT, "targets", target, "watch")
    state_path = os.path.join(base, "state", "state.json")
    state = read_json(state_path, {"pages": {}, "apps": {}, "errors": []})
    changes, errors, notes = [], [], []

    username = local.get("username")
    headers = {k: v.format(username=username) for k, v in cfg.get("headers", {}).items()}
    needs_user = any("{username}" in v for v in cfg.get("headers", {}).values())
    if target not in local.get("confirmed", []):
        notes.append("web watch off: run `watch.py confirm %s`" % target)
    elif needs_user and not username:
        notes.append("web watch off: run `watch.py username <name>` (required header)")
    else:
        for page in cfg.get("pages", []):
            try:
                snap, skipped = snapshot_page(target, page, headers, get)
            except Exception as e:
                errors.append("%s: %s: %s" % (page, type(e).__name__, e))
                continue
            old = state["pages"].get(page)
            if old is None:
                notes.append("baseline %s: %d bundles, %d off-scope skipped"
                             % (page, len(snap["bundles"]), len(skipped)))
            else:
                lines = diff_page(old, snap)
                if lines:
                    changes.append(["## %s" % page, ""] + lines)
            state["pages"][page] = snap

    for pkg, local_yml in cfg.get("apps", {}).items():
        try:
            _, body = get(PLAY + pkg, {}, lambda u: urlsplit(u).hostname == "play.google.com")
            version = play_version(body.decode("utf-8", "replace"))
            if not version:
                raise ValueError("no version on listing (Play format changed, or 'varies with device')")
        except Exception as e:
            errors.append("%s: %s: %s" % (pkg, type(e).__name__, e))
            continue
        old = state["apps"].get(pkg)
        if old and old != version:
            changes.append(["## APK %s" % pkg, "", "- Play version %s -> **%s**" % (old, version)])
        elif not old:
            have = local_version(local_yml)
            if have and have != version:
                changes.append(["## APK %s" % pkg, "",
                                "- Play has **%s**, your decompiled copy is %s" % (version, have)])
            else:
                notes.append("baseline %s: %s" % (pkg, version))
        state["apps"][pkg] = version

    new_errors = sorted(set(errors) - set(state.get("errors", [])))
    report = None
    if changes or new_errors:
        now = now or datetime.datetime.now()
        report = os.path.join(base, now.strftime("%Y-%m-%d-%H%M%S-%f") + ".md")
        lines = ["# %s watch, %s" % (target, now.strftime("%Y-%m-%d %H:%M")), ""]
        for section in changes:
            lines += section + [""]
        if errors:
            lines += ["## Not checked (kept previous snapshot)", ""] + ["- " + e for e in errors]
        os.makedirs(base, exist_ok=True)
        with open(report, "w") as f:
            f.write("\n".join(lines) + "\n")
    state["errors"] = errors
    write_json(state_path, state)
    for line in notes + ["ERROR " + e for e in errors]:
        print("[%s] %s" % (target, line))
    return changes, new_errors, report


def cmd_run(config, targets):
    local = read_json(settings_path(), {})
    for target in targets or list(config):
        try:
            changes, new_errors, report = run_target(target, config[target], local)
        except Exception as e:
            print("[%s] FAILED %s: %s" % (target, type(e).__name__, e))
            notify("bugcrowd watch: %s" % target, "watch failed: %s" % e)
            continue
        if report:
            what = "%d change(s)" % len(changes) if changes else "%d new error(s)" % len(new_errors)
            print("[%s] %s -> %s" % (target, what, report))
            notify("bugcrowd watch: %s" % target, "%s, see %s" % (what, os.path.relpath(report, ROOT)))


def cmd_install():
    logfile = os.path.join(HERE, "watch.log")
    os.makedirs(os.path.dirname(PLIST), exist_ok=True)
    with open(PLIST, "wb") as f:
        plistlib.dump({"Label": LABEL,
                       "ProgramArguments": ["/usr/bin/python3", os.path.abspath(__file__), "run"],
                       "StartCalendarInterval": {"Hour": 10, "Minute": 0},
                       "StandardOutPath": logfile, "StandardErrorPath": logfile}, f)
    domain = "gui/%d" % os.getuid()
    subprocess.run(["launchctl", "bootout", domain + "/" + LABEL], check=False, capture_output=True)
    subprocess.run(["launchctl", "bootstrap", domain, PLIST], check=True)
    print("installed: daily 10:00, log %s" % logfile)


def main(argv):
    config = read_json(os.path.join(HERE, "watch.json"), None)
    cmd, args = (argv[0] if argv else ""), argv[1:]
    if cmd == "run" and all(a in config for a in args):
        cmd_run(config, args)
    elif cmd == "confirm" and len(args) == 1 and args[0] in config:
        local = read_json(settings_path(), {})
        for page in config[args[0]]["pages"]:
            if not in_scope(args[0], page):
                sys.exit("not in scope.txt, refusing: " + page)
            print("  " + page)
        local["confirmed"] = sorted(set(local.get("confirmed", [])) | {args[0]})
        write_json(settings_path(), local)
        print("scope confirmed: %s (pages above, plus in-scope scripts they load)" % args[0])
    elif cmd == "username" and len(args) == 1 and re.fullmatch(r"[A-Za-z0-9_.\-]+", args[0]):
        local = read_json(settings_path(), {})
        local["username"] = args[0]
        write_json(settings_path(), local)
    elif cmd == "status":
        local = read_json(settings_path(), {})
        print("username:", local.get("username") or "(unset)")
        for t in config:
            print("%-12s web=%s apps=%s" % (t, "on" if t in local.get("confirmed", []) else "off",
                                            ",".join(config[t]["apps"])))
        print("daily job:", "installed" if os.path.exists(PLIST) else "not installed")
    elif cmd == "install":
        cmd_install()
    elif cmd == "uninstall":
        subprocess.run(["launchctl", "bootout", "gui/%d/%s" % (os.getuid(), LABEL)], check=False)
        if os.path.exists(PLIST):
            os.remove(PLIST)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
