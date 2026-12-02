#!/usr/bin/env python3
"""PreToolUse scope-guard (Bash) — real teeth for engagement RoE.

Blocks a Bash command that would send a *network probe* at a host that is
OUT-OF-SCOPE for the active target, and asks for confirmation when the host is
simply not in that target's in-scope list. Non-probe commands, practice/local
hosts, and dev-infra hosts pass straight through so ordinary work is frictionless.

Design goals:
  - Mirrors ~/bugcrowd/rig/scope-gate/scope.py matching (wildcards, practice hosts)
    so there is ONE scope semantics across the rig. Logic is inlined (not imported)
    so a moved/renamed rig file can never brick every Bash call.
  - Fail-OPEN on any internal error (logged) — a parsing bug must never wedge the
    whole session. The high-confidence OUT-OF-SCOPE path is what carries the teeth.
  - Enforcement is tied to actually probing: we only escalate when the command
    invokes a known recon/probe tool. `ls`, `git`, `cat`, etc. are never touched.

Active target is resolved (first hit wins):
  1. $BUGCROWD_TARGET
  2. ~/bugcrowd/.active-target   (single line: target name)
  3. cwd inside ~/bugcrowd/targets/<name>/...
  4. none  -> can't enforce in-scope; still applies the aggregate OOS net,
             and (only if $BUGCROWD_STRICT=1) asks on any public probe.

Config (all optional, edit freely):
  ~/bugcrowd/.scope/always-allow.txt   extra dev-infra hosts to ignore
  ~/bugcrowd/targets/<name>/oos.txt     out-of-scope patterns for that target
Log (engagement probe record):
  ~/bugcrowd/.scope/guard.log

Tune/disable in ~/.claude/settings.json -> hooks.PreToolUse.
"""
import sys, os, re, json, datetime

HOME = os.path.expanduser("~")
BUGCROWD = os.path.join(HOME, "bugcrowd")
TARGETS = os.path.join(BUGCROWD, "targets")
SCOPE_DIR = os.path.join(BUGCROWD, ".scope")
LOG = os.path.join(SCOPE_DIR, "guard.log")

# --- what counts as a network command: ONE list + ONE analyser, shared with phase-guard ----------
# rig/kernel/cmdscan.py resolves wrappers (sudo/xargs/time/env…), absolute heads (/usr/bin/curl),
# nested shells, and script FILES (python3 probe.py is read, not trusted). It used to be two lists
# here and in phase-guard that disagreed (review 2026-12-01, findings 2 + 8). If the module cannot be
# imported the guard fails open (logged), like any other internal error.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "kernel"))
try:
    import cmdscan as C
except Exception as _e:  # noqa
    C = None

# --- dev/infra hosts that are never bounty targets: always allowed
DEFAULT_ALWAYS_ALLOW = [
    "github.com", "api.github.com", "raw.githubusercontent.com",
    "objects.githubusercontent.com", "codeload.github.com", "gist.github.com",
    "ghcr.io", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "registry.yarnpkg.com", "crates.io", "static.crates.io", "index.crates.io",
    "sh.rustup.rs", "static.rust-lang.org", "deb.debian.org",
    "archive.ubuntu.com", "security.ubuntu.com", "get.docker.com",
    "brew.sh", "formulae.brew.sh", "cdn.jsdelivr.net", "cdnjs.cloudflare.com",
    "unpkg.com", "fonts.googleapis.com", "fonts.gstatic.com",
]

PRACTICE = ("localhost", "127.0.0.1", "::1", "0.0.0.0")
FILE_EXTS = {
    "txt", "json", "py", "sh", "md", "log", "csv", "html", "htm", "js", "ts",
    "png", "jpg", "jpeg", "gif", "svg", "conf", "cfg", "yaml", "yml", "xml",
    "pdf", "zip", "tar", "gz", "tgz", "bz2", "toml", "ini", "lock", "sql", "db",
    "go", "rs", "c", "h", "cpp", "java", "rb", "php", "env", "pem", "key", "crt",
}


def log(line):
    try:
        os.makedirs(SCOPE_DIR, exist_ok=True)
        with open(LOG, "a") as f:
            f.write(f"{datetime.datetime.now().isoformat(timespec='seconds')} {line}\n")
    except Exception:
        pass


# --- scope matching (mirrors scope.py) --------------------------------------
def host_of(a):
    a = a.strip().strip('\'"')
    if "://" in a:
        a = a.split("://", 1)[1]
    a = a.split("/", 1)[0].split("?", 1)[0]
    a = a.rsplit("@", 1)[-1]          # strip user:pass@
    a = a.split(":", 1)[0]           # strip :port
    return a.lower().rstrip(".")


def match(host, pat):
    # Mirrors scope.py exactly: only a leading *. matches subdomains; a bare
    # host matches that host ONLY (never its subdomains). This matters for oos:
    # a bare `example-target.com` must not deny in-scope `app.example-target.com`.
    pat = pat.strip().lower()
    if pat.startswith("*."):
        base = pat[2:]
        return host == base or host.endswith("." + base)
    return host == pat


def load_patterns(path):
    try:
        with open(path) as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except Exception:
        return []


def load_always_allow():
    return DEFAULT_ALWAYS_ALLOW + load_patterns(os.path.join(SCOPE_DIR, "always-allow.txt"))


def is_practice(host):
    return host in PRACTICE or host.endswith(".localhost") or host.endswith(".local")


# --- host extraction from an arbitrary bash command -------------------------
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>|)`;&]+", re.I)   # `;`/`&`: end of a shell word, not the host
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)


def extract_hosts(cmd):
    hosts = []
    seen = set()

    def add(h):
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)

    for u in URL_RE.findall(cmd):
        add(host_of(u))
    for ip in IPV4_RE.findall(cmd):
        add(ip.lower())
    # bare domains: only trust tokens that don't look like file paths/names
    for tok in re.split(r"[\s'\"=,()|;&`]+", cmd):
        if "/" in tok or "://" in tok:
            continue
        m = DOMAIN_RE.fullmatch(tok)
        if not m:
            continue
        tld = tok.rsplit(".", 1)[-1].lower()
        if tld in FILE_EXTS:
            continue
        add(host_of(tok))
    return hosts


def code_text(cmd, script=False):
    """The command with text that cannot run blanked (cmdscan.views: the quoted arguments of echo/grep/…,
    a heredoc that only writes notes.md, comments in a script file), so a host named in notes or a grep
    pattern is not read as a destination. The raw text when cmdscan is unavailable."""
    if C is None:
        return cmd
    try:
        return C.views(cmd, script=script)[1]
    except Exception:
        return cmd


def network_reasons(cmd, cwd=None):
    """Why this command can reach the network ([] = it cannot). See rig/kernel/cmdscan.py."""
    if C is None:
        log("ERROR cmdscan unavailable — scope-guard cannot classify commands (failing open)")
        return []
    return C.net_reasons(cmd, cwd)


def is_network_cmd(cmd, cwd=None):
    return bool(network_reasons(cmd, cwd))


def script_hosts(cmd, cwd=None):
    """URL hosts hard-coded in the script FILES the command runs (the guard can't see them otherwise)."""
    out = []
    if C is None:
        return out
    try:
        for path, text in C.script_files(cmd, cwd):
            if text:
                if path.endswith((".sh", ".bash", ".zsh")) or re.match(r"#!.*\b(?:ba|z|k|da)?sh\b", text[:200]):
                    text = code_text(text, script=True)
                for u in URL_RE.findall(text):
                    h = host_of(u)
                    if h and h not in out:
                        out.append(h)
    except Exception:
        pass
    return out


def resolve_target(cwd):
    t = os.environ.get("BUGCROWD_TARGET", "").strip()
    if t:
        return t
    ptr = os.path.join(BUGCROWD, ".active-target")
    if os.path.isfile(ptr):
        try:
            v = open(ptr).read().strip()
            if v:
                return v
        except Exception:
            pass
    cwd = os.path.realpath(cwd or os.getcwd())
    troot = os.path.realpath(TARGETS)
    if cwd.startswith(troot + os.sep):
        rest = cwd[len(troot) + 1:]
        return rest.split(os.sep, 1)[0] or None
    return None


def aggregate_oos():
    """Every explicit out-of-scope pattern across all targets (forbidden anywhere)."""
    pats = []
    try:
        for name in os.listdir(TARGETS):
            for fn in ("oos.txt", "out-of-scope.txt"):
                p = os.path.join(TARGETS, name, fn)
                if os.path.isfile(p):
                    pats += load_patterns(p)
    except Exception:
        pass
    return pats


def emit(decision, reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }}))
    sys.exit(0)


def main():
    raw = sys.stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        sys.exit(0)  # can't parse input -> fail open

    if data.get("tool_name") != "Bash":
        sys.exit(0)
    cmd = (data.get("tool_input") or {}).get("command", "") or ""
    if not cmd.strip():
        sys.exit(0)

    # Only network-capable commands are subject to scope enforcement.
    cwd = data.get("cwd")
    why = network_reasons(cmd, cwd)
    if not why:
        sys.exit(0)

    target = resolve_target(cwd)

    hosts = extract_hosts(code_text(cmd))
    for h in script_hosts(cmd, cwd):
        if h not in hosts:
            hosts.append(h)
    if not hosts:
        # Network-capable but no literal host (built from a variable, or buried in a
        # script file the guard can't see). During an active engagement that is exactly
        # the ungated-egress hole — do not silently pass: require human confirmation.
        if target:
            log(f"ASK  target={target} hosts=NONE(unresolved) :: {cmd[:300]}")
            emit("ask",
                 f"⚠️ SCOPE-GUARD: this is a network command but no destination host could be "
                 f"resolved from it (active target '{target}'). The scope gate cannot verify where it "
                 f"connects ({'; '.join(why[:2])}). Reach the target through the gated "
                 f"hunt_probe/hunt_enumerate verbs, or re-issue with the host as a visible literal so "
                 f"scope can be checked.")
        sys.exit(0)
    always = load_always_allow()
    agg_oos = aggregate_oos()
    strict = os.environ.get("BUGCROWD_STRICT", "").strip() in ("1", "true", "yes")

    scope_pats = oos_pats = None
    scope_file = ""
    if target:
        scope_file = os.path.join(TARGETS, target, "scope.txt")
        scope_pats = load_patterns(scope_file)
        for fn in ("oos.txt", "out-of-scope.txt"):
            p = os.path.join(TARGETS, target, fn)
            if os.path.isfile(p):
                oos_pats = load_patterns(p)
                break

    deny, ask, ok = [], [], []
    for h in hosts:
        if is_practice(h):
            ok.append(h); continue
        if any(match(h, p) for p in always):
            ok.append(h); continue
        if target and scope_pats is not None:
            if oos_pats and any(match(h, p) for p in oos_pats):
                deny.append(h)                       # active target's explicit OOS
            elif any(match(h, p) for p in scope_pats):
                ok.append(h)                         # active target's in-scope wins
            elif any(match(h, p) for p in agg_oos):
                deny.append(h)                       # forbidden by another engagement
            else:
                ask.append(h)                        # unknown host, engagement active
        else:
            # no active engagement resolved: can't confirm in-scope
            if any(match(h, p) for p in agg_oos):
                deny.append(h)                       # explicitly forbidden somewhere
            elif strict:
                ask.append(h)
            else:
                ok.append(h)

    tgt = target or "(none)"
    cmd_short = cmd if len(cmd) <= 300 else cmd[:297] + "..."

    if deny:
        log(f"DENY target={tgt} hosts={deny} :: {cmd_short}")
        emit("deny",
             f"⛔ SCOPE-GUARD: {', '.join(deny)} matches an explicit OUT-OF-SCOPE "
             f"entry (active target '{tgt}'). Per your RoE golden rule (only test "
             f"explicitly in-scope assets), this probe is blocked. If this asset is "
             f"actually authorized, remove it from the relevant targets/*/oos.txt.")
    if ask:
        log(f"ASK  target={tgt} hosts={ask} :: {cmd_short}")
        if target:
            emit("ask",
                 f"⚠️ SCOPE-GUARD: {', '.join(ask)} is NOT in the in-scope "
                 f"list for active target '{tgt}' ({scope_file}). Only proceed if "
                 f"you've confirmed this asset is authorized. If it IS in scope, add "
                 f"it to scope.txt so this stops asking.")
        else:
            emit("ask",
                 f"⚠️ SCOPE-GUARD (strict): probe at {', '.join(ask)} but no "
                 f"active engagement is resolved. Set the target (work inside "
                 f"targets/<name>/ or export BUGCROWD_TARGET) so scope can be enforced.")

    # all hosts fine (or allowed) -> record the probe and let it run
    if ok:
        log(f"OK   target={tgt} hosts={ok} :: {cmd_short}")
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # never wedge the session
        log(f"ERROR {type(e).__name__}: {e}")
        sys.exit(0)
