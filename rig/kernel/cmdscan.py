#!/usr/bin/env python3
"""cmdscan — the ONE shell-command analyser shared by the rig's PreToolUse guards.

phase-guard (WHEN: no network before /begin, no forging) and scope-guard (WHERE: which hosts) used to
keep separate tool lists and separate "is this a network command" regexes that disagreed (review
2026-12-01, finding 8) and only recognised a tool at the very start of a command (finding 1). Both
now ask this module.

What it understands:
  • every simple command in a pipeline / list / subshell / brace group / if-while body
  • prefixes: VAR=val, sudo/doas/command/exec/nohup/time/nice/env/timeout/xargs/watch/... and the
    shell keywords (if/then/do/{ ...), so `sudo curl`, `FOO=1 curl`, `xargs curl` all resolve to curl
  • a head given by path (/usr/bin/curl -> curl)
  • nested shells: sh/bash/zsh -c '…', eval '…', find … -exec …, $(…) and `…`
  • conditional tools (git clone, gh, adb shell am, open <url>, osascript open location, openssl s_client)
  • script FILES run by an interpreter (python3 probe.py, bash probe.sh, node x.js) or directly
    (./probe.sh): the file is read and checked for network code / network tools. A script the guard
    cannot read is reported as UNVERIFIABLE — the caller decides (phase-guard denies it in a red phase).
  • where that script is: `cd`/`pushd` targets, literal variables and the $(cd "$(dirname "$0")/.." &&
    pwd) idiom are followed; a path built from anything else, or a script this same command writes, is
    UNVERIFIABLE (2026-12-02)
  • DATA vs CODE (views()): the quoted arguments of grep/echo/cat/git commit…, a heredoc that writes
    notes.md, comments in a script file and $(( )) arithmetic are not commands, so a grep pattern
    'exported|host' or an RoE note listing `curl` is not read as a network tool — unless something in the
    same command could run that text (a shell on stdin, a pipe into one, eval, sh -c "$(cat f)")

Regex/parse guards can never be complete (string-built tool names, interpreters loading other files);
the OS-level Bash sandbox is the real boundary. This is the second layer. Pure stdlib, py3.9-safe.
Callers import it inside try/except and fail open if it is missing (a guard bug must never wedge a
session).
"""
import os, re, shlex

# ---- tools that ARE network egress whenever they run ---------------------------------------------
NET_TOOLS = {
    # HTTP / generic clients
    "curl", "wget", "http", "https", "httpie", "xh", "aria2c", "lftp", "lynx", "w3m", "links",
    "websocat", "wscat", "grpcurl",
    # raw sockets / tunnels / remote shells / file transfer
    "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "ftp", "tftp", "rsync",
    "ngrok", "cloudflared", "tor", "torsocks", "torify", "proxychains", "proxychains4",
    "smbclient", "ldapsearch", "snmpwalk", "redis-cli",
    # recon / scanners / fuzzers
    "nmap", "masscan", "naabu", "nikto", "sqlmap", "ffuf", "gobuster", "dirb", "dirbuster", "wfuzz",
    "feroxbuster", "amass", "subfinder", "assetfinder", "dnsx", "httpx", "httprobe", "nuclei", "hydra",
    "medusa", "whatweb", "wpscan", "arjun", "katana", "gau", "waybackurls", "dalfox", "dnsrecon",
    "dnsenum", "fierce", "sslscan", "sslyze", "testssl", "testssl.sh",
    # DNS (an OOB exfil channel as surely as curl) / ICMP / route / registry
    "dig", "nslookup", "host", "drill", "kdig", "dog", "resolvectl", "systemd-resolve", "getent",
    "mdig", "delv", "ping", "ping6", "traceroute", "traceroute6", "tracepath", "mtr", "whois",
    "arping", "hping3", "fping",
    # cloud CLIs / API clients
    "aws", "gcloud", "gsutil", "az", "doctl", "s3cmd", "rclone", "gh",
    # browsers / drivers (a headless browser is an HTTP client)
    "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "firefox",
    "chromedriver", "geckodriver", "safaridriver", "playwright", "puppeteer",
    # dynamic instrumentation of an app on a device = dynamic testing
    "frida", "frida-ps", "frida-trace", "objection",
}
# Names too generic to treat as a tool when they appear as a quoted WORD inside a script file.
_AMBIGUOUS_WORDS = {"host", "http", "https", "getent", "chrome", "links", "ftp", "tor", "dog", "gau", "az"}

# ---- inline network code (python -c / node -e / heredoc / script file contents) -------------------
_NET_MODULES = (r"requests|httpx|urllib3?|aiohttp|socket|ftplib|smtplib|telnetlib|poplib|imaplib|"
                r"websockets?|paramiko|pycurl|scapy|webbrowser|dns|http\.client|httplib2?")
NET_CODE = re.compile(
    r"urllib|urlopen|\brequests\.|\bhttpx\b|aiohttp|http\.client|httplib|\bsocket\b|\.connect\(|"
    r"ssl\.(?:wrap|create|SSLContext)|s_client|\bfetch\(|XMLHttpRequest|net\.(?:create|Socket)|"
    r"Net::HTTP|Net::|LWP::|IO::Socket|TCPSocket|open-uri|file_get_contents|curl_init|fsockopen|"
    # \b: OkHttpClient / IntentWebClient in a docstring or a grep pattern are class names, not a client
    r"stream_socket_client|\baxios\b|URLSession|\bHttpClient\b|\bWebClient\b|Invoke-WebRequest|Invoke-RestMethod|"
    r"\bWebSocket\b|webbrowser\.open|Deno\.connect|Bun\.connect|"
    r"\bimport\s+(?:" + _NET_MODULES + r")\b|\bfrom\s+(?:" + _NET_MODULES + r")\b|"
    r"require\(\s*['\"](?:node:)?(?:https?|net|tls|dgram|dns|axios|node-fetch|got|undici|ws|request)['\"]|"
    r"from\s+['\"](?:node:)?(?:https?|net|tls|dgram|dns|axios|node-fetch|got|undici|ws)['\"]|"
    # bash's own sockets: exec 3<>/dev/tcp/host/80 needs no tool at all
    r"/dev/(?:tcp|udp)/|"
    # inline DNS resolution (OOB exfil with no '://'). DNS-specific identifiers only.
    r"dns\.resolver|dnspython|getaddrinfo|gethostbyname|dns\.lookup\(|dns\.resolve\(|Resolv::", re.I)
# Identifiers that look like network code but only parse: urllib.parse / urllib.error (scope.py itself
# imports urlparse). Removed before NET_CODE is searched, nothing else.
_PARSE_ONLY = re.compile(
    r"\burllib\.(?:parse|error)\b"
    r"|^[ \t]*from[ \t]+urllib[ \t]+import[ \t]+(?:parse|error)(?:[ \t]*,[ \t]*(?:parse|error))*[ \t]*(?:#.*)?$",
    re.M)


def _net_code(text):
    return bool(NET_CODE.search(_PARSE_ONLY.sub(" ", text)))


# A script that shells out can reach the network through a tool named in a string.
SUBPROC = re.compile(
    r"subprocess|os\.system|os\.popen|os\.exec|pty\.spawn|child_process|execSync|spawnSync|execFile|"
    r"\bspawn\(|Runtime\.getRuntime|\bsystem\(|%x\(|IO\.popen|Open3|shell_exec|passthru|proc_open|"
    r"Deno\.Command|Bun\.spawn|do shell script")

INTERPRETERS = {"python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "ruby", "perl", "php",
                "deno", "bun", "Rscript", "lua", "tclsh", "pwsh", "powershell", "osascript", "ts-node",
                "tsx", "jshell", "groovy", "swift"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "source", "."}
_PY_RE = re.compile(r"^(?:python|pypy)[\d.]*$")
# Wrapper -> the options of that wrapper that take a separate argument (skipped with their arg).
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T"}, "doas": {"-u", "-C"},
    "command": set(), "builtin": set(), "exec": {"-a"}, "nohup": set(), "time": set(),
    "nice": {"-n"}, "ionice": {"-c", "-n", "-p"}, "env": {"-u", "-C", "-S", "-P"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"}, "gtimeout": {"-s", "-k", "--signal", "--kill-after"},
    "stdbuf": {"-i", "-o", "-e"}, "caffeinate": {"-t", "-w"}, "unbuffer": set(), "setsid": set(),
    "xargs": {"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-J", "-R", "-S"}, "parallel": set(),
    "watch": {"-n", "-d"}, "chronic": set(), "noglob": set(), "arch": set(), "script": set(),
    "strace": {"-o", "-e", "-p"}, "ltrace": {"-o", "-e", "-p"}, "dtruss": {"-p"}, "flock": {"-w"},
    "with-env": set(), "unshare": set(), "chroot": set(), "sg": set(),
}
_TAKES_POSITIONAL = {"timeout", "gtimeout", "flock", "chroot", "sg"}   # first non-option arg is not the cmd
KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "in", "case",
            "esac", "{", "}", "!", "[[", "]]", "function", "select", "coproc"}
OPS = {";", "|", "||", "&", "&&", "|&", ";;", "(", ")", "\n"}
REDIRS = {">", ">>", ">|", "&>", "&>>", ">&", "<", "<<", "<<<", "<&", "<>"}
MAX_DEPTH = 3
MAX_SCRIPT_BYTES = 2_000_000
_SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/System/")
# The repo whose rig this is (RIG_REPO overrides, as for phase-guard). Used to recognise the ONE
# read-only rig tool the model may run against control files: the scope gate itself.
_REPO = os.environ.get("RIG_REPO") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
READ_ONLY_SCRIPTS = (os.path.join("rig", "scope-gate", "scope.py"),)

_HEAD_DELIM = r"(?:^|[|;&({}!\n]|\$\(|`|<\(|>\(|\bthen\b|\bdo\b|\belse\b)"
_RAW_HEAD = re.compile(_HEAD_DELIM + r"\s*(?:\S*/)?(" +
                       "|".join(re.escape(t) for t in sorted(NET_TOOLS, key=len, reverse=True)) +
                       r")(?=\s|$|[;|&)`])")


def basename(t):
    return t.rstrip("/").rsplit("/", 1)[-1]


# ---- tokenising --------------------------------------------------------------------------------
_OPS_GREEDY = ("<<<", "&>>", "&&", "||", ";;", "|&", ">>", ">|", ">&", "<<", "<&", "<>", "&>")


def _split_punct(t):
    """shlex glues adjacent punctuation into one token: `(cd x && y); sh z.sh` gave `);`, so `sh` was
    never read as a command. Split such a run into the operators it is made of."""
    out, i = [], 0
    while i < len(t):
        op = next((o for o in _OPS_GREEDY if t.startswith(o, i)), t[i])
        out.append(op)
        i += len(op)
    return out


def tokenize(cmd):
    """shlex tokens with shell punctuation split out; None if it cannot be parsed."""
    try:
        lex = shlex.shlex(cmd.replace("\n", " ; "), posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        toks = list(lex)
    except ValueError:
        return None
    out = []
    for t in toks:
        if len(t) > 1 and t not in OPS and t not in REDIRS and all(ch in "();<>|&" for ch in t):
            out += _split_punct(t)
        else:
            out.append(t)
    return out


def split_simple(tokens):
    cur, out = [], []
    for t in tokens:
        if t in OPS:
            if cur:
                out.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        out.append(cur)
    return out


def _subst_segments(tok):
    """$(…) and `…` bodies inside one (possibly double-quoted) token."""
    segs = re.findall(r"`([^`]*)`", tok)
    i = 0
    while True:
        j = tok.find("$(", i)
        if j < 0:
            break
        depth, k = 1, j + 2
        while k < len(tok) and depth:
            depth += {"(": 1, ")": -1}.get(tok[k], 0)
            k += 1
        seg = tok[j + 2:k - 1] if depth == 0 else tok[j + 2:]
        if tok.startswith("$((", j) and depth == 0 and seg.startswith("(") and seg.endswith(")"):
            # $(( … )) is arithmetic, not a command: only a $( ) / ` ` nested inside it runs
            segs += _subst_segments(seg[1:-1])
        else:
            segs.append(seg)
        i = k
    for pre in ("<(", ">("):
        j = tok.find(pre)
        if j >= 0:
            segs.append(tok[j + 2:].rstrip(")"))
    return [s for s in segs if s.strip()]


def strip_prefix(argv):
    """Index of the real command word after env assignments, wrappers and shell keywords."""
    i, n = 0, len(argv)
    while i < n:
        t = argv[i]
        b = basename(t)
        if t in REDIRS:
            i += 2
            continue
        if re.match(r"^\d*[<>]", t):          # 2>/dev/null style redirection word
            i += 1
            continue
        if t in ("for", "select", "case"):
            return n                          # `for VAR in WORDS` / `case W in`: words, not a command
        if t in KEYWORDS:
            i += 1
            continue
        if "=" in t and re.match(r"^[A-Za-z_][A-Za-z0-9_]*\+?=", t):
            i += 1
            continue
        if b in WRAPPERS:
            takes = WRAPPERS[b]
            i += 1
            positional_skipped = b not in _TAKES_POSITIONAL
            while i < n:
                a = argv[i]
                if a == "--":
                    i += 1
                    break
                if a.startswith("-") and len(a) > 1:
                    i += 2 if a in takes else 1
                    continue
                if "=" in a and b in ("env", "sudo") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a):
                    i += 1
                    continue
                if not positional_skipped:
                    positional_skipped = True
                    i += 1
                    continue
                break
            continue
        return i
    return n


_PH_RE = re.compile(r"\$__CMDSCAN_S(\d+)__")


def _subst_inner(span):
    """The command text inside one substitution: $( … ), ` … `, <( … ) run their body; $(( … )) and
    ${ … } run only a $( ) / ` ` nested inside them."""
    if span.startswith("$((") and span.endswith("))"):
        return _subst_segments(span[3:-2])
    if span.startswith("${"):
        return _subst_segments(span[2:-1])
    if span.startswith("`"):
        return [re.sub(r"\\([`$\\])", r"\1", span[1:-1])]
    if span.startswith(("$(", "<(", ">(")):
        return [span[2:-1]]
    return []


def commands(cmd, depth=0):
    """Every simple command (argv list, head first) in cmd, including nested ones.
    Returns (list, parsed_ok)."""
    out, ok = [], True
    # Substitutions are cut out by the lexer and parsed on their own: shlex cannot nest quotes inside
    # $( ), so "$(python3 -c "…open('$S')…")" used to yield `$S` as a command word.
    origs, text = [], cmd
    lx = _lex(cmd)
    if lx is not None and lx["substs"]:
        parts, last = [], 0
        for a, b in sorted(lx["substs"]):
            if a < last:
                continue
            parts += [cmd[last:a], "$__CMDSCAN_S%d__" % len(origs)]
            origs.append(cmd[a:b])
            last = b
            if depth < MAX_DEPTH:
                for seg in _subst_inner(cmd[a:b]):
                    if seg.strip():
                        sub, sok = commands(seg, depth + 1)
                        out += sub
                        ok = ok and sok
        parts.append(cmd[last:])
        text = "".join(parts)
    toks = tokenize(text)
    if toks is None:
        return out, False
    for argv in split_simple(toks):
        # nested $(…) / `…` inside any token
        if depth < MAX_DEPTH:
            for t in argv:
                if "$(" in t or "`" in t or "<(" in t or ">(" in t:
                    for seg in _subst_segments(t):
                        sub, sok = commands(seg, depth + 1)
                        out += sub
                        ok = ok and sok
        if origs:
            argv = [_PH_RE.sub(lambda m: origs[int(m.group(1))], t) for t in argv]
        i = strip_prefix(argv)
        if i >= len(argv):
            continue
        sub, sok = _with_nested(argv[i:], depth)
        out += sub
        ok = ok and sok
    return out, ok


def _with_nested(a, depth):
    """argv `a` (head first) plus the commands it runs from its own arguments: sh -c '…', eval, watch,
    trap '…', and find -exec bodies (parsed like any command, so `-exec sh -c '…'` and `-exec sudo curl`
    resolve too). Returns (list, parsed_ok)."""
    out, ok = [a], True
    if depth >= MAX_DEPTH:
        return out, ok
    head = basename(a[0])
    rest = a[1:]
    inner = None
    if head in SHELLS - {"source", "."}:
        for k, x in enumerate(rest):
            if x == "-c" or (x.startswith("-") and not x.startswith("--") and "c" in x[1:]):
                if k + 1 < len(rest):
                    inner = rest[k + 1]
                break
    elif head == "eval":
        inner = " ".join(rest)
    elif head == "watch":
        inner = " ".join(x for x in rest if not x.startswith("-"))
    elif head == "trap":
        if rest and not rest[0].startswith("-"):
            inner = rest[0]
    elif head == "find":
        for k, x in enumerate(rest):
            if x in ("-exec", "-execdir", "-ok", "-okdir"):
                body = []
                for y in rest[k + 1:]:
                    if y in (";", "\\;", "+"):
                        break
                    body.append(y)
                j = strip_prefix(body) if body else 0
                if j < len(body):
                    sub, sok = _with_nested(body[j:], depth + 1)
                    out += sub
                    ok = ok and sok
    if inner:
        sub, sok = commands(inner, depth + 1)
        out += sub
        ok = ok and sok
    return out, ok


# ---- network classification ----------------------------------------------------------------------
_GIT_NET = {"clone", "fetch", "pull", "push", "ls-remote", "submodule", "archive", "request-pull", "send-email"}
_ADB_NET = {"connect", "pair", "install", "install-multiple", "uninstall", "reverse", "forward", "tcpip",
            "push", "sideload", "emu"}
_ADB_DYNAMIC = re.compile(r"(?:^|\s)(?:am|cmd|content|input|monkey|svc|settings\s+put|setprop|run-as)\b")
_ADB_OPT_ARG = {"-s", "-t", "-H", "-P", "-L"}     # adb global options that take a value


def git_sub(rest):
    """git's subcommand, skipping global options (-C <dir>, -c <k=v>, --git-dir=…)."""
    skip = False
    for x in rest:
        if skip:
            skip = False
            continue
        if x in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
            skip = True
            continue
        if x.startswith("-"):
            continue
        return x
    return ""


def _drop_redirs(args):
    """argv words minus redirections (`< f`, `2> /dev/null`, `<<EOF`): what a command takes as arguments."""
    out, k = [], 0
    while k < len(args):
        x = args[k]
        if x in REDIRS:
            k += 2
            continue
        if x.isdigit() and k + 1 < len(args) and args[k + 1] in REDIRS:
            k += 3
            continue
        if re.match(r"^\d*[<>]", x):
            k += 1
            continue
        out.append(x)
        k += 1
    return out


def _conditional_net(head, rest):
    joined = " ".join(rest)
    if head == "git":
        sub = git_sub(rest)
        return sub in _GIT_NET or "://" in joined or "git@" in joined
    if head == "openssl":
        return bool(rest) and rest[0] in ("s_client", "s_time", "ocsp")
    if head == "adb":
        # skip global options and THEIR values: `adb -s emulator-5554 shell am start` used to read the
        # serial as the subcommand and pass as plain local shell
        k, sub = 0, ""
        while k < len(rest):
            x = rest[k]
            if x in _ADB_OPT_ARG:
                k += 2
                continue
            if x.startswith("-"):
                k += 1
                continue
            sub = x
            break
        if "://" in joined or sub in _ADB_NET:
            return True
        if sub in ("shell", "exec-out"):
            after = _drop_redirs(rest[k + 1:])
            if not [x for x in after if not x.startswith("-")]:
                return True                       # interactive / stdin-driven device shell
            return bool(_ADB_DYNAMIC.search(" " + " ".join(after)))
        return False
    if head == "open":
        return "://" in joined or "-u" in rest
    if head == "osascript":
        return bool(re.search(r"open location|://|\bURL\b|do shell script", joined, re.I))
    return False


def _program(head, rest):
    """How argv gets its program: ('inline', None) code in its own args (-c/-e/-m), ('stdin', None) read
    from stdin (`… | sh`, `python3 - <<EOF`, `bash -s`, `sh < f`), ('file', tok) an interpreter running a
    script file, ('path', tok) a file run by its path (./probe.sh), or (None, None) for anything else."""
    b = basename(head)
    if b in ("source", "."):
        x = next((y for y in rest if not y.startswith("-") or y == "-"), None)
        if x is None or x in ("-", "/dev/stdin") or x.startswith("/dev/fd/"):
            return "stdin", None
        return "file", x
    if b in INTERPRETERS or b in SHELLS or _PY_RE.match(b):
        skip_next = False
        for x in rest:
            if skip_next:
                skip_next = False
                continue
            if x in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print", "-m"):
                return "inline", None             # inline code / module: the command text is checked
            if b in SHELLS and x.startswith("-") and not x.startswith("--") and "c" in x[1:]:
                return "inline", None             # sh -xc '…'
            if b in SHELLS and x == "-s":
                return "stdin", None
            if x in ("-W", "-X", "--require", "-I", "-l", "-o"):
                skip_next = True
                continue
            if x in ("-", "/dev/stdin") or x.startswith("/dev/fd/"):
                return "stdin", None              # python3 - "$arg" <<'PY': the program is the heredoc
            if x.startswith("-"):
                continue
            if x in REDIRS:
                return "stdin", None
            return "file", x
        return "stdin", None                      # reads stdin (heredoc / pipe): command text is checked
    if "/" in head and b not in NET_TOOLS:
        return "path", head
    return None, None


def _program_args(head, rest):
    """The words an interpreter passes to its program: what follows the inline code, module or script
    path (`python3 x.py ARGS`, `python3 -c CODE ARGS`, `python3 - ARGS`, `node -e CODE ARGS`)."""
    b = basename(head)
    skip_next = False
    for k, x in enumerate(rest):
        if skip_next:
            skip_next = False
            continue
        if x in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print", "-m") or (
                b in SHELLS and x.startswith("-") and not x.startswith("--") and "c" in x[1:]):
            return rest[k + 2:]
        if x in ("-W", "-X", "--require", "-I", "-l", "-o"):
            skip_next = True
            continue
        if x == "-":
            return rest[k + 1:]
        if x.startswith("-"):
            continue
        return rest[k + 1:]
    return []


def _is_scope_gate(tok, ctx):
    """`tok` names the repo's own rig/scope-gate/scope.py (by any path that reaches it), and nothing else."""
    if not tok or ctx is None:
        return False
    real = os.path.realpath(os.path.join(_REPO, READ_ONLY_SCRIPTS[0]))
    found = [p for p in _candidates(tok, ctx) if os.path.exists(p)]
    return bool(found) and all(os.path.realpath(p) == real for p in found)


def _resolve(p, cwd):
    p = os.path.expanduser(p)
    if not os.path.isabs(p):
        p = os.path.join(cwd or os.getcwd(), p)
    return os.path.normpath(p)


def read_script(path):
    """Text of a script file, or None if unreadable / binary."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_SCRIPT_BYTES)
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


# ---- data vs code: a position-aware lexer ---------------------------------------------------------
# The raw-text scans (NET_CODE, _RAW_HEAD) used to read the WHOLE command, so a grep pattern
# 'exported|host|provider' looked like a pipe into `host`, a heredoc that writes notes.md was parsed as
# commands, $(( )) arithmetic as a command, and a comment in a shell script as code: 14 false denials in
# the 2026-12-01/02 hunts. _lex() follows quoting, $( ), heredocs and comments with positions, so views()
# can blank text that is only DATA:
#   • the quoted arguments of a data-only command (grep, cat, echo, jq, git commit, …) and the heredoc
#     body it reads — only when nothing can run them: no interpreter or shell in the command reads code
#     from stdin, nothing downstream in its pipeline is anything but data-only, no group (`( … ) |`,
#     `done |`) is piped, and the heredoc is written to a data file (.md/.txt/.json/…) or to nowhere;
#   • $(( )) arithmetic with no command substitution inside;
#   • comments, in shell SCRIPT files only (a top-level command keeps them: a shell that does not honour
#     comments would run what follows the '#').
# $( ), ${ } and backticks are never blanked: they run even inside double quotes and unquoted heredocs.
# When _lex cannot follow the text (unbalanced quote or $( ), unterminated heredoc) nothing is blanked,
# which is the old behaviour.
DATA_CMDS = {"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "cat", "head", "tail", "wc", "sort", "uniq",
             "cut", "tr", "column", "nl", "ls", "stat", "file", "diff", "cmp", "comm", "jq", "yq", "echo",
             "printf", "basename", "dirname", "realpath", "readlink", "strings", "xxd", "od", "hexdump", "tee",
             "shasum", "sha256sum", "sha1sum", "md5", "md5sum", "cksum", "b2sum", "base64", "true", "false",
             "test", "[", "fold", "fmt", "rev", "paste", "join", "git"}
_DATA_GIT = {"status", "log", "diff", "show", "grep", "blame", "ls-files", "add", "commit", "tag", "branch",
             "rev-parse", "describe", "shortlog", "ls-tree", "cat-file"}
# options that make an otherwise data-only tool run a program (rg --pre, sort --compress-program, …)
_EXEC_OPT = re.compile(r"^--(?:pre|compress-program|ext-diff|exec-path)(?:=|$)")
_DATA_EXT = (".md", ".txt", ".json", ".jsonl", ".tsv", ".csv", ".log", ".yaml", ".yml", ".xml", ".html",
             ".htm", ".ini", ".toml", ".cfg", ".conf", ".rst", ".adoc", ".diff", ".patch")
_REDIR_OUT = {">", ">>", ">|", "&>", "&>>", ">&", "<>"}
_DEV_SINKS = ("/dev/null", "/dev/stdout", "/dev/stderr")
_EXECUTORS = SHELLS | INTERPRETERS | {"eval", "trap"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_PIPE_FROM_GROUP = {"}", "done", "fi", "esac"}


def _is_data_cmd(argv):
    """argv (head first) only reads, prints or stores its arguments: it never runs them."""
    b = basename(argv[0])
    rest = argv[1:]
    if b not in DATA_CMDS or any(_EXEC_OPT.match(x) for x in rest):
        return False
    if b == "git":
        return "-c" not in rest and git_sub(rest) in _DATA_GIT
    return True


def _skip_squote(s, i):
    j = s.find("'", i + 1)
    return -1 if j < 0 else j + 1


def _skip_escaped(s, i, close):
    """From the opener at i to just past the next unescaped `close` (`…` and the ' of $'…')."""
    k = i + 1
    while k < len(s):
        if s[k] == "\\":
            k += 2
            continue
        if s[k] == close:
            return k + 1
        k += 1
    return -1


def _skip_dquote(s, i, code=None):
    """From the " at i to just past its closing quote; appends the $( ) / ${ } / ` ` spans inside
    (they run) to `code`. -1 if unterminated."""
    k = i + 1
    while k < len(s):
        c = s[k]
        if c == "\\":
            k += 2
            continue
        if c == '"':
            return k + 1
        if c == "$" and s[k + 1:k + 2] in ("(", "{"):
            j = _skip_group(s, k + 1)
            if j < 0:
                return -1
            if code is not None:
                code.append((k, j))
            k = j
            continue
        if c == "`":
            j = _skip_escaped(s, k, "`")
            if j < 0:
                return -1
            if code is not None:
                code.append((k, j))
            k = j
            continue
        k += 1
    return -1


def _skip_group(s, i):
    """From the ( or { at i to just past its match, stepping over quoted text; -1 if unbalanced."""
    stack, k = [], i
    while k < len(s):
        c = s[k]
        if c == "\\":
            k += 2
            continue
        if c in "'\"`":
            j = _skip_squote(s, k) if c == "'" else _skip_dquote(s, k) if c == '"' else _skip_escaped(s, k, "`")
            if j < 0:
                return -1
            k = j
            continue
        if c in "({":
            stack.append(")" if c == "(" else "}")
        elif c in ")}":
            if not stack or stack[-1] != c:
                return -1
            stack.pop()
            if not stack:
                return k + 1
        k += 1
    return -1


def _unq(raw):
    """A lexed word without its quoting (approximate: enough to name the command and its options)."""
    return re.sub(r"\\(.)", r"\1", re.sub(r"\$'|['\"]", "", raw)) if raw else raw


def _lex(s, script=False):
    """The simple commands of `s`, each {'w': [[start, end, quoted_spans, 'w'|'op']], 'hd': heredocs,
    'sep': the operator after it, 't': unquoted words, 'h': head index, 'data': data-only?}, plus the
    comment and arithmetic spans. None when the text is not fully understood."""
    n = len(s)
    cmds, comments, ariths, pending, substs = [], [], [], [], []
    st = {"cur": {"w": [], "hd": [], "sep": None}, "word": None, "complex": False}

    def begin(k):
        if st["word"] is None:
            st["word"] = [k, k, [], "w"]

    def close(k):
        w = st["word"]
        if w is not None:
            w[1] = k
            st["cur"]["w"].append(w)
            st["word"] = None

    def finish(k, sep):
        close(k)
        cur = st["cur"]
        if sep in ("|", "|&"):
            first = _unq(s[cur["w"][0][0]:cur["w"][0][1]]) if cur["w"] else ""
            if not cur["w"] or first in _PIPE_FROM_GROUP:
                st["complex"] = True          # a group's output is piped: its data may be run downstream
        cur["sep"] = sep
        cmds.append(cur)
        st["cur"] = {"w": [], "hd": [], "sep": None}

    i = 0
    while i < n:
        c = s[i]
        if c in " \t\r":
            close(i)
            i += 1
        elif c == "\n":
            finish(i, "\n")
            i += 1
            for delim, strip, quoted, owner in pending:
                b0 = i
                while True:
                    if i >= n:
                        return None                       # heredoc never terminated
                    e = s.find("\n", i)
                    e = n if e < 0 else e
                    line = s[i:e]
                    if (line.lstrip("\t") if strip else line) == delim:
                        owner["hd"].append((b0, i, e, quoted))   # body [b0, i), delimiter line [i, e)
                        i = min(e + 1, n)
                        break
                    i = e + 1
            pending = []
        elif c == "#" and st["word"] is None and script:
            e = s.find("\n", i)
            e = n if e < 0 else e
            comments.append((i, e))
            i = e
        elif c == "\\":
            if s[i + 1:i + 2] == "\n":
                i += 2                                    # line continuation
            else:
                begin(i)
                i += 2
        elif c == "'":
            begin(i)
            j = _skip_squote(s, i)
            if j < 0:
                return None
            st["word"][2].append((i + 1, j - 1, ()))
            i = j
        elif c == '"':
            begin(i)
            code = []
            j = _skip_dquote(s, i, code)
            if j < 0:
                return None
            st["word"][2].append((i + 1, j - 1, tuple(code)))
            substs += code
            i = j
        elif c == "`":
            begin(i)
            j = _skip_escaped(s, i, "`")
            if j < 0:
                return None
            substs.append((i, j))
            i = j
        elif c == "$" and s[i + 1:i + 2] == "'":
            begin(i)
            j = _skip_escaped(s, i + 1, "'")
            if j < 0:
                return None
            st["word"][2].append((i + 2, j - 1, ()))
            i = j
        elif c == "$" and s[i + 1:i + 2] in ("(", "{"):
            begin(i)
            j = _skip_group(s, i + 1)
            if j < 0:
                return None
            inner = s[i + 3:j - 2]
            if s.startswith("$((", i) and s[j - 2:j] == "))" and "$(" not in inner and "`" not in inner:
                ariths.append((i, j))
            substs.append((i, j))
            i = j
        elif c in "<>" and s[i + 1:i + 2] == "(":
            begin(i)                                      # process substitution <( ) >( ): code
            j = _skip_group(s, i + 1)
            if j < 0:
                return None
            substs.append((i, j))
            i = j
        elif c in "<>" or (c == "&" and s[i + 1:i + 2] == ">"):
            w = st["word"]
            if w is not None and s[w[0]:i].isdigit():
                start = w[0]                              # 2>/dev/null: the digits are the fd
                st["word"] = None
            else:
                close(i)
                start = i
            if s.startswith("<<", i) and not s.startswith("<<<", i):
                strip = s.startswith("<<-", i)
                k = i + (3 if strip else 2)
                while k < n and s[k] in " \t":
                    k += 1
                parts, quoted = [], False
                while k < n and s[k] not in " \t\r\n;&|()<>":
                    ch = s[k]
                    if ch in "'\"":
                        j = s.find(ch, k + 1)
                        if j < 0:
                            return None
                        parts.append(s[k + 1:j])
                        quoted = True
                        k = j + 1
                    elif ch == "\\":
                        parts.append(s[k + 1:k + 2])
                        quoted = True
                        k += 2
                    else:
                        parts.append(ch)
                        k += 1
                delim = "".join(parts)
                if not delim:
                    return None
                pending.append((delim, strip, quoted, st["cur"]))
                i = k
            else:
                m = re.match(r"&>>|&>|>>|>\||>&|<<<|<&|<>|>|<", s[i:i + 3])
                st["cur"]["w"].append([start, i + len(m.group(0)), [], "op"])
                i += len(m.group(0))
        elif c in ";&|()":
            two = s[i:i + 2]
            if two in ("&&", "||", ";;", "|&"):
                finish(i, two)
                i += 2
            else:
                finish(i, c)
                i += 1
        else:
            begin(i)
            i += 1
    if pending:
        return None
    finish(n, None)
    out = []
    for c in cmds:
        if not c["w"]:
            continue
        c["t"] = [re.sub(r"^\d+", "", s[a:b]) if kind == "op" else _unq(s[a:b]) for a, b, _q, kind in c["w"]]
        c["h"] = strip_prefix(c["t"])
        c["data"] = c["h"] < len(c["t"]) and _is_data_cmd(c["t"][c["h"]:])
        out.append(c)
    return {"cmds": out, "comments": comments, "ariths": ariths, "complex": st["complex"], "substs": substs}


def _lx_stdin(c):
    """Does this lexed command read PROGRAM text from stdin (`… | sh`, `python3 - <<EOF`, `bash -s`)?"""
    h, toks = c["h"], c["t"]
    return h < len(toks) and _program(toks[h], toks[h + 1:])[0] == "stdin"


def _blank(text, spans):
    if not spans:
        return text
    chars = list(text)
    for a, b in spans:
        for k in range(max(a, 0), min(b, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def _minus(a, b, holes):
    """[a, b) minus the spans in holes."""
    out, cur = [], a
    for x, y in sorted(holes):
        if y <= cur or x >= b:
            continue
        if x > cur:
            out.append((cur, x))
        cur = max(cur, y)
    if cur < b:
        out.append((cur, b))
    return out


def _code_spans(s, a, b):
    """$( ), ${ } and ` ` inside s[a:b], an UNQUOTED heredoc body (bash expands them). None if unbalanced."""
    out, k = [], a
    while k < b:
        c = s[k]
        if c == "\\":
            k += 2
            continue
        if c == "$" and s[k + 1:k + 2] in ("(", "{"):
            j = _skip_group(s, k + 1)
            if j < 0 or j > b:
                return None
            out.append((k, j))
            k = j
            continue
        if c == "`":
            j = _skip_escaped(s, k, "`")
            if j < 0 or j > b:
                return None
            out.append((k, j))
            k = j
            continue
        k += 1
    return out


def _out_dests(c, s, generic=False):
    """Raw words naming the files lexed command `c` writes: output redirections (not `>&2`), tee's files,
    sort -o, uniq's second operand, --output[=]. generic=True also takes any `-o FILE` (for tracking
    what a command wrote; not for deciding data, where grep -o is a flag)."""
    toks, kinds = c["t"], [w[3] for w in c["w"]]
    raws = [s[w[0]:w[1]] for w in c["w"]]
    out = []
    for k in range(len(toks) - 1):
        if kinds[k] == "op" and toks[k] in _REDIR_OUT and kinds[k + 1] == "w":
            if toks[k] == ">&" and re.match(r"^(?:\d+|-)$", toks[k + 1]):
                continue                          # 2>&1: an fd, not a file
            out.append(raws[k + 1])
    h = c["h"]
    if h >= len(toks):
        return out
    head = basename(toks[h])
    args = [(raws[j], toks[j]) for j in range(h + 1, len(toks))
            if kinds[j] == "w" and kinds[j - 1] != "op"]
    if head == "tee":
        out += [r for r, t in args if not t.startswith("-")]
    elif head == "uniq":
        pos = [r for r, t in args if not t.startswith("-")]
        if len(pos) >= 2:
            out.append(pos[1])
    for i, (r, t) in enumerate(args):
        if t == "--output" or (t == "-o" and (generic or head == "sort")):
            if i + 1 < len(args):
                out.append(args[i + 1][0])
        elif t.startswith("--output="):
            out.append(r.split("=", 1)[1])
    return out


def _is_data_dest(d):
    u = _unq(d)
    return u in _DEV_SINKS or u.lower().endswith(_DATA_EXT)


# Source files written by cat/tee/echo: their text is code for LATER in another language, not commands
# of this one (stub-android.py's `host = opt('--host')` read as the `host` tool). It is blanked like data;
# running anything in the same command that could load it is UNVERIFIABLE (see _run_script).
_CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".java", ".kt", ".kts", ".smali",
             ".go", ".rs", ".lua", ".swift", ".groovy", ".gradle", ".c", ".h", ".cc", ".cpp", ".m")


def _is_code_dest(d):
    return _unq(d).lower().endswith(_CODE_EXT)


def _runs_code(argv):
    """argv runs code that is not a literal script file — a shell / interpreter on inline code, stdin or a
    computed path, eval, trap — directly, via a wrapper, sh -c or find -exec. A literal script path
    (python3 rig/scope-gate/scope.py) is exempt: the file is scanned on its own, and running a file this
    same command wrote is caught as UNVERIFIABLE."""
    j = strip_prefix(argv)
    if j >= len(argv):
        return False
    for a in _with_nested(argv[j:], 0)[0]:
        b = basename(a[0])
        if b in _EXECUTORS or _PY_RE.match(b):
            if b not in ("eval", "trap"):
                kind, tok = _program(a[0], a[1:])
                if kind == "file" and not re.search(r"[$`*?\[\]{}]", tok):
                    continue
            return True
    return False


def _has_executor(s, lx):
    """Can anything in this command line run code it did not get from its own literal arguments? Then
    data written to a FILE here may be run here (`echo … > a.md; sh -c "$(cat a.md)"`), so it stays
    visible to the scans."""
    for c in lx["cmds"]:
        if _runs_code(c["t"]):
            return True
        for a, b, _q, _kind in c["w"]:
            raw = s[a:b]
            if "$(" in raw or "`" in raw or "<(" in raw or ">(" in raw:
                sub, ok = commands(raw)
                if not ok or any(_runs_code(x) for x in sub):
                    return True
    return False


def views(cmd, script=False):
    """(parse_text, mask_text, lex). parse_text blanks comments (script=True only), $(( )) arithmetic
    and DATA heredoc bodies — for the command parser; mask_text also blanks the quoted arguments of
    data-only commands — for the raw-text scans and host extraction. Data is blanked only when nothing
    in the command can run it (see the comment above DATA_CMDS). Unlexable text comes back unchanged."""
    lx = _lex(cmd, script)
    if lx is None:
        return cmd, cmd, None
    spans = list(lx["comments"]) + list(lx["ariths"])
    masks = []
    cmds = lx["cmds"]
    if not lx["complex"] and not any(_lx_stdin(c) for c in cmds):
        execs = None
        for idx, c in enumerate(cmds):
            if not c["data"]:
                continue
            j, seg = idx, [c]
            while j + 1 < len(cmds) and cmds[j]["sep"] in ("|", "|&"):
                j += 1
                if not cmds[j]["data"]:
                    seg = None                    # piped into something that may run it
                    break
                seg.append(cmds[j])
            if seg is None:
                continue
            dests = [d for x in seg for d in _out_dests(x, cmd)]
            if not all(_is_data_dest(d) or _is_code_dest(d) for d in dests):
                continue                          # written to a file that may be a shell script
            if any(_unq(d) not in _DEV_SINKS for d in dests):
                if execs is None:
                    execs = _has_executor(cmd, lx)
                if execs:
                    continue                      # written to a file something here could run
            for _a, _b, qs, _kind in c["w"][c["h"] + 1:]:
                for qa, qb, code in qs:
                    masks += _minus(qa, qb, code)
            for b0, b1, e, quoted in c["hd"]:
                code = () if quoted else _code_spans(cmd, b0, b1)
                if code is not None:
                    spans += _minus(b0, e, code)
    parse = _blank(cmd, spans)
    return parse, _blank(parse, masks), lx


# ---- where a command's paths point: cd / variables / files it writes -----------------------------
class _Ctx(object):
    __slots__ = ("env", "dirs", "unknown_cd", "writes", "write_names")


_VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*|[0-9])\}|([A-Za-z_][A-Za-z0-9_]*|[0-9]))")


def _assign(ctx, name, value):
    if name in ctx.env and ctx.env[name] != value:
        value = None                      # assigned two different ways: it could hold either
    ctx.env[name] = value


def _context(s, lx, cwd, script=None, extra_dirs=()):
    """What the command's own text says about its paths: every dir a `cd`/`pushd` may take it to (the
    hook's cwd stays a candidate, so a cd inside a subshell is covered), literal variables incl. the
    $(cd "$(dirname "$0")/.." && pwd) idiom of the rig's scripts, and the files it writes. Anything that
    is not literal is unknown (None) and callers treat a path built from it as unverifiable."""
    ctx = _Ctx()
    ctx.env = {"HOME": os.path.expanduser("~")}
    if script:
        ctx.env["0"] = script
    base = os.path.normpath(cwd) if cwd else os.getcwd()
    ctx.dirs = [base] + [d for d in extra_dirs if d != base]
    ctx.unknown_cd = False
    ctx.writes, ctx.write_names = set(), set()
    if lx is None:
        return ctx
    for name in re.findall(r"\$\{([A-Za-z_]\w*):?=", s):
        ctx.env[name] = None                      # ${X:=…} assigns as a side effect
    for c in lx["cmds"]:
        toks, kinds = c["t"], [w[3] for w in c["w"]]
        raws = [s[w[0]:w[1]] for w in c["w"]]
        k = 0
        while k < len(toks) and kinds[k] == "w" and toks[k] in KEYWORDS and toks[k] not in ("for", "select", "case"):
            k += 1
        if k < len(toks) and toks[k] in ("for", "select"):
            if k + 1 < len(toks):
                _assign(ctx, toks[k + 1], None)
            continue
        assigns = []
        while k < len(toks) and kinds[k] == "w" and _ASSIGN.match(toks[k]):
            assigns.append(raws[k])
            k += 1
        head = basename(toks[k]) if k < len(toks) else ""
        if head in ("export", "readonly", "local", "declare", "typeset"):
            assigns += [raws[j] for j in range(k + 1, len(toks)) if kinds[j] == "w" and _ASSIGN.match(toks[j])]
            head, k = "", len(toks)
        if k >= len(toks):                        # an assignment statement
            for a in assigns:
                name, _eq, val = a.partition("=")
                if name.endswith("+"):
                    _assign(ctx, name[:-1], None)
                else:
                    _assign(ctx, name, _expand(val, ctx))
            continue
        args = [(raws[j], toks[j]) for j in range(k + 1, len(toks)) if kinds[j] == "w"]
        if head in ("read", "mapfile", "readarray", "getopts", "unset"):
            for _r, t in args:
                if re.match(r"^[A-Za-z_]\w*$", t):
                    _assign(ctx, t, None)
        elif head == "printf" and "-v" in toks[k + 1:]:
            j = toks.index("-v", k + 1)
            if j + 1 < len(toks):
                _assign(ctx, toks[j + 1], None)
        elif head in ("eval", "source", "."):
            for name in list(ctx.env):
                if name not in ("0", "HOME"):
                    ctx.env[name] = None
        elif head in ("cd", "pushd"):
            target = next((r for r, t in args if not t.startswith("-") or t == "-"), None)
            t = _expand(target, ctx) if target is not None else ctx.env["HOME"]
            if t is None or t == "-":
                ctx.unknown_cd = True
            else:
                t = os.path.expanduser(t)
                for d in list(ctx.dirs):
                    p = os.path.normpath(t if os.path.isabs(t) else os.path.join(d, t))
                    if p not in ctx.dirs:
                        ctx.dirs.append(p)
        # Files this command writes. A script written here and run later in the same command would be
        # read by the guard too early (old content, or none).
        dests = _out_dests(c, s, generic=True)
        if head in ("cp", "mv", "install", "ln") and len(args) >= 2:
            dests.append(args[-1][0])
            for _r, t in args[:-1]:
                name = os.path.basename(t.rstrip("/"))
                if t and not t.startswith("-") and not re.search(r"[$`*?\[]", name):
                    ctx.write_names.add(name)     # copied INTO a directory: dir/<name>
        for d in dests:
            v = _expand(d, ctx)
            if v is None:
                name = _unq(d).rsplit("/", 1)[-1]
                if name and not re.search(r"[$`*?\[]", name):
                    ctx.write_names.add(name)
                continue
            v = os.path.expanduser(v)
            for x in ([v] if os.path.isabs(v) else [os.path.join(dd, v) for dd in ctx.dirs]):
                ctx.writes.add(os.path.normpath(x))
    return ctx


def _expand(raw, ctx, depth=0, dq=False):
    """The value of shell word `raw` when it is built only from literals, ~, known variables and the
    $(dirname …) / $(cd … && pwd) / $(pwd) idioms; None when any part is unknown (positional args, the
    caller's environment, other substitutions, globs)."""
    if raw is None or depth > 8:
        return None
    out, i, n = [], 0, len(raw)
    if not dq and raw.startswith("~") and (n == 1 or raw[1] == "/"):
        out.append(ctx.env.get("HOME") or os.path.expanduser("~"))
        i = 1
    while i < n:
        c = raw[i]
        if c == "'" and not dq:
            j = raw.find("'", i + 1)
            if j < 0:
                return None
            out.append(raw[i + 1:j])
            i = j + 1
        elif c == '"' and not dq:
            j = _skip_dquote(raw, i)
            if j < 0:
                return None
            v = _expand(raw[i + 1:j - 1], ctx, depth + 1, dq=True)
            if v is None:
                return None
            out.append(v)
            i = j
        elif c == "\\":
            out.append(raw[i + 1:i + 2])
            i += 2
        elif c == "`":
            j = _skip_escaped(raw, i, "`")
            if j < 0:
                return None
            v = _eval_subst(raw[i + 1:j - 1], ctx, depth)
            if v is None:
                return None
            out.append(v)
            i = j
        elif c == "$" and raw.startswith("$(", i) and not raw.startswith("$((", i):
            j = _skip_group(raw, i + 1)
            if j < 0:
                return None
            v = _eval_subst(raw[i + 2:j - 1], ctx, depth)
            if v is None:
                return None
            out.append(v)
            i = j
        elif c == "$":
            m = _VAR.match(raw, i)
            v = ctx.env.get(m.group(1) or m.group(2)) if m else None
            if v is None:
                return None
            out.append(v)
            i = m.end()
        elif c in "*?[" and not dq:
            return None                           # a glob could match anything
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _abs_dir(v, ctx):
    if v is None:
        return None
    v = os.path.expanduser(v)
    if not os.path.isabs(v):
        if len(ctx.dirs) != 1 or ctx.unknown_cd:
            return None
        v = os.path.join(ctx.dirs[0], v)
    return os.path.normpath(v)


def _eval_subst(inner, ctx, depth):
    """$( … ) / ` … ` bodies the rig's own scripts use to locate themselves; None for anything else."""
    t = inner.strip()
    m = re.match(r"dirname\s+(\S.*)$", t, re.S)
    if m:
        v = _expand(m.group(1).strip(), ctx, depth + 1)
        return None if v is None else (os.path.dirname(v.rstrip("/")) or ".")
    m = re.match(r"cd\s+(\S.*?)\s*(?:&&|;)\s*pwd(?:\s+-[PL])?$", t, re.S)
    if m:
        return _abs_dir(_expand(m.group(1).strip(), ctx, depth + 1), ctx)
    m = re.match(r"(?:realpath|readlink\s+-f)\s+(\S.*)$", t, re.S)
    if m:
        v = _abs_dir(_expand(m.group(1).strip(), ctx, depth + 1), ctx)
        return None if v is None else os.path.realpath(v)
    if re.match(r"pwd(?:\s+-[PL])?$", t):
        return _abs_dir(".", ctx)
    return None


def _candidates(tok, ctx):
    """Absolute paths an argv word (quotes already removed) may name: variables and ~ expanded, a
    relative path joined to every dir the command may be in. [] when it cannot be placed."""
    x = tok
    if "$" in x or "`" in x:
        x = _expand(x, ctx)
        if x is None:
            return []
    x = os.path.expanduser(x)
    if os.path.isabs(x):
        return [os.path.normpath(x)]
    if ctx.unknown_cd:
        return []
    out = []
    for d in ctx.dirs:
        p = os.path.normpath(os.path.join(d, x))
        if p not in out:
            out.append(p)
    return out


def _maybe_written(p, ctx):
    return p in ctx.writes or os.path.basename(p) in ctx.write_names


# ---- script FILE contents -------------------------------------------------------------------------
_QUOTED_TOOL = re.compile(r"""["'\[\s,(](%s)["'\s,\])]""" % "|".join(
    re.escape(t) for t in sorted(NET_TOOLS - _AMBIGUOUS_WORDS, key=len, reverse=True)))
# A URL with a real host. `https?://[^/]+` (a regex), `content://…` and `file://…` are not one.
_NET_URL = re.compile(
    r"\b(?:https?|wss?|ftps?|sftp|ssh|git|telnet|ldaps?|smb|rtsp|gopher|dict|tcp|udp)://"
    r"(?:[^\s/@'\"<>]+@)?([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)", re.I)
# Hosts that only NAME things (XML namespaces, schema ids, licence links). No script fetches them.
_DOC_HOSTS = {"schemas.android.com", "www.w3.org", "w3.org", "schemas.xmlsoap.org", "schemas.microsoft.com",
              "ns.adobe.com", "purl.org", "xmlns.jcp.org", "java.sun.com", "maven.apache.org",
              "www.apache.org", "apache.org", "www.gnu.org", "gnu.org", "opensource.org", "json-schema.org"}


def _has_net_url(text):
    return any(m.group(1).lower() not in _DOC_HOSTS for m in _NET_URL.finditer(text))


def _script_net(path, text, depth, seen, dirs=()):
    """Reasons a script file's CONTENT reaches the network."""
    reasons = []
    b = basename(path)
    is_shell = b.endswith((".sh", ".bash", ".zsh")) or re.match(r"#!.*\b(?:ba|z|k|da)?sh\b", text[:200] or "")
    if is_shell:
        scan = views(text, script=True)[1]        # comments and data arguments are not code
        if depth < MAX_DEPTH:
            reasons += net_reasons(text, os.path.dirname(path), depth + 1, seen, _top=False, _script=path,
                                   _dirs=dirs)
    else:
        # full-line # / // comments cannot run (a "# … frida bundle" note flagged test-dataflow.py);
        # inside a string fed to a shell, a #-line is a comment there too
        scan = re.sub(r"(?m)^[ \t]*(?:#|//).*$", "", text)
    if _net_code(scan):
        reasons.append("script %s contains network code" % path)
    if SUBPROC.search(scan) and (_QUOTED_TOOL.search(scan) or _has_net_url(scan)):
        reasons.append("script %s shells out to a network tool / URL" % path)
    # python: one level of sibling-module imports (a local helper doing the HTTP)
    if b.endswith(".py") and depth < MAX_DEPTH:
        d = os.path.dirname(path)
        for mod in set(re.findall(r"^\s*(?:from\s+\.?([A-Za-z_]\w*)|import\s+([A-Za-z_]\w*))", text, re.M)):
            name = mod[0] or mod[1]
            for cand in (os.path.join(d, name + ".py"), os.path.join(d, name, "__init__.py")):
                if cand not in seen and os.path.isfile(cand):
                    seen.add(cand)
                    t2 = read_script(cand)
                    if t2 is not None:
                        reasons += _script_net(cand, t2, depth + 1, seen)
    return reasons


def _run_script(kind, tok, ctx, depth, seen):
    """Reasons for an argv that runs a script FILE (kind 'file') or a file by its path (kind 'path')."""
    cands = _candidates(tok, ctx)
    if not cands:
        return ["UNVERIFIABLE script %s (cannot place the path)" % tok] if kind == "file" else []
    written = [p for p in cands if _maybe_written(p, ctx)]
    if written:
        return ["UNVERIFIABLE script %s (written by this same command)" % written[0]]
    code = sorted(x for x in ctx.writes | ctx.write_names if x.lower().endswith(_CODE_EXT))
    if code:
        # json.py next to the script shadows the stdlib, a helper it imports is replaced: the guard
        # would read the files as they were BEFORE this command
        return ["UNVERIFIABLE script %s (this command also writes source code it may load: %s)"
                % (cands[0], os.path.basename(code[0]))]
    if kind == "path":
        cands = [p for p in cands if os.path.isfile(p) and not p.startswith(_SYSTEM_DIRS)]
        if not cands:
            return []                             # a program on PATH / a missing file: nothing to read
    existing = [p for p in cands if os.path.isfile(p)]
    if not existing:
        return ["UNVERIFIABLE script %s (missing or unreadable)" % cands[0]]
    out = []
    for sp in existing:
        if sp in seen:
            continue
        seen.add(sp)
        text = read_script(sp)
        if text is None:
            if kind == "path":
                continue                          # a compiled binary run by path: not inspectable
            out.append("UNVERIFIABLE script %s (missing or unreadable)" % sp)
            continue
        out += _script_net(sp, text, depth, seen, ctx.dirs)
    return out


def net_reasons(cmd, cwd=None, depth=0, seen=None, _top=True, _script=None, _dirs=()):
    """Why this command can reach the network ([] = it cannot, as far as we can tell).
    A reason starting with 'UNVERIFIABLE' means a script file could not be read or placed.
    _script: `cmd` is the text of that shell script file (its comments are skipped, $0 is known);
    _dirs: more directories a relative path in it may resolve against."""
    seen = seen if seen is not None else set()
    reasons = []
    parse, mask, lx = views(cmd, script=bool(_script))
    ctx = _context(cmd, lx, cwd, _script, _dirs)
    if _net_code(mask):
        reasons.append("inline network code")
    m = _RAW_HEAD.search(mask)
    if m:
        reasons.append("network tool '%s'" % m.group(1))
    cmds, ok = commands(parse)
    if not ok and _top:
        # unparseable: fall back to "a network tool name appears as a word"
        if re.search(r"(?:^|[\s;&|(`$/])(" + "|".join(re.escape(t) for t in NET_TOOLS) + r")(?=\s|$)", parse):
            reasons.append("network tool in an unparseable command")
    stdin_fed = set()
    for argv in cmds:
        head = argv[0]
        b = basename(head)
        rest = argv[1:]
        kind, tok = _program(head, rest)
        if kind == "stdin":                       # `… | sh`, `sh < f`, `python3 - <<EOF`: code arrives on stdin
            stdin_fed.add("shell" if b in SHELLS else "code")
        if head.startswith("$"):
            reasons.append("command word is a variable (%s) — cannot verify" % head)
            continue
        if b in NET_TOOLS:
            reasons.append("network tool '%s'" % b)
            continue
        if _conditional_net(b, rest):
            reasons.append("network use of '%s'" % b)
            continue
        is_interp = b in INTERPRETERS or bool(_PY_RE.match(b))
        # a URL handed to the program (python3 fetch.py https://…), not one inside -c code (that code is
        # scanned as code) and not one handed to the repo's own scope gate, which only parses it
        if is_interp and "://" in " ".join(_program_args(head, rest)) and not (
                kind == "file" and _is_scope_gate(tok, ctx)):
            reasons.append("interpreter invoked with a URL")
        if _PY_RE.match(b) and "-m" in rest:
            k = rest.index("-m")
            mod = rest[k + 1] if k + 1 < len(rest) else ""
            if re.match(r"^(?:pip|ensurepip|" + _NET_MODULES + r")(?:\.|$)", mod) and mod != "http.server":
                reasons.append("python -m %s" % mod)
        if kind in ("file", "path"):
            reasons += _run_script(kind, tok, ctx, depth, seen)
    if stdin_fed and depth < MAX_DEPTH:
        # The interpreter's program is some other word of this command (an echoed string, a here-string,
        # a heredoc, a redirected or cat'ed file). A SHELL on stdin: scan every word as shell code and every
        # readable file word as a shell script. Only python/node/ruby/… on stdin: the program is in that
        # language, so parsing its words as shell commands only invents command words (`open('$S')` read
        # as `$S`, engine/run.sh 2026-12-01). NET_CODE already ran over the whole text; add the shell-out
        # check a script file gets, and read a file word as the script it is.
        shell = "shell" in stdin_fed
        if not shell and SUBPROC.search(parse) and (_QUOTED_TOOL.search(parse) or _has_net_url(parse)):
            reasons.append("program on stdin shells out to a network tool / URL")
        for tok in tokenize(parse) or []:
            if tok in OPS or tok in REDIRS or tok.startswith("-"):
                continue
            if shell and " " in tok.strip():
                reasons += net_reasons(tok, cwd, depth + 1, seen, _top=False, _dirs=ctx.dirs)
            for p in _candidates(tok, ctx):
                if p not in seen and os.path.isfile(p):
                    seen.add(p)
                    text = read_script(p)
                    if text is not None:
                        name = p if (not shell or p.endswith((".sh", ".bash", ".zsh"))) else p + ".sh"
                        reasons += _script_net(name, text, depth, seen, ctx.dirs)
    # de-dup, keep order
    out = []
    for r in reasons:
        if r not in out:
            out.append(r)
    return out


def script_files(cmd, cwd=None):
    """(path, text-or-None) for every script file the command runs (one level), placed the way
    net_reasons places them (cd, variables). A script that cannot be found comes back with text None."""
    parse, _mask, lx = views(cmd)
    ctx = _context(cmd, lx, cwd)
    res = []
    cmds, _ = commands(parse)
    for argv in cmds:
        kind, tok = _program(argv[0], argv[1:])
        if kind not in ("file", "path"):
            continue
        cands = _candidates(tok, ctx)
        if kind == "path":
            cands = [p for p in cands if os.path.isfile(p) and not p.startswith(_SYSTEM_DIRS)]
        existing = [p for p in cands if os.path.isfile(p)]
        if existing:
            res += [(p, read_script(p)) for p in existing]
        elif cands:
            res.append((cands[0], None))
    return res


# ---- writes to protected paths -------------------------------------------------------------------
READ_ONLY = {"cat", "head", "tail", "less", "more", "ls", "stat", "file", "wc", "grep", "egrep", "fgrep",
             "rg", "ag", "jq", "yq", "diff", "cmp", "comm", "sort", "uniq", "cut", "shasum", "sha256sum",
             "sha1sum", "md5", "md5sum", "xxd", "od", "hexdump", "strings", "basename", "dirname",
             "realpath", "readlink", "test", "[", "echo", "printf", "column", "nl", "bat", "tree", "du",
             "lsof", "true", "false", "type", "which", "whence", "where", "cksum", "b2sum", "sed", "find",
             "git", "plutil", "defaults", "awk"}
# git verbs that never rewrite files in the working tree (add/commit/tag touch only .git).
_GIT_READ = {"status", "log", "diff", "show", "blame", "ls-files", "cat-file", "rev-parse", "grep",
             "branch", "describe", "shortlog", "whatchanged", "ls-tree", "reflog", "config",
             "add", "commit", "tag", "notes", "check-ignore", "count-objects", "fsck"}


def _read_only(argv, ctx=None):
    b = basename(argv[0])
    rest = argv[1:]
    if _PY_RE.match(b):
        # The scope gate only READS scope.txt / oos.txt: running it is how a host is checked. It is the
        # repo's own rig/scope-gate/scope.py or nothing — a look-alike elsewhere gets no pass.
        kind, tok = _program(argv[0], rest)
        return kind == "file" and _is_scope_gate(tok, ctx)
    if b not in READ_ONLY:
        return False
    if b == "sed":
        return not any(x == "-i" or x.startswith("-i") or x.startswith("--in-place") for x in rest)
    if b == "awk":
        return not any(re.search(r"system\(|print\s*>|printf[^;]*>|\|\s*\"", x) for x in rest)
    if b == "find":
        return not any(x in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls")
                       for x in rest)
    if b == "git":
        sub = git_sub(rest)
        if sub == "branch":
            return not any(x in ("-d", "-D", "-m", "-M", "-f", "--force", "-c", "-C") for x in rest)
        if sub == "config":
            return any(x in ("--get", "--list", "-l", "--get-all") for x in rest)
        return sub in _GIT_READ
    if b == "defaults":
        return bool(rest) and rest[0] in ("read", "read-type", "domains", "find")
    if b == "plutil":
        return any(x in ("-p", "-lint", "-extract") for x in rest) and "-o" not in rest
    return True


def writes_protected(cmd, mentions, cwd=None, script=False):
    """Does this command (possibly) WRITE a path that `mentions(text)` flags?

    Conservative: any simple command that mentions a protected path is a write unless it is a known
    read-only command; a redirection INTO a protected path is always a write. Returns the offending
    argv joined, or None. A heredoc that is only data (see views) is not parsed as commands.
    script=True: `cmd` is a shell script file's text (its comments are skipped)."""
    parse, _mask, lx = views(cmd, script=script)
    ctx = _context(cmd, lx, cwd)
    toks = tokenize(parse)
    if toks is None:
        return parse[:120] if mentions(parse) else None
    # redirection into a protected path, anywhere
    for k, t in enumerate(toks):
        if t in (">", ">>", ">|", "&>", "&>>", ">&") and k + 1 < len(toks) and mentions(toks[k + 1]):
            return " ".join(toks[max(0, k - 2):k + 2])
        if re.match(r"^\d*>>?\S", t) and mentions(t):
            return t
    cmds, _ = commands(parse)
    for argv in cmds:
        if any(mentions(x) for x in argv) and not _read_only(argv, ctx):
            return " ".join(argv)[:160]
    return None
