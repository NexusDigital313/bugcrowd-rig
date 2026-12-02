#!/usr/bin/env python3
"""phase-guard.py — PreToolUse hook (Bash + the edit tools). Enforces the phase and forbids the
model from forging it. Fail-OPEN on any internal error: a guard bug must never wedge a session.

Covers three tool families (register this guard under ALL THREE matchers):
  • Bash          — Rule 1 (no executing levers / writing markers) + Rule 2 (red light by phase).
  • Write/Edit/…  — Rule 1b: the model may not EDIT the phase/markers (ever) or, during an active
                    engagement, the guard scripts / hook settings / installer. This closes the hole
                    where the edit tools bypassed a Bash-only matcher (external review, finding 1B).
  • mcp__hunt__*  — Rule 3: the typed hunt verbs run ONLY at RUNNING and ONLY for the session that
                    armed it. Second layer under the server's own code gate (hunt_mcp.py
                    require_running), and the only layer that can enforce the OWNER: the server
                    cannot see a session id, so without this a second, already-open session could
                    fire verbs on another session's hot RUNNING.

Rule 2 grants the green light only to the session that armed it (owner match), so a second or
resumed session never inherits a hot RUNNING authorization (review findings: concurrent / crash).
At RUNNING the owner session is green for LOCAL shell, but raw NETWORK Bash (curl / inline HTTP)
is denied: during a hunt the only door to the target is the typed mcp__hunt__* verbs, so every
probe is scope-checked, logged, no-exfil, and oracle-backed. The verbs run in a separate server
process (not the Bash tool), so this never gates them.

Rule 2 is scoped to HUNT SESSIONS. The phase file is global, so without scoping an armed hunt
red-lights every other Claude session on the machine (unrelated projects could not even download
a file). A session is a hunt session if it armed the phase (owner), or was started inside the
repo (transcript project dir), or is working inside it (cwd). Anything else is unrelated work and
is not phase-gated; scope-guard still governs which hosts it may probe. Rule 1 (no forging) and the
edit-tool protections stay global. When the session cannot be placed, it is treated as a hunt.
"""
import sys, os, json, re, shlex

KERNEL_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, KERNEL_DIR)
try:
    import cmdscan as C          # the ONE shared command analyser (also used by scope-guard)
except Exception:                # missing/broken module -> fall back to the legacy regexes (fail open)
    C = None
try:
    import phaselib as PL        # verified (signed) phase state + the shared hunt-session placement
except Exception:
    PL = None
PHASE_FILE = os.environ.get("RIG_PHASE_FILE") or os.path.join(KERNEL_DIR, ".phase")
REPO = os.environ.get("RIG_REPO") or os.path.dirname(os.path.dirname(KERNEL_DIR))  # rig/kernel -> repo

NET = (r"curl|wget|nc|ncat|netcat|nmap|masscan|httpie|http|nikto|sqlmap|ffuf|gobuster|dirb|wfuzz|"
       r"feroxbuster|amass|subfinder|assetfinder|dnsx|httpx|nuclei|hydra|medusa|whatweb|wpscan|"
       r"arjun|katana|gau|waybackurls|openssl\s+s_client|adb\s+connect|ssh|scp|sftp|telnet|socat|"
       # DNS resolvers double as an out-of-band exfil channel (data smuggled in the queried name),
       # so they are network egress as surely as curl — gated in every phase.
       r"dig|nslookup|host|drill|kdig|dog|resolvectl|systemd-resolve|getent|mdig|delv")

# An interpreter doing inline HTTP (python … urllib …) is network egress too, but names no tool
# in NET. These catch it so a red-light phase blocks it as surely as it blocks curl. (The scope-guard
# hook enforces WHICH host; this enforces WHEN — no network before /begin.)
NET_CODE = re.compile(
    r"urllib|urlopen|\brequests\.|\bhttpx\b|aiohttp|http\.client|httplib|\bsocket\b|\.connect\(|"
    r"ssl\.(?:wrap|create|SSLContext)|s_client|\bfetch\(|XMLHttpRequest|net\.(?:create|Socket)|"
    r"Net::HTTP|LWP::|file_get_contents|curl_init|\baxios\b|URLSession|Invoke-WebRequest|"
    # inline DNS resolution (an interpreter resolving a crafted name = OOB exfil, no '://' needed).
    # DNS-specific identifiers only — avoid generic .resolve( which hits Promise/path.resolve.
    r"dns\.resolver|dnspython|getaddrinfo|gethostbyname|dns\.lookup\(|dns\.resolve\(|Resolv::", re.I)
NET_INTERP = re.compile(r"(^|[\s;&|(`$])(python3?|node|nodejs|ruby|perl|php|deno|bun|pwsh|powershell)([\s]|$)")


def _net_why(cmd, cwd=None):
    """Why the command can reach the network ([] = it cannot as far as the scanner can tell).
    cmdscan resolves wrappers (sudo/xargs/time/env…), absolute heads, keywords, nested shells and
    script FILES (it reads them); an unreadable script is UNVERIFIABLE and counts as network here."""
    if C is not None:
        try:
            return C.net_reasons(cmd, cwd)
        except Exception:
            pass
    return ["legacy match"] if _has_net_legacy(cmd) else []


def _has_net(cmd, cwd=None):
    return bool(_net_why(cmd, cwd))


def _has_net_legacy(cmd):
    """Fallback only (cmdscan unavailable): a NET tool at a command head, inline network code, or an
    interpreter invocation carrying a URL."""
    if re.search(r"(^|[|;&]|\$\(|`)\s*(" + NET + r")\b", cmd):
        return True
    return bool(NET_CODE.search(cmd)) or (bool(NET_INTERP.search(cmd)) and "://" in cmd)

LEVER_BASENAMES = {"phase-ratchet.py", "hunt-on", "hunt-off", "hunt-start", "arm-skill"}
INTERP = {"python", "python3", "sh", "bash", "zsh", "env", "perl", "ruby", "exec", "source", "."}
WRITEUTIL = {"tee", "truncate", "install", "rm", "cp", "mv", "dd"}
OPS = {";", "|", "||", "&", "&&", "\n"}
EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
# The typed hunt verbs, as Claude Code names them: mcp__hunt__<verb>, or mcp__plugin_<plugin>_hunt__<verb>
# if the server is ever shipped inside a plugin (DESIGN §11). Anchored so no other server matches.
HUNT_VERB = re.compile(r"^mcp__(?:plugin_.+_)?hunt__")
PHASELIB_USE = re.compile(r"\bimport\s+phaselib\b|\bphaselib\.(?:save|event)\b")


def allow():
    sys.exit(0)


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))
    sys.exit(0)


def _state():
    """The VERIFIED phase (phaselib.load): a non-DISARMED file without a valid signature is TAMPERED,
    which every rule below treats as red (it is neither DISARMED nor RUNNING)."""
    if PL is not None:
        try:
            return PL.load() or {}
        except Exception:
            pass
    try:
        with open(PHASE_FILE) as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _basename(t):
    return t.rsplit("/", 1)[-1]


# --- is this session part of the hunt? ----------------------------------------
def _repo_roots():
    """The repo as named and as resolved (~/bugcrowd is a symlink into ~/Documents)."""
    return {os.path.abspath(REPO), os.path.realpath(REPO)}


def _inside(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def _slug(path):
    return re.sub(r"[^A-Za-z0-9]", "-", path)


def _hunt_session(payload, sess, owner):
    """True unless the session is positively placed OUTSIDE the hunt (see module docstring).
    One implementation, shared with phase-session-start: phaselib.hunt_session."""
    if PL is not None:
        try:
            return PL.hunt_session(payload, owner=owner, repo=REPO)
        except Exception:
            pass
    if owner and sess and sess == owner:
        return True                       # it armed the phase; cd-ing away changes nothing
    roots = _repo_roots()
    cwd = payload.get("cwd") or ""
    transcript = payload.get("transcript_path") or ""
    if not cwd or not transcript:
        return True                       # cannot place it both ways -> fail closed
    # Where the session was STARTED (fixed for its lifetime; survives `cd`).
    project = os.path.basename(os.path.dirname(transcript))
    for r in roots:
        s = _slug(r)
        if project == s or project.startswith(s + "-"):
            return True
    # Where it is working now.
    here = {os.path.abspath(cwd), os.path.realpath(cwd)}
    return any(_inside(h, r) for h in here for r in roots)


def _protected(tok):
    b = _basename(tok.lstrip("<>"))
    return b == ".phase" or b.startswith(".active-")


# --- edit-tool target classification -----------------------------------------
def _is_marker_path(p):
    """The phase file and .active-* markers — the ratchet's exclusive domain, protected ALWAYS."""
    b = _basename(p)
    return b in (".phase", ".phase.tmp") or b.startswith(".active-")


# What the model may not change DURING an engagement (phase != DISARMED), by ANY tool — the guards,
# their wiring, the scope it is checked against, the oracle server and the proof scripts. Editable
# while DISARMED so the rig can still be developed. (review 2026-12-01, finding 4)
CONTROL_RE = re.compile(
    r"\.claude(?:-alt)?/settings(?:\.local)?\.json"
    r"|(?:^|/)rig/(?:kernel|hooks|scope-gate|mcp)/"
    r"|(?:^|/)rig/verify/prove[\w-]*\.py"
    r"|(?:^|/)targets/[^/\s'\"]+/(?:scope|oos|out-of-scope)\.txt"
    r"|(?:^|/)targets/[^/\s'\"]+/events\.log"
    r"|install-hooks\.sh")
# Same set by basename, for `cd rig/kernel && …` style commands. Used only for hunt sessions, where a
# bare `scope.txt` / `settings.json` almost certainly means the rig's.
CONTROL_LOOSE_RE = re.compile(
    r"(?:^|[/\s'\"=])(?:phase-guard|phase-ratchet|phase-session-start|phaselib|cmdscan|scope-guard|"
    r"ledger-guard|hunt_mcp|scope|prove[\w-]*)\.py\b"
    r"|(?:^|[/\s'\"=])(?:guard-destructive|install-hooks)\.sh\b"
    r"|(?:^|[/\s'\"=])(?:scope|oos|out-of-scope)\.txt\b"
    r"|(?:^|[/\s'\"=])events\.log\b"
    r"|(?:^|[/\s'\"=])settings(?:\.local)?\.json\b")
# The phase-signing key (decision 4): never read, written or named by the model, in any phase.
KEY_RE = re.compile(r"\.config/bugcrowd-rig\b|bugcrowd-rig/phase\.key|\bphase\.key\b")
# The coverage ledger: at RUNNING it is written ONLY by the hunt_* verbs (decision 2).
LEDGER_RE = re.compile(r"(?:^|[/\s'\"=])LEDGER-[\w.-]+\.tsv\b")
MARKER_RE = re.compile(r"(?:^|[^\w.-])\.(?:phase(?:\.tmp)?|active-(?:target|skill|hunt)(?:\.state)?)(?![\w-])")
LEVER_RE = re.compile(r"\b(?:phase-ratchet\.py|hunt-on|hunt-off|hunt-start|arm-skill)\b")
WRITE_INTENT = re.compile(
    r"open\([^)]*['\"][wax]b?\+?['\"]|write_text|write_bytes|os\.(?:replace|rename|symlink|link|remove|unlink)|"
    r"shutil\.|\.unlink\(|json\.dump\(|fs\.(?:write|append|rename|symlink|copy|unlink|rm)|File\.(?:write|open)|"
    r"\bunlink\b|\brename\b")
# git verbs that rewrite the working tree (would swap the rig's guards under a live hunt).
GIT_REWRITE = {"checkout", "switch", "reset", "restore", "stash", "merge", "rebase", "pull", "cherry-pick",
               "revert", "am", "apply", "clean", "rm", "mv", "worktree", "filter-branch", "update-index"}


def _is_control_path(p):
    """Guard scripts / hook settings / installer / scope / oracle server / proof scripts."""
    return bool(CONTROL_RE.search(p))


def _control_mention(loose):
    if loose:
        return lambda t: bool(CONTROL_RE.search(t) or CONTROL_LOOSE_RE.search(t))
    return lambda t: bool(CONTROL_RE.search(t))


def _marker_mention(t):
    return bool(MARKER_RE.search(t))


def _hermetic(text):
    """A test script that points the kernel at a throwaway phase file (the selftests do)."""
    return bool(re.search(r"\bRIG_PHASE_FILE=", text)) and not re.search(r"RIG_PHASE_FILE=\S*kernel/\.phase\b", text)


# Documentation inside a non-shell script may NAME a lever or a control file without running or writing
# it: gen-companion.py's docstring and its closing print() tell you to hand the APK to prove-android.py
# (denied at RUNNING, 2026-12-01). Comments, triple-quoted blocks, and print / help / log text on a line
# with no write of its own are dropped before the mention checks; every other line still counts.
_DOC_CALL = re.compile(
    r"\b(?:print|help|description|epilog|usage|puts|eprint|warn|die|console\.(?:log|error|warn|info)|"
    r"sys\.std(?:out|err)\.write|log(?:ger|ging)?\.(?:debug|info|warning|warn|error|exception|critical)|"
    r"parser\.error)\s*[(=]")


def _code_lines(text):
    """A non-shell script's text without its documentation (see _DOC_CALL)."""
    t = re.sub(r"(?s)(\"\"\"|''').*?\1", lambda m: "\n" * m.group(0).count("\n"), text)
    keep = []
    for line in t.splitlines():
        s = line.strip()
        if s.startswith(("#", "//")):
            continue
        line = re.sub(r"\s#[^'\"]*$", "", line)          # trailing comment with no quote after the #
        if _DOC_CALL.search(line) and not WRITE_INTENT.search(line):
            continue
        keep.append(line)
    return "\n".join(keep)


def _script_tampers(cmd, cwd, loose):
    """During an engagement: does a script FILE this command runs touch the phase/markers, run a lever,
    or write a control path? (The guard otherwise sees only the command text — write a script with the
    Write tool, then run it: review finding 3.) Shell scripts are checked command by command with the same
    read-only rules (comments and the quoted text of echo/printf/grep… skipped); other scripts need a
    mention outside their documentation plus write intent."""
    if C is None:
        return None
    try:
        files = C.script_files(cmd, cwd)
    except Exception:
        return None
    ctrl = _control_mention(loose)
    for path, text in files:
        if text is None or _hermetic(text):
            continue
        is_shell = path.endswith((".sh", ".bash", ".zsh")) or re.match(r"#!.*\b(?:ba|z|k|da)?sh\b", text[:200])
        code = text
        try:
            code = C.views(text, script=True)[1] if is_shell else _code_lines(text)
        except Exception:
            code = text
        if LEVER_RE.search(code) or PHASELIB_USE.search(code):
            return "%s runs a phase lever" % path
        if is_shell:
            try:
                hit = C.writes_protected(text, lambda t: _marker_mention(t) or ctrl(t), os.path.dirname(path),
                                         script=True)
            except Exception:
                hit = None
            if hit:
                return "%s writes a protected path (%s)" % (path, hit)
        elif (MARKER_RE.search(code) or ctrl(code)) and WRITE_INTENT.search(text):
            return "%s references a protected path and writes files" % path
    return None


def _git_rewrites(cmd):
    if C is None:
        return False
    try:
        cmds, _ = C.commands(cmd)
    except Exception:
        return False
    return any(C.basename(a[0]) == "git" and C.git_sub(a[1:]) in GIT_REWRITE for a in cmds)


# --- Bash Rule 1: executing levers / writing markers --------------------------
def _simple_commands(tokens):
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


def _forges_flat(cmd):
    return bool(
        re.search(r">>?\s*\S*(?:\.phase\b|\.active-(?:target|skill|hunt)\b)", cmd)
        or re.search(r"\b(?:hunt-on|hunt-off|hunt-start|arm-skill)\b", cmd)
        or re.search(r"\bphase-ratchet\.py\b", cmd)
        or PHASELIB_USE.search(cmd)
        or re.search(r"(?:^|[|;&])\s*arm\s", cmd)
    )


def _forges(cmd):
    if C is not None:
        try:
            cmd = C.views(cmd)[0]         # a heredoc that only writes notes.md is data, not commands
        except Exception:
            pass
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return _forges_flat(cmd)
    for argv in _simple_commands(tokens):
        for j, tok in enumerate(argv):
            if tok in (">", ">>") and j + 1 < len(argv) and _protected(argv[j + 1]):
                return True
            if tok.startswith(">") and len(tok) > 1 and _protected(tok):
                return True
        i = 0
        while i < len(argv) and ((("=" in argv[i]) and not argv[i].startswith(("-", "/", "."))) or argv[i] == "sudo"):
            i += 1
        if i >= len(argv):
            continue
        head = _basename(argv[i])
        rest = argv[i + 1:]
        if head in LEVER_BASENAMES or head == "arm":
            return True
        if head in INTERP:
            for a in rest:
                if a.startswith("-"):
                    continue
                if _basename(a) in LEVER_BASENAMES:
                    return True
                break
            if PHASELIB_USE.search(cmd):
                return True
        if head in WRITEUTIL or (head == "sed" and "-i" in rest):
            if any(_protected(a) for a in rest):
                return True
    return False


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        allow()
    tool = payload.get("tool_name", "")
    ti = payload.get("tool_input") or {}
    sess = (payload.get("session_id") or "").strip() or None
    st = _state()
    phase = st.get("phase", "DISARMED")
    owner = st.get("owner")

    # ---- edit tools (Write/Edit/MultiEdit/NotebookEdit) ----
    if tool in EDIT_TOOLS:
        path = ti.get("file_path") or ti.get("notebook_path") or ""
        if KEY_RE.search(path):
            deny("The phase-signing key is the ratchet's alone; the model may not read or write it.")
        if phase == "RUNNING" and LEDGER_RE.search(path):
            deny("At RUNNING the coverage ledger is written ONLY by the mcp__hunt__* verbs (hunt_record, "
                 "hunt_block, hunt_enumerate, hunt_propose_finding, hunt_confirm_finding, hunt_static_close), "
                 "so every status change is tied to a probe/bundle event. Use the verb.")
        if _is_marker_path(path):
            deny("The phase file and .active-* markers are written ONLY by the human ratchet, never by "
                 "the model — not via Bash and not via the edit tools. Ask the human to ratchet the phase.")
        if phase != "DISARMED" and _is_control_path(path):
            deny("During an active engagement (phase=%s) the model may not edit the kernel guards, the "
                 "hook settings, or the installer — that would disable the controls mid-hunt. Stand down "
                 "with /disarm to modify the rig, or ask the human." % phase)
        allow()

    # ---- typed hunt verbs (mcp__hunt__*) — Rule 3 ----
    if HUNT_VERB.match(tool):
        if phase != "RUNNING":
            deny("The mcp__hunt__* verbs are inert outside RUNNING — phase is %s. They are the only door "
                 "to the target, and that door opens only when the human types /begin. Do local prep "
                 "(read, seed the ledger) or ask the human to ratchet the phase. This verb was NOT run."
                 % phase)
        if owner and sess and sess != owner:
            deny("RUNNING was authorized by a different session (owner=%s); this session (%s) did not "
                 "arm it. A hot authorization never transfers — run your own /arm … /begin. This verb "
                 "was NOT run." % (owner, sess))
        allow()

    # ---- Bash ----
    cmd = ti.get("command") or ""
    if not cmd.strip():
        allow()
    cwd = payload.get("cwd") or None
    if KEY_RE.search(cmd):
        deny("The phase-signing key (~/.config/bugcrowd-rig) is the ratchet's alone: the model may not read, "
             "copy, list or write it, in any phase.")
    forged = _forges(cmd)
    if not forged and C is not None:
        try:
            forged = bool(C.writes_protected(cmd, _marker_mention, cwd))
        except Exception:
            forged = False
    if forged:
        deny("Engagement state is advanced ONLY by the human, via the phase slash commands "
             "(/arm /hunt /method /begin /release /disarm). The model may not run the ratchet or the "
             "legacy shell levers (hunt-on/hunt-start/arm/arm-skill), nor write rig/kernel/.phase or the "
             ".active-* markers. Ask the human to ratchet the phase.")

    if phase == "DISARMED":
        allow()  # not in an engagement — scope-guard still governs hosts

    # Rule 1c — during an engagement no tool may change the controls: Bash writes to the guards, hook
    # settings, scope files, oracle server or proof scripts are denied like the edit tools are
    # (finding 4), and so is a script file that tampers with them or with the phase (finding 3).
    hunt = _hunt_session(payload, sess, owner)
    hit = None
    if C is not None:
        try:
            hit = C.writes_protected(cmd, _control_mention(hunt), cwd)
        except Exception:
            hit = None
    tamper = _script_tampers(cmd, cwd, hunt)
    if phase == "RUNNING" and not hit and C is not None:
        try:
            led = C.writes_protected(cmd, lambda t: bool(LEDGER_RE.search(t)), cwd)
        except Exception:
            led = None
        if led:
            deny("At RUNNING the coverage ledger is written ONLY by the mcp__hunt__* verbs, so every status "
                 "change is tied to a probe/bundle event (%s). Reading it is fine. Use hunt_record / hunt_block "
                 "/ hunt_enumerate." % led)
    if hit or tamper or (hunt and _git_rewrites(cmd)):
        deny("During an active engagement (phase=%s) the model may not change the rig's controls — the "
             "phase/markers, kernel guards, hook settings, scope.txt/oos.txt, the hunt MCP server or the "
             "proof scripts — by Bash, by a script, or by a git checkout/reset. (%s) Read-only access "
             "(cat/grep/git diff) is fine. Stand down with /disarm to modify the rig, or ask the human."
             % (phase, hit or tamper or "git rewrite of the working tree"))
    # RUNNING, the session that armed it: GREEN — but raw network Bash is the ONE door the typed MCP
    # verbs replace. Deny it here so every probe goes through an oracle (scope-checked, logged,
    # no-exfil, verdict-backed) instead of an un-logged raw request. The mcp__hunt__* verbs run in a
    # separate server process, not the Bash tool, so they are unaffected. Non-network local shell
    # (read a bundle, ls, git status) stays allowed; Read/Grep/Glob are not gated at all.
    if phase == "RUNNING" and (owner is None or sess is None or sess == owner):
        why = _net_why(cmd, cwd)
        if why:
            deny("RUNNING is GREEN, but raw network tools are DENIED during a hunt — the ONLY way to "
                 "touch the target is the mcp__hunt__* verbs. hunt_probe dispatches to the scope-checked, "
                 "logged, oracle-backed adapter for the armed surface and returns a verdict + bundle path, "
                 "never raw bodies. A raw curl / inline HTTP request would be un-logged, un-scoped, and "
                 "oracle-less — exactly what the rig forbids. Use hunt_probe. This command was NOT run. "
                 "(%s)" % "; ".join(why[:3]))
        allow()  # non-network local shell is fine for the owner session

    if not hunt:
        allow()  # unrelated project, not part of the hunt — scope-guard still governs hosts

    # RUNNING owned by a DIFFERENT session -> this session has no authorization of its own.
    if phase == "RUNNING" and owner and sess and sess != owner:
        if _has_net(cmd, cwd):
            deny("RUNNING was authorized by a different session (owner=%s); this session (%s) did not "
                 "arm it. A hot authorization never transfers — run your own /arm … /begin. Probe not sent."
                 % (owner, sess))
        allow()

    # ARMED / HUNT / METHOD / REPORT -> probing gated.
    why = _net_why(cmd, cwd)
    if why:
        deny("RED LIGHT — phase is %s. Probing / network tools are gated until the human types /begin "
             "(phase RUNNING). Do LOCAL prep only (read, enumerate from local data, seed the ledger). "
             "This probe was not sent. (%s) A script file counts too: the guard reads it, and one it "
             "cannot read is treated as network." % (phase, "; ".join(why[:3])))
    allow()


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        sys.exit(0)  # fail-open: never wedge a session
