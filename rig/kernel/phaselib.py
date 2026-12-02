#!/usr/bin/env python3
"""phaselib — shared phase state for the Hunter Rig control kernel.

The phase machine is the human ratchet. The model may READ the phase but may NEVER advance it:
only phase-ratchet.py (a UserPromptExpansion hook, fired by a human-typed slash command) writes
this state, and phase-guard.py (PreToolUse) denies any model attempt to write it.

Tamper evidence (review 2026-12-01, decision 4): save() signs the state with an HMAC key kept OUTSIDE
the repo (~/.config/bugcrowd-rig/phase.key, 0600, created on first save). load() verifies it. A file
that claims any phase other than DISARMED without a valid signature loads as TAMPERED: the guards treat
that as red (no network, no hunt verbs) and only /arm or /disarm leave it. An unsigned DISARMED file is
just DISARMED (it grants nothing). The model runs as the same user, so this raises the cost of forging
rather than making it impossible; the Bash sandbox's denyRead on the key directory is what makes it hold.

Env overrides (used by selftest, never in production):
  RIG_REPO        — repo root (default: two dirs up from this file)
  RIG_PHASE_FILE  — phase state file (default: <kernel>/.phase)
  RIG_PHASE_KEY   — signing key file (default: ~/.config/bugcrowd-rig/phase.key)
"""
import json, os, time, hmac, hashlib, re

KERNEL_DIR = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("RIG_REPO") or os.path.dirname(os.path.dirname(KERNEL_DIR))  # rig/kernel -> repo
PHASE_FILE = os.environ.get("RIG_PHASE_FILE") or os.path.join(KERNEL_DIR, ".phase")
HOOKS_DIR = os.path.join(REPO, "rig", "hooks")
KEY_FILE = os.environ.get("RIG_PHASE_KEY") or os.path.expanduser("~/.config/bugcrowd-rig/phase.key")

PHASES = ["DISARMED", "ARMED", "HUNT", "METHOD", "RUNNING", "REPORT"]
TAMPERED = "TAMPERED"   # not a phase you can enter: what load() returns for a forged/unsigned state

# THE method list. method skill -> its oracle surface (the hunt_mcp BUILDERS/PROVE key and the default
# ledger surface). Everything else derives from this: /method's allow-list, typing /<method> in HUNT,
# the /hunt prompt, and hunt_mcp's surface set (rig/mcp/selftest.sh asserts BUILDERS == these values).
# Add a method here AND its oracle in hunt_mcp, or /method refuses it.
SURFACE = {
    "android-oversecured-method": "android",
    "api-idor-bola-method": "api",
    "web-xss-hunting": "web",
    "agentic-prompt-injection": "agentic",
    "graphql-abuse-method": "graphql",
    "auth-session-ato-method": "auth",
    "ssrf-method": "ssrf",
}
METHODS = sorted(SURFACE)
SURFACES = sorted(set(SURFACE.values()))

# command -> (allowed_from | None=any, new_phase)
TRANSITIONS = {
    "arm":     (None, "ARMED"),
    "hunt":    ({"ARMED"}, "HUNT"),
    "method":  ({"HUNT", "METHOD"}, "METHOD"),
    # ARMED is allowed only to RESUME: a SessionStart downgrade keeps method+surface and sets
    # resume=True, so the human can re-/begin in one step (decision 3). A fresh /arm clears both.
    "begin":   ({"METHOD", "ARMED"}, "RUNNING"),
    "release": ({"RUNNING"}, "REPORT"),
    "disarm":  (None, "DISARMED"),
}


def _key(create=False):
    try:
        with open(KEY_FILE, "rb") as f:
            k = f.read()
        if len(k) >= 32:
            return k
    except OSError:
        pass
    if not create:
        return None
    os.makedirs(os.path.dirname(KEY_FILE), mode=0o700, exist_ok=True)
    k = os.urandom(32)
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


def _mac(st, key):
    body = json.dumps({k: v for k, v in st.items() if k != "sig"}, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def sign(st):
    """Return st with a fresh signature (creates the key on first use)."""
    st = dict(st)
    st["sig"] = _mac(st, _key(create=True))
    return st


def verify(st):
    """'ok' | 'unsigned' | 'bad' (also 'bad' when there is a signature but no key to check it)."""
    sig = st.get("sig")
    if not sig:
        return "unsigned"
    key = _key()
    if key is None:
        return "bad"
    return "ok" if hmac.compare_digest(str(sig), _mac(st, key)) else "bad"


def load():
    """The verified phase state. Missing/unreadable -> DISARMED. A non-DISARMED state without a valid
    signature -> TAMPERED (red everywhere; /arm or /disarm recovers)."""
    try:
        with open(PHASE_FILE) as f:
            st = json.load(f)
        if not isinstance(st, dict):
            raise ValueError
    except Exception:
        return {"phase": "DISARMED", "target": None, "method": None, "surface": None}
    if st.get("phase", "DISARMED") == "DISARMED" or verify(st) == "ok":
        return st
    return {"phase": TAMPERED, "target": st.get("target"), "method": None, "surface": None,
            "owner": None, "claimed": st.get("phase"), "integrity": verify(st)}


def save(st):
    st["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    signed = sign(st)
    st["sig"] = signed["sig"]
    tmp = PHASE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(signed, f, indent=1)
    os.replace(tmp, PHASE_FILE)


# --- is a session part of the hunt? (shared by phase-guard and phase-session-start) -------------
def _slug(path):
    return re.sub(r"[^A-Za-z0-9]", "-", path)


def _inside(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def hunt_session(payload, owner=None, repo=None):
    """True unless the session is positively placed OUTSIDE the repo. A session is a hunt session if it
    armed the phase (owner), was started inside the repo (transcript project dir), or is working inside
    it (cwd). Cannot be placed both ways -> True (fail closed)."""
    repo = repo or REPO
    sess = (payload.get("session_id") or "").strip() or None
    if owner and sess and sess == owner:
        return True
    roots = {os.path.abspath(repo), os.path.realpath(repo)}
    cwd = payload.get("cwd") or ""
    transcript = payload.get("transcript_path") or ""
    if not cwd or not transcript:
        return True
    project = os.path.basename(os.path.dirname(transcript))
    for r in roots:
        s_ = _slug(r)
        if project == s_ or project.startswith(s_ + "-"):
            return True
    here = {os.path.abspath(cwd), os.path.realpath(cwd)}
    return any(_inside(h, r) for h in here for r in roots)


def surface_for(method):
    """The oracle surface for a method, or None for a method that is not in SURFACE (never a default:
    an unknown method silently becoming 'android' was review finding 7)."""
    return SURFACE.get(method)


def ledger_rel(target, surface):
    return "targets/%s/LEDGER-%s.tsv" % (target, surface)


def event(target, record):
    """Append to the engagement event log — per-target when known, else kernel-global.
    This is the append-only spine: audit trail, resume, safe-harbor record."""
    if target:
        d = os.path.join(REPO, "targets", target)
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass
        path = os.path.join(d, "events.log")
    else:
        path = os.path.join(KERNEL_DIR, "events.log")
    try:
        with open(path, "a") as f:
            f.write("%s\t%s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), record))
    except OSError:
        pass
