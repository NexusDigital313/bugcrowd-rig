#!/usr/bin/env python3
"""hunt_mcp.py — the typed-verb capability layer (DESIGN §3.2-3.4), stdlib only.

During a RUNNING hunt the model's ONLY tools are the small set of typed, logged, scope-checked
verbs below (raw Bash is hook- and permission-denied in RUNNING). The model cannot act un-logged,
out-of-scope, destructively, or exfiltrate — not because it was told not to, but because it has no
tool that can. Enforcement lives in CODE here, as a second independent layer under the kernel hook:

  enumerate(surface)        -> the actionable attack surface (OPEN/TESTING ledger rows); optional seed
  probe(request)            -> the harness performs + captures ONE scope-checked test (IDOR: prove-idor.py)
  record(row, status, note) -> append the outcome to the ledger + event log
  block(row, reason)        -> mark a row BLOCKED with the exact missing input
  propose_finding(row, ...)  -> open a finding — ONLY if a harness-written bundle says pass==true

Invariants enforced here (DESIGN §3.2):
  * phase gate     — every verb refuses unless rig/kernel/.phase == RUNNING (a new session downgrades
                     RUNNING->ARMED, so a resumed/forged-hot session is refused).
  * scope in code  — probe resolves the target's scope.txt/oos.txt server-side and runs them through
                     scope.py (the model supplies a url/marker, never the scope decision).
  * rate limit     — a per-engagement counter, not a promise; over the cap, probe refuses.
  * stop-at-PoC    — probe returns the oracle verdict + per-identity status/marker booleans + the
                     bundle PATH; never raw response bodies. no-exfil is code, not etiquette.
  * oracle verdict — propose_finding admits a finding only when the harness bundle it names has
                     pass==true. The model cannot self-declare a finding it did not prove.

Transport: MCP stdio = newline-delimited JSON-RPC 2.0. No SDK, no pip (Py3.14 PEP-668 / wheel caveat).
"""
import sys, os, json, subprocess, time, re, math

HERE = os.path.dirname(os.path.abspath(__file__))
RIG = os.path.dirname(HERE)
REPO = os.environ.get("RIG_REPO") or os.path.dirname(RIG)
KERNEL = os.path.join(RIG, "kernel")
PHASE_FILE = os.environ.get("RIG_PHASE_FILE") or os.path.join(KERNEL, ".phase")
SCOPE_PY = os.path.join(RIG, "scope-gate", "scope.py")
# One probe oracle per surface (env-overridable for the selftest's stubs). Each is a scope-gated
# EXIT adapter that performs the test and writes a bundle with a canonical pass/verdict.json.
PROVE = {
    "api":     os.environ.get("RIG_PROVE_IDOR")    or os.path.join(RIG, "verify", "prove-idor.py"),
    "web":     os.environ.get("RIG_PROVE_WEB")     or os.path.join(RIG, "verify", "prove.py"),
    "android": os.environ.get("RIG_PROVE_ANDROID") or os.path.join(RIG, "verify", "prove-android.py"),
    "agentic": os.environ.get("RIG_PROVE_AGENTIC") or os.path.join(RIG, "verify", "prove-agentic.py"),
    "ssrf":    os.environ.get("RIG_PROVE_SSRF")    or os.path.join(RIG, "verify", "prove-ssrf.py"),
    "auth":    os.environ.get("RIG_PROVE_AUTH")    or os.path.join(RIG, "verify", "prove-auth.py"),
    "graphql": os.environ.get("RIG_PROVE_GRAPHQL") or os.path.join(RIG, "verify", "prove-graphql.py"),
}
PROVE_IDOR = PROVE["api"]  # back-compat alias
# The method -> oracle-surface map lives in ONE place, rig/kernel/phaselib.SURFACE. The oracle is chosen
# by the armed METHOD (a target may name its ledger surface differently, e.g. LEDGER-webv2.tsv for
# web-xss-hunting); the selftest asserts PROVE/BUILDERS cover exactly phaselib's surfaces.
sys.path.insert(0, KERNEL)
try:
    import phaselib as _PL
    METHOD_SURFACE = dict(_PL.SURFACE)
except Exception:
    METHOD_SURFACE = {}
STATE_DIR = os.path.join(REPO, ".rig-state")   # per-repo (RIG_REPO-scoped): isolates tests, keeps live state out of the code tree
LEDGER_COLS = ["id", "surface", "target", "technique", "actor", "status", "result", "evidence"]
VALID_STATUS = {"OPEN", "TESTING", "CANDIDATE", "CLOSED-safe", "CLOSED-finding", "BLOCKED"}
# Only the oracle-backed verbs may write these: hunt_propose_finding -> CANDIDATE, and
# hunt_confirm_finding -> CLOSED-finding. hunt_record writing them would skip the verify gate.
GATED_STATUS = {"CANDIDATE", "CLOSED-finding"}
# A row in one of these states is held by the gate (or is final); record/block may not move it.
LOCKED_STATUS = {"CANDIDATE", "CLOSED-finding"}
# BLOCKED means "a human must supply something" — never "the environment said no". A denied raw probe
# is the rig working (use hunt_probe); it is not a blocker. (decision 2)
BLOCK_CATEGORIES = {
    "needs-second-account": "a second (victim) test account / identity that jacob must create",
    "needs-credential":     "a token, API key, session or password only jacob can supply",
    "needs-human-step":     "an interactive step: authenticated browser flow, CAPTCHA, MFA, payment",
    "needs-egress":         "a network vantage the rig lacks (e.g. a US IP)",
    "needs-device":         "an emulator / test device / companion APK that is not available",
    "no-oracle":            "no proof script covers this class on this surface yet",
    "oos-attacker-model":   "the row's attacker model is out of scope under the program's RoE",
}
PROBE_CAP = int(os.environ.get("RIG_PROBE_CAP", "60"))   # rate limit = a counter, not a promise
PROTOCOL_VERSION = "2024-11-05"

# --- static read-and-judge (the no-oracle disposition path) --------------------------------------
# Some candidates have NO dynamic oracle for this surface (e.g. android C12/C13 regex hits on a UI
# resource: prove-android.py needs a --poc/--companion-apk and would only re-BLOCK them). Those rows
# still need an honest disposition. hunt_static_read returns the ANCHORED source window (read-only,
# path confined to the target tree); hunt_static_close records the judgment — but ONLY the two
# non-finding outcomes below. A finding still requires probe -> propose_finding -> confirm_finding:
# static triage can kill a false positive or route a row back to the dynamic oracle, never mint a
# finding. The anchor comes from candidates.json (the model never supplies a path), so the model can
# read only what the scanner already anchored.
STATIC_CANDIDATES = os.environ.get("RIG_CANDIDATES") or "candidates.json"  # relative to targets/<t>/
STATIC_WINDOW = int(os.environ.get("RIG_STATIC_WINDOW", "20"))   # lines of context on each side
ANCHOR_MATCH_CAP = int(os.environ.get("RIG_ANCHOR_MATCH_CAP", "25"))  # >this ambiguous basenames -> refuse
# Source extensions the anchor walk will open (decompiled java/kotlin/smali + android resources +
# manifest). Keeps the walk off binaries and off rig bookkeeping files (scope.txt, *.tsv, *.json).
STATIC_EXTS = (".java", ".kt", ".smali", ".xml", ".json5", ".txt", ".properties", ".gradle", ".cfg", ".pro")
# A static disposition may write ONLY these. Neither is a finding; neither is gated/locked.
STATIC_DISPOSITIONS = {
    "static-FP":     ("CLOSED-safe", "STATIC-FP"),       # judged a false positive on the anchored read
    "needs-dynamic": ("OPEN",        "NEEDS-DYNAMIC"),   # real enough to route back to the probe oracle
}


# ------------------------------------------------------------------ rig state

def phase_state():
    """The VERIFIED phase (phaselib.load): a forged/unsigned non-DISARMED file loads as TAMPERED, which is
    not RUNNING, so every verb stays inert (decision 4)."""
    if METHOD_SURFACE:      # phaselib imported
        try:
            return _PL.load()
        except Exception:
            pass
    try:
        with open(PHASE_FILE) as f:
            return json.load(f)
    except Exception:
        return {"phase": "DISARMED", "target": None, "surface": None, "ts": None}


def require_running():
    """Every verb's first act. Returns (st, None) when green, or (st, error_text) when not."""
    st = phase_state()
    if st.get("phase") != "RUNNING":
        return st, ("phase is %s, not RUNNING — the capability layer is inert until the human types "
                    "/begin (and a new session downgrades a hot RUNNING, so re-/begin after resuming). "
                    "No verb runs." % st.get("phase"))
    if not st.get("target"):
        return st, "RUNNING but no target set in .phase — refusing."
    return st, None


def event(target, record):
    """Append to the per-target engagement log (the append-only spine: audit, resume, safe-harbor)."""
    if not target:
        return
    d = os.path.join(REPO, "targets", target)
    try:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "events.log"), "a") as f:
            f.write("%s\t%s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), record))
    except OSError:
        pass


def ledger_path(st):
    return os.path.join(REPO, "targets", st["target"], "LEDGER-%s.tsv" % st.get("surface"))


def read_ledger(path):
    rows = []
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError:
        return None, rows
    if not lines:
        return [], rows
    header = lines[0].split("\t")
    for ln in lines[1:]:
        if not ln.strip():
            continue
        cells = ln.split("\t")
        cells += [""] * (len(header) - len(cells))
        rows.append(dict(zip(header, cells)))
    return header, rows


def write_ledger(path, header, rows):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write("\t".join(header) + "\n")
        for r in rows:
            f.write("\t".join((r.get(c, "") or "").replace("\t", " ").replace("\n", " ") for c in header) + "\n")
    os.replace(tmp, path)


# ------------------------------------------------------------------ rate limit

def probe_bump(st):
    """Per-engagement probe counter, keyed to the /begin timestamp so it resets each hunt.
    Returns (count_after, cap) or raises RuntimeError at the cap."""
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
    except OSError:
        pass
    begin_ts = st.get("ts")
    p = os.path.join(STATE_DIR, "%s.probes.json" % st["target"])
    cur = {"begin_ts": None, "count": 0}
    try:
        with open(p) as f:
            cur = json.load(f)
    except Exception:
        pass
    if cur.get("begin_ts") != begin_ts:          # new /begin -> fresh budget
        cur = {"begin_ts": begin_ts, "count": 0}
    if cur["count"] >= PROBE_CAP:
        raise RuntimeError("probe rate cap reached (%d this engagement). Stand down (/disarm) or raise "
                           "RIG_PROBE_CAP deliberately." % PROBE_CAP)
    cur["count"] += 1
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cur, f)
    os.replace(tmp, p)
    return cur["count"], PROBE_CAP


# ------------------------------------------------------------------ verbs

def verb_enumerate(args, st):
    """List the actionable attack surface (OPEN/TESTING rows). Optional: seed new OPEN rows from
    locally-derived candidates (never fires a request — enumeration of ideas, not of the target)."""
    path = ledger_path(st)
    header, rows = read_ledger(path)
    if header is None:
        return {"error": "no ledger at %s — seed it during METHOD prep" % os.path.relpath(path, REPO)}
    seeded = []
    for c in args.get("candidates", []) or []:
        rid = str(c.get("id", "")).strip()
        if not rid or any(r.get("id") == rid for r in rows):
            continue
        row = {k: "" for k in LEDGER_COLS}
        row.update({"id": rid, "surface": st.get("surface", ""), "target": c.get("where", ""),
                    "technique": c.get("technique", ""), "actor": "[Claude]", "status": "OPEN",
                    "result": "", "evidence": "-"})
        rows.append(row); seeded.append(rid)
    if seeded:
        write_ledger(path, header, rows)
        event(st["target"], "ENUMERATE seeded=%s" % ",".join(seeded))
    actionable = [{"id": r["id"], "status": r["status"], "where": r.get("target", ""),
                   "technique": r.get("technique", ""), "note": r.get("result", "")[:200]}
                  for r in rows if r.get("status") in ("OPEN", "TESTING")]
    return {"ledger": os.path.relpath(path, REPO), "seeded": seeded,
            "actionable_count": len(actionable), "actionable": actionable}


def _label(x):
    return re.sub(r"[^A-Za-z0-9._-]", "-", str(x))[:60]


def _build_api(args, st, tdir):
    """prove-idor.py — URL carrying B's object id, tested as A/B/unauth. scope RED -> rc 3."""
    miss = [k for k in ("url", "expect_marker", "label") if not str(args.get(k, "")).strip()]
    if miss:
        return None, "probe[api] needs %s." % ", ".join(miss)
    scope_f = os.path.join(tdir, "scope.txt")
    oos_f = os.path.join(tdir, "oos.txt")
    if not os.path.exists(scope_f):
        return None, "no scope.txt for %s — refusing (scope is resolved server-side, not by you)." % st["target"]
    cmd = [sys.executable, PROVE["api"], "--url", args["url"], "--name", st["target"],
           "--label", _label(args["label"]), "--method", args.get("method", "GET"),
           "--expect-marker", args["expect_marker"], "--scope", scope_f, "--oos", oos_f]
    for h in args.get("a_header", []) or []:
        cmd += ["--a-header", h]
    for h in args.get("b_header", []) or []:
        cmd += ["--b-header", h]
    for h in args.get("extra_header", []) or []:
        cmd += ["--extra-header", h]
    if args.get("body") is not None:
        cmd += ["--body", args["body"], "--content-type", args.get("content_type", "application/json")]
    if args.get("confirm_url"):
        cmd += ["--confirm-url", args["confirm_url"]]
    if args.get("insecure"):
        cmd += ["--insecure"]
    # Autonomous creds: if the target has a gitignored .secrets, let prove-idor.py read tokens/ids
    # from it (fills A/B auth + expands ${KEY} in url/marker/body). Explicit a_header still wins.
    secrets_f = os.path.join(tdir, ".secrets")
    if os.path.exists(secrets_f):
        cmd += ["--secrets", secrets_f]
    return {"cmd": cmd, "scope_red_rc": {3}, "blocked_rc": set(), "echo": args.get("url")}, None


def _build_web(args, st, tdir):
    """prove.py — headless-Chromium web oracle for a URL (or #hash): reflection RECON + XSS execution
    proof. expect_marker doubles as the reflection canary (context/specials -> signal; recon never
    flips the verdict, only execution does). scope RED -> rc 2."""
    miss = [k for k in ("url", "label") if not str(args.get(k, "")).strip()]
    if miss:
        return None, "probe[web] needs %s." % ", ".join(miss)
    scope_f = os.path.join(tdir, "scope.txt")
    oos_f = os.path.join(tdir, "oos.txt")
    if not os.path.exists(scope_f):
        return None, "no scope.txt for %s — refusing (scope is resolved server-side, not by you)." % st["target"]
    cmd = [sys.executable, PROVE["web"], args["url"], "--name", _label(args["label"]),
           "--target", st["target"], "--scope", scope_f, "--oos", oos_f]
    if args.get("hash"):
        cmd += ["--hash", args["hash"]]
    if args.get("expect_marker"):
        cmd += ["--expect", args["expect_marker"]]
    for h in args.get("extra_header", []) or []:
        cmd += ["--header", h]
    return {"cmd": cmd, "scope_red_rc": {2}, "blocked_rc": set(), "echo": args.get("url")}, None


def _build_android(args, st, tdir):
    """prove-android.py — reproduce an IPC class on-device (adb poc or companion apk). url-less.
    scope RED -> rc 2; a missing device/companion -> rc 3 = a BLOCKED bundle naming the blocker."""
    miss = [k for k in ("klass", "label") if not str(args.get(k, "")).strip()]
    if miss:
        return None, "probe[android] needs %s." % ", ".join(miss)
    if (not str(args.get("poc", "")).strip() and not str(args.get("companion_apk", "")).strip()
            and not str(args.get("frida_script", "")).strip()):
        return None, "probe[android] needs 'poc' (an adb subcommand), 'companion_apk', or 'frida_script'."
    scope_f = os.path.join(tdir, "scope.txt")
    oos_f = os.path.join(tdir, "oos.txt")
    cmd = [sys.executable, PROVE["android"], "--class", args["klass"],
           "--name", _label(args["label"]), "--target", st["target"]]
    if args.get("poc"):
        cmd += ["--poc", args["poc"]]
    if args.get("pkg"):
        cmd += ["--pkg", args["pkg"]]
    if args.get("expect_marker"):
        cmd += ["--expect", args["expect_marker"]]
    if args.get("pull"):
        cmd += ["--pull", args["pull"]]
    if args.get("oob"):
        cmd += ["--oob"]
    if args.get("host"):                                  # network-reachable class -> host scope gate
        cmd += ["--host", args["host"]]
        if os.path.exists(scope_f):
            cmd += ["--scope", scope_f]
        if os.path.exists(oos_f):
            cmd += ["--oos", oos_f]
    if args.get("companion_apk"):
        cmd += ["--companion-apk", args["companion_apk"]]
    if args.get("launch"):
        cmd += ["--launch", args["launch"]]
    if args.get("frida_script"):
        cmd += ["--frida-script", args["frida_script"]]
        if args.get("frida_pkg"):
            cmd += ["--frida-pkg", args["frida_pkg"]]
        if args.get("frida_trigger"):
            cmd += ["--frida-trigger", args["frida_trigger"]]
        if args.get("frida_window") is not None:
            cmd += ["--frida-window", str(args["frida_window"])]
        if args.get("frida_attach"):
            cmd += ["--frida-attach"]
    return {"cmd": cmd, "scope_red_rc": {2}, "blocked_rc": {3}, "echo": args.get("klass")}, None


def _build_agentic(args, st, tdir):
    """prove-agentic.py — the agentic surface is MANUAL: a human drives the live assistant (relay),
    so this oracle ADJUDICATES the captured artifacts rather than performing the test. The one
    mechanical pass = an OOB listener hit for our expect_marker (beacon/exfil); echo/render/clickable
    are human judgment and never auto-pass. scope RED -> rc 2."""
    miss = [k for k in ("asset_url", "label", "expect_marker") if not str(args.get(k, "")).strip()]
    if miss:
        return None, "probe[agentic] needs %s." % ", ".join(miss)
    scope_f = os.path.join(tdir, "scope.txt")
    oos_f = os.path.join(tdir, "oos.txt")
    if not os.path.exists(scope_f):
        return None, "no scope.txt for %s — refusing (scope is resolved server-side, not by you)." % st["target"]
    cmd = [sys.executable, PROVE["agentic"], "--asset-url", args["asset_url"],
           "--name", _label(args["label"]), "--target", st["target"],
           "--expect-marker", args["expect_marker"], "--scope", scope_f, "--oos", oos_f]
    if args.get("listener_log"):
        cmd += ["--listener-log", args["listener_log"]]
    if args.get("transcript"):
        cmd += ["--transcript", args["transcript"]]
    return {"cmd": cmd, "scope_red_rc": {2}, "blocked_rc": set(), "echo": args.get("asset_url")}, None


def _build_ssrf(args, st, tdir):
    """prove-ssrf.py — fire ONE request at the in-scope tested endpoint (SSRF payload embedded in
    url/body, pointing at the caller's OOB marker host or an in-scope internal asset); pass on an
    OOB listener hit or marker reflection. scope RED -> rc 2."""
    miss = [k for k in ("url", "expect_marker", "label") if not str(args.get(k, "")).strip()]
    if miss:
        return None, "probe[ssrf] needs %s." % ", ".join(miss)
    scope_f = os.path.join(tdir, "scope.txt")
    oos_f = os.path.join(tdir, "oos.txt")
    if not os.path.exists(scope_f):
        return None, "no scope.txt for %s — refusing (scope is resolved server-side, not by you)." % st["target"]
    cmd = [sys.executable, PROVE["ssrf"], "--url", args["url"], "--name", st["target"],
           "--label", _label(args["label"]), "--method", args.get("method", "GET"),
           "--expect-marker", args["expect_marker"], "--scope", scope_f, "--oos", oos_f]
    for h in args.get("extra_header", []) or []:
        cmd += ["--header", h]
    if args.get("body") is not None:
        cmd += ["--body", args["body"], "--content-type", args.get("content_type", "application/json")]
    if args.get("listener_log"):
        cmd += ["--listener-log", args["listener_log"]]
    if args.get("insecure"):
        cmd += ["--insecure"]
    return {"cmd": cmd, "scope_red_rc": {2}, "blocked_rc": set(), "echo": args.get("url")}, None


def _build_auth(args, st, tdir):
    """prove-auth.py — request a victim-scoped resource bearing a FORGED/obtained credential; pass if
    B's marker returns where unauth cannot (or an OOB reset-token exfil fires). scope RED -> rc 2."""
    miss = [k for k in ("url", "expect_marker", "label") if not str(args.get(k, "")).strip()]
    if miss:
        return None, "probe[auth] needs %s." % ", ".join(miss)
    if not (args.get("forged_header") or args.get("oob_marker")):
        return None, "probe[auth] needs a 'forged_header' (the forged/obtained credential) or an 'oob_marker'."
    scope_f = os.path.join(tdir, "scope.txt")
    oos_f = os.path.join(tdir, "oos.txt")
    if not os.path.exists(scope_f):
        return None, "no scope.txt for %s — refusing (scope is resolved server-side, not by you)." % st["target"]
    cmd = [sys.executable, PROVE["auth"], "--url", args["url"], "--name", st["target"],
           "--label", _label(args["label"]), "--method", args.get("method", "GET"),
           "--expect-marker", args["expect_marker"], "--scope", scope_f, "--oos", oos_f]
    for h in args.get("forged_header", []) or []:
        cmd += ["--forged-header", h]
    for h in args.get("baseline_header", []) or []:
        cmd += ["--baseline-header", h]
    for h in args.get("extra_header", []) or []:
        cmd += ["--extra-header", h]
    if args.get("body") is not None:
        cmd += ["--body", args["body"], "--content-type", args.get("content_type", "application/json")]
    if args.get("oob_marker"):
        cmd += ["--oob-marker", args["oob_marker"]]
    if args.get("listener_log"):
        cmd += ["--listener-log", args["listener_log"]]
    if args.get("insecure"):
        cmd += ["--insecure"]
    return {"cmd": cmd, "scope_red_rc": {2}, "blocked_rc": set(), "echo": args.get("url")}, None


def _build_graphql(args, st, tdir):
    """prove-graphql.py — the GraphQL oracle, class-dispatched. One mechanical verdict per abuse class
    (introspection/graphiql/suggestions/stacktrace/batch/alias/bola/bfla/injection/ssrf). BOLA reuses
    the two-identity marker diff; SSRF an OOB listener hit. scope RED -> rc 2."""
    miss = [k for k in ("url", "gql_class", "label") if not str(args.get(k, "")).strip()]
    if miss:
        return None, "probe[graphql] needs %s (url=endpoint, gql_class=e.g. GQL-A1/bola)." % ", ".join(miss)
    scope_f = os.path.join(tdir, "scope.txt")
    oos_f = os.path.join(tdir, "oos.txt")
    if not os.path.exists(scope_f):
        return None, "no scope.txt for %s — refusing (scope is resolved server-side, not by you)." % st["target"]
    cmd = [sys.executable, PROVE["graphql"], "--endpoint", args["url"], "--class", args["gql_class"],
           "--name", st["target"], "--label", _label(args["label"]), "--scope", scope_f, "--oos", oos_f]
    if args.get("query"):
        cmd += ["--query", args["query"]]
    for h in args.get("a_header", []) or []:
        cmd += ["--a-header", h]
    for h in args.get("b_header", []) or []:
        cmd += ["--b-header", h]
    if args.get("expect_marker"):
        cmd += ["--expect-marker", args["expect_marker"]]
    if args.get("oob_marker"):
        cmd += ["--oob-marker", args["oob_marker"]]
    if args.get("listener_log"):
        cmd += ["--listener-log", args["listener_log"]]
    return {"cmd": cmd, "scope_red_rc": {2}, "blocked_rc": set(), "echo": args.get("url")}, None


BUILDERS = {"api": _build_api, "web": _build_web, "android": _build_android, "agentic": _build_agentic,
            "ssrf": _build_ssrf, "auth": _build_auth, "graphql": _build_graphql}

# Fixed, enumerated states the oracle can terminate in. The model sees ONE of these codes — never
# a slice of the oracle's stdout/stderr (crash parsers echo bodies/PII; see critique D5). It steers
# the next probe (retry / fix input / give up); it proves nothing — §3.4 confirm never reads it.
ORACLE_NOTES = frozenset({"ok", "scope-refused", "bad-input", "blocked", "no-bundle", "bundle-unreadable"})
# The oracles share one exit code for "scope gate RED" and "your input is malformed" (argparse, and
# prove-android's one-am/content-command check: a logcat poc came back as scope-refused, 2026-12-01).
# They tell them apart only in a FIXED line each prints on the scope path. The server matches that line
# (one bit) and returns an enum, never the text, so D5 holds: no slice of oracle output reaches the model.
SCOPE_RED_LINE = re.compile(r"scope gate RED|scope gate did not confirm|scope-gate not found")
BAD_INPUT_NEXT = {
    "android": "The oracle rejected the input before touching the device or the target; this is not a scope "
               "decision. 'poc' (and 'launch' / 'frida_trigger') must be exactly ONE `am ...` or `content ...` "
               "command: no chaining, redirection or $( ), and no logcat / pm / install / shell. Fix it and probe again.",
    "*": "The oracle rejected the arguments before any target contact; this is not a scope decision. Check the "
         "verb's arguments for this surface, fix them and probe again.",
}


def _oracle_note(rc, spec, verdict, bundle):
    """Classify the oracle's terminal state into a FIXED code, from exit/parse state ALONE — never
    from oracle text. One chokepoint so no return path can leak raw stdout as a 'hint'. (verb_probe
    returns early for scope-red / bad-input, telling them apart by SCOPE_RED_LINE, a match, not text.)"""
    if rc in spec["scope_red_rc"]:
        return "scope-refused"
    if rc in spec["blocked_rc"]:
        return "blocked"
    if bundle is None:
        return "no-bundle"          # oracle named no parseable bundle path
    if verdict is None:
        return "bundle-unreadable"  # bundle dir found but verdict.json missing/unparseable
    return "ok"


# ------------------------------------------------------------- signal channel (DESIGN §12.3)
# The oracle may emit a `signal` block that STEERS the next probe (lets the model adapt to a
# reflected input, a verbose error, a telltale header) without proving anything — §3.4 confirm
# never reads it. The channel is a bounded, audited side channel, NOT no-exfil: the critique put
# the raw spec at ~61 bits/probe (a token leaks in 2-4 probes). Every field below is an enum /
# bucket / bool with a FIXED vocabulary, and sanitize_signal() is the one fail-closed chokepoint
# that re-clamps whatever a buggy or adversarial oracle emits. The two original breaks — unbounded
# `marker_map` cardinality and free-text `header_names`/`other_count` — are capped and killed here.
_STATUS_CLASS = ("1xx", "2xx", "3xx", "4xx", "5xx", "other")
_CONTENT_TYPE = ("json", "html", "xml", "text", "form", "binary", "other")
_REFLECTED    = ("none", "html", "attr", "js", "url", "other")
_ERROR_SIG    = ("none", "stacktrace", "sql", "auth", "ratelimit", "server", "other")
_IPC_PROOF    = ("none", "logcat", "file-pull", "callback", "other")  # android: which channel proved it
_LATENCY      = ("fast", "mid", "slow")
_DELTA        = ("shrank", "same", "grew")
# power-of-two-ish body-length buckets (reject nearest-64B — see critique: raw length is ~12 bits)
_LEN_BUCKETS  = ("0", "<256", "<1k", "<4k", "<16k", "<64k", "<256k", "<1m", ">=1m")
_LEN_EDGES    = ((0, "0"), (256, "<256"), (1024, "<1k"), (4096, "<4k"), (16384, "<16k"),
                 (65536, "<64k"), (262144, "<256k"), (1048576, "<1m"))  # else ">=1m"
MARKER_MAP_CAP = 3            # entries per PROBE (sanitize_signal)
MARKER_ENGAGEMENT_CAP = 20    # distinct markers that may accrue bits across the whole engagement
SIGNAL_BIT_BUDGET = 40        # CI invariant: the schema's max cardinality must stay under this
                              # (critique: raw ~61 bits BROKEN -> post-fix ~38 bits, bounded & nonzero)

# field -> (kind, members). kind: bool | enum | sign | len_bucket | marker_map.
SIGNAL_FIELDS = {
    "marker_map":                ("marker_map", None),          # {marker: present?} capped to 3 bools
    "header_flags":              ("header_flags", None),        # 7 FIXED security-header bools (no names)
    "status_class":              ("enum", _STATUS_CLASS),
    "a_matches_b":               ("bool", None),                # compare-bool (drops the raw per-identity vector)
    "a_matches_unauth":          ("bool", None),
    "identity_response_equal":   ("bool", None),
    "body_len":                  ("len_bucket", None),          # raw int -> bucket label
    "body_len_delta":            ("sign", None),                # raw delta -> {shrank,same,grew}
    "latency_bucket":            ("enum", _LATENCY),            # replay-recorded; steer-only, never §3.4
    "content_type":              ("enum", _CONTENT_TYPE),
    "reflected_context":         ("enum", _REFLECTED),
    "redirect":                  ("bool", None),
    "structural_match":          ("bool", None),                # PINNED A-vs-B compare (oracle picks no set)
    "oracle_note":               ("enum", tuple(sorted(ORACLE_NOTES))),
    "ipc_proof":                 ("enum", _IPC_PROOF),            # android: proof channel that fired (steer-only)
    "oob_interaction":           ("bool", None),                # our OWN OOB marker fired (blind-spot add)
    "unexpected_fields_present": ("bool", None),
    "error_signature":           ("enum", _ERROR_SIG),
}
# the 7 fixed header flags (presence bools only — never the header name or value)
HEADER_FLAGS = ("hsts", "csp", "xfo", "xcto", "set_cookie", "cors_acao", "cache_control")


def _to_sign(v):
    if isinstance(v, str):
        return v if v in _DELTA else None
    if isinstance(v, bool):                 # bool is an int subclass — reject it, it's ambiguous as a delta
        return None
    if isinstance(v, (int, float)):
        return "shrank" if v < 0 else ("grew" if v > 0 else "same")
    return None


def _to_len_bucket(v):
    if isinstance(v, str):
        return v if v in _LEN_BUCKETS else None
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        n = int(v)
        if n < 0:
            return None
        for edge, label in _LEN_EDGES:
            if n <= edge:
                return label
        return ">=1m"
    return None


def _clamp_marker_map(v, allowed):
    """At most MARKER_MAP_CAP entries, deterministic (sorted), values coerced to strict bool. When
    `allowed` is given (the markers the model supplied THIS probe), keys outside it are dropped — so
    the oracle cannot smuggle new strings through the keys."""
    if not isinstance(v, dict):
        return {}
    out = {}
    for k in sorted(v):
        if not isinstance(k, str):
            continue
        if allowed is not None and k not in allowed:
            continue
        val = v[k]
        if not isinstance(val, bool):
            continue                        # fail-closed: only a real bool is a signal
        out[k] = val
        if len(out) >= MARKER_MAP_CAP:
            break
    return out


def _clamp_header_flags(v):
    """Exactly the 7 fixed presence bools — any other key (e.g. a smuggled header NAME) is dropped."""
    if not isinstance(v, dict):
        return {}
    return {k: v[k] for k in HEADER_FLAGS if isinstance(v.get(k), bool)}


def sanitize_signal(raw, allowed_markers=None):
    """THE keystone (DESIGN §12.3). Fail-closed: whitelist fields, re-coerce every enum against its
    allowlist (unknown -> 'other' if the enum has one, else DROP), bucket raw numbers, cap the
    marker map. One chokepoint re-clamps whatever a buggy/adversarial oracle emits, so the bit bound
    is real, not aspirational. Idempotent by construction (outputs are already canonical)."""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for name, (kind, members) in SIGNAL_FIELDS.items():
        if name not in raw:
            continue
        v = raw[name]
        if kind == "bool":
            if isinstance(v, bool):
                out[name] = v
        elif kind == "enum":
            if isinstance(v, str) and v in members:
                out[name] = v
            elif "other" in members:
                out[name] = "other"         # bounded fallback; off-list strings never pass through verbatim
            # else: no 'other' in this enum -> drop (fail-closed)
        elif kind == "sign":
            s = _to_sign(v)
            if s is not None:
                out[name] = s
        elif kind == "len_bucket":
            b = _to_len_bucket(v)
            if b is not None:
                out[name] = b
        elif kind == "marker_map":
            out[name] = _clamp_marker_map(v, allowed_markers)
        elif kind == "header_flags":
            out[name] = _clamp_header_flags(v)
    return out


def signal_bit_budget():
    """Max information (bits) the sanitized signal block can carry per probe = sum of each field's
    log2(cardinality). A CI invariant (must stay < SIGNAL_BIT_BUDGET) turns the bound into a test."""
    bits = 0.0
    for kind, members in SIGNAL_FIELDS.values():
        if kind == "bool":
            card = 2
        elif kind == "enum":
            card = len(members)
        elif kind == "sign":
            card = len(_DELTA)
        elif kind == "len_bucket":
            card = len(_LEN_BUCKETS)
        elif kind == "marker_map":
            card = 2 ** MARKER_MAP_CAP      # <=3 independent bools
        elif kind == "header_flags":
            card = 2 ** len(HEADER_FLAGS)   # 7 independent bools
        else:
            card = 1
        bits += math.log2(card)
    return bits


def marker_budget(st, keys):
    """Engagement-wide distinct-marker cap (DESIGN §12.3): the per-probe cap bounds ONE probe; this
    bounds the whole hunt. Already-seen markers always pass; a NEW marker passes only while under
    MARKER_ENGAGEMENT_CAP. Keyed to the /begin ts so it resets each hunt. Returns the admitted set."""
    if not keys:
        return set()
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
    except OSError:
        pass
    begin_ts = st.get("ts")
    p = os.path.join(STATE_DIR, "%s.markers.json" % st["target"])
    cur = {"begin_ts": None, "seen": []}
    try:
        with open(p) as f:
            cur = json.load(f)
    except Exception:
        pass
    if cur.get("begin_ts") != begin_ts:              # new /begin -> fresh marker budget
        cur = {"begin_ts": begin_ts, "seen": []}
    seen, admitted = set(cur.get("seen") or []), set()
    for k in sorted(keys):
        if k in seen:
            admitted.add(k)
        elif len(seen) < MARKER_ENGAGEMENT_CAP:
            seen.add(k); admitted.add(k)
        # else: over the engagement cap — drop this new marker
    cur["seen"] = sorted(seen)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cur, f)
    os.replace(tmp, p)
    return admitted


def _oracle_surface(st):
    """Which oracle serves this engagement: the armed method's surface (phaselib.SURFACE), else the
    ledger surface name itself."""
    return METHOD_SURFACE.get(st.get("method") or "") or st.get("surface")


def verb_probe(args, st):
    """Fire ONE scope-checked test on the armed surface. Dispatches to that surface's oracle
    (api->prove-idor, web->prove.py, android->prove-android) which performs + captures the I/O,
    scope-gates in code, and writes a bundle with a canonical pass/verdict. We return the verdict +
    bundle PATH only — never raw bodies (no-exfil is code, not etiquette)."""
    if not str(args.get("row", "")).strip():
        return {"error": "probe needs 'row'."}
    surface = _oracle_surface(st)
    builder = BUILDERS.get(surface)
    if builder is None:
        return {"error": "no probe oracle for surface %r (have: %s)." % (surface, ", ".join(sorted(BUILDERS)))}
    target = st["target"]
    tdir = os.path.join(REPO, "targets", target)
    spec, err = builder(args, st, tdir)
    if err:
        return {"error": err}
    try:
        count, cap = probe_bump(st)
    except RuntimeError as e:
        return {"error": str(e)}

    r = subprocess.run(spec["cmd"], capture_output=True, text=True, cwd=REPO)
    echo = spec.get("echo") or ""
    if r.returncode in spec["scope_red_rc"]:
        if SCOPE_RED_LINE.search((r.stdout or "") + "\n" + (r.stderr or "")):
            event(target, "PROBE row=%s SCOPE-REFUSED surface=%s where=%s" % (args["row"], surface, echo))
            return {"row": args["row"], "surface": surface, "scope_refused": True,
                    "oracle_note": "scope-refused"}
        # same exit code, no scope-gate line: the oracle refused its INPUT, before any contact. No 'rc='
        # in the event, so the ledger/Stop accounting does not count it as a probe of the row.
        event(target, "PROBE row=%s BAD-INPUT surface=%s where=%s" % (args["row"], surface, echo))
        return {"row": args["row"], "surface": surface, "bad_input": True, "oracle_note": "bad-input",
                "next": BAD_INPUT_NEXT.get(surface, BAD_INPUT_NEXT["*"])}

    # Parse the HARNESS-written bundle path (never model text). Forms: "-> bundle: P" | "bundle -> P".
    verdict, passed, bundle, identities, blocker, raw_signal = None, None, None, {}, None, None
    m = re.search(r"bundle(?::\s*|\s*->\s*)(\S+)", r.stdout)
    if m and os.path.isdir(m.group(1)):
        bundle = m.group(1)
        try:
            with open(os.path.join(bundle, "verdict.json")) as f:
                b = json.load(f)
            verdict, passed, blocker = b.get("verdict"), b.get("pass"), b.get("blocker")
            identities = {k: {"status": v.get("status"), "marker_present": v.get("marker_present")}
                          for k, v in (b.get("identities") or {}).items()}  # api-only; {} elsewhere
            raw_signal = b.get("signal")                  # oracle's RAW steering block (bodies/lengths)
        except Exception:
            pass
    # The signal channel chokepoint: the oracle saw the bodies; the model sees only the sanitized,
    # bounded block. allowed_markers = the markers the model itself supplied, so keys can't smuggle.
    allowed = {mk for mk in (args.get("expect_marker"),) if isinstance(mk, str) and mk}
    signal = sanitize_signal(raw_signal, allowed_markers=allowed or None) if raw_signal is not None else None
    if signal and signal.get("marker_map"):          # engagement-wide cap on top of the per-probe cap
        admitted = marker_budget(st, set(signal["marker_map"]))
        signal["marker_map"] = {k: v for k, v in signal["marker_map"].items() if k in admitted}
    if r.returncode in spec["blocked_rc"]:                # android: a real bundle naming the blocker
        event(target, "PROBE row=%s BLOCKED surface=%s blocker=%s" % (args["row"], surface, (blocker or "")[:120]))
        return {"row": args["row"], "surface": surface, "blocked": True, "passed": False,
                "blocker": blocker,                       # harness-written (verdict.json); None if none
                "oracle_note": "blocked",                 # fixed enum — never a slice of raw stdout
                "bundle": os.path.relpath(bundle, REPO) if bundle else None}
    event(target, "PROBE row=%s rc=%s surface=%s pass=%s where=%s bundle=%s"
          % (args["row"], r.returncode, surface, passed, echo,
             os.path.relpath(bundle, REPO) if bundle else "-"))
    return {"row": args["row"], "surface": surface, "probe_count": count, "cap": cap,
            "verdict": verdict, "passed": bool(passed),
            "bundle": os.path.relpath(bundle, REPO) if bundle else None,
            "identities": identities,
            "oracle_note": _oracle_note(r.returncode, spec, verdict, bundle),
            "signal": signal}          # sanitized steering block; steers the next probe, never §3.4


def _update_row(st, row_id, forbid_current=None, **changes):
    """Update one ledger row. forbid_current: a set of statuses the row must NOT currently be in
    (the gate-held/final rows) — if it is, refuse and change nothing."""
    path = ledger_path(st)
    header, rows = read_ledger(path)
    if header is None:
        return None, "no ledger at %s" % os.path.relpath(path, REPO)
    for r in rows:
        if r.get("id") == row_id:
            if forbid_current and r.get("status") in forbid_current:
                return None, ("row %s is %s — held by the verify gate (or final); this verb may not "
                              "move it. Only the oracle-backed verbs touch %s."
                              % (row_id, r.get("status"), sorted(forbid_current)))
            r.update(changes)
            write_ledger(path, header, rows)
            return r, None
    return None, "no ledger row id=%s" % row_id


_PROBE_EV = re.compile(r"\tPROBE row=(\S+) rc=\S+ .* bundle=(\S+)\s*$")


def _probe_bundles(target, row_id):
    """Bundles of this row's REAL probes, oldest first, from the append-only events.log (blocked and
    scope-refused and bad-input probes have no 'rc=' entry and are excluded)."""
    out = []
    try:
        with open(os.path.join(REPO, "targets", target, "events.log")) as f:
            for ln in f:
                m = _PROBE_EV.search(ln)
                if m and m.group(1) == row_id and m.group(2) != "-":
                    out.append(m.group(2))
    except OSError:
        pass
    return out


def verb_record(args, st):
    row_id = str(args.get("row", "")).strip()
    status = str(args.get("status", "")).strip()
    if status not in VALID_STATUS:
        return {"error": "status must be one of %s" % sorted(VALID_STATUS)}
    if status == "BLOCKED":
        return {"error": "use hunt_block (it needs a blocker category) to mark a row BLOCKED."}
    evidence = str(args.get("evidence", "")).strip()
    if status == "CLOSED-safe":
        # decision 2: a row is closed safe only on the strength of a probe that RAN and did NOT pass.
        bundles = _probe_bundles(st["target"], row_id)
        if not bundles:
            return {"error": "CLOSED-safe needs evidence: row %s has no hunt_probe on record. Fire hunt_probe at "
                             "it (or, for a no-oracle row, hunt_static_read + hunt_static_close)." % row_id}
        if evidence in ("", "-"):
            evidence = bundles[-1]
        if evidence not in bundles:
            return {"error": "evidence must be one of row %s's own probe bundles: %s" % (row_id, bundles[-5:])}
        v, err = _read_verdict(evidence)
        if err:
            return {"error": err}
        if v.get("pass"):
            return {"error": "bundle %s PASSED — that is a candidate, not a safe close. Route it through "
                             "hunt_propose_finding." % evidence}
    if status in GATED_STATUS:
        return {"error": "status %s is gated — it is written ONLY by the oracle-backed verbs "
                         "(hunt_propose_finding -> CANDIDATE after a passing bundle; hunt_confirm_finding "
                         "-> CLOSED-finding after the verify pass). hunt_record cannot mint it." % status}
    r, err = _update_row(st, row_id, forbid_current=LOCKED_STATUS, status=status,
                         result=str(args.get("note", "")).strip() or " ",
                         evidence=evidence or "-")
    if err:
        return {"error": err}
    event(st["target"], "RECORD row=%s status=%s" % (row_id, status))
    return {"row": row_id, "status": status, "ok": True}


def verb_block(args, st):
    row_id = str(args.get("row", "")).strip()
    reason = str(args.get("reason", "")).strip()
    category = str(args.get("category", "")).strip()
    if category not in BLOCK_CATEGORIES:
        return {"error": "block needs a 'category', one of: %s. A guard or permission denial is NOT a blocker — "
                         "the target is reached through hunt_probe, so re-run the probe there."
                         % ", ".join("%s (%s)" % kv for kv in BLOCK_CATEGORIES.items())}
    if not reason:
        return {"error": "block needs the exact missing input in 'reason'."}
    r, err = _update_row(st, row_id, forbid_current=LOCKED_STATUS,
                         status="BLOCKED", result="BLOCKED[%s]: %s" % (category, reason))
    if err:
        return {"error": err}
    event(st["target"], "BLOCK row=%s category=%s reason=%s" % (row_id, category, reason[:120]))
    return {"row": row_id, "status": "BLOCKED", "category": category, "reason": reason}


# ------------------------------------------------------------------ static read-and-judge

def _load_candidates(st):
    """Return (candidates_list, None) or (None, err). Accepts {'candidates': [...]} or a bare list."""
    p = os.path.join(REPO, "targets", st["target"], STATIC_CANDIDATES)
    try:
        with open(p) as f:
            d = json.load(f)
    except OSError:
        return None, "no %s for %s — static read needs the scanner's candidate file." % (STATIC_CANDIDATES, st["target"])
    except Exception as e:
        return None, "cannot parse %s: %s" % (STATIC_CANDIDATES, e)
    cands = d.get("candidates") if isinstance(d, dict) else d
    if not isinstance(cands, list):
        return None, "%s has no 'candidates' list." % STATIC_CANDIDATES
    return cands, None


def _candidate_for_row(cands, row_id, surface):
    """Map a ledger row id to its candidate. Ledger ids are surface-prefixed (android -> 'and-A01');
    the candidate id is bare ('A01'). Match either spelling, never by fuzzy guess."""
    pref = (surface or "")[:3] + "-"
    bare = row_id[len(pref):] if pref != "-" and row_id.startswith(pref) else row_id
    for c in cands:
        cid = str(c.get("id", ""))
        if cid and cid in (row_id, bare):
            return c
    return None


def _target_root(st):
    return os.path.realpath(os.path.join(REPO, "targets", st["target"]))


def _resolve_anchor(st, anchor):
    """Find source files under the target tree matching `anchor`, confined to it and to source
    extensions. `anchor` is a bare name ('b.java', often ambiguous across obfuscated packages) or a
    package-relative path ('com/x/a/b.java', as correlate.py now stores) matched as a path SUFFIX.
    Never guesses: returns the match list and the caller disambiguates with an explicit `path` that
    must be one of these. Returns (matches, None) or (None, err). matches: target-relative paths, capped."""
    anchor = (anchor or "").replace("\\", "/")
    parts = anchor.split("/")
    if not anchor or anchor.startswith("/") or any(p in ("", ".", "..") for p in parts):
        return None, "anchor must be a bare filename or a relative path without '..' or empty segments."
    basename = parts[-1]
    suffix = "/" + anchor
    root = _target_root(st)
    rroot = os.path.realpath(REPO)   # realpath both sides (macOS /var -> /private/var) so relpath is clean
    hits = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if not d.startswith(".")]
        if basename in fns:
            full = os.path.realpath(os.path.join(dp, basename))
            if (full.startswith(root + os.sep) and full.lower().endswith(STATIC_EXTS)
                    and (len(parts) == 1 or full.replace(os.sep, "/").endswith(suffix))):
                hits.append(os.path.relpath(full, rroot))
                if len(hits) > ANCHOR_MATCH_CAP:
                    return None, ("anchor %r matches >%d files in the target tree — too ambiguous to "
                                  "read safely; use a package-relative anchor." % (anchor, ANCHOR_MATCH_CAP))
    return sorted(hits), None


def _window(rel_path, line):
    """Return a line-numbered window (+-STATIC_WINDOW) around `line` of a target-relative file."""
    try:
        with open(os.path.join(REPO, rel_path), errors="replace") as f:
            lines = f.read().splitlines()
    except OSError as e:
        return None, "cannot read %s: %s" % (rel_path, e)
    n = len(lines)
    line = max(1, min(line or 1, n))
    lo = max(1, line - STATIC_WINDOW)
    hi = min(n, line + STATIC_WINDOW)
    body = "\n".join("%s%d\t%s" % (">>" if i == line else "  ", i, lines[i - 1]) for i in range(lo, hi + 1))
    return {"path": rel_path, "anchor_line": line, "total_lines": n, "shown": [lo, hi], "text": body}, None


def verb_static_read(args, st):
    """Return the ANCHORED source window for a ledger row whose candidate has no dynamic oracle, so
    it can be judged on the code itself. The anchor comes from candidates.json (sink_refs / anchor_file);
    the model supplies at most a `path` to disambiguate, and only from the resolved match set. Read-only,
    confined to the target tree, source files only — never raw Bash, never an arbitrary path."""
    row_id = str(args.get("row", "")).strip()
    if not row_id:
        return {"error": "static_read needs 'row'."}
    cands, err = _load_candidates(st)
    if err:
        return {"error": err}
    c = _candidate_for_row(cands, row_id, st.get("surface"))
    if c is None:
        return {"error": "no candidate in %s maps to ledger row %s." % (STATIC_CANDIDATES, row_id)}
    # The anchors this row is allowed to read = its own sink_refs (file:line), or anchor_file at line 1.
    refs = [r for r in (c.get("sink_refs") or []) if isinstance(r, str) and r]
    if not refs and c.get("anchor_file"):
        refs = ["%s:1" % c["anchor_file"]]
    if not refs:
        return {"error": "candidate %s has no anchor (no sink_refs/anchor_file)." % c.get("id")}
    # pick the anchor: default = first; or an explicit `anchor` that must be one of this row's refs.
    want = str(args.get("anchor", "")).strip()
    if want:
        if want not in refs:
            return {"error": "anchor %r is not one of row %s's anchors %s." % (want, row_id, refs[:8])}
        chosen = want
    else:
        chosen = refs[0]
    base, _, lno = chosen.partition(":")
    try:
        line = int(lno) if lno else 1
    except ValueError:
        line = 1
    matches, err = _resolve_anchor(st, base)
    if err:
        return {"error": err}
    if not matches:
        return {"error": "anchor %r resolves to no source file under the target tree." % base}
    path = str(args.get("path", "")).strip()
    if path:
        if path not in matches:
            return {"error": "path %r is not among the resolved matches for %r — pick one of: %s"
                    % (path, base, matches[:ANCHOR_MATCH_CAP])}
        chosen_path = path
    elif len(matches) == 1:
        chosen_path = matches[0]
    else:
        return {"row": row_id, "candidate": c.get("id"), "anchor": chosen, "ambiguous": True,
                "matches": matches,
                "next": "anchor basename is ambiguous — re-call hunt_static_read with 'path' set to the "
                        "intended file from 'matches'."}
    win, err = _window(chosen_path, line)
    if err:
        return {"error": err}
    other = [r for r in refs if r != chosen]
    event(st["target"], "STATIC_READ row=%s anchor=%s path=%s" % (row_id, chosen, chosen_path))
    return {"row": row_id, "candidate": c.get("id"), "class": c.get("class"),
            "class_id": c.get("class_id"), "confidence": c.get("confidence"),
            "anchor": chosen, "other_anchors": other[:50], "other_anchor_count": len(other),
            "window": win,
            "note": "Read-and-judge. If this is a false positive -> hunt_static_close disposition=static-FP. "
                    "If it looks real, it is NOT a finding from a static read — route it back with "
                    "disposition=needs-dynamic so the probe oracle (prove-android.py) can prove it."}


def verb_static_close(args, st):
    """Record the static judgment for a no-oracle row — ONLY the two non-finding outcomes:
    static-FP (-> CLOSED-safe) or needs-dynamic (-> OPEN, back to the probe oracle). It cannot write
    CANDIDATE/CLOSED-finding and will not move a gate-held/final row. A finding still only comes from
    probe -> propose_finding -> confirm_finding; static triage never mints one."""
    row_id = str(args.get("row", "")).strip()
    disp = str(args.get("disposition", "")).strip()
    note = str(args.get("note", "")).strip()
    if not row_id or disp not in STATIC_DISPOSITIONS:
        return {"error": "static_close needs 'row' and 'disposition' in %s." % sorted(STATIC_DISPOSITIONS)}
    if not note:
        return {"error": "static_close needs a 'note' — the one-line judgment justifying the disposition."}
    status, tag = STATIC_DISPOSITIONS[disp]
    r, err = _update_row(st, row_id, forbid_current=LOCKED_STATUS,
                         status=status, result="%s(static-triage): %s" % (tag, note), evidence="-")
    if err:
        return {"error": err}
    event(st["target"], "STATIC_CLOSE row=%s disposition=%s status=%s" % (row_id, disp, status))
    return {"row": row_id, "disposition": disp, "status": status, "ok": True,
            "next": ("closed as a static false positive — no oracle, no finding." if disp == "static-FP"
                     else "reopened for the dynamic oracle — fire hunt_probe to prove or clear it.")}


def _read_verdict(bundle_rel):
    """Load a harness bundle's verdict.json (relative to REPO). Returns (dict, None) or (None, err)."""
    if not bundle_rel:
        return None, "no bundle path given."
    vj = os.path.join(REPO, bundle_rel, "verdict.json")
    if not os.path.isfile(vj):
        return None, "no verdict.json under %s — proof is a harness bundle, not an assertion." % bundle_rel
    try:
        with open(vj) as f:
            return json.load(f), None
    except Exception as e:
        return None, "cannot read bundle %s: %s" % (bundle_rel, e)


def verb_propose_finding(args, st):
    """A passing probe opens a CANDIDATE, not a finding. §3.4: a candidate is not a finding until it
    survives an independent disprove-only pass. The oracle (pass==true) gates candidacy; the verify
    pass (hunt_confirm_finding) gates the finding. The model can self-declare neither."""
    row_id = str(args.get("row", "")).strip()
    bundle_rel = str(args.get("bundle", "")).strip()
    if not row_id or not bundle_rel:
        return {"error": "propose_finding needs 'row' and 'bundle' (a path from a passing probe)."}
    b, err = _read_verdict(bundle_rel)
    if err:
        return {"error": err}
    if not b.get("pass"):
        return {"error": "bundle verdict is NOT passing (%r) — not even a candidate. The oracle, not you, decides."
                % b.get("verdict")}
    r, err = _update_row(st, row_id, status="CANDIDATE",
                         result="CANDIDATE: " + str(b.get("verdict", "")),
                         evidence=bundle_rel)
    if err:
        return {"error": err}
    event(st["target"], "PROPOSE_FINDING row=%s bundle=%s verdict=%s" % (row_id, bundle_rel, b.get("verdict")))
    return {"row": row_id, "status": "CANDIDATE", "verdict": b.get("verdict"), "bundle": bundle_rel,
            "next": "NOT a finding yet. Spawn the adversarial disprove-only subagent (see "
                    "rig/verify/DISPROVE.md): it independently REPRODUCES this and runs the per-surface "
                    "benign-explanation controls, then calls hunt_confirm_finding with those bundle "
                    "paths. hunt_confirm_finding derives survived mechanically — you cannot assert it."}


# ---- VRT severity (mechanism, not the model's claim) --------------------------------------------
# The FLOOR is derived from what the oracle already proved (surface + verdict class + identity
# booleans). A proven escalation CHAIN (an independent passing chain_bundle) raises it to the
# surface's known ceiling. Without that artifact severity stays at the floor and the caller is told
# which bundle would raise it. The human sets the final VRT by impact; this is a defensible
# provisional floor, never a self-asserted P1.
_SEV_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5}

_VRT_TOP = {  # realistic ceiling a PROVEN chain unlocks per surface
    "api":     ("P1", "chained to account takeover or sensitive data at scale"),
    "web":     ("P2", "chained to session/credential theft (-> ATO)"),
    "android": ("P2", "chained to credential/token theft or a protected action"),
    "agentic": ("P1", "chained to account/data compromise or unauthorized fund/credential movement"),
    "ssrf":    ("P1", "chained to cloud metadata / IAM credentials, an internal service, or RCE"),
    "auth":    ("P1", "chained to full account takeover (logged in as the victim) / admin / at scale"),
}


def _vrt_floor(surface, verdict, cand):
    v = (verdict or "").upper()
    if surface == "ssrf":
        return ("P4", "server-attributable SSRF (OOB/reflected); internal/metadata impact not yet demonstrated")
    if surface == "auth":
        if "BROKEN-AUTH" in v:
            return ("P2", "victim resource reachable with no credential")
        if "BYPASS" in v or "EXFIL" in v:
            return ("P2", "forged/obtained credential reached a victim-scoped resource")
        return ("P3", "authentication weakness without demonstrated victim access")
    if surface == "api":
        if "BROKEN-AUTH" in v or "UNAUTH" in v:
            return ("P2", "unauthenticated access to a protected object")
        if any(w in v for w in ("WRITE", "BFLA", "DELETE", "MODIF", "UPDATE")):
            return ("P2", "cross-user write/modify (BFLA / BOLA-write)")
        if any(w in v for w in ("CONFIRMED", "BOLA", "IDOR", "READ")):
            return ("P3", "cross-user read of another user's object")
        return ("P4", "access-control anomaly, cross-user impact not demonstrated")
    if surface == "web":
        return ("P3", "script execution in a victim browser context (XSS)")
    if surface == "android":
        return ("P3", "exported-component / IPC exposure reachable by a local app")
    if surface == "agentic":
        return ("P2", "injected instruction drove a state-changing agent action")
    return ("P4", "unclassified surface")


def vrt_rating(surface, cand, chain_proven):
    """Provisional VRT floor derived from artifacts; raised to the surface ceiling only by a proven
    chain. chain_proven must already fold in survived (a refuted candidate is never a finding)."""
    floor_sev, floor_why = _vrt_floor(surface, cand.get("verdict"), cand)
    top_sev, top_why = _VRT_TOP.get(surface, (floor_sev, ""))
    out = {"severity": floor_sev, "floor": floor_sev, "rationale": floor_why,
           "raised_by_chain": False,
           "note": "provisional floor — the human sets final VRT by demonstrated impact."}
    higher = _SEV_RANK.get(top_sev, 9) < _SEV_RANK.get(floor_sev, 9)
    if chain_proven and higher:
        out["severity"] = top_sev
        out["raised_by_chain"] = True
        out["rationale"] = "%s; escalation proven by chain_bundle (%s)" % (floor_why, top_why)
    elif higher:
        out["raises"] = ("supply a passing chain_bundle proving escalation (%s) to raise this to %s"
                         % (top_why, top_sev))
    return out


def _did_not_run(v):
    """A bundle that records a blocked / unrun oracle (no device, no companion) is not a negative."""
    return (str(v.get("status", "")).upper() == "BLOCKED" or str(v.get("verdict", "")).upper() == "BLOCKED"
            or bool(v.get("blocker")))


def verb_confirm_finding(args, st):
    """§3.4 gate: promote a CANDIDATE to a finding ONLY if it survives the adversarial pass, judged
    from ARTIFACTS, not claims. Requires an independent reproduce bundle (pass==true, same surface)
    and, for api/IDOR, a re-scope CONTROL bundle proving the endpoint is not merely echoing the
    caller's own data (A requesting A's OWN object must NOT contain B's marker). survived is derived
    here; a refuted candidate is closed SAFE. Writes disprove.json into the candidate bundle."""
    row_id = str(args.get("row", "")).strip()
    cand_rel = str(args.get("candidate_bundle", "")).strip()
    repro_rel = str(args.get("reproduce_bundle", "")).strip()
    ctrl_rel = str(args.get("control_bundle", "")).strip()
    chain_rel = str(args.get("chain_bundle", "")).strip()
    surface = _oracle_surface(st)
    if not row_id or not cand_rel or not repro_rel:
        return {"error": "confirm_finding needs 'row', 'candidate_bundle', and an independent "
                         "'reproduce_bundle' (a fresh passing probe of the same object)."}
    cand, err = _read_verdict(cand_rel)
    if err:
        return {"error": "candidate: " + err}
    if not cand.get("pass"):
        return {"error": "candidate bundle is not passing (%r) — nothing to confirm." % cand.get("verdict")}

    checks, refutations = [], []
    # (1) independent reproduction — the finding is not a one-off
    repro, err = _read_verdict(repro_rel)
    if err:
        return {"error": "reproduce: " + err}
    reproduced = bool(repro.get("pass"))
    checks.append({"name": "reproduced", "bundle": repro_rel, "cleared": reproduced})
    if not reproduced:
        refutations.append("did not reproduce on an independent re-run (%r)" % repro.get("verdict"))

    # (2) per-surface benign-explanation controls
    if surface == "api":
        if not ctrl_rel:
            return {"error": "api/IDOR confirm needs a 'control_bundle': probe A's OWN object with B's "
                             "marker as expect_marker. It clears iff A's own response lacks B's marker "
                             "(rules out 'the endpoint just echoes the caller's data / re-scoped to A')."}
        ctrl, err = _read_verdict(ctrl_rel)
        if err:
            return {"error": "control: " + err}
        a_ident = (ctrl.get("identities") or {}).get("A_attacker") or {}
        # cleared iff A, fetching A's own object, did NOT see B's marker
        control_cleared = a_ident.get("marker_present") is False
        checks.append({"name": "re-scope control (A's own object lacks B's marker)",
                       "bundle": ctrl_rel, "cleared": control_cleared})
        if not control_cleared:
            refutations.append("re-scope control did NOT clear: A's own object still showed B's marker "
                               "(marker_present=%r) — likely a benign echo/re-scope, not cross-user access"
                               % a_ident.get("marker_present"))
    elif surface == "android":
        # Negative control (2026-12-02): the same entry point fired with the attacker-controlled input
        # removed or replaced by a benign value. If the proof marker STILL appears, the app does that on
        # its own (or the marker is generic) and the candidate is refuted. A control that did not RUN
        # (no device, blocked) proves nothing either way: refuse, leaving the row CANDIDATE.
        if not ctrl_rel:
            return {"error": "android confirm needs a 'control_bundle': fire the SAME entry point with the "
                             "attacker-controlled input removed or set to a benign value. It clears iff that "
                             "control does NOT pass (the marker needs the attacker input)."}
        ctrl, err = _read_verdict(ctrl_rel)
        if err:
            return {"error": "control: " + err}
        if _did_not_run(ctrl):
            return {"error": "control bundle %s did not run (%s) — it proves nothing. Re-fire it with the "
                             "device attached; the row stays CANDIDATE." % (ctrl_rel, ctrl.get("blocker")
                                                                            or ctrl.get("verdict"))}
        control_cleared = ctrl.get("pass") is False
        checks.append({"name": "negative control (same entry, attacker input removed: marker must vanish)",
                       "bundle": ctrl_rel, "cleared": control_cleared})
        if not control_cleared:
            refutations.append("negative control PASSED: the marker appears without the attacker input — "
                               "the app does this on its own, not because of the injected value")
    else:
        checks.append({"name": "per-surface controls (reproduce-only for %s — richer controls are a "
                                "planned refinement)" % surface, "bundle": None, "cleared": True})

    # (3) optional escalation chain — a proven chain_bundle raises the VRT floor; the model's word never does
    chain_proven = False
    if chain_rel:
        ch, cerr = _read_verdict(chain_rel)
        if cerr:
            return {"error": "chain: " + cerr}
        chain_proven = bool(ch.get("pass"))
        checks.append({"name": "escalation chain (raises VRT)", "bundle": chain_rel, "cleared": chain_proven})

    survived = not refutations
    vrt = vrt_rating(surface, cand, chain_proven and survived)
    disprove = {"surface": surface, "candidate_bundle": cand_rel, "verdict": cand.get("verdict"),
                "survived": survived, "vrt": vrt, "checks": checks, "refutations": refutations,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
    try:
        with open(os.path.join(REPO, cand_rel, "disprove.json"), "w") as f:
            json.dump(disprove, f, indent=2)
    except OSError:
        pass

    if survived:
        r, err = _update_row(st, row_id, status="CLOSED-finding",
                             result="FINDING (verify-survived) [%s]: %s" % (vrt["severity"], cand.get("verdict", "")),
                             evidence=cand_rel)
        if err:
            return {"error": err}
        event(st["target"], "CONFIRM_FINDING row=%s SURVIVED vrt=%s bundle=%s" % (row_id, vrt["severity"], cand_rel))
        return {"row": row_id, "status": "CLOSED-finding", "survived": True,
                "verdict": cand.get("verdict"), "bundle": cand_rel, "checks": checks, "vrt": vrt,
                "next": "Now the human + the VRT report (a SEPARATE session). Severity above is a "
                        "provisional floor you must justify by demonstrated impact; %s Stop at PoC."
                        % (("raise it with a proven chain — " + vrt["raises"]) if vrt.get("raises")
                           else "chain already folded in." if vrt.get("raised_by_chain") else "")}
    r, err = _update_row(st, row_id, status="CLOSED-safe",
                         result="REFUTED by verify pass: " + "; ".join(refutations))
    if err:
        return {"error": err}
    event(st["target"], "CONFIRM_FINDING row=%s REFUTED bundle=%s" % (row_id, cand_rel))
    return {"row": row_id, "status": "CLOSED-safe", "survived": False,
            "refutations": refutations, "checks": checks,
            "next": "Candidate did NOT survive the disprove pass — closed SAFE (a false positive killed "
                    "before the human saw it). This is the system working."}


VERBS = {
    "hunt_enumerate": (verb_enumerate, "List the actionable attack surface (OPEN/TESTING ledger rows) for "
                       "the armed target+surface. Optionally seed new OPEN rows from locally-derived "
                       "candidates (ideas only — never sends a request)."),
    "hunt_probe": (verb_probe, "Fire ONE scope-checked test on the ARMED surface, dispatched to that "
                   "surface's oracle: api -> prove-idor.py (same object as owner B / attacker A / unauth, "
                   "marker-diffed: CONFIRMED BOLA / BROKEN-AUTH / NOT CONFIRMED); web -> prove.py (headless "
                   "XSS execution proof); android -> prove-android.py (reproduce an IPC class on-device via "
                   "adb, a companion apk, or a frida hook for pre-transport interception on sinks with no "
                   "adb/companion surface); agentic -> prove-agentic.py (MANUAL relay: a human drives the "
                   "live assistant, the oracle adjudicates the captured artifacts — the one mechanical pass is an "
                   "OOB listener hit for expect_marker; echo/render/clickable never auto-pass); ssrf -> prove-ssrf.py "
                   "(fire one request at the in-scope endpoint; pass on a server-attributable OOB callback or marker "
                   "reflection); auth -> prove-auth.py (request a victim resource with a forged/obtained credential; "
                   "pass if B's marker returns where unauth cannot, or an OOB reset-token exfil fires). Returns the verdict "
                   "+ bundle PATH (api also: per-identity status/marker booleans); a missing device returns "
                   "blocked+blocker. Never returns raw bodies."),
    "hunt_record": (verb_record, "Record a row outcome in the coverage ledger + event log (status: OPEN / "
                    "TESTING / CLOSED-safe). CLOSED-safe only after a hunt_probe of THAT row ran and did not pass: "
                    "evidence defaults to the row's latest probe bundle. CANDIDATE / CLOSED-finding come only "
                    "from the finding verbs; BLOCKED only from hunt_block."),
    "hunt_block": (verb_block, "Mark a ledger row BLOCKED because a HUMAN must supply something: category is one "
                   "of needs-second-account, needs-credential, needs-human-step, needs-egress, needs-device, "
                   "no-oracle, oos-attacker-model, plus the exact missing input in 'reason'. A guard/permission "
                   "denial is not a blocker."),
    "hunt_static_read": (verb_static_read, "Read the ANCHORED source window for a row whose candidate has no "
                         "dynamic oracle for this surface (e.g. an android C12/C13 regex hit on a UI resource that "
                         "prove-android.py would only re-BLOCK), so it can be judged on the code itself. The anchor "
                         "(file:line) comes from candidates.json, NOT from you; you may pass a `path` only to pick "
                         "among resolved matches when the basename is ambiguous (candidates.json stores bare names). "
                         "Read-only, confined to the target tree, source files only. Then disposition it with "
                         "hunt_static_close — this verb never writes the ledger."),
    "hunt_static_close": (verb_static_close, "Record the static judgment for a no-oracle row — ONLY static-FP "
                          "(-> CLOSED-safe) or needs-dynamic (-> OPEN, routed back to hunt_probe). It CANNOT write "
                          "CANDIDATE/CLOSED-finding and will not move a gate-held/final row: static triage kills a "
                          "false positive or defers to the oracle, it never mints a finding. A finding still comes "
                          "only from probe -> propose_finding -> confirm_finding."),
    "hunt_propose_finding": (verb_propose_finding, "Open a CANDIDATE for a row — accepted ONLY when the named "
                             "harness bundle's verdict is passing. NOT a finding yet: it must then survive the "
                             "adversarial disprove pass via hunt_confirm_finding. The oracle decides candidacy, not you."),
    "hunt_confirm_finding": (verb_confirm_finding, "§3.4 adversarial verify gate: promote a CANDIDATE to a finding "
                             "ONLY if it survives an independent disprove pass, judged from ARTIFACTS. Needs a "
                             "reproduce_bundle (fresh passing probe) and a control_bundle for api (A's OWN "
                             "object probed with B's marker — clears iff A's own data lacks B's marker) and android "
                             "(same entry point, attacker input removed or benign — clears iff it does not pass; a "
                             "blocked control is refused, not counted). survived is "
                             "derived here; a refuted candidate is auto-closed SAFE. You cannot assert survival. A "
                             "mechanical VRT severity floor is derived from the surface+verdict; an optional passing "
                             "chain_bundle raises it to the surface ceiling (the human sets final severity by impact)."),
}


# ------------------------------------------------------------------ MCP stdio (JSON-RPC 2.0)

def tool_schema():
    def s(name, desc):
        base = {"name": name, "description": desc, "inputSchema": {"type": "object", "properties": {}}}
        p = base["inputSchema"]["properties"]
        if name == "hunt_enumerate":
            p["candidates"] = {"type": "array", "description": "optional new OPEN rows to seed",
                               "items": {"type": "object"}}
        elif name == "hunt_probe":
            p.update({
                "row": {"type": "string", "description": "ledger row id this probe tests (e.g. A07)"},
                "label": {"type": "string", "description": "short evidence label (e.g. bola-orders)"},
                "expect_marker": {"type": "string",
                                  "description": "success marker: api=string identifying B's object; "
                                                 "web=substring expected in the dialog AND the reflection canary — "
                                                 "supply a unique token and the oracle reports whether it reflected, in what "
                                                 "context (html/attr/js/url) and which of < > \" ' survived next to it (Phase 1-2 "
                                                 "recon in the signal block); android=substring in captured proof"},
                # --- api (IDOR/BOLA) ---
                "url": {"type": "string", "description": "api/web: target URL (api: carrying B's object id)"},
                "method": {"type": "string", "default": "GET", "description": "api: HTTP method"},
                "a_header": {"type": "array", "items": {"type": "string"},
                             "description": "api: attacker A auth header(s), 'Name: Value'"},
                "b_header": {"type": "array", "items": {"type": "string"},
                             "description": "api: owner/victim B auth header(s)"},
                "extra_header": {"type": "array", "items": {"type": "string"},
                                 "description": "api: sent on ALL identities (e.g. traffic-id); web: extra request header"},
                "body": {"type": "string", "description": "api: request body"},
                "content_type": {"type": "string", "description": "api: body content-type"},
                "confirm_url": {"type": "string", "description": "api: blind write/DELETE, re-read as B to confirm"},
                "insecure": {"type": "boolean", "description": "api: localhost/practice only; ignored for public hosts"},
                # --- web (XSS execution) ---
                "hash": {"type": "string", "description": "web: URL #fragment payload for DOM XSS"},
                # --- graphql (schema abuse; reuses url/a_header/b_header/expect_marker/oob_marker/listener_log) ---
                "gql_class": {"type": "string",
                              "description": "graphql: abuse class id or name — introspection/GQL-R1, graphiql/GQL-R2, "
                                             "suggestions/GQL-R3, stacktrace/GQL-R4, batch/GQL-D1, alias/GQL-D2, "
                                             "bola/GQL-A1, bfla/GQL-A2, injection/GQL-I1, ssrf/GQL-S1"},
                "query": {"type": "string",
                          "description": "graphql: the GraphQL operation to send (for bola/bfla/injection/ssrf/stacktrace); "
                                         "bola sends it as A, B and unauth and diffs expect_marker"},
                # --- android (IPC class on-device) ---
                "klass": {"type": "string",
                          "description": "android: vuln class id (e.g. C9_provider_traversal, C8_deser_extras)"},
                "poc": {"type": "string",
                        "description": "android: exactly ONE device command starting with am or content, e.g. "
                                       "\"am start -a ... -d '...'\" or \"content read --uri '...'\". No chaining "
                                       "(; && |), redirection or $( ); logcat / pm / install / shell are refused "
                                       "(oracle_note bad-input)"},
                "pkg": {"type": "string", "description": "android: victim package (pure-IPC scope note)"},
                "pull": {"type": "string", "description": "android: device path to adb pull as proof"},
                "oob": {"type": "boolean", "description": "android: check the OOB listener.log for a callback"},
                "host": {"type": "string", "description": "android: program host for the scope gate on network-reachable classes"},
                "companion_apk": {"type": "string", "description": "android: prebuilt attacker APK for companion-app classes"},
                "launch": {"type": "string", "description": "android: companion launch cmd, e.g. 'am start -n pkg/.Evil'"},
                "frida_script": {"type": "string",
                                 "description": "android: path to a frida JS hook; captures send() output as proof via "
                                                "pre-transport interception (reads the app's own call args/URL before "
                                                "any request leaves the device) — for sinks with no adb/companion PoC "
                                                "surface (e.g. an obfuscated internal HTTP-client method). No live "
                                                "network request is made by the capture itself."},
                "frida_pkg": {"type": "string", "description": "android: package to spawn/attach frida on (default: pkg)"},
                "frida_trigger": {"type": "string",
                                  "description": "android: adb shell command to fire AFTER the frida hooks attach "
                                                 "(e.g. the 'am start' deeplink that exercises the hooked sink); "
                                                 "falls back to 'poc' if omitted"},
                "frida_window": {"type": "number", "description": "android: seconds to capture frida output after the trigger (default 6)"},
                "frida_attach": {"type": "boolean", "description": "android: attach to an already-running process instead of spawning fresh"},
                # --- agentic (manual relay; oracle adjudicates captured artifacts) ---
                "asset_url": {"type": "string",
                              "description": "agentic: the in-scope assistant/asset URL (scope-gated)"},
                "listener_log": {"type": "string",
                                 "description": "agentic: path to the OOB listener.log to adjudicate for expect_marker "
                                                "(default rig/verify/listener.log); an OOB hit is the one mechanical pass"},
                "transcript": {"type": "string",
                               "description": "agentic: path to the captured chat transcript, copied into the bundle as context"},
                # --- ssrf (OOB/reflection) --- (reuses url/method/body/content_type/extra_header/expect_marker/listener_log/insecure)
                # expect_marker here = the unique OOB subdomain/token the server must call back and/or the string reflected.
                # --- auth (forged / illegitimate credential reaches a victim resource) ---
                "forged_header": {"type": "array", "items": {"type": "string"},
                                  "description": "auth: the FORGED / illegitimately-obtained credential header, 'Name: Value' (repeatable)"},
                "baseline_header": {"type": "array", "items": {"type": "string"},
                                    "description": "auth: optional control — a LEGIT but different attacker A credential"},
                "oob_marker": {"type": "string",
                               "description": "auth: optional OOB marker (reset-token/credential exfil) to look for in the listener"},
            })
            base["inputSchema"]["required"] = ["row", "label"]
        elif name == "hunt_record":
            p.update({"row": {"type": "string"}, "status": {"type": "string"},
                      "note": {"type": "string"}, "evidence": {"type": "string"}})
            base["inputSchema"]["required"] = ["row", "status"]
        elif name == "hunt_block":
            p.update({"row": {"type": "string"},
                      "category": {"type": "string", "enum": sorted(BLOCK_CATEGORIES)},
                      "reason": {"type": "string"}})
            base["inputSchema"]["required"] = ["row", "category", "reason"]
        elif name == "hunt_static_read":
            p.update({"row": {"type": "string", "description": "ledger row id to read (e.g. and-A13)"},
                      "anchor": {"type": "string",
                                 "description": "optional: one of the row's own anchors ('file:line') to read; "
                                                "default = the candidate's first sink_ref"},
                      "path": {"type": "string",
                               "description": "optional: when the anchor basename is ambiguous, the target-relative "
                                              "file to read, chosen from a prior call's 'matches' (must be one of them)"}})
            base["inputSchema"]["required"] = ["row"]
        elif name == "hunt_static_close":
            p.update({"row": {"type": "string"},
                      "disposition": {"type": "string", "enum": ["static-FP", "needs-dynamic"],
                                      "description": "static-FP -> CLOSED-safe; needs-dynamic -> OPEN (back to hunt_probe)"},
                      "note": {"type": "string", "description": "one-line judgment justifying the disposition"}})
            base["inputSchema"]["required"] = ["row", "disposition", "note"]
        elif name == "hunt_propose_finding":
            p.update({"row": {"type": "string"}, "bundle": {"type": "string",
                      "description": "path from a passing probe (opens a CANDIDATE, not a finding)"}})
            base["inputSchema"]["required"] = ["row", "bundle"]
        elif name == "hunt_confirm_finding":
            p.update({"row": {"type": "string"},
                      "candidate_bundle": {"type": "string", "description": "the passing bundle from hunt_propose_finding"},
                      "reproduce_bundle": {"type": "string",
                                           "description": "an INDEPENDENT fresh probe bundle reproducing the result (pass==true)"},
                      "control_bundle": {"type": "string",
                                         "description": "api/IDOR: a probe of A's OWN object with B's marker as "
                                                        "expect_marker; clears iff A's own response lacks B's marker. "
                                                        "android: the same entry point with the attacker input removed "
                                                        "or benign; clears iff it does NOT pass"},
                      "chain_bundle": {"type": "string",
                                       "description": "optional: an INDEPENDENT passing bundle proving escalation "
                                                      "(e.g. the IDOR primitive chained to ATO). Raises the derived "
                                                      "VRT severity from the mechanical floor to the surface ceiling; "
                                                      "absent it, severity stays at the floor. Your word never raises it."}})
            base["inputSchema"]["required"] = ["row", "candidate_bundle", "reproduce_bundle"]
        return base
    return [s(n, d) for n, (_fn, d) in VERBS.items()]


def dispatch_call(name, arguments):
    if name not in VERBS:
        return {"error": "unknown tool %s" % name}
    st, err = require_running()
    if err:
        return {"error": "[kernel] %s" % err}
    fn = VERBS[name][0]
    try:
        return fn(arguments or {}, st)
    except Exception as e:                       # fail closed with an actionable message, never crash the server
        return {"error": "%s: %s" % (type(e).__name__, e)}


def handle(msg):
    """Return a JSON-RPC response dict, or None for a notification."""
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hunt_mcp", "version": "0.1.0"}}}
    if method in ("notifications/initialized", "initialized"):
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": tool_schema()}}
    if method == "tools/call":
        params = msg.get("params") or {}
        out = dispatch_call(params.get("name"), params.get("arguments"))
        is_err = isinstance(out, dict) and "error" in out
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
            "isError": bool(is_err)}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": "method not found: %s" % method}}
    return None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
