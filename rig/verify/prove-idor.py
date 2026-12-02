#!/usr/bin/env python3
"""prove-idor.py — the IDOR/BOLA EXIT adapter for the hunter rig.

The rig's exit precondition: no finding until a cross-account access is REPRODUCED into an
evidence bundle. prove.py does that for XSS (headless execution). This does it for access
control: issue the SAME object request as the owner (B), the attacker (A), and unauthenticated,
body-diff, and decide CONFIRMED / NOT-CONFIRMED / BROKEN-AUTH.

Verdict is marker-based (sound, no guessing): you supply --expect-marker, a string that uniquely
identifies B's object (B's email, plate, order #, report body...). If it appears in A's response,
A read B's object across the authorization boundary = BOLA.

Stdlib only (urllib) — no pip, dodges the Py3.14 wheel caveat. Reuses scope-gate/scope.py as the
ENTRY gate. Single requests only (RoE: light, no enumeration here — that's the operator's capped job).

Usage:
  prove-idor.py --url "https://t/api/orders/<B-id>" --name <target> --label bola-orders \
      --method GET --a-header 'Authorization: Bearer <JWT_A>' --b-header 'Authorization: Bearer <JWT_B>' \
      --expect-marker 'victimB@bugcrowdninja.com' [--body '{"x":1}'] [--content-type application/json] \
      [--extra-header 'Skyscanner-Security: Bugcrowd'] [--scope f --oos f] [--insecure] \
      [--confirm-url "https://t/api/orders/<B-id>"]   # for blind write/DELETE: re-read as B afterwards
"""
import argparse, json, os, re, ssl, subprocess, sys, time
import urllib.request, urllib.error
from urllib.parse import urlparse
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
RIG = os.path.dirname(HERE)
WS = os.environ.get("RIG_REPO") or os.path.dirname(RIG)   # honor the rig sandbox var (kernel convention)
SCOPE_GATE = os.path.join(RIG, "scope-gate", "scope.py")
MAXBODY = 4000  # cap captured bodies (PII guard + tidy bundles)
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def is_local(url):
    """Only localhost/practice may use unverified TLS. A live target's TLS is NEVER weakened."""
    h = (urlparse(url).hostname or "").lower()
    return h in LOCAL_HOSTS or h.endswith(".localhost")


def _status_class(st):
    if not st:
        return "other"
    c = st // 100
    return "%dxx" % c if 1 <= c <= 5 else "other"


# Error-signature classes (most specific first). Scanned in the ORACLE over A's body; only the
# ENUM code escapes (the MCP sanitizer re-coerces it against _ERROR_SIG). Steers a follow-up row
# (a stacktrace/SQL error to the attacker is its own lead); it never becomes evidence.
_ERR_PATTERNS = [
    ("stacktrace", re.compile(r"traceback \(most recent call|\n\s*at [\w.$]+\(|exception in thread|\.(java|py|rb|go):\d|goroutine \d+ \[", re.I)),
    ("sql",        re.compile(r"sql syntax|sqlexception|sqlstate|ora-\d{4,5}|syntax error at or near|you have an error in your sql|pg::|unterminated quoted string", re.I)),
    ("auth",       re.compile(r"unauthorized|forbidden|invalid (token|credentials|signature)|access denied|jwt (expired|malformed|invalid)", re.I)),
    ("ratelimit",  re.compile(r"rate limit|too many requests|throttl", re.I)),
]


def _error_signature(body, status):
    b = body or ""
    for name, pat in _ERR_PATTERNS:
        if pat.search(b):
            return name
    if status and 500 <= status < 600:     # status-based fallback only when no text signature
        return "server"
    return "none"


def _unexpected_fields(a_body, b_body):
    """A's JSON carries top-level keys B's does NOT — the attacker response leaked extra structure
    (a BOPLA / mass-assignment steer). Complement of structural_match's equal-key-set check."""
    try:
        a, b = json.loads(a_body), json.loads(b_body)
    except Exception:
        return False
    if not (isinstance(a, dict) and isinstance(b, dict)):
        return False
    return bool(set(a.keys()) - set(b.keys()))


def _same_json_shape(a_body, b_body):
    """Pinned A-vs-B structural compare: do both parse as JSON objects with the SAME top-level keys?
    (Re-scoped data = same shape, different values — a strong 'false positive' steer.)"""
    try:
        a, b = json.loads(a_body), json.loads(b_body)
    except Exception:
        return False
    if not (isinstance(a, dict) and isinstance(b, dict)):
        return False
    return set(a.keys()) == set(b.keys())


def build_signal(results, marker):
    """The RAW steering block (DESIGN §12.3) — the oracle sees the bodies; the MCP layer's
    sanitize_signal() bounds this to enums/buckets/bools before the model ever sees it."""
    A, B, U = results["A_attacker"], results["B_owner"], results["unauth"]
    ab, bb, ub = A.get("body") or "", B.get("body") or "", U.get("body") or ""
    return {
        "marker_map": {marker: bool(A.get("marker_present"))},   # did attacker A see B's marker?
        "status_class": _status_class(A.get("status")),
        "a_matches_b": ab == bb,                                 # A re-read B's exact object
        "a_matches_unauth": ab == ub,                            # auth made no difference
        "identity_response_equal": ab == bb == ub,               # endpoint fully identity-blind
        "body_len": len(ab),                                     # sanitizer -> pow2 bucket
        "body_len_delta": len(ab) - len(bb),                     # sanitizer -> sign
        "structural_match": _same_json_shape(ab, bb),
        "error_signature": _error_signature(ab, A.get("status")),
        "unexpected_fields_present": _unexpected_fields(ab, bb),
    }


def scope_gate(url, scope, oos):
    """ENTRY precondition. Returns True on GREEN/confirmed. Localhost => scope.py auto-greens."""
    if not os.path.exists(SCOPE_GATE):
        print("[!] scope-gate not found; refusing to proceed on a live target.", file=sys.stderr)
        return False
    cmd = [sys.executable, SCOPE_GATE, url]
    if scope: cmd += ["--scope", scope]
    if oos: cmd += ["--oos", oos]
    r = subprocess.run(cmd, capture_output=True, text=True)
    sys.stderr.write(r.stdout + r.stderr)
    return r.returncode == 0


def send(url, method, headers, body, insecure):
    """One request. Returns (status, body_text, err)."""
    data = body.encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method.upper())
    for k, v in headers.items():
        if v is not None:
            req.add_header(k, v)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, timeout=25, context=ctx) as resp:
            return resp.status, resp.read(MAXBODY * 4).decode("utf-8", "replace"), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(MAXBODY * 4).decode("utf-8", "replace"), None
    except Exception as e:
        return None, "", str(e)


def parse_headers(pairs):
    out = {}
    for p in pairs or []:
        if ":" not in p:
            print(f"[!] bad --*-header {p!r} (need 'Name: Value')", file=sys.stderr); sys.exit(2)
        k, v = p.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def load_secrets(path):
    """Read a gitignored KEY=VALUE creds/ids file. Values may contain spaces
    (e.g. 'Bearer eyJ...'); surrounding quotes are stripped; '#' lines ignored.
    Returns {} if path is falsy/missing. Values are NEVER printed."""
    d = {}
    if not path or not os.path.exists(path):
        return d
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            if k:
                d[k] = v
    return d


def expand(s, vars):
    """Substitute ${KEY} placeholders from vars (JSON-safe: only the ${...} form)."""
    if not isinstance(s, str):
        return s
    for k, v in vars.items():
        s = s.replace("${%s}" % k, v)
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="target URL carrying B's object id")
    ap.add_argument("--name", required=True, help="target name -> targets/<name>/evidence/")
    ap.add_argument("--label", required=True)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--a-header", action="append", help="attacker auth header (repeatable)")
    ap.add_argument("--b-header", action="append", help="owner/victim auth header (repeatable)")
    ap.add_argument("--extra-header", action="append", help="sent on ALL identities (e.g. traffic-ID header)")
    ap.add_argument("--expect-marker", required=True, help="string uniquely identifying B's object")
    ap.add_argument("--body", default=None)
    ap.add_argument("--content-type", default="application/json")
    ap.add_argument("--confirm-url", default=None, help="blind write/DELETE: re-read as B to confirm effect")
    ap.add_argument("--scope"); ap.add_argument("--oos")
    ap.add_argument("--secrets", help="gitignored KEY=VALUE creds/ids file: fills a/b headers from "
                    "A_AUTH/B_AUTH (A_AUTH_PLATFORM/B_AUTH_PLATFORM for *.dlcmemo.eu) and expands "
                    "${KEY} in --url/--expect-marker/--body/--confirm-url. Values never printed.")
    ap.add_argument("--insecure", action="store_true",
                    help="skip TLS verify — localhost/practice labs ONLY; ignored (verify stays on) for any public host")
    a = ap.parse_args()

    # Autonomous creds: load the gitignored secrets file, expand ${KEY} placeholders, and fill
    # the A/B auth headers from it — so the operator/MCP never passes raw tokens on the cmdline.
    secrets = load_secrets(a.secrets)
    if secrets:
        a.url = expand(a.url, secrets)
        a.expect_marker = expand(a.expect_marker, secrets)
        a.body = expand(a.body, secrets)
        a.confirm_url = expand(a.confirm_url, secrets)
        host = (urlparse(a.url).hostname or "").lower()
        is_platform = host.endswith("dlcmemo.eu")
        def _pick(pfx):
            if is_platform and secrets.get(pfx + "_AUTH_PLATFORM"):
                return secrets[pfx + "_AUTH_PLATFORM"]
            return secrets.get(pfx + "_AUTH")
        if not a.a_header and _pick("A"):
            a.a_header = ["Authorization: " + _pick("A")]
        if not a.b_header and _pick("B"):
            a.b_header = ["Authorization: " + _pick("B")]

    if not scope_gate(a.url, a.scope, a.oos):
        print("RED: scope gate did not confirm. Stop.", file=sys.stderr); sys.exit(3)

    allow_insecure = a.insecure and is_local(a.url)
    if a.insecure and not allow_insecure:
        print("[!] --insecure ignored: target is not localhost/practice; TLS verification stays ON.", file=sys.stderr)

    extra = parse_headers(a.extra_header)
    base = dict(extra)
    if a.body is not None:
        base["Content-Type"] = a.content_type
    h_a = {**base, **parse_headers(a.a_header)}
    h_b = {**base, **parse_headers(a.b_header)}

    results = {}
    for who, hdrs in (("B_owner", h_b), ("A_attacker", h_a), ("unauth", base)):
        st, bd, err = send(a.url, a.method, hdrs, a.body, allow_insecure)
        results[who] = {"status": st, "error": err, "body": bd[:MAXBODY],
                        "body_truncated": len(bd) > MAXBODY, "marker_present": a.expect_marker in bd}
        time.sleep(0.5)  # be gentle

    A, U = results["A_attacker"], results["unauth"]
    a_ok = (A["status"] or 0) < 400 and A["marker_present"]
    u_ok = (U["status"] or 0) < 400 and U["marker_present"]
    if u_ok:
        verdict = "BROKEN-AUTH (unauthenticated request reached B's object — worse than BOLA)"
        passed = True
    elif a_ok:
        verdict = "CONFIRMED BOLA (attacker A read B's object across the authz boundary)"
        passed = True
    elif (A["status"] or 0) < 400 and not A["marker_present"]:
        verdict = "NOT CONFIRMED (A got 2xx but B's marker absent — likely re-scoped to A = false positive)"
        passed = False
    else:
        verdict = f"NOT CONFIRMED (A status {A['status']}; try the Phase-4 bypass ladder)"
        passed = False

    confirm = None
    if a.confirm_url:
        st, bd, err = send(a.confirm_url, "GET", h_b, None, a.insecure and is_local(a.confirm_url))
        confirm = {"status": st, "error": err, "marker_present": a.expect_marker in bd, "body": bd[:MAXBODY]}

    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(WS, "targets", a.name, "evidence", f"{a.label}-{ts}")
    os.makedirs(outdir, exist_ok=True)
    bundle = {"tool": "prove-idor.py", "url": a.url, "method": a.method, "label": a.label,
              "target": a.name, "expect_marker": a.expect_marker, "utc": ts,
              "verdict": verdict, "pass": passed, "identities": results, "blind_confirm": confirm,
              "signal": build_signal(results, a.expect_marker)}   # raw; MCP layer sanitizes (§12.3)
    with open(os.path.join(outdir, "verdict.json"), "w") as f:
        json.dump(bundle, f, indent=2)
    with open(os.path.join(outdir, "summary.md"), "w") as f:
        f.write(f"# IDOR/BOLA evidence — {a.label}\n\n**Verdict:** {verdict}\n\n"
                f"- URL: `{a.method} {a.url}`\n- marker: `{a.expect_marker}`\n\n"
                f"| identity | status | marker in body |\n|---|---|---|\n"
                + "".join(f"| {k} | {v['status']} | {v['marker_present']} |\n" for k, v in results.items())
                + (f"\n**Blind re-read as B:** status {confirm['status']}, marker {confirm['marker_present']}\n" if confirm else "")
                + "\nNext: attach two screenshots (B legit vs A unauthorized, same object); rate via VRT; one class per report.\n")

    print(f"\n{verdict}\n-> bundle: {outdir}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
