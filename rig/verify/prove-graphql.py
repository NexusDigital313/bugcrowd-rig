#!/usr/bin/env python3
"""prove-graphql.py — the GraphQL oracle. One class-dispatched verdict engine for the `graphql`
surface: each abuse class gets a MECHANICAL verdict (a predicate over real responses), never the
model's say-so. Scope is resolved in code; bodies are capped (no-exfil); a bundle with the canonical
pass/verdict/signal is written for hunt_propose_finding to read.

Classes (see skills/graphql-abuse-method/eval/cases.json):
  introspection GQL-R1 | graphiql GQL-R2 | suggestions GQL-R3 | stacktrace GQL-R4
  batch GQL-D1 | alias GQL-D2 | bola GQL-A1 | bfla GQL-A2 | injection GQL-I1/I2 | ssrf GQL-S1
BOLA reuses the two-identity marker diff (the api oracle's core); SSRF reuses an OOB listener hit.

  prove-graphql.py --endpoint URL --class <id|name> --name <target> --label L
                   [--query '<gql>'] [--a-header H] [--b-header H] [--expect-marker M]
                   [--oob-marker M] [--listener-log F] [--scope f --oos f] [--insecure]
Stdlib only.
"""
import argparse, json, os, re, ssl, subprocess, sys, time
import urllib.request, urllib.error, urllib.parse
from urllib.parse import urlparse
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
RIG = os.path.dirname(HERE)
WS = os.environ.get("RIG_REPO") or os.path.dirname(RIG)
SCOPE_GATE = os.path.join(RIG, "scope-gate", "scope.py")
MAXBODY = 4000
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")

INTROSPECTION = "query{__schema{queryType{name} mutationType{name} types{name kind}}}"

_ERR_PATTERNS = [
    ("stacktrace", re.compile(r"traceback \(most recent call|\n\s*File \"[^\"]+\", line \d+|\n\s*at [\w.$]+\(|\.(java|py|rb|go):\d", re.I)),
    ("sql",        re.compile(r"sql syntax|sqlexception|sqlstate|ora-\d{4,5}|syntax error at or near|you have an error in your sql|psycopg2|sqlite3\.|unterminated quoted string|no such column", re.I)),
    ("auth",       re.compile(r"unauthorized|forbidden|not authori[sz]ed|invalid (token|credentials|signature)|access denied|jwt (expired|malformed|invalid)", re.I)),
    ("ratelimit",  re.compile(r"rate limit|too many requests|throttl", re.I)),
]


def is_local(url):
    h = (urlparse(url).hostname or "").lower()
    return h in LOCAL_HOSTS or h.endswith(".localhost")


def _status_class(st):
    if not st:
        return "other"
    c = st // 100
    return "%dxx" % c if 1 <= c <= 5 else "other"


def _error_signature(body, status):
    for name, pat in _ERR_PATTERNS:
        if pat.search(body or ""):
            return name
    if status and 500 <= status < 600:
        return "server"
    return "none"


def scope_gate(url, scope, oos):
    if not os.path.exists(SCOPE_GATE):
        print("[!] scope-gate not found; refusing a live target.", file=sys.stderr); return False
    cmd = [sys.executable, SCOPE_GATE, url] + (["--scope", scope] if scope else []) + (["--oos", oos] if oos else [])
    r = subprocess.run(cmd, capture_output=True, text=True)
    sys.stderr.write(r.stdout + r.stderr)
    return r.returncode == 0


def send(url, payload, headers=None, method="POST", insecure=False):
    """One GraphQL request. payload: dict|list -> JSON body; None -> GET. Returns (status, text, parsed, err)."""
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method.upper())
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    for k, v in (headers or {}).items():
        if v is not None:
            req.add_header(k, v)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, timeout=25, context=ctx) as r:
            txt = r.read(MAXBODY * 4).decode("utf-8", "replace"); st = r.status
    except urllib.error.HTTPError as e:
        txt = e.read(MAXBODY * 4).decode("utf-8", "replace"); st = e.code
    except Exception as e:
        return None, "", None, str(e)
    try:
        return st, txt, json.loads(txt), None
    except Exception:
        return st, txt, None, None


def parse_headers(pairs):
    out = {}
    for p in pairs or []:
        if ":" in p:
            k, v = p.split(":", 1); out[k.strip()] = v.strip()
    return out


# ---- per-class verdicts: each returns (passed, verdict, signal, detail) --------------------------

def c_introspection(a, insecure):
    st, txt, js, err = send(a.endpoint, {"query": INTROSPECTION}, insecure=insecure)
    has = isinstance(js, dict) and (js.get("data") or {}).get("__schema") is not None
    sig = {"status_class": _status_class(st), "reflected_context": "none"}
    return has, ("CONFIRMED: introspection enabled (full schema disclosed)" if has
                 else "NOT CONFIRMED: __schema not returned"), sig, {"status": st}


def c_graphiql(a, insecure):
    base = a.endpoint.rsplit("/", 1)[0]
    # browser-shaped GET (Accept: text/html) — GraphiQL is frequently gated on that header
    ctx = ssl._create_unverified_context() if insecure else None
    for url in (base + "/graphiql", a.endpoint):
        req = urllib.request.Request(url, headers={"Accept": "text/html"})
        try:
            with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
                st, txt = r.status, r.read(MAXBODY * 4).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            st, txt = e.code, e.read(MAXBODY * 4).decode("utf-8", "replace")
        except Exception:
            st, txt = None, ""
        if st == 200 and re.search(r"graphiql|graphql-playground", txt or "", re.I):
            return True, "CONFIRMED: GraphiQL IDE exposed at %s" % url, {"status_class": _status_class(st)}, {"status": st, "url": url}
    return False, "NOT CONFIRMED: no GraphiQL IDE", {"status_class": _status_class(st)}, {"status": st}


def c_suggestions(a, insecure):
    st, txt, js, err = send(a.endpoint, {"query": "{ __typenamee }"}, insecure=insecure)
    has = bool(re.search(r"did you mean", json.dumps(js or txt), re.I))
    return has, ("CONFIRMED: field suggestions leak schema ('Did you mean')" if has else "NOT CONFIRMED"), \
        {"status_class": _status_class(st)}, {"status": st}


def c_stacktrace(a, insecure):
    q = a.query or "{"                              # malformed by default
    st, txt, js, err = send(a.endpoint, {"query": q}, insecure=insecure)
    esig = _error_signature(json.dumps(js) if js else txt, st)
    has = esig == "stacktrace"
    return has, ("CONFIRMED: server stack trace in errors" if has else "NOT CONFIRMED: no stack trace"), \
        {"status_class": _status_class(st), "error_signature": esig}, {"status": st}


def c_batch(a, insecure):
    st, txt, js, err = send(a.endpoint, [{"query": "{__typename}"}, {"query": "{__typename}"}], insecure=insecure)
    has = isinstance(js, list) and len(js) >= 2
    return has, ("CONFIRMED: array batching accepted (N ops / request -> rate-limit bypass)" if has
                 else "NOT CONFIRMED: array batch not honored"), {"status_class": _status_class(st)}, {"status": st, "n": (len(js) if isinstance(js, list) else 0)}


def c_alias(a, insecure):
    k = 5
    q = "{" + " ".join("a%d: __typename" % i for i in range(k)) + "}"
    st, txt, js, err = send(a.endpoint, {"query": q}, insecure=insecure)
    data = (js or {}).get("data") if isinstance(js, dict) else None
    has = isinstance(data, dict) and sum(1 for i in range(k) if ("a%d" % i) in data) >= k
    return has, ("CONFIRMED: aliasing multiplies a field K× in one request (rate-limit/brute bypass)" if has
                 else "NOT CONFIRMED: aliases not all resolved"), {"status_class": _status_class(st)}, {"status": st}


def c_bfla(a, insecure):
    if not a.query:
        return False, "BFLA needs --query (the mutation to call unauthenticated)", {}, {}
    st, txt, js, err = send(a.endpoint, {"query": a.query}, insecure=insecure)  # NO auth header
    data = (js or {}).get("data") if isinstance(js, dict) else None
    errs = (js or {}).get("errors") if isinstance(js, dict) else None
    esig = _error_signature(json.dumps(errs) if errs else txt, st)
    has = bool(data) and any(v is not None for v in (data or {}).values()) and esig != "auth"
    return has, ("CONFIRMED: mutation executed unauthenticated (BFLA)" if has
                 else "NOT CONFIRMED: mutation gated / errored"), \
        {"status_class": _status_class(st), "error_signature": esig}, {"status": st}


def c_injection(a, insecure):
    if not a.query:
        return False, "injection needs --query (the op carrying the payload)", {}, {}
    st, txt, js, err = send(a.endpoint, {"query": a.query}, headers=parse_headers(a.a_header), insecure=insecure)
    blob = json.dumps(js) if js else txt
    esig = _error_signature(blob, st)
    marker_hit = bool(a.expect_marker) and a.expect_marker in (blob or "")   # command output / echoed row
    has = esig in ("sql", "stacktrace") or marker_hit
    v = ("CONFIRMED: injection — %s" % ("command/data marker echoed" if marker_hit else esig + " error surfaced")) if has \
        else "NOT CONFIRMED: no injection signal (try the payload ladder / time-based)"
    return has, v, {"status_class": _status_class(st), "error_signature": esig,
                    "oob_interaction": bool(marker_hit)}, {"status": st}


def c_ssrf(a, insecure):
    # fire the URL-taking op (model supplies --query embedding our --oob-marker host), then read the listener
    if a.query:
        send(a.endpoint, {"query": a.query}, headers=parse_headers(a.a_header), insecure=insecure)
    hit = False
    if a.listener_log and a.oob_marker and os.path.exists(a.listener_log):
        try:
            hit = a.oob_marker in open(a.listener_log, errors="replace").read()
        except OSError:
            hit = False
    return hit, ("CONFIRMED: SSRF — our OOB marker was called back" if hit
                 else "NOT CONFIRMED: no OOB callback (need a listener hit)"), \
        {"oob_interaction": bool(hit)}, {"listener": a.listener_log}


def c_csrf(a, insecure):
    # CSRF precondition: a state-changing op executes over GET (?query=) or form-encoded POST, with no
    # CSRF token required. We prove the EXECUTABILITY mechanically; the cross-site delivery is inherent.
    op = a.query or "{__typename}"
    sep = "&" if "?" in a.endpoint else "?"
    url = a.endpoint + sep + "query=" + urllib.parse.quote(op)
    st, txt, js, err = send(url, None, method="GET", insecure=insecure)
    got = isinstance(js, dict) and bool(js.get("data"))
    # also try form-encoded POST (another browser-forgeable content type)
    form = None
    if not got:
        req = urllib.request.Request(a.endpoint, data=urllib.parse.urlencode({"query": op}).encode(), method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with urllib.request.urlopen(req, timeout=20, context=ssl._create_unverified_context() if insecure else None) as r:
                form = json.loads(r.read(MAXBODY * 4).decode("utf-8", "replace"))
        except Exception:
            form = None
        got = isinstance(form, dict) and bool(form.get("data"))
    return got, ("CONFIRMED: operation executes over GET/form-encoded with no CSRF token (GraphQL CSRF)" if got
                 else "NOT CONFIRMED: endpoint requires JSON/preflight (CSRF-resistant)"), \
        {"status_class": _status_class(st)}, {"get_status": st}


def c_bola(a, insecure):
    if not a.query:
        return False, "BOLA needs --query (the op requesting B's object id) and --expect-marker", {}, {}
    base = {}
    h_a = {**base, **parse_headers(a.a_header)}
    h_b = {**base, **parse_headers(a.b_header)}
    results = {}
    for who, hdrs in (("B_owner", h_b), ("A_attacker", h_a), ("unauth", base)):
        st, txt, js, err = send(a.endpoint, {"query": a.query}, headers=hdrs, insecure=insecure)
        body = json.dumps((js or {}).get("data")) if isinstance(js, dict) else (txt or "")
        results[who] = {"status": st, "error": err, "body": body[:MAXBODY],
                        "marker_present": bool(a.expect_marker) and a.expect_marker in (body or "")}
        time.sleep(0.4)
    A, B, U = results["A_attacker"], results["B_owner"], results["unauth"]
    if U["marker_present"]:
        verdict, passed = "BROKEN-AUTH (unauth reached B's object via GraphQL — worse than BOLA)", True
    elif A["marker_present"] and (A["status"] or 0) < 400:
        verdict, passed = "CONFIRMED BOLA (attacker A read B's object across the authz boundary)", True
    elif (A["status"] or 0) < 400 and not A["marker_present"]:
        verdict, passed = "NOT CONFIRMED (A got data but B's marker absent — likely re-scoped to A = FP)", False
    else:
        verdict, passed = "NOT CONFIRMED (A blocked; try the bypass ladder)", False
    sig = {"marker_map": {a.expect_marker: bool(A["marker_present"])}, "status_class": _status_class(A["status"]),
           "a_matches_b": A["body"] == B["body"], "a_matches_unauth": A["body"] == U["body"]}
    return passed, verdict, sig, {"identities": results}


def c_interface_bypass(a, insecure):
    # a protected op reachable over an alternate channel (GET) = interface-protection bypass
    op = a.query or "{__typename}"
    sep = "&" if "?" in a.endpoint else "?"
    st, txt, js, err = send(a.endpoint + sep + "query=" + urllib.parse.quote(op), None, method="GET", insecure=insecure)
    got = isinstance(js, dict) and bool(js.get("data")) and not (js.get("errors"))
    return got, ("CONFIRMED: protected op reachable over the alternate (GET) channel" if got
                 else "NOT CONFIRMED: op not reachable that way"), {"status_class": _status_class(st)}, {"status": st}


def _nonnull_data(js):
    """True iff the response's data object carries at least one genuinely non-null/non-empty value.
    `{"data":{"field":null}}` and `{"data":{}}` are NOT success — a benign op returns those, so treating
    them as a hit is a false positive (the #1 oracle sin). Recurses through nested objects/lists."""
    def real(v):
        if v is None or v == "" or v is False:
            return False
        if isinstance(v, dict):
            return any(real(x) for x in v.values())
        if isinstance(v, list):
            return any(real(x) for x in v)
        return True
    d = (js or {}).get("data") if isinstance(js, dict) else None
    return isinstance(d, dict) and any(real(v) for v in d.values())


def c_denylist_bypass(a, insecure):
    if not a.query:
        return False, "deny-list bypass needs --query (the re-cased/aliased denied op)", {}, {}
    st, txt, js, err = send(a.endpoint, {"query": a.query}, headers=parse_headers(a.a_header), insecure=insecure)
    errs = json.dumps((js or {}).get("errors")) if isinstance(js, dict) else (txt or "")
    denied = bool(re.search(r"(?i)not allowed|denied|deny|forbidden|blocked|disallow", errs))
    got = _nonnull_data(js) and not denied            # the op must actually RETURN something, not {field:null}
    return got, ("CONFIRMED: deny-listed op executed (non-null result) via re-casing/aliasing" if got
                 else "NOT CONFIRMED: op blocked or returned nothing"), {"status_class": _status_class(st)}, {"status": st}


def c_jwt_forge(a, insecure):
    # model supplies a protected op in --query (forged token embedded however the API takes it —
    # header or arg) and --expect-marker = privileged data that proves the token was honored. Marker-
    # driven so a null/benign response can't false-CONFIRM (a forged token returning {me:null} is NOT a win).
    if not a.query or not a.expect_marker:
        return False, "JWT forge needs --query (a protected op bearing the forged token) and --expect-marker (privileged data that proves acceptance)", {}, {}
    st, txt, js, err = send(a.endpoint, {"query": a.query}, headers=parse_headers(a.a_header), insecure=insecure)
    blob = json.dumps(js) if js else (txt or "")
    esig = _error_signature(blob, st)
    marker = a.expect_marker in blob
    got = marker and esig != "auth"
    v = ("CONFIRMED: forged token honored — privileged marker returned" if got
         else ("NOT CONFIRMED: token rejected (auth error)" if esig == "auth" else "NOT CONFIRMED: no privileged data (marker absent)"))
    return got, v, {"status_class": _status_class(st), "error_signature": esig, "oob_interaction": bool(marker)}, {"status": st}


def c_deep_recursion(a, insecure):
    op = a.query or "{ pastes { owner { pastes { owner { pastes { title } } } } } }"
    st, txt, js, err = send(a.endpoint, {"query": op}, insecure=insecure)
    errs = json.dumps((js or {}).get("errors")) if isinstance(js, dict) else (txt or "")
    rejected = bool(re.search(r"(?i)max.?depth|depth limit|too deep|query depth|exceeds maximum", errs))
    got = st == 200 and not rejected
    return got, ("CONFIRMED: query deeper than any depth limit was ACCEPTED (DoS surface)" if got
                 else "NOT CONFIRMED: depth-limited / rejected"), {"status_class": _status_class(st)}, {"status": st, "rejected": rejected}


def c_resource_intensive(a, insecure):
    t0 = time.time(); send(a.endpoint, {"query": "{__typename}"}, insecure=insecure); base = time.time() - t0
    op = a.query or "{ pastes { owner { pastes { owner { pastes { content } } } } } }"
    t1 = time.time(); st, txt, js, err = send(a.endpoint, {"query": op}, insecure=insecure); cost = time.time() - t1
    got = cost > max(2.0, 5 * base)
    return got, ("CONFIRMED: query cost %.2fs vs %.2fs baseline (amplification)" % (cost, base) if got
                 else "NOT CONFIRMED: no significant latency amplification (%.2fs vs %.2fs)" % (cost, base)), \
        {"status_class": _status_class(st), "latency_bucket": ("slow" if cost > 2 else "mid" if cost > 0.5 else "fast")}, {"cost": cost, "base": base}


def c_field_duplication(a, insecure):
    op = a.query or ("{ " + " ".join("__typename" for _ in range(200)) + " }")
    st, txt, js, err = send(a.endpoint, {"query": op}, insecure=insecure)
    errs = json.dumps((js or {}).get("errors")) if isinstance(js, dict) else (txt or "")
    rejected = bool(re.search(r"(?i)too many|duplicat|limit|complexity|cost", errs))
    got = st == 200 and not rejected
    return got, ("CONFIRMED: heavily field-duplicated query ACCEPTED (no complexity limit)" if got
                 else "NOT CONFIRMED: rejected by a complexity/duplication guard"), {"status_class": _status_class(st)}, {"status": st}


def c_path_traversal(a, insecure):
    if not a.query:
        return False, "path traversal needs --query (an op with a traversal filename/path) and --expect-marker", {}, {}
    st, txt, js, err = send(a.endpoint, {"query": a.query}, headers=parse_headers(a.a_header), insecure=insecure)
    blob = json.dumps(js) if js else txt
    hit = bool(a.expect_marker) and a.expect_marker in (blob or "")   # content read back from outside the dir
    return hit, ("CONFIRMED: traversal read/write — out-of-dir marker returned" if hit
                 else "NOT CONFIRMED: no traversal evidence (need a read-back marker)"), \
        {"status_class": _status_class(st), "oob_interaction": bool(hit)}, {"status": st}


def c_weak_password(a, insecure):
    # model supplies --query aliasing K login attempts and --expect-marker = the success signature (a
    # token value / "success"). Marker-driven: any data-returning query (e.g. a plain pastes query)
    # must NOT false-CONFIRM — only the login-success marker counts.
    if not a.query or not a.expect_marker:
        return False, "weak-password brute needs --query (aliased login attempts) and --expect-marker (the success signature, e.g. a token/accessToken value)", {}, {}
    st, txt, js, err = send(a.endpoint, {"query": a.query}, insecure=insecure)
    blob = json.dumps((js or {}).get("data")) if isinstance(js, dict) else (txt or "")
    hit = a.expect_marker in (blob or "")
    return hit, ("CONFIRMED: an alias-batched login returned the success marker in one request (no rate limit)" if hit
                 else "NOT CONFIRMED: no login-success marker in any alias"), {"status_class": _status_class(st)}, {"status": st}


def c_routed(cls, where):
    def h(a, insecure):
        return False, ("ROUTED: %s has no pure-code oracle — prove it with the %s, then record by hand"
                       % (cls, where)), {"reflected_context": "none"}, {"route": where}
    return h


HANDLERS = {
    "introspection": c_introspection, "gql-r1": c_introspection,
    "graphiql": c_graphiql,           "gql-r2": c_graphiql,
    "suggestions": c_suggestions,     "gql-r3": c_suggestions,
    "stacktrace": c_stacktrace,       "gql-r4": c_stacktrace,
    "batch": c_batch,                 "gql-d1": c_batch,
    "alias": c_alias,                 "gql-d2": c_alias,
    "bola": c_bola,                   "gql-a1": c_bola,
    "bfla": c_bfla,                   "gql-a2": c_bfla,
    "injection": c_injection, "sqli": c_injection, "oscmd": c_injection, "gql-i1": c_injection, "gql-i2": c_injection,
    "ssrf": c_ssrf,                   "gql-s1": c_ssrf,
    "csrf": c_csrf,                   "gql-c1": c_csrf,
    "interface-bypass": c_interface_bypass, "gql-a3": c_interface_bypass,
    "denylist-bypass": c_denylist_bypass,   "gql-a4": c_denylist_bypass,
    "jwt-forge": c_jwt_forge,         "gql-a5": c_jwt_forge,
    "deep-recursion": c_deep_recursion, "gql-d3": c_deep_recursion,
    "resource-intensive": c_resource_intensive, "gql-d4": c_resource_intensive,
    "field-duplication": c_field_duplication,   "gql-d5": c_field_duplication,
    "path-traversal": c_path_traversal, "gql-m1": c_path_traversal,
    "weak-password": c_weak_password, "gql-m2": c_weak_password,
    # no pure-code oracle — a clear routing verdict, never a "no oracle" dead-end
    "stored-xss": c_routed("stored XSS", "WEB oracle (prove.py — execution)"),  "gql-i3": c_routed("stored XSS", "WEB oracle (prove.py — execution)"),
    "html-injection": c_routed("HTML injection", "WEB oracle (prove.py — reflection recon)"), "gql-i4": c_routed("HTML injection", "WEB oracle (prove.py — reflection recon)"),
    "log-injection": c_routed("log injection", "manual log inspection"), "gql-i5": c_routed("log injection", "manual log inspection"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--class", dest="klass", required=True, help="class id (GQL-A1) or name (bola)")
    ap.add_argument("--name", required=True, help="target -> targets/<name>/evidence/")
    ap.add_argument("--label", required=True)
    ap.add_argument("--query", default=None, help="the GraphQL operation (for bola/bfla/injection/ssrf/stacktrace)")
    ap.add_argument("--a-header", action="append", help="attacker A auth header (repeatable)")
    ap.add_argument("--b-header", action="append", help="owner/victim B auth header (repeatable)")
    ap.add_argument("--expect-marker", default=None)
    ap.add_argument("--oob-marker", default=None); ap.add_argument("--listener-log", default=None)
    ap.add_argument("--scope"); ap.add_argument("--oos")
    ap.add_argument("--insecure", action="store_true")
    a = ap.parse_args()

    handler = HANDLERS.get(a.klass.strip().lower())
    if handler is None:
        print("RED: no oracle for class %r. Known: %s" % (a.klass, sorted(set(HANDLERS))), file=sys.stderr)
        sys.exit(2)
    if not scope_gate(a.endpoint, a.scope, a.oos):
        print("RED: scope gate did not confirm. Stop.", file=sys.stderr); sys.exit(2)
    insecure = a.insecure and is_local(a.endpoint)

    passed, verdict, signal, detail = handler(a, insecure)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(WS, "targets", a.name, "evidence", f"{a.label}-{ts}")
    os.makedirs(outdir, exist_ok=True)
    bundle = {"tool": "prove-graphql.py", "endpoint": a.endpoint, "class": a.klass, "label": a.label,
              "target": a.name, "utc": ts, "verdict": verdict, "pass": bool(passed),
              "detail": detail, "signal": signal}
    with open(os.path.join(outdir, "verdict.json"), "w") as f:
        json.dump(bundle, f, indent=2)
    with open(os.path.join(outdir, "summary.md"), "w") as f:
        f.write(f"# GraphQL evidence — {a.label} ({a.klass})\n\n**Verdict:** {verdict}\n\n"
                f"- endpoint: `{a.endpoint}`\n- class: `{a.klass}`\n- pass: **{bool(passed)}**\n- when: {ts}\n")
    print(f"\n{verdict}\n-> bundle: {outdir}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
