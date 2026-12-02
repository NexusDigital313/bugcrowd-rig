#!/usr/bin/env python3
"""introspect.py — the GraphQL enumeration pass (the 'initial research' that hands Claude what it can
bring the oracle). GraphQL's artifact is the LIVE schema, so one introspection query returns the whole
API; from it this derives a candidate injection point per known abuse class, the same way the android
engine derives source->sink candidates from a decompiled APK. Scope is resolved IN CODE (never by the
model): the endpoint is gated against scope.txt/oos.txt before any byte leaves the machine.

Emits candidates.json in the shape seed-ledger.py consumes (id/class_id/class/confidence/source/recipe/
impact), so the ledger seeds with full, mechanically-derived coverage of the method's angles.

  introspect.py <endpoint> --target <name> [--scope f --oos f] [--out candidates.json]

Stdlib only (PEP-668 / no pip), like the rest of the rig.
"""
import argparse, json, os, re, subprocess, sys, urllib.request, urllib.error, urllib.parse, pathlib

RIG = pathlib.Path(__file__).resolve().parents[1]
SCOPE = RIG / "scope-gate" / "scope.py"

INTROSPECTION = """
query IntrospectionQuery {
  __schema {
    queryType { name } mutationType { name }
    types { name kind fields { name args { name type { kind name ofType { kind name ofType { kind name } } } }
            type { kind name ofType { kind name ofType { kind name } } } } }
  }
}""".strip()

# arg-name -> (class_id, class label, impact) — the heuristics that turn a schema field into a candidate.
# Ordered: the first matching rule wins for a given arg (most specific first).
ARG_RULES = [
    (r"(?i)^(url|uri|link|remote|host|endpoint|webhook|server|target|src|source)$", "GQL-S1", "SSRF via URL-taking arg", "server-side request forgery -> internal/metadata"),
    (r"(?i)(file|filename|filepath|path|upload|attachment)$",                       "GQL-M1", "path traversal / arbitrary file write", "write outside upload dir"),
    (r"(?i)^(cmd|command|exec|shell|ping|diagnostic|diagnostics|os|run)$",          "GQL-I2", "OS command injection", "code execution on the server"),
    (r"(?i)^(keyword|search|query|q|filter|name|title|term|text|content|body)$",    "GQL-I1", "SQL injection via resolver arg", "db read/write"),
]
ID_ARG = re.compile(r"(?i)^(id|uuid|.*_id|.*id|paste|pasteid|post|postid|user|userid|key)$")
AUTH_FIELD = re.compile(r"(?i)(login|signin|authenticate|token|session|password)")


def post(endpoint, payload, timeout=8):
    """POST a JSON body to the GraphQL endpoint; return (status, parsed_or_text)."""
    data = json.dumps(payload).encode()
    req = urllib.request.Request(endpoint, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode(errors="replace")
            st = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace"); st = e.code
    except Exception as e:
        return None, "network-error: %s" % e
    try:
        return st, json.loads(raw)
    except Exception:
        return st, raw


def get(url, timeout=6, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except Exception as e:
        return None, "network-error: %s" % e


def unwrap(t):
    """Unwrap a GraphQL type ref (NON_NULL/LIST wrappers) to its named type."""
    while isinstance(t, dict) and t.get("ofType"):
        t = t["ofType"]
    return (t or {}).get("name") if isinstance(t, dict) else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("endpoint", help="the GraphQL endpoint URL (e.g. https://host/graphql)")
    ap.add_argument("--target", required=True)
    ap.add_argument("--scope"); ap.add_argument("--oos")
    ap.add_argument("--out", default=None, help="candidates.json path (default: targets/<target>/candidates.json)")
    a = ap.parse_args()

    # --- scope gate IN CODE (never the model's say-so) ---
    gate = subprocess.run([sys.executable, str(SCOPE), a.endpoint]
                          + (["--scope", a.scope] if a.scope else [])
                          + (["--oos", a.oos] if a.oos else []),
                          capture_output=True, text=True)
    print(gate.stdout.strip())
    if gate.returncode != 0:
        print("ABORT: endpoint is out of scope (scope gate RED)."); sys.exit(2)

    cands, n = [], [0]
    def add(class_id, label, source, confidence, recipe, impact, **extra):
        n[0] += 1
        c = {"id": "G%02d" % n[0], "class_id": class_id, "class": label, "confidence": confidence,
             "source": source, "recipe": recipe, "impact": impact}
        c.update(extra); cands.append(c)

    # --- 1. introspection: the whole API in one query (GQL-R1) ---
    st, body = post(a.endpoint, {"query": INTROSPECTION})
    schema = (body or {}).get("data", {}).get("__schema") if isinstance(body, dict) else None
    if schema:
        add("GQL-R1", "GraphQL introspection enabled", a.endpoint, "high",
            "POST the introspection query; __schema returns the full type system", "full API disclosure")
        qt = (schema.get("queryType") or {}).get("name")
        mt = (schema.get("mutationType") or {}).get("name")
        types = {t["name"]: t for t in schema.get("types", []) if t.get("name")}

        # type-cycle detection -> deep recursion (GQL-D3)
        def reaches(start):
            seen, stack = set(), [start]
            while stack:
                cur = stack.pop()
                for f in (types.get(cur, {}).get("fields") or []):
                    rt = unwrap(f.get("type"))
                    if rt == start:
                        return True
                    if rt in types and rt not in seen and types[rt].get("kind") == "OBJECT":
                        seen.add(rt); stack.append(rt)
            return False
        if any(reaches(name) for name, t in types.items() if t.get("kind") == "OBJECT"):
            add("GQL-D3", "deep recursion (type cycle)", a.endpoint, "high",
                "nest the cyclic field beyond MAX_DEPTH in one query", "DoS")

        # per-field candidates: id-arg -> BOLA; other arg rules -> SSRF/file/OS/SQLi; every mutation -> BFLA
        persisty = []     # mutation fields taking a persist-y String arg -> stored-XSS / HTML-injection leads
        for op_name, op_kind in ((qt, "query"), (mt, "mutation")):
            for f in (types.get(op_name, {}).get("fields") or []) if op_name else []:
                fname = f.get("name"); args = [ar.get("name") for ar in (f.get("args") or [])]
                if op_kind == "mutation":
                    add("GQL-A2", "BFLA: mutation reachable", "%s.%s" % (op_name, fname), "medium",
                        "call the mutation with no auth header/arg; expect data, not an auth error",
                        "broken function-level authz", op_type=op_kind, field=fname, args=args)
                    if any(re.search(r"(?i)^(content|body|text|title|note|comment|message)$", x or "") for x in args):
                        persisty.append("%s.%s" % (op_name, fname))
                    if AUTH_FIELD.search(fname) or any(re.search(r"(?i)pass", x or "") for x in args):
                        add("GQL-M2", "weak password / credential brute", "%s.%s" % (op_name, fname), "medium",
                            "alias-batch many login attempts in one request", "auth brute / rate-limit bypass",
                            op_type=op_kind, field=fname, args=args)
                        add("GQL-A5", "JWT token forge", "%s.%s" % (op_name, fname), "low",
                            "try a forged token (alg=none / secret 'dvga') on a protected op", "auth bypass",
                            op_type=op_kind, field=fname, args=args)
                if any(ID_ARG.match(x or "") for x in args):
                    add("GQL-A1", "BOLA: object by id", "%s.%s" % (op_name, fname), "high",
                        "two-identity diff: request B's object id as attacker A (api oracle)", "IDOR / data theft",
                        op_type=op_kind, field=fname, args=args)
                for ar in args:
                    for rx, cid, label, impact in ARG_RULES:
                        if re.search(rx, ar or ""):
                            add(cid, label, "%s.%s(%s)" % (op_name, fname, ar), "medium",
                                "inject into the '%s' arg; prove with the %s oracle" % (ar, cid.split('-')[1]),
                                impact, op_type=op_kind, field=fname, arg=ar)
                            break
        # stored-XSS / HTML-injection leads: a persisted String arg that may later render (cross-oracle: web)
        for src in persisty:
            add("GQL-I3", "stored XSS (persisted content)", src, "low",
                "inject an XSS payload into the persisted field; prove render with the WEB oracle", "stored XSS",
                op_type="mutation", route="web-oracle")
            add("GQL-I4", "HTML injection (persisted content)", src, "low",
                "inject markup into the persisted field; check un-encoded reflection (web oracle recon)", "HTML injection",
                op_type="mutation", route="web-oracle")
    else:
        # introspection off -> field suggestions become the recon channel (GQL-R3 is then the entry)
        add("GQL-R3", "field suggestions (introspection off)", a.endpoint, "medium",
            "introspection disabled; recover field names from 'Did you mean' suggestions", "schema disclosure")

    # behavioral authz-bypass + log-injection angles: no pure introspection signature, but they are
    # universal GraphQL angles — seed them as leads so the Stop-hook forces each to a probe/disposition.
    add("GQL-A3", "interface protection bypass", a.endpoint, "low",
        "reach a protected op over an alternate channel (GET query param, websocket)", "authz bypass", op_type="probe")
    add("GQL-A4", "query deny-list bypass", a.endpoint, "low",
        "re-case / alias a deny-listed op name to slip the filter", "authz bypass", op_type="probe")
    add("GQL-I5", "log injection / spoofing", a.endpoint, "low",
        "inject CR/LF or forged entries via a logged arg (user-agent, paste)", "log forging", op_type="probe", route="manual")

    # --- 2. active recon probes (same in-scope endpoint): suggestions, stack trace, graphiql, batch ---
    _, sug = post(a.endpoint, {"query": "{ __typenamee }"})           # deliberate typo
    if isinstance(sug, dict) and re.search(r"(?i)did you mean", json.dumps(sug.get("errors", ""))):
        add("GQL-R3", "GraphQL field suggestions", a.endpoint, "high",
            "a mistyped field yields a 'Did you mean' suggestion", "schema disclosure")
    _, stk = post(a.endpoint, {"query": "{"})                          # malformed
    if isinstance(stk, (dict, str)) and re.search(r"(?i)traceback|File \"|line \d+, in |\.py\"", json.dumps(stk)):
        add("GQL-R4", "stack trace in errors", a.endpoint, "high",
            "a malformed query returns a server stack trace", "info disclosure / internal paths")
    base = a.endpoint.rsplit("/", 1)[0]
    # GraphiQL often answers only to a browser-shaped request (Accept: text/html) — DVGA returns 400
    # to a bare GET but serves the IDE with the html Accept. Probe both /graphiql and the endpoint itself.
    for gurl in (base + "/graphiql", a.endpoint):
        gst, ghtml = get(gurl, headers={"Accept": "text/html"})
        if gst == 200 and re.search(r"(?i)graphiql|graphql-playground", ghtml or ""):
            add("GQL-R2", "GraphiQL interface exposed", gurl, "high",
                "GET with Accept: text/html serves the in-browser IDE unauthenticated", "info disclosure")
            break
    bst, bbody = post(a.endpoint, [{"query": "{__typename}"}, {"query": "{__typename}"}])  # array batch
    if isinstance(bbody, list) and len(bbody) >= 2:
        add("GQL-D1", "batch query (array) accepted", a.endpoint, "high",
            "POST a JSON array of operations; all execute in one request", "rate-limit bypass / DoS")
    # CSRF: the endpoint executing an operation over GET (?query=) is the classic GraphQL CSRF precondition
    # (OWASP) — a single predictable endpoint + browser-sendable request = cross-site mutations.
    sep = "&" if "?" in a.endpoint else "?"
    gqst, gqhtml = get(a.endpoint + sep + "query=" + urllib.parse.quote("{__typename}"))
    if gqst == 200 and re.search(r"__typename", gqhtml or ""):
        add("GQL-C1", "GraphQL CSRF (GET execution)", a.endpoint, "high",
            "endpoint runs operations over GET/form-encoded with no CSRF token; forge a cross-site mutation",
            "CSRF -> state change as the victim", op_type="probe")
    else:
        add("GQL-C1", "GraphQL CSRF (form-encoded)", a.endpoint, "low",
            "GET did not execute; try a form-encoded POST mutation with no CSRF token from a cross-site page",
            "CSRF -> state change as the victim", op_type="probe")

    # alias / field-duplication / resource-intensive are spec-level capabilities worth probing anywhere
    add("GQL-D2", "alias-based overload", a.endpoint, "medium",
        "alias the same (rate-limited) field K times in one document", "rate-limit bypass / brute", op_type="probe")
    add("GQL-D5", "field duplication", a.endpoint, "low",
        "duplicate a field far beyond normal in one document", "DoS", op_type="probe")
    add("GQL-D4", "resource-intensive query", a.endpoint, "low",
        "request an expensive field; measure latency vs a cheap baseline", "DoS", op_type="probe")

    by_class = {}
    for c in cands:
        by_class[c["class_id"]] = by_class.get(c["class_id"], 0) + 1
    out = {"target": a.target, "endpoint": a.endpoint, "count": len(cands),
           "classes_covered": sorted(by_class), "by_class": by_class, "candidates": cands}
    outp = a.out or os.path.join(RIG.parent, "targets", a.target, "candidates.json")
    os.makedirs(os.path.dirname(outp), exist_ok=True)
    with open(outp, "w") as f:
        json.dump(out, f, indent=2)
    print("enumerated %d candidates across %d classes -> %s" % (len(cands), len(by_class), outp))
    print("classes: %s" % ", ".join(sorted(by_class)))


if __name__ == "__main__":
    main()
