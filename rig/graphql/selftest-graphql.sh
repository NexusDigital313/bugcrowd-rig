#!/bin/sh
# selftest-graphql.sh — the GraphQL enumeration pass (introspect.py) against a controlled mock endpoint.
# This is the ENUM-tier recall meter run offline: it asserts one introspection pass surfaces a candidate
# for every known DVGA abuse class (the 22 in skills/graphql-abuse-method/eval/cases.json). Hermetic —
# the only target is a loopback stdlib http.server mock (scope.py auto-greens 127.0.0.1); DVGA itself is
# the live dynamic tier (references/booting-dvga.md). No pip, no browser.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
INTRO="$HERE/introspect.py"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/rigtest.XXXXXX")"
trap 'kill "${MOCKPID:-0}" 2>/dev/null; rm -rf "$TMP"' EXIT
pass=0; fail=0
ok(){ printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
no(){ printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }

# --- mock GraphQL endpoint: a canned-but-realistic DVGA-shaped schema + the live-recon behaviors ---
cat > "$TMP/mock.py" <<'PY'
import json, http.server, socketserver
S = lambda n: {"kind": "SCALAR", "name": n}
OBJ = lambda n: {"kind": "OBJECT", "name": n}
LIST = lambda n: {"kind": "LIST", "name": None, "ofType": OBJ(n)}
def field(n, args, t): return {"name": n, "args": [{"name": a, "type": ty} for a, ty in args], "type": t}
SCHEMA = {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutations"}, "types": [
    {"name": "Query", "kind": "OBJECT", "fields": [
        field("paste", [("id", S("ID"))], OBJ("PasteObject")),
        field("pastes", [], LIST("PasteObject")),
        field("searchPastes", [("keyword", S("String"))], LIST("PasteObject")),
        field("readFile", [("path", S("String"))], S("String"))]},
    {"name": "Mutations", "kind": "OBJECT", "fields": [
        field("createPaste", [("content", S("String")), ("title", S("String"))], OBJ("PasteObject")),
        field("importPaste", [("url", S("String"))], OBJ("PasteObject")),
        field("systemDiagnostics", [("cmd", S("String"))], S("String")),
        field("uploadPaste", [("filename", S("String")), ("content", S("String"))], S("String")),
        field("login", [("username", S("String")), ("password", S("String"))], S("String"))]},
    {"name": "PasteObject", "kind": "OBJECT", "fields": [
        field("id", [], S("ID")), field("content", [], S("String")), field("owner", [], OBJ("OwnerObject"))]},
    {"name": "OwnerObject", "kind": "OBJECT", "fields": [
        field("name", [], S("String")), field("pastes", [], LIST("PasteObject"))]}]}
class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj, ctype="application/json"):
        body = obj if isinstance(obj, (bytes,)) else json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if "/graphiql" in self.path:
            self._send(200, b"<html><head><title>GraphiQL</title></head><body>GraphiQL IDE</body></html>", "text/html")
        elif "query=" in self.path:                                      # executes ops over GET -> CSRF precondition
            self._send(200, {"data": {"__typename": "Query"}})
        else:
            self._send(404, {"errors": [{"message": "not found"}]})
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        try: payload = json.loads(raw)
        except Exception: payload = {}
        if isinstance(payload, list):                                    # batch array accepted
            return self._send(200, [{"data": {"__typename": "Query"}} for _ in payload])
        q = (payload or {}).get("query", "") if isinstance(payload, dict) else ""
        if "__schema" in q:
            return self._send(200, {"data": {"__schema": SCHEMA}})
        if "__typenamee" in q:                                           # typo -> suggestion
            return self._send(200, {"errors": [{"message": "Cannot query field '__typenamee'. Did you mean '__typename'?"}]})
        if q.strip() == "{" or not q:                                    # malformed -> stack trace
            return self._send(200, {"errors": [{"message": "Syntax Error: Unexpected <EOF>",
                "extensions": {"exception": {"stacktrace": ["Traceback (most recent call last):",
                "  File \"/app/core/views.py\", line 42, in graphql", "    raise e"]}}}]})
        if "'" in q:                                                     # broken quote -> SQL error (injection)
            return self._send(200, {"errors": [{"message": "sqlite3.OperationalError: near \"'\": syntax error"}]})
        al = __import__("re").findall(r"(a\d+)\s*:\s*__typename", q)      # alias overload resolves all
        if al:
            return self._send(200, {"data": {k: "Query" for k in al}})
        if "paste" in q.lower():                                         # BOLA: object-level authz broken (victim marker to all)
            return self._send(200, {"data": {"paste": {"id": "2", "content": "VICTIM-MARKER-GQL"}}})
        return self._send(200, {"data": {}})
    def log_message(self, *a): pass
with socketserver.TCPServer(("127.0.0.1", 0), H) as s:
    print(s.server_address[1], flush=True); s.serve_forever()
PY
python3 -I "$TMP/mock.py" > "$TMP/port" 2>/dev/null &
MOCKPID=$!
i=0; PORT=""; while [ $i -lt 50 ]; do PORT="$(cat "$TMP/port" 2>/dev/null)"; [ -n "$PORT" ] && break; sleep 0.1; i=$((i+1)); done
[ -n "$PORT" ] && ok "mock GraphQL endpoint up on 127.0.0.1:$PORT" || { no "mock did not start"; printf '\ngraphql selftest: %d passed, %d failed\n' "$pass" "$fail"; exit 1; }
EP="http://127.0.0.1:$PORT/graphql"

echo "== enumeration: one introspection pass seeds a candidate per abuse class =="
OUT="$(python3 "$INTRO" "$EP" --target gqltest --out "$TMP/candidates.json" 2>&1)"
printf '%s\n' "$OUT" | tail -2 | sed 's/^/    /'
have(){ python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("yes" if sys.argv[2] in d["by_class"] else "no")' "$TMP/candidates.json" "$1"; }
EXPECT="GQL-R1 GQL-R2 GQL-R3 GQL-R4 GQL-A1 GQL-A2 GQL-A3 GQL-A4 GQL-A5 GQL-S1 GQL-I1 GQL-I2 GQL-I3 GQL-I4 GQL-I5 GQL-D1 GQL-D2 GQL-D3 GQL-D4 GQL-D5 GQL-M1 GQL-M2 GQL-C1"
miss=""
for c in $EXPECT; do [ "$(have "$c")" = yes ] || miss="$miss $c"; done
if [ -z "$miss" ]; then
  tot=$(python3 -c 'import json;print(len(json.load(open("'"$TMP/candidates.json"'"))["by_class"]))')
  ok "all 23 abuse classes surfaced ($tot/23 recall) from one introspection pass"
else
  no "enumeration missed:$miss"
fi

echo "== the schema-derived candidates anchor to the right field+class =="
anchor(){ python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
hit=[c for c in d["candidates"] if c["class_id"]==sys.argv[2] and sys.argv[3] in c.get("source","")]
print("yes" if hit else "no")' "$TMP/candidates.json" "$1" "$2"; }
[ "$(anchor GQL-A1 paste)" = yes ]             && ok "BOLA (GQL-A1) anchored to the id-taking field (paste)" || no "A1 anchor"
[ "$(anchor GQL-S1 importPaste)" = yes ]       && ok "SSRF (GQL-S1) anchored to the url-taking mutation (importPaste)" || no "S1 anchor"
[ "$(anchor GQL-I2 systemDiagnostics)" = yes ] && ok "OS-injection (GQL-I2) anchored to the cmd field (systemDiagnostics)" || no "I2 anchor"
[ "$(anchor GQL-M1 readFile)" = yes ]          && ok "path-traversal (GQL-M1) anchored to the path field (readFile)" || no "M1 anchor"
[ "$(anchor GQL-D3 "$EP")" = yes ]             && ok "deep-recursion (GQL-D3) detected from the PasteObject<->OwnerObject type cycle" || no "D3 cycle detection"

echo "== oracle: prove-graphql.py renders a mechanical verdict per class =="
PG="$HERE/../verify/prove-graphql.py"
printf '127.0.0.1\n' > "$TMP/scope.txt"; printf 'oos.invalid\n' > "$TMP/oos.txt"
pg(){ python3 "$PG" --endpoint "$EP" --name gqltest --scope "$TMP/scope.txt" --oos "$TMP/oos.txt" "$@" >"$TMP/pg.out" 2>&1; echo $?; }
rc="$(pg --class introspection --label t_intro)"; [ "$rc" = 0 ] && grep -q CONFIRMED "$TMP/pg.out" && ok "introspection -> CONFIRMED" || no "introspection: $(cat "$TMP/pg.out")"
rc="$(pg --class graphiql --label t_giql)";       [ "$rc" = 0 ] && ok "graphiql exposed -> CONFIRMED" || no "graphiql: $(cat "$TMP/pg.out")"
rc="$(pg --class suggestions --label t_sug)";      [ "$rc" = 0 ] && ok "field suggestions -> CONFIRMED" || no "suggestions: $(cat "$TMP/pg.out")"
rc="$(pg --class stacktrace --label t_stk)";       [ "$rc" = 0 ] && ok "stack trace -> CONFIRMED" || no "stacktrace: $(cat "$TMP/pg.out")"
rc="$(pg --class batch --label t_batch)";          [ "$rc" = 0 ] && ok "array batching -> CONFIRMED" || no "batch: $(cat "$TMP/pg.out")"
rc="$(pg --class alias --label t_alias)";          [ "$rc" = 0 ] && ok "alias overload -> CONFIRMED" || no "alias: $(cat "$TMP/pg.out")"
rc="$(pg --class bola --label t_bola --query '{paste(id:2){content}}' --a-header 'Authorization: A' --b-header 'Authorization: B' --expect-marker VICTIM-MARKER-GQL)"
[ "$rc" = 0 ] && grep -qE 'BROKEN-AUTH|CONFIRMED BOLA' "$TMP/pg.out" && ok "BOLA (object-authz broken) -> CONFIRMED" || no "bola: $(cat "$TMP/pg.out")"
rc="$(pg --class injection --label t_sqli --query "{ systemDiagnostics(cmd: \"x'\") }")"
[ "$rc" = 0 ] && grep -q CONFIRMED "$TMP/pg.out" && ok "SQL injection (error signature) -> CONFIRMED" || no "injection: $(cat "$TMP/pg.out")"
rc="$(pg --class csrf --label t_csrf --query '{__typename}')"
[ "$rc" = 0 ] && grep -q CONFIRMED "$TMP/pg.out" && ok "CSRF (GET execution, no token) -> CONFIRMED" || no "csrf: $(cat "$TMP/pg.out")"
rc="$(pg --class interface-bypass --label t_a3 --query '{paste(id:1){content}}')"
[ "$rc" = 0 ] && grep -q CONFIRMED "$TMP/pg.out" && ok "interface bypass (op over GET) -> CONFIRMED" || no "a3: $(cat "$TMP/pg.out")"
rc="$(pg --class deep-recursion --label t_d3 --query '{a:__typename}')"
[ "$rc" = 0 ] && grep -q CONFIRMED "$TMP/pg.out" && ok "deep recursion (no depth limit) -> CONFIRMED" || no "d3: $(cat "$TMP/pg.out")"
rc="$(pg --class field-duplication --label t_d5)"
[ "$rc" = 0 ] && grep -q CONFIRMED "$TMP/pg.out" && ok "field duplication (no complexity guard) -> CONFIRMED" || no "d5: $(cat "$TMP/pg.out")"
rc="$(pg --class stored-xss --label t_i3)"
grep -q 'ROUTED' "$TMP/pg.out" && ok "stored-XSS -> clean ROUTED verdict (to web oracle), not a dead-end" || no "i3 routing: $(cat "$TMP/pg.out")"

echo "== NO false positives: data-returning-but-benign responses must NOT CONFIRM =="
# these would mint false candidates: a null/empty result, a nonexistent-id mutation, or a plain
# data query must all read NOT CONFIRMED (the oracle requires real evidence, not just a data object)
rc="$(pg --class jwt-forge --label fp_jwt --query '{paste(id:1){content}}' --expect-marker ADMIN_SECRET_XYZ)"
[ "$rc" = 1 ] && grep -q 'NOT CONFIRMED' "$TMP/pg.out" && ok "jwt-forge: benign data + absent priv-marker -> NOT CONFIRMED" || no "jwt-forge false positive: $(cat "$TMP/pg.out")"
rc="$(pg --class weak-password --label fp_wp --query '{paste(id:1){content}}' --expect-marker accessToken)"
[ "$rc" = 1 ] && grep -q 'NOT CONFIRMED' "$TMP/pg.out" && ok "weak-password: plain query, no success marker -> NOT CONFIRMED" || no "weak-password false positive: $(cat "$TMP/pg.out")"
rc="$(pg --class denylist-bypass --label fp_dl --query 'mutation{deniedAdminOp(id:9999){ok}}')"
[ "$rc" = 1 ] && grep -q 'NOT CONFIRMED' "$TMP/pg.out" && ok "denylist-bypass: null/empty result -> NOT CONFIRMED" || no "denylist false positive: $(cat "$TMP/pg.out")"

echo "== NO dead-ends: every one of the 23 seeded classes returns a verdict (never 'no oracle for class') =="
deadends=""
for c in GQL-R1 GQL-R2 GQL-R3 GQL-R4 GQL-A1 GQL-A2 GQL-A3 GQL-A4 GQL-A5 GQL-S1 GQL-I1 GQL-I2 GQL-I3 GQL-I4 GQL-I5 GQL-D1 GQL-D2 GQL-D3 GQL-D4 GQL-D5 GQL-M1 GQL-M2 GQL-C1; do
  pg --class "$c" --label "sweep_$c" --query '{paste(id:1){content}}' --a-header 'Authorization: x' --expect-marker m >/dev/null
  grep -qi 'no oracle for class' "$TMP/pg.out" && deadends="$deadends $c"
done
[ -z "$deadends" ] && ok "all 23 classes resolve to a handler (no 'no oracle' dead-ends)" || no "dead-ends:$deadends"

echo "== oracle does NOT false-positive: a clean BOLA probe fails =="
rc="$(pg --class bola --label t_bola_neg --query '{paste(id:2){content}}' --a-header 'Authorization: A' --b-header 'Authorization: B' --expect-marker MARKER-NOT-RETURNED-XYZ)"
[ "$rc" = 1 ] && grep -q 'NOT CONFIRMED' "$TMP/pg.out" && ok "absent marker -> NOT CONFIRMED (no false positive)" || no "bola-neg should fail: rc=$rc $(cat "$TMP/pg.out")"

echo "== the oracle's signal survives the MCP sanitize chokepoint under budget =="
BUN="$(sed -n 's/.*-> bundle: //p' "$TMP/pg.out" | tail -1)"
rc="$(pg --class bola --label t_bola2 --query '{paste(id:2){content}}' --a-header 'Authorization: A' --b-header 'Authorization: B' --expect-marker VICTIM-MARKER-GQL)"
BUN="$(sed -n 's/.*-> bundle: //p' "$TMP/pg.out" | tail -1)"
SAN="$(cd "$HERE/../mcp" && python3 -c "
import json,hunt_mcp
raw=json.load(open('$BUN/verdict.json'))['signal']
print('OK' if hunt_mcp.signal_bit_budget() < hunt_mcp.SIGNAL_BIT_BUDGET else 'OVER')
print(json.dumps(hunt_mcp.sanitize_signal(raw, allowed_markers={'VICTIM-MARKER-GQL'})))" 2>/dev/null)"
printf '%s' "$SAN" | grep -q OK && printf '%s' "$SAN" | grep -q marker_map && ok "signal (marker_map+status_class) survives sanitize_signal under budget" || no "signal sanitize: $SAN"

echo "== scope is resolved in code: an out-of-scope endpoint is refused =="
printf 'in-scope.example\n' > "$TMP/scope.txt"; printf 'evil.example\n' > "$TMP/oos.txt"
SG="$(python3 "$INTRO" "https://evil.example/graphql" --target gqltest --scope "$TMP/scope.txt" --oos "$TMP/oos.txt" --out "$TMP/x.json" 2>&1)"
printf '%s' "$SG" | grep -qi 'out of scope\|RED' && ok "out-of-scope endpoint refused before any introspection" || no "scope gate did not refuse: $SG"

printf '\ngraphql selftest: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
