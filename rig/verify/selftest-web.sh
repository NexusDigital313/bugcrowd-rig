#!/bin/sh
# selftest-web.sh — the web oracle (verify-web.js + prove.py): reflection RECON + execution PROOF.
# Kept SEPARATE from mcp/selftest.sh because it needs a real Chromium (playwright) + a live local
# mock, exactly as the android device tests are separate. No external host is touched: the only
# target is a loopback http.server started here, and scope.py auto-greens 127.0.0.1.
# Asserts: reflected_context is classified per injection point (html/attr/js), the specials that
# survive are reported (the kxss tell), a WAF-style 403 surfaces as status (not an ambiguous FAIL),
# reflection NEVER flips the verdict (executed=false stays FAIL), and the prove.py signal block maps
# onto the whitelisted slots and survives sanitize_signal().
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
RIG="$(cd "$HERE/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/rigtest.XXXXXX")"
trap 'kill "${MOCKPID:-0}" 2>/dev/null; rm -rf "$TMP"' EXIT
pass=0; fail=0
ok(){ printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
no(){ printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }

# --- loopback mock: reflects ?q= in three contexts; everything else is a WAF-style 403 ---
cat > "$TMP/mock.py" <<'PY'
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path
        def send(code, body, extra=None):
            self.send_response(code); self.send_header('Content-Type','text/html')
            for k,v in (extra or {}).items(): self.send_header(k,v)
            self.end_headers(); self.wfile.write(body)
        q = p.split('q=',1)[1] if 'q=' in p else ''
        if p.startswith('/html'):
            send(200, f'<html><body><h1>Results for {q}</h1></body></html>'.encode(),
                 {'Content-Security-Policy':"default-src 'self'", 'X-Frame-Options':'DENY'})
        elif p.startswith('/attr'):
            send(200, f'<html><body><input value="{q}"></body></html>'.encode())
        elif p.startswith('/js'):
            send(200, f'<html><script>var x="{q}";</script></html>'.encode())
        else:
            send(403, b'<html>blocked by waf</html>')
    def log_message(self,*a): pass
with socketserver.TCPServer(('127.0.0.1',0),H) as s:
    print(s.server_address[1], flush=True); s.serve_forever()
PY
python3 -I "$TMP/mock.py" > "$TMP/port" 2>/dev/null &
MOCKPID=$!
# wait for the port line
i=0; PORT=""; while [ $i -lt 50 ]; do PORT="$(cat "$TMP/port" 2>/dev/null)"; [ -n "$PORT" ] && break; sleep 0.1; i=$((i+1)); done
[ -n "$PORT" ] && ok "mock target up on 127.0.0.1:$PORT" || { no "mock target did not start"; printf '\nweb selftest: %d passed, %d failed\n' "$pass" "$fail"; exit 1; }
BASE="http://127.0.0.1:$PORT"
C=CQ9Z7X   # the canary

# field F  — read one field from the LAST json line of verify-web.js
vw(){ node "$HERE/verify-web.js" "$1" --canary "$C" --wait 250 2>/dev/null; }
jf(){ python3 -c 'import json,sys
d=json.loads(sys.stdin.read().splitlines()[-1]); v=d
for k in sys.argv[1].split("."):
    v=(v or {}).get(k) if isinstance(v,dict) else None
print("" if v is None else (",".join(v) if isinstance(v,list) else v))' "$1"; }

echo "== reflection context is classified per injection point =="
R="$(vw "$BASE/html?q=$C<svg>")"
[ "$(printf '%s' "$R" | jf reflected_context)" = html ] && ok "html-text reflection -> context=html" || no "html context: $(printf '%s' "$R" | jf reflected_context)"
case "$(printf '%s' "$R" | jf reflection.specials_survived)" in *"<"*">"*) ok "html: < and > survive (kxss tell reported)";; *) no "html specials: $(printf '%s' "$R" | jf reflection.specials_survived)";; esac
R="$(vw "$BASE/attr?q=$C")"
[ "$(printf '%s' "$R" | jf reflected_context)" = attr ] && ok "attribute reflection -> context=attr" || no "attr context: $(printf '%s' "$R" | jf reflected_context)"
R="$(vw "$BASE/js?q=$C")"
[ "$(printf '%s' "$R" | jf reflected_context)" = js ] && ok "script reflection -> context=js" || no "js context: $(printf '%s' "$R" | jf reflected_context)"

echo "== a WAF-style 403 surfaces as status, not an ambiguous FAIL =="
R="$(vw "$BASE/blocked?q=$C")"
[ "$(printf '%s' "$R" | jf http_status)" = 403 ] && ok "blocked request -> http_status=403" || no "waf status: $(printf '%s' "$R" | jf http_status)"
[ "$(printf '%s' "$R" | jf reflected_context)" = none ] && ok "blocked request -> context=none (distinct from reflected)" || no "waf context: $(printf '%s' "$R" | jf reflected_context)"
R="$(vw "$BASE/html?q=NOTHING")"
{ [ "$(printf '%s' "$R" | jf http_status)" = 200 ] && [ "$(printf '%s' "$R" | jf reflected_context)" = none ]; } \
  && ok "not-reflected (200, context=none) is distinguishable from WAF-blocked (403)" || no "no-reflect disambiguation failed"

echo "== security-header flags are presence bools (csp/xfo seen, others not) =="
R="$(vw "$BASE/html?q=$C")"
{ [ "$(printf '%s' "$R" | jf security_headers.csp)" = True ] && [ "$(printf '%s' "$R" | jf security_headers.xfo)" = True ] \
  && [ "$(printf '%s' "$R" | jf security_headers.hsts)" = False ]; } \
  && ok "security_headers: csp+xfo true, hsts false" || no "security_headers wrong"

echo "== execution proof still fires (the EXIT gate) after the reflection rewrite =="
# a self-contained executing page (data: URL, no network/encoding games) must still prove execution
EX="$(node "$HERE/verify-web.js" "data:text/html,<script>alert(1)</script>" --wait 300 2>/dev/null)"
[ "$(printf '%s' "$EX" | jf executed)" = True ] && ok "a real alert() is still proven (executed=true)" || no "execution proof broke: $EX"

echo "== prove.py: reflection enriches the signal but NEVER flips the verdict =="
printf '127.0.0.1\n' > "$TMP/scope.txt"; printf 'oos.invalid\n' > "$TMP/oos.txt"
OUT="$(RIG_WEB_WAIT=250 python3 "$HERE/prove.py" "$BASE/attr?q=$C" --name webst --target _scratch \
        --scope "$TMP/scope.txt" --oos "$TMP/oos.txt" --expect "$C" 2>&1)"
printf '%s\n' "$OUT" | grep -q '^FAIL' && ok "reflected-but-not-executed stays FAIL (signal steers, never proves)" || no "prove verdict: $OUT"
BUNDLE="$(printf '%s\n' "$OUT" | sed -n 's/.*evidence bundle -> //p' | tail -1)"
SIG="$(python3 -c "import json;print(json.dumps(json.load(open('$BUNDLE/verdict.json'))['signal']))" 2>/dev/null)"
echo "$SIG" | grep -q '"reflected_context": *"attr"' && ok "bundle signal carries reflected_context=attr" || no "signal missing reflected_context: $SIG"
echo "$SIG" | grep -q '"status_class": *"2xx"' && ok "bundle signal carries status_class=2xx" || no "signal missing status_class: $SIG"
# the chokepoint: the whole block survives sanitize_signal() unchanged and stays under the bit budget
SAN="$(cd "$RIG/mcp" && python3 -c "
import json,hunt_mcp
raw=json.load(open('$BUNDLE/verdict.json'))['signal']
print('BUDGET_OK' if hunt_mcp.signal_bit_budget() < hunt_mcp.SIGNAL_BIT_BUDGET else 'BUDGET_OVER')
print(json.dumps(hunt_mcp.sanitize_signal(raw, allowed_markers={'$C'}), sort_keys=True))
" 2>/dev/null)"
printf '%s' "$SAN" | grep -q BUDGET_OK && ok "signal bit budget stays under SIGNAL_BIT_BUDGET" || no "bit budget blown"
{ printf '%s' "$SAN" | grep -q 'reflected_context' && printf '%s' "$SAN" | grep -q 'status_class' \
  && printf '%s' "$SAN" | grep -q 'header_flags'; } \
  && ok "signal survives sanitize_signal() (reflected_context+status_class+header_flags whitelisted)" || no "signal clipped by sanitizer: $SAN"

printf '\nweb selftest: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
