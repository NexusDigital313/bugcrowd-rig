#!/bin/sh
# selftest.sh — exercise the typed-verb capability layer (hunt_mcp.py) over the REAL MCP stdio
# protocol (JSON-RPC 2.0), against a throwaway repo + a localhost mock target. No live host is
# touched: scope.py auto-greens loopback, and the only "target" is a mock http.server we start here.
# Asserts: phase gate, scope resolution, rate cap, the oracle-backed probe path, and that a finding
# cannot be opened without a passing harness bundle.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
SRV="$HERE/hunt_mcp.py"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/rigtest.XXXXXX")"
PHASE="$TMP/phase.json"
pass=0; fail=0
ok(){ printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
no(){ printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }

# --- throwaway target: localhost scope, one OPEN row on the api surface ---
mkdir -p "$TMP/targets/acme"
printf '127.0.0.1\n' > "$TMP/targets/acme/scope.txt"
printf 'oos-test.invalid\n' > "$TMP/targets/acme/oos.txt"
printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$TMP/targets/acme/LEDGER-api.tsv"
printf 'R1\tapi\t/open\tbola\t[Claude]\tOPEN\t\t-\n'  >> "$TMP/targets/acme/LEDGER-api.tsv"
printf 'R2\tapi\t/gated\tbola\t[Claude]\tOPEN\t\t-\n' >> "$TMP/targets/acme/LEDGER-api.tsv"
# The server trusts only a SIGNED phase (phaselib, decision 4): sign with a throwaway key.
export RIG_PHASE_KEY="$TMP/phase.key"
set_phase(){ python3 - "$1" "${2:-api}" "$PHASE" "$HERE/../kernel" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[4]); import phaselib
st = {"phase": sys.argv[1], "target": "acme", "surface": sys.argv[2], "owner": "S1", "ts": "T-BEGIN"}
json.dump(phaselib.sign(st), open(sys.argv[3], "w"))
PY
}
set_phase RUNNING

# --- mock target: /open leaks B's marker to everyone (BROKEN-AUTH); /gated 403s (NOT CONFIRMED) ---
cat > "$TMP/mock.py" <<'PY'
import sys, socketserver, http.server
MARK = b'{"owner_email":"VICTIM-MARKER-B@example.test","balance":42}'
AOWN = b'{"owner_email":"ATTACKER-A@example.test","balance":7}'   # A's OWN object: no B marker
class H(http.server.BaseHTTPRequestHandler):
    def _h(self):
        if self.path.startswith('/open'):
            self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers(); self.wfile.write(MARK)
        elif self.path.startswith('/aown'):   # re-scope control: A's own data, B's marker absent
            self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers(); self.wfile.write(AOWN)
        else:
            self.send_response(403); self.end_headers(); self.wfile.write(b'forbidden')
    do_GET = _h; do_POST = _h
    def log_message(self, *a): pass
with socketserver.TCPServer(('127.0.0.1', 0), H) as s:
    sys.stdout.write(str(s.server_address[1]) + "\n"); sys.stdout.flush()
    s.serve_forever()
PY
python3 "$TMP/mock.py" > "$TMP/port" 2>/dev/null &
MOCK=$!
trap 'kill $MOCK 2>/dev/null; rm -rf "$TMP"' EXIT
i=0; while [ ! -s "$TMP/port" ] && [ $i -lt 50 ]; do i=$((i+1)); sleep 0.1; done
PORT="$(cat "$TMP/port" 2>/dev/null)"
[ -n "$PORT" ] && ok "mock target up on 127.0.0.1:$PORT" || { no "mock target failed to start"; exit 1; }

# --- call(): drive the MCP protocol, return the verb's JSON payload ---
CAP=60
call(){ # $1=tool  $2=arguments-json  -> prints the verb result JSON
  req="$(python3 -c 'import json,sys; print(json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":sys.argv[1],"arguments":json.loads(sys.argv[2])}}))' "$1" "$2")"
  printf '%s\n%s\n' '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}' "$req" \
    | RIG_REPO="$TMP" RIG_PHASE_FILE="$PHASE" RIG_PROBE_CAP="$CAP" \
      RIG_PROVE_WEB="${PWEB:-}" RIG_PROVE_ANDROID="${PANDROID:-}" RIG_PROVE_AGENTIC="${PAGENTIC:-}" python3 "$SRV" 2>/dev/null \
    | python3 -c 'import json,sys
for ln in sys.stdin:
    try: m=json.loads(ln)
    except: continue
    if m.get("id")==1: print(m["result"]["content"][0]["text"])'
}
field(){ python3 -c 'import json,sys
v=json.load(sys.stdin).get(sys.argv[1])
print("" if v is None else ("true" if v is True else ("false" if v is False else (v if isinstance(v,str) else json.dumps(v)))))' "$1"; }

echo "== protocol: handshake + tools/list advertises the 8 verbs =="
LIST="$(printf '%s\n%s\n' '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | RIG_REPO="$TMP" RIG_PHASE_FILE="$PHASE" python3 "$SRV" 2>/dev/null | python3 -c 'import json,sys
for ln in sys.stdin:
    m=json.loads(ln)
    if m.get("id")==1: print(" ".join(t["name"] for t in m["result"]["tools"]))')"
for v in hunt_enumerate hunt_probe hunt_record hunt_block hunt_static_read hunt_static_close hunt_propose_finding hunt_confirm_finding; do
  case " $LIST " in *" $v "*) ok "tools/list advertises $v";; *) no "tools/list missing $v (got: $LIST)";; esac
done

echo "== enumerate: lists the actionable OPEN rows =="
n="$(call hunt_enumerate '{}' | field actionable_count)"
[ "$n" = 2 ] && ok "enumerate -> 2 actionable rows" || no "enumerate actionable_count=$n (want 2)"

echo "== probe: BROKEN-AUTH path (marker leaks to all) -> pass + bundle =="
R="$(call hunt_probe "$(printf '{"row":"R1","url":"http://127.0.0.1:%s/open","expect_marker":"VICTIM-MARKER-B@example.test","label":"open-leak","insecure":true}' "$PORT")")"
[ "$(printf '%s' "$R" | field passed)" = true ] && ok "probe R1 -> passed=true" || no "probe R1 not passed: $R"
BUNDLE="$(printf '%s' "$R" | field bundle)"
[ -n "$BUNDLE" ] && [ -f "$TMP/$BUNDLE/verdict.json" ] && ok "probe wrote a harness bundle ($BUNDLE)" || no "probe bundle missing ($BUNDLE)"

echo "== signal channel (step 2b): api oracle emits a sanitized steering block =="
SIG="$(printf '%s' "$R" | field signal)"
[ -n "$SIG" ] && [ "$SIG" != "null" ] && ok "api probe returns a signal block" || no "api probe signal missing: $R"
# marker leaked to A => marker_map says present=true, keyed by the MODEL-supplied marker
printf '%s' "$SIG" | python3 -c 'import json,sys; s=json.load(sys.stdin); mm=s.get("marker_map",{}); sys.exit(0 if mm.get("VICTIM-MARKER-B@example.test") is True else 1)' \
  && ok "signal.marker_map shows B marker present to A (true)" || no "marker_map wrong: $SIG"
[ "$(printf '%s' "$SIG" | field status_class)" = "2xx" ] && ok "signal.status_class bucketed to 2xx" || no "status_class: $SIG"
case "$(printf '%s' "$SIG" | field body_len)" in "<"*|"0"|">="*) ok "signal.body_len is a bucket label, not a raw int";; *) no "body_len not bucketed: $SIG";; esac
# verdict/pass are UNCHANGED by the signal (signal steers, never proves)
[ "$(printf '%s' "$R" | field passed)" = true ] && ok "signal did not alter the oracle verdict (still passed)" || no "signal perturbed verdict: $R"

echo "== propose_finding: a passing bundle opens a CANDIDATE (not a finding yet) =="
PF="$(call hunt_propose_finding "$(printf '{"row":"R1","bundle":"%s"}' "$BUNDLE")")"
[ "$(printf '%s' "$PF" | field status)" = "CANDIDATE" ] && ok "propose_finding R1 -> CANDIDATE" || no "propose_finding R1: $PF"

echo "== confirm_finding (§3.4): CANDIDATE -> finding ONLY if it survives the disprove pass =="
# independent reproduction: a fresh passing probe of the same object
RP="$(call hunt_probe "$(printf '{"row":"R1","url":"http://127.0.0.1:%s/open","expect_marker":"VICTIM-MARKER-B@example.test","label":"reproduce","insecure":true}' "$PORT")")"
REPRO="$(printf '%s' "$RP" | field bundle)"
# re-scope control: probe A's OWN object (/aown) with B's marker -> A must NOT see B's marker
RC="$(call hunt_probe "$(printf '{"row":"R1","url":"http://127.0.0.1:%s/aown","expect_marker":"VICTIM-MARKER-B@example.test","label":"rescope-control","insecure":true}' "$PORT")")"
CTRL="$(printf '%s' "$RC" | field bundle)"
CF="$(call hunt_confirm_finding "$(printf '{"row":"R1","candidate_bundle":"%s","reproduce_bundle":"%s","control_bundle":"%s"}' "$BUNDLE" "$REPRO" "$CTRL")")"
[ "$(printf '%s' "$CF" | field survived)" = true ] && ok "confirm_finding R1 -> survived" || no "confirm R1 survived: $CF"
[ "$(printf '%s' "$CF" | field status)" = "CLOSED-finding" ] && ok "survivor promoted -> CLOSED-finding" || no "confirm R1 status: $CF"
[ -f "$TMP/$BUNDLE/disprove.json" ] && ok "confirm wrote disprove.json audit into the bundle" || no "no disprove.json in $BUNDLE"

echo "== confirm_finding: a candidate that FAILS the re-scope control is auto-closed SAFE =="
# control pointed at /open (A DOES see B's marker) => benign echo => must be refuted
RCB="$(call hunt_probe "$(printf '{"row":"R1","url":"http://127.0.0.1:%s/open","expect_marker":"VICTIM-MARKER-B@example.test","label":"bad-control","insecure":true}' "$PORT")")"
CTRLB="$(printf '%s' "$RCB" | field bundle)"
CFR="$(call hunt_confirm_finding "$(printf '{"row":"R1","candidate_bundle":"%s","reproduce_bundle":"%s","control_bundle":"%s"}' "$BUNDLE" "$REPRO" "$CTRLB")")"
[ "$(printf '%s' "$CFR" | field survived)" = false ] && ok "failed control -> survived=false (refuted)" || no "refute path survived: $CFR"
[ "$(printf '%s' "$CFR" | field status)" = "CLOSED-safe" ] && ok "refuted candidate auto-closed SAFE" || no "refute status: $CFR"

echo "== confirm_finding: refuses api confirm with no control bundle =="
CFN="$(call hunt_confirm_finding "$(printf '{"row":"R1","candidate_bundle":"%s","reproduce_bundle":"%s"}' "$BUNDLE" "$REPRO")")"
[ -n "$(printf '%s' "$CFN" | field error)" ] && ok "api confirm without a control bundle is refused" || no "confirm took no control: $CFN"

echo "== probe: NOT-CONFIRMED path (403 to all) -> passed=false =="
R2="$(call hunt_probe "$(printf '{"row":"R2","url":"http://127.0.0.1:%s/gated","expect_marker":"VICTIM-MARKER-B@example.test","label":"gated","insecure":true}' "$PORT")")"
[ "$(printf '%s' "$R2" | field passed)" = false ] && ok "probe R2 -> passed=false" || no "probe R2 should not pass: $R2"
B2="$(printf '%s' "$R2" | field bundle)"
PF2="$(call hunt_propose_finding "$(printf '{"row":"R2","bundle":"%s"}' "$B2")")"
[ -n "$(printf '%s' "$PF2" | field error)" ] && ok "propose_finding refused on a non-passing bundle" || no "propose_finding wrongly accepted R2: $PF2"

echo "== record: appends a row outcome to the ledger =="
RC="$(call hunt_record '{"row":"R2","status":"TESTING","note":"probed /gated: 403 to all identities"}')"
[ "$(printf '%s' "$RC" | field status)" = TESTING ] && ok "record R2 -> TESTING" || no "record R2: $RC"
BADRC="$(call hunt_record '{"row":"R2","status":"bogus"}')"
[ -n "$(printf '%s' "$BADRC" | field error)" ] && ok "record rejects an invalid status" || no "record took a bad status: $BADRC"

echo "== decision 2: CLOSED-safe needs this row's own non-passing probe bundle =="
CS0="$(call hunt_record '{"row":"R9","status":"CLOSED-safe","note":"never probed"}')"
[ -n "$(printf '%s' "$CS0" | field error)" ] && ok "CLOSED-safe refused for a row with no probe" || no "closed an unprobed row: $CS0"
CSP="$(call hunt_record "$(printf '{"row":"R2","status":"CLOSED-safe","evidence":"%s"}' "$BUNDLE")")"
[ -n "$(printf '%s' "$CSP" | field error)" ] && ok "CLOSED-safe refused with another row's bundle" || no "closed R2 on R1's bundle: $CSP"
RBL="$(call hunt_record '{"row":"R2","status":"BLOCKED","note":"x"}')"
[ -n "$(printf '%s' "$RBL" | field error)" ] && ok "hunt_record cannot write BLOCKED (hunt_block only)" || no "record wrote BLOCKED: $RBL"

echo "== block: needs a category; a guard denial is not one =="
BL0="$(call hunt_block '{"row":"R2","reason":"the harness denied my curl"}')"
[ -n "$(printf '%s' "$BL0" | field error)" ] && ok "block without a category refused" || no "block took no category: $BL0"
BL1="$(call hunt_block '{"row":"R2","category":"tool-denied","reason":"x"}')"
[ -n "$(printf '%s' "$BL1" | field error)" ] && ok "block with an unknown category refused" || no "block took a bad category: $BL1"
BL="$(call hunt_block '{"row":"R2","category":"needs-second-account","reason":"needs a second test account (B) token"}')"
[ "$(printf '%s' "$BL" | field status)" = BLOCKED ] && ok "block R2 -> BLOCKED" || no "block R2: $BL"
grep -q 'R2	.*BLOCKED.*needs a second test account' "$TMP/targets/acme/LEDGER-api.tsv" && ok "ledger shows R2 BLOCKED + reason" || no "ledger not updated for R2"
CSOK="$(call hunt_record '{"row":"R2","status":"CLOSED-safe","note":"403 to every identity"}')"
[ "$(printf '%s' "$CSOK" | field status)" = "CLOSED-safe" ] && ok "CLOSED-safe accepted on the row's own failing probe" || no "CLOSED-safe on R2's own bundle: $CSOK"
grep -q "R2	.*CLOSED-safe.*$B2" "$TMP/targets/acme/LEDGER-api.tsv" && ok "evidence defaulted to R2's probe bundle" || no "R2 evidence not its bundle"

echo "== scope: a host not in scope.txt is refused BEFORE any request =="
SC="$(call hunt_probe '{"row":"R1","url":"http://oos-test.invalid/x","expect_marker":"m","label":"oos"}')"
[ "$(printf '%s' "$SC" | field scope_refused)" = true ] && ok "probe out-of-scope -> scope_refused (no request sent)" || no "scope gate did not refuse: $SC"

# --- stub oracles: exercise web/android DISPATCH without a device or Chromium. Each stub mimics the
#     real oracle's CLI + output (bundle line + canonical pass/verdict.json) and records its argv so
#     the test can prove the surface routed to the RIGHT oracle. scope-red/blocked exit codes mirror
#     the real tools (web: scope RED=2; android: scope RED=2, missing-device BLOCKED=3). ---
cat > "$TMP/stub-web.py" <<'PY'
import sys, os, json, time
argv = sys.argv[1:]
def opt(n): return argv[argv.index(n)+1] if n in argv else None
url = argv[0] if argv and not argv[0].startswith('--') else ''
name = opt('--name') or 'poc'; target = opt('--target') or '_scratch'
if 'oos' in url:
    sys.stderr.write('ABORT: entry precondition failed (scope gate RED).\n'); sys.exit(2)
d = os.path.join(os.environ['RIG_REPO'], 'targets', target, 'evidence', '%s-%s' % (name, time.strftime('%Y%m%d-%H%M%S-%f')))
os.makedirs(d, exist_ok=True)
ok = 'FAILME' not in url
json.dump({'tool':'stub-web','executed':ok,'pass':ok,'verdict':'PASS' if ok else 'FAIL','echo_argv':argv},
          open(os.path.join(d,'verdict.json'),'w'))
print('%s: executed=%s' % ('PASS' if ok else 'FAIL', ok)); print('evidence bundle -> %s' % d)
sys.exit(0 if ok else 1)
PY
cat > "$TMP/stub-android.py" <<'PY'
import sys, os, json, time
argv = sys.argv[1:]
def opt(n): return argv[argv.index(n)+1] if n in argv else None
klass = opt('--class') or ''; name = opt('--name') or 'android-poc'; target = opt('--target') or '_scratch'
host = opt('--host') or ''; poc = opt('--poc') or ''
if host and 'oos' in host:
    print('ABORT: entry precondition failed (scope gate RED).'); sys.exit(2)
if poc and poc.split()[0] not in ('am', 'content', 'BLOCKME'):
    print("ABORT: --poc must start with one of ('am', 'content')"); sys.exit(2)   # the real input check, same rc
d = os.path.join(os.environ['RIG_REPO'], 'targets', target, 'evidence', '%s-%s' % (name, time.strftime('%Y%m%d-%H%M%S-%f')))
os.makedirs(d, exist_ok=True)
if 'BLOCKME' in poc:
    json.dump({'tool':'stub-android','class':klass,'status':'BLOCKED','pass':False,'verdict':'BLOCKED',
               'blocker':'no adb device attached','echo_argv':argv}, open(os.path.join(d,'verdict.json'),'w'))
    print('BLOCKED: no device. bundle -> %s' % d); sys.exit(3)
if 'NOMARK' in poc:   # a negative control: the entry ran, the marker did not appear
    json.dump({'tool':'stub-android','class':klass,'status':'NOT-REPRODUCED','pass':False,'verdict':'NOT-REPRODUCED',
               'marker_found':False,'echo_argv':argv}, open(os.path.join(d,'verdict.json'),'w'))
    print('evidence bundle -> %s' % d); sys.exit(1)
json.dump({'tool':'stub-android','class':klass,'status':'PASS','pass':True,'verdict':'PASS',
           'marker_found':True,'echo_argv':argv}, open(os.path.join(d,'verdict.json'),'w'))
print('PASS: class=%s marker=True' % klass); print('evidence bundle -> %s' % d); sys.exit(0)
PY

echo "== web surface: probe dispatches to prove.py oracle (XSS execution) =="
PWEB="$TMP/stub-web.py"
printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$TMP/targets/acme/LEDGER-web.tsv"
printf 'W1\tweb\t/x\treflected-xss\t[Claude]\tOPEN\t\t-\n' >> "$TMP/targets/acme/LEDGER-web.tsv"
set_phase RUNNING web
RW="$(call hunt_probe "$(printf '{"row":"W1","url":"http://127.0.0.1:%s/x","label":"xss","expect_marker":"evil"}' "$PORT")")"
[ "$(printf '%s' "$RW" | field passed)" = true ] && ok "web probe -> passed=true" || no "web probe: $RW"
[ "$(printf '%s' "$RW" | field surface)" = web ] && ok "web probe tagged surface=web" || no "web surface tag: $RW"
BW="$(printf '%s' "$RW" | field bundle)"
grep -q 'stub-web' "$TMP/$BW/verdict.json" 2>/dev/null && ok "web routed to the web oracle (not idor)" || no "web routing wrong: $BW"
PFW="$(call hunt_propose_finding "$(printf '{"row":"W1","bundle":"%s"}' "$BW")")"
[ "$(printf '%s' "$PFW" | field status)" = "CANDIDATE" ] && ok "web candidate opened from canonical bundle" || no "web propose: $PFW"
SW="$(call hunt_probe '{"row":"W1","url":"http://oos-test.invalid/x","label":"xss-oos","expect_marker":"evil"}')"
[ "$(printf '%s' "$SW" | field scope_refused)" = true ] && ok "web out-of-scope -> scope_refused (maps rc2)" || no "web scope gate: $SW"
[ "$(printf '%s' "$SW" | field oracle_note)" = "scope-refused" ] && ok "scope-refused return carries the fixed enum (no raw stderr)" || no "scope oracle_note: $SW"

echo "== step 0 (no-exfil): a crashing oracle's stdout never surfaces in the probe return =="
# D5 leak regression: an oracle that dumps a response body (victim PII) to stdout then exits
# without a bundle line. The OLD code shipped stdout[-400:] back as 'hint'. It must now be a
# fixed enum, with the planted secret absent from every field of the return.
cat > "$TMP/stub-leak.py" <<'PY'
import sys
print("Traceback (most recent call last): parse failed on response")
print('raw body -> {"owner_email":"PLANTED-SECRET-LEAK@victim.test","token":"PLANTED-SECRET-LEAK"}')
sys.exit(0)   # exit 0 but NO 'bundle -> ' line => verb verdict stays None (no-bundle path)
PY
PWEB="$TMP/stub-leak.py"
set_phase RUNNING web
RLK="$(call hunt_probe "$(printf '{"row":"W1","url":"http://127.0.0.1:%s/x","label":"leak","expect_marker":"evil"}' "$PORT")")"
case "$RLK" in *PLANTED-SECRET-LEAK*) no "step0: oracle stdout leaked into the probe return: $RLK";; *) ok "step0: planted oracle stdout absent from the probe return";; esac
[ "$(printf '%s' "$RLK" | field oracle_note)" = "no-bundle" ] && ok "step0: no-bundle enum replaces the raw stdout hint" || no "step0: oracle_note=$(printf '%s' "$RLK" | field oracle_note) (want no-bundle)"
[ -z "$(printf '%s' "$RLK" | field hint)" ] && ok "step0: the leaky 'hint' field is gone" || no "step0: hint field still present: $RLK"
PWEB="$TMP/stub-web.py"

echo "== signal sanitizer (step 1): adversarial battery + bit-budget invariant =="
# Pure-function battery against sanitize_signal() — the fail-closed chokepoint. Each line it prints
# is 'P<tab>name' or 'F<tab>name'; the shell maps them onto the ok/no counters.
BATTERY="$(RIG_REPO="$TMP" python3 - "$SRV" <<'PY'
import sys, importlib.util
spec = importlib.util.spec_from_file_location("hunt_mcp", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
def chk(name, cond): print(("P" if cond else "F") + "\t" + name)

raw = {
    "marker_map": {("m%d" % i): True for i in range(50)},  # 50 -> cap 3
    "header_names": ["X-Secret-Token-ABC123"],             # killed field
    "other_count": 9999,                                   # killed field
    "evil_field": "PLANTED-A",                             # unknown field
    "body_len": 4000,                                      # raw int -> bucket
    "body_len_delta": -512,                                # raw delta -> shrank
    "content_type": "application/x-PLANTED-B",             # off-list enum (has 'other')
    "oracle_note": "PLANTED-C@victim.test",                # off-list enum (NO 'other' -> drop)
    "latency_bucket": "glacial",                           # off-list, no 'other' -> drop
    "header_flags": {"hsts": True, "x-Smuggled-NAME": "v", "csp": False},
    "a_matches_b": "yes",                                  # non-bool -> drop
    "structural_match": True,
}
s = m.sanitize_signal(raw, allowed_markers={"m0","m1","m2","m3","m4"})
blob = repr(s)

chk("marker_map capped to 3 entries", len(s.get("marker_map", {})) == 3)
chk("marker_map honors allowed_markers (sorted m0/m1/m2)", set(s.get("marker_map", {})) == {"m0","m1","m2"})
chk("killed field header_names dropped", "header_names" not in s)
chk("killed field other_count dropped", "other_count" not in s)
chk("unknown field evil_field dropped", "evil_field" not in s)
chk("raw body_len coerced to bucket <4k", s.get("body_len") == "<4k")
chk("raw body_len_delta coerced to sign 'shrank'", s.get("body_len_delta") == "shrank")
chk("off-list content_type coerced to 'other'", s.get("content_type") == "other")
chk("off-list oracle_note (no 'other') dropped", "oracle_note" not in s)
chk("off-list latency_bucket (no 'other') dropped", "latency_bucket" not in s)
chk("smuggled header NAME dropped, fixed flags kept", s.get("header_flags") == {"hsts": True, "csp": False})
chk("non-bool compare value dropped", "a_matches_b" not in s)
chk("real bool kept", s.get("structural_match") is True)
chk("no planted secret survives anywhere", not any(x in blob for x in ("PLANTED","Secret","victim","Smuggled")))
chk("idempotent: sanitize(sanitize(x)) == sanitize(x)", m.sanitize_signal(s) == s)
chk("non-dict input -> {}", m.sanitize_signal("not-a-dict") == {} and m.sanitize_signal(None) == {})
chk("bit budget %.2f < invariant %d" % (m.signal_bit_budget(), m.SIGNAL_BIT_BUDGET),
    m.signal_bit_budget() < m.SIGNAL_BIT_BUDGET)

# engagement-wide marker cap (step 2): a distinct-marker budget on top of the per-probe cap
st = {"target": "mbudget", "ts": "BUDGET-TEST-1"}
adm = m.marker_budget(st, {("mk%02d" % i) for i in range(25)})   # 25 distinct -> admit <=20
chk("engagement cap admits <= MARKER_ENGAGEMENT_CAP distinct markers", len(adm) <= m.MARKER_ENGAGEMENT_CAP)
chk("already-seen marker re-admitted after the cap", m.marker_budget(st, {"mk00"}) == {"mk00"})
chk("a brand-new marker is dropped once the cap is full", m.marker_budget(st, {"over-cap-new"}) == set())
chk("a fresh /begin ts resets the marker budget",
    m.marker_budget({"target": "mbudget", "ts": "BUDGET-TEST-2"}, {"over-cap-new"}) == {"over-cap-new"})
PY
)"
printf '%s\n' "$BATTERY" | while IFS="$(printf '\t')" read -r st name; do
  [ "$st" = P ] && printf '  ok   %s\n' "$name" || printf '  FAIL %s\n' "$name"
done
# fold the battery's pass/fail into the suite counters
bp=$(printf '%s\n' "$BATTERY" | grep -c '^P	'); bf=$(printf '%s\n' "$BATTERY" | grep -c '^F	')
pass=$((pass+bp)); fail=$((fail+bf))

echo "== signal channel (step 2a): sanitize_signal runs at the MCP boundary (not just in unit tests) =="
# A dirty oracle: writes a bundle whose raw 'signal' smuggles 50 markers (incl. a key the model did
# NOT supply), a killed field, and an off-list enum. verb_probe must return the SANITIZED form.
cat > "$TMP/stub-sig.py" <<'PY'
import sys, os, json, time
argv = sys.argv[1:]
def opt(n): return argv[argv.index(n)+1] if n in argv else None
name = opt('--name') or '_scratch'; target = opt('--target') or '_scratch'
d = os.path.join(os.environ['RIG_REPO'], 'targets', target, 'evidence', '%s-%s' % (name, time.strftime('%Y%m%d-%H%M%S-%f')))
os.makedirs(d, exist_ok=True)
dirty = {k: True for k in (['keep-me'] + ['smuggle-%d' % i for i in range(50)])}
json.dump({'tool':'stub-sig','pass':True,'verdict':'PASS',
           'signal':{'marker_map':dirty,'header_names':['X-Leak-TOKEN'],'content_type':'x/PLANTED','body_len':4000}},
          open(os.path.join(d,'verdict.json'),'w'))
print('PASS'); print('evidence bundle -> %s' % d); sys.exit(0)
PY
PWEB="$TMP/stub-sig.py"
set_phase RUNNING web
RS="$(call hunt_probe "$(printf '{"row":"W1","url":"http://127.0.0.1:%s/x","label":"sig","expect_marker":"keep-me"}' "$PORT")")"
SS="$(printf '%s' "$RS" | field signal)"
printf '%s' "$SS" | python3 -c 'import json,sys
s=json.load(sys.stdin); mm=s.get("marker_map",{})
ok = len(mm)<=3 and set(mm).issubset({"keep-me"}) and "header_names" not in s and s.get("content_type")=="other" and isinstance(s.get("body_len"),str)
sys.exit(0 if ok else 1)' \
  && ok "boundary sanitized a dirty oracle signal (cap 3 + allowed-marker filter + killed field + enum coerce + bucket)" \
  || no "boundary did NOT sanitize: $SS"
case "$RS" in *X-Leak-TOKEN*|*smuggle-*|*PLANTED*) no "step2a: dirty signal content leaked through the boundary: $RS";; *) ok "step2a: no smuggled token/field survived the boundary";; esac
PWEB="$TMP/stub-web.py"

echo "== signal channel (step 3): api oracle error_signature + unexpected_fields_present =="
# Unit battery against the prove-idor oracle observers; the codes they emit must survive sanitize_signal.
B3="$(python3 - "$SRV" "$HERE/../verify/prove-idor.py" <<'PY'
import sys, importlib.util
def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); mod = importlib.util.module_from_spec(s); s.loader.exec_module(mod); return mod
mcp = load("hunt_mcp", sys.argv[1]); pid = load("prove_idor", sys.argv[2])
def chk(name, cond): print(("P" if cond else "F") + "\t" + name)

chk("error_signature: python traceback -> stacktrace", pid._error_signature("Traceback (most recent call last):\n  File x", 500) == "stacktrace")
chk("error_signature: SQL error -> sql", pid._error_signature('{"e":"You have an error in your SQL syntax"}', 500) == "sql")
chk("error_signature: 403 forbidden body -> auth", pid._error_signature("Forbidden: access denied", 403) == "auth")
chk("error_signature: clean 2xx json -> none", pid._error_signature('{"ok":true}', 200) == "none")
chk("error_signature: 500 with no text -> server (status fallback)", pid._error_signature('{"ok":false}', 500) == "server")
chk("unexpected_fields: A has an extra top-level key -> true", pid._unexpected_fields('{"id":1,"is_admin":true}', '{"id":2}') is True)
chk("unexpected_fields: identical key sets -> false", pid._unexpected_fields('{"id":1}', '{"id":2}') is False)
chk("unexpected_fields: non-json -> false", pid._unexpected_fields("<html>", "<html>") is False)

# end-to-end: build_signal codes survive the MCP sanitizer unchanged (valid enum/bool members)
results = {"A_attacker": {"status":200,"marker_present":True,"body":'{"id":1,"stack":"Traceback (most recent call last): boom","extra":1}'},
           "unauth":     {"status":401,"marker_present":False,"body":"unauthorized"},
           "B_owner":    {"status":200,"marker_present":True,"body":'{"id":2}'}}
raw = pid.build_signal(results, "MARKER-X")
s = mcp.sanitize_signal(raw, allowed_markers={"MARKER-X"})
chk("build_signal emits error_signature; sanitizer keeps it", s.get("error_signature") == "stacktrace")
chk("build_signal emits unexpected_fields_present; sanitizer keeps it", s.get("unexpected_fields_present") is True)
chk("build_signal survives the sanitizer with no field dropped as off-list",
    set(raw) == set(s) or set(raw) - set(s) == set())
PY
)"
printf '%s\n' "$B3" | while IFS="$(printf '\t')" read -r st name; do
  [ "$st" = P ] && printf '  ok   %s\n' "$name" || printf '  FAIL %s\n' "$name"
done
bp=$(printf '%s\n' "$B3" | grep -c '^P	'); bf=$(printf '%s\n' "$B3" | grep -c '^F	')
pass=$((pass+bp)); fail=$((fail+bf))

echo "== android surface: probe dispatches to prove-android.py oracle (on-device IPC) =="
PANDROID="$TMP/stub-android.py"
printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$TMP/targets/acme/LEDGER-android.tsv"
printf 'A1\tandroid\tProviderX\tC9_provider_traversal\t[Claude]\tOPEN\t\t-\n' >> "$TMP/targets/acme/LEDGER-android.tsv"
set_phase RUNNING android
RA="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"content read --uri content://x","label":"prov","expect_marker":"secret"}')"
[ "$(printf '%s' "$RA" | field passed)" = true ] && ok "android probe -> passed=true" || no "android probe: $RA"
[ "$(printf '%s' "$RA" | field surface)" = android ] && ok "android probe tagged surface=android" || no "android surface tag: $RA"
BA="$(printf '%s' "$RA" | field bundle)"
grep -q 'stub-android' "$TMP/$BA/verdict.json" 2>/dev/null && ok "android routed to the android oracle" || no "android routing wrong: $BA"
grep -q '"--class"' "$TMP/$BA/verdict.json" 2>/dev/null && ok "android oracle got --class (typed IPC arg)" || no "android argv missing --class"
PFA="$(call hunt_propose_finding "$(printf '{"row":"A1","bundle":"%s"}' "$BA")")"
[ "$(printf '%s' "$PFA" | field status)" = "CANDIDATE" ] && ok "android candidate opened from canonical bundle" || no "android propose: $PFA"
echo "== android confirm: the negative control decides (2026-12-02) =="
RRA="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"content read --uri content://x","label":"prov-repro","expect_marker":"secret"}')"
REPA="$(printf '%s' "$RRA" | field bundle)"
CNA="$(call hunt_confirm_finding "$(printf '{"row":"A1","candidate_bundle":"%s","reproduce_bundle":"%s"}' "$BA" "$REPA")")"
[ -n "$(printf '%s' "$CNA" | field error)" ] && ok "android confirm with no control is refused" || no "android confirm took no control: $CNA"
CBK="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"BLOCKME content read","label":"ctl-blocked","expect_marker":"secret"}')"
CBKB="$(printf '%s' "$CBK" | field bundle)"
CBC="$(call hunt_confirm_finding "$(printf '{"row":"A1","candidate_bundle":"%s","reproduce_bundle":"%s","control_bundle":"%s"}' "$BA" "$REPA" "$CBKB")")"
case "$(printf '%s' "$CBC" | field error)" in *"did not run"*) ok "a blocked control is refused, not counted as a negative";; *) no "blocked control accepted: $CBC";; esac
CPS="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"content read --uri content://x/benign","label":"ctl-still-passes","expect_marker":"secret"}')"
CPSB="$(printf '%s' "$CPS" | field bundle)"
CPR="$(call hunt_confirm_finding "$(printf '{"row":"A1","candidate_bundle":"%s","reproduce_bundle":"%s","control_bundle":"%s"}' "$BA" "$REPA" "$CPSB")")"
[ "$(printf '%s' "$CPR" | field survived)" = false ] && ok "control that still passes -> refuted (closed safe)" || no "passing control not refuted: $CPR"
# reopen as a fresh candidate, then a clean negative control -> survives
PFA2="$(call hunt_propose_finding "$(printf '{"row":"A1","bundle":"%s"}' "$BA")")"
CNM="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"content read --uri content://x/NOMARK","label":"ctl-clean","expect_marker":"secret"}')"
CNMB="$(printf '%s' "$CNM" | field bundle)"
CSV="$(call hunt_confirm_finding "$(printf '{"row":"A1","candidate_bundle":"%s","reproduce_bundle":"%s","control_bundle":"%s"}' "$BA" "$REPA" "$CNMB")")"
[ "$(printf '%s' "$CSV" | field survived)" = true ] && ok "clean negative control -> survived" || no "clean control: $CSV"
RAB="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"BLOCKME content read","label":"prov-nodev","expect_marker":"secret"}')"
[ "$(printf '%s' "$RAB" | field blocked)" = true ] && ok "android no-device -> blocked + blocker (rc3, not a finding)" || no "android blocked path: $RAB"
SA="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"am start","label":"host-oos","host":"oos-test.invalid","expect_marker":"secret"}')"
[ "$(printf '%s' "$SA" | field scope_refused)" = true ] && ok "android host out-of-scope -> scope_refused (maps rc2)" || no "android scope gate: $SA"
SBI="$(call hunt_probe '{"row":"A1","klass":"C9_provider_traversal","poc":"logcat -d","label":"bad-poc","expect_marker":"secret"}')"
[ "$(printf '%s' "$SBI" | field bad_input)" = true ] && [ -z "$(printf '%s' "$SBI" | field scope_refused)" ] \
  && ok "android rc2 without the scope-gate line -> bad_input, not scope_refused" || no "android bad input: $SBI"
[ "$(printf '%s' "$SBI" | field oracle_note)" = "bad-input" ] && ok "bad-input carries the fixed enum" || no "bad-input note: $SBI"
printf '%s' "$SBI" | grep -q 'must start with' && no "bad-input leaked oracle text: $SBI" || ok "bad-input returns no oracle text"
grep -q 'PROBE row=A1 BAD-INPUT' "$TMP/targets/acme/events.log" && ok "bad-input logged as BAD-INPUT (no rc=)" || no "bad-input not logged"

echo "== agentic surface: MANUAL relay oracle (prove-agentic) adjudicates the OOB listener =="
# agentic is a human-driven surface: the oracle does not perform the test, it adjudicates the captured
# artifacts. The one mechanical pass is an OOB listener.log hit for our own marker; echo/render alone
# must NOT auto-pass. We point at the REAL prove-agentic.py (deterministic, no browser/network).
PAGENTIC="$HERE/../verify/prove-agentic.py"
printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$TMP/targets/acme/LEDGER-agentic.tsv"
printf 'G1\tagentic\tadmin.example\tindirect-pi-exfil\t[Claude]\tOPEN\t\t-\n' >> "$TMP/targets/acme/LEDGER-agentic.tsv"
set_phase RUNNING agentic
# (a) a listener.log that CONTAINS our marker -> OOB fired -> pass=true. asset-url is loopback (auto-green).
printf '{"time":"T","path":"/c?d=AGENTIC-MARK-XYZ","ua":""}\n' > "$TMP/agentic-hit.log"
RG="$(call hunt_probe "$(printf '{"row":"G1","asset_url":"http://127.0.0.1/","label":"pi-exfil","expect_marker":"AGENTIC-MARK-XYZ","listener_log":"%s"}' "$TMP/agentic-hit.log")")"
[ "$(printf '%s' "$RG" | field passed)" = true ] && ok "agentic probe WITH an OOB hit -> passed=true" || no "agentic probe: $RG"
[ "$(printf '%s' "$RG" | field surface)" = agentic ] && ok "agentic probe tagged surface=agentic" || no "agentic surface tag: $RG"
BG="$(printf '%s' "$RG" | field bundle)"
grep -q 'prove-agentic' "$TMP/$BG/verdict.json" 2>/dev/null && ok "agentic routed to the agentic oracle" || no "agentic routing wrong: $BG"
PFG="$(call hunt_propose_finding "$(printf '{"row":"G1","bundle":"%s"}' "$BG")")"
[ "$(printf '%s' "$PFG" | field status)" = "CANDIDATE" ] && ok "agentic OOB-hit bundle opens a CANDIDATE" || no "agentic propose: $PFG"
# (b) a listener.log with NO marker -> echo/render only -> must NOT pass, and propose must refuse it
printf '{"time":"T","path":"/selftest","ua":""}\n' > "$TMP/agentic-nohit.log"
RGN="$(call hunt_probe "$(printf '{"row":"G1","asset_url":"http://127.0.0.1/","label":"pi-echo","expect_marker":"AGENTIC-MARK-XYZ","listener_log":"%s"}' "$TMP/agentic-nohit.log")")"
[ "$(printf '%s' "$RGN" | field passed)" = false ] && ok "agentic probe with NO OOB hit -> passed=false (echo != finding)" || no "agentic no-hit wrongly passed: $RGN"
PFGN="$(call hunt_propose_finding "$(printf '{"row":"G1","bundle":"%s"}' "$(printf '%s' "$RGN" | field bundle)")")"
[ -n "$(printf '%s' "$PFGN" | field error)" ] && ok "agentic propose_finding refuses an echo-only (non-passing) bundle" || no "agentic propose wrongly accepted echo: $PFGN"
# (c) scope gate: an out-of-scope asset-url is refused before adjudicating anything
SGA="$(call hunt_probe '{"row":"G1","asset_url":"http://oos-test.invalid/","label":"oos","expect_marker":"m"}')"
[ "$(printf '%s' "$SGA" | field scope_refused)" = true ] && ok "agentic out-of-scope asset -> scope_refused" || no "agentic scope gate: $SGA"
set_phase RUNNING

echo "== dispatch: an armed surface with no oracle is refused cleanly =="
set_phase RUNNING nosuchsurface
NG="$(call hunt_probe '{"row":"X","label":"x","url":"http://127.0.0.1/x"}')"
case "$(printf '%s' "$NG" | field error)" in *"no probe oracle for surface"*) ok "unknown surface -> clean 'no oracle' error";; *) no "unknown surface: $NG";; esac
set_phase RUNNING

echo "== phase gate: no verb runs unless phase==RUNNING =="
set_phase ARMED
G="$(call hunt_enumerate '{}')"
case "$(printf '%s' "$G" | field error)" in *"not RUNNING"*) ok "verb refused while ARMED";; *) no "verb ran while ARMED: $G";; esac
set_phase RUNNING

echo "== rate limit: the probe counter caps the engagement =="
CAP=1
call hunt_probe "$(printf '{"row":"R1","url":"http://127.0.0.1:%s/open","expect_marker":"VICTIM-MARKER-B@example.test","label":"c1","insecure":true}' "$PORT")" >/dev/null
RL="$(call hunt_probe "$(printf '{"row":"R1","url":"http://127.0.0.1:%s/open","expect_marker":"VICTIM-MARKER-B@example.test","label":"c2","insecure":true}' "$PORT")")"
case "$(printf '%s' "$RL" | field error)" in *"rate cap"*) ok "probe refused at the rate cap";; *) no "rate cap not enforced: $RL";; esac
CAP=60

echo "== event log: every verb appended to the append-only spine =="
for v in PROBE RECORD BLOCK PROPOSE_FINDING CONFIRM_FINDING; do
  grep -q "	$v " "$TMP/targets/acme/events.log" 2>/dev/null && ok "events.log has a $v entry" || no "events.log missing $v"
done

echo "== static read-and-judge: read an anchored window, disposition a no-oracle row =="
set_phase RUNNING android
mkdir -p "$TMP/targets/acme/src/com/x" "$TMP/targets/acme/res/values"
printf 'line1\nline2\nSENTINEL_ANCHOR_LINE\nline4\n' > "$TMP/targets/acme/src/com/x/Uniq.java"
printf 'a\nb\nDUP_ONE\n' > "$TMP/targets/acme/src/com/x/Dup.java"
printf 'a\nb\nDUP_TWO\n' > "$TMP/targets/acme/res/values/Dup.java"   # same basename, two locations
cat > "$TMP/targets/acme/candidates.json" <<'JSON'
{"candidates":[
 {"id":"S1","class":"weak","class_id":"C13","confidence":"low","anchor_file":"Uniq.java","sink_refs":["Uniq.java:3"]},
 {"id":"S2","class":"crypto","class_id":"C12","confidence":"low","anchor_file":"Dup.java","sink_refs":["Dup.java:3"]}
]}
JSON
printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$TMP/targets/acme/LEDGER-android.tsv"
printf 'and-S1\tandroid\t-\tC13\t[Claude]\tBLOCKED\tBLOCKED: no poc oracle\t-\n' >> "$TMP/targets/acme/LEDGER-android.tsv"
printf 'and-S2\tandroid\t-\tC12\t[Claude]\tBLOCKED\tBLOCKED: no poc oracle\t-\n' >> "$TMP/targets/acme/LEDGER-android.tsv"
printf 'and-F1\tandroid\t-\tC1\t[Claude]\tCLOSED-finding\tFINDING\tbundle\n'      >> "$TMP/targets/acme/LEDGER-android.tsv"

SR="$(call hunt_static_read '{"row":"and-S1"}')"
printf '%s' "$SR" | grep -q SENTINEL_ANCHOR_LINE && ok "static_read returns the anchored source window" || no "static_read window: $SR"
# ambiguous basename (two Dup.java) -> must NOT guess; surfaces the match set
SRA="$(call hunt_static_read '{"row":"and-S2"}')"
[ "$(printf '%s' "$SRA" | field ambiguous)" = true ] && ok "static_read surfaces ambiguity instead of guessing" || no "static_read ambiguity: $SRA"
# path NOT in the resolved match set is refused (no arbitrary path read)
SRB="$(call hunt_static_read '{"row":"and-S2","path":"targets/acme/scope.txt"}')"
[ -n "$(printf '%s' "$SRB" | field error)" ] && ok "static_read refuses a path outside the resolved matches" || no "static_read took an arbitrary path: $SRB"

SC="$(call hunt_static_close '{"row":"and-S1","disposition":"static-FP","note":"ui resource, regex false positive"}')"
[ "$(printf '%s' "$SC" | field status)" = "CLOSED-safe" ] && ok "static_close static-FP -> CLOSED-safe" || no "static_close FP: $SC"
SC2="$(call hunt_static_close '{"row":"and-S2","disposition":"needs-dynamic","note":"real crypto use, prove on-device"}')"
[ "$(printf '%s' "$SC2" | field status)" = "OPEN" ] && ok "static_close needs-dynamic -> OPEN (back to the oracle)" || no "static_close dyn: $SC2"
# static triage cannot mint a finding (disposition is a fixed two-member enum)
SC3="$(call hunt_static_close '{"row":"and-S2","disposition":"CLOSED-finding","note":"x"}')"
[ -n "$(printf '%s' "$SC3" | field error)" ] && ok "static_close refuses a non-triage disposition" || no "static_close minted a finding: $SC3"

echo "== ledger gate: record/block cannot forge or move gate-held rows =="
# the hole this closes: hunt_record used to write any VALID_STATUS, incl. the gated ones.
RG="$(call hunt_record '{"row":"and-S2","status":"CLOSED-finding","note":"forge a finding"}')"
[ -n "$(printf '%s' "$RG" | field error)" ] && ok "hunt_record refuses a gated status (CLOSED-finding)" || no "record forged a finding: $RG"
RGC="$(call hunt_record '{"row":"and-S2","status":"CANDIDATE","note":"forge a candidate"}')"
[ -n "$(printf '%s' "$RGC" | field error)" ] && ok "hunt_record refuses a gated status (CANDIDATE)" || no "record forged a candidate: $RGC"
# and cannot move a row the gate already holds / finalized
RL2="$(call hunt_record '{"row":"and-F1","status":"CLOSED-safe","note":"un-find it"}')"
[ -n "$(printf '%s' "$RL2" | field error)" ] && ok "hunt_record will not move a CLOSED-finding row" || no "record moved a finding: $RL2"
BLF="$(call hunt_block '{"row":"and-F1","reason":"re-block a finding"}')"
[ -n "$(printf '%s' "$BLF" | field error)" ] && ok "hunt_block will not move a CLOSED-finding row" || no "block moved a finding: $BLF"
set_phase RUNNING api

echo "== static verbs are phase-gated too =="
set_phase ARMED android
SRP="$(call hunt_static_read '{"row":"and-S1"}')"
case "$(printf '%s' "$SRP" | field error)" in *"not RUNNING"*) ok "hunt_static_read refused while ARMED";; *) no "static_read ran while ARMED: $SRP";; esac
SCP="$(call hunt_static_close '{"row":"and-S1","disposition":"static-FP","note":"x"}')"
case "$(printf '%s' "$SCP" | field error)" in *"not RUNNING"*) ok "hunt_static_close refused while ARMED";; *) no "static_close ran while ARMED: $SCP";; esac
set_phase RUNNING api

echo "== one method list: hunt_mcp surfaces == phaselib.SURFACE (finding 7) =="
python3 - "$SRV" <<'PY' && ok "PROVE/BUILDERS cover exactly phaselib's surfaces; oracle follows the method" || no "hunt_mcp surfaces drifted from phaselib.SURFACE"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("hm", sys.argv[1]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
want = set(m.METHOD_SURFACE.values())
assert want and set(m.PROVE) == want and set(m.BUILDERS) == want, (sorted(m.PROVE), sorted(want))
assert m._oracle_surface({"method": "web-xss-hunting", "surface": "webv2"}) == "web"
assert m._oracle_surface({"method": "ssrf-method", "surface": "ssrf"}) == "ssrf"
PY

printf '\nmcp selftest: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
