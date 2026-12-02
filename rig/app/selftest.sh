#!/bin/sh
# selftest.sh — run the `rig` program end to end against a localhost mock target with a stub model.
# No live host, no real model call. Asserts the phase rules, the loop's branches, the verify gate,
# the report + triage step, and that model calls never see ANTHROPIC_API_KEY or any tool.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/rigapp.XXXXXX")"
pass=0; fail=0
ok(){ printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
no(){ printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }

export RIG_REPO="$TMP" RIG_MODEL_CMD="python3 $HERE/stub_model.py" STUB_LOG="$TMP/stub.log"
export ANTHROPIC_API_KEY="sk-should-never-reach-the-model" NO_COLOR=1 RIG_PHASE_KEY="$TMP/phase.key"
rig(){ "$ROOT/bin/rig" "$@"; }

mkdir -p "$TMP/targets/acme" "$TMP/skills"
cp -R "$ROOT/skills/api-idor-bola-method" "$TMP/skills/"
printf '127.0.0.1\n' > "$TMP/targets/acme/scope.txt"
printf 'oos-test.invalid\n' > "$TMP/targets/acme/oos.txt"
L="$TMP/targets/acme/LEDGER-api.tsv"
printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$L"
for r in R1:/open R2:/gated R3:/elsewhere R4:/garbage R5:/liar; do
  printf '%s\tapi\t%s\tbola\t[Claude]\tOPEN\t\t-\n' "${r%%:*}" "${r#*:}" >> "$L"
done

cat > "$TMP/mock.py" <<'PY'
import sys, socketserver, http.server
MARK = b'{"owner_email":"VICTIM-MARKER-B@example.test"}'
AOWN = b'{"owner_email":"ATTACKER-A@example.test"}'
class H(http.server.BaseHTTPRequestHandler):
    def _h(self):
        body, code = (MARK, 200) if self.path.startswith('/open') else (AOWN, 200) if self.path.startswith('/aown') else (b'no', 403)
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(body)
    do_GET = _h
    def log_message(self, *a): pass
with socketserver.TCPServer(('127.0.0.1', 0), H) as s:
    print(s.server_address[1], flush=True); s.serve_forever()
PY
python3 "$TMP/mock.py" > "$TMP/port" 2>/dev/null &
MOCK=$!
trap 'kill $MOCK 2>/dev/null; rm -rf "$TMP"' EXIT
i=0; while [ ! -s "$TMP/port" ] && [ $i -lt 50 ]; do i=$((i+1)); sleep 0.1; done
export STUB_PORT="$(cat "$TMP/port")"
[ -n "$STUB_PORT" ] && ok "mock target on 127.0.0.1:$STUB_PORT" || { no "mock target did not start"; exit 1; }

status(){ awk -F'\t' -v id="$1" '$1==id{print $6}' "$L"; }

echo "== phase rules: only the commands advance it, in order =="
rig run >/dev/null 2>&1; [ $? -eq 2 ] && ok "run refused while DISARMED" || no "run allowed while DISARMED"
rig arm nope >/dev/null 2>&1; [ $? -eq 2 ] && ok "arm refuses an unknown target" || no "arm took an unknown target"
rig arm acme >/dev/null && ok "arm acme" || no "arm acme failed"
rig begin >/dev/null 2>&1; [ $? -eq 2 ] && ok "begin refused before a method is set" || no "begin allowed from ARMED"
rig method bogus >/dev/null 2>&1; [ $? -eq 2 ] && ok "method refuses an unknown method" || no "method took bogus"
rig release >/dev/null 2>&1; [ $? -eq 2 ] && ok "release refused outside RUNNING" || no "release allowed from METHOD-less ARMED"
rig method api-idor-bola-method >/dev/null && ok "method api-idor-bola-method" || no "method failed"

echo "== dry run calls nothing =="
rig begin --no-run >/dev/null && ok "begin --no-run -> RUNNING" || no "begin --no-run failed"
OUT="$(rig run --dry-run)"
case "$OUT" in *"METHOD: api-idor-bola-method"*"STEP: hunt"*"id: R1"*) ok "dry run prints the R1 prompt";; *) no "dry run output: $(printf '%s' "$OUT" | head -3)";; esac
[ ! -s "$STUB_LOG" ] && ok "dry run made no model call" || no "dry run called the model"

echo "== the hunt loop =="
OUT="$(rig run --max-calls 40 2>&1)"
printf '%s\n' "$OUT" | sed 's/^/    | /'
[ "$(status R1)" = "CLOSED-finding" ] && ok "R1: probe passed, survived reproduce + control -> CLOSED-finding" || no "R1 is $(status R1)"
[ "$(status R2)" = "CLOSED-safe" ] && ok "R2: failed probe then close_safe -> CLOSED-safe" || no "R2 is $(status R2)"
[ "$(status R3)" = "BLOCKED" ] && ok "R3: out-of-scope probe refused, then blocked" || no "R3 is $(status R3)"
[ "$(status R4)" = "BLOCKED" ] && ok "R4: off-contract answers never executed; row blocked" || no "R4 is $(status R4)"
[ "$(status R5)" = "OPEN" ] && ok "R5: close_safe without a probe refused by the verb; row left OPEN" || no "R5 is $(status R5)"
grep -q 'SCOPE-REFUSED' "$TMP/targets/acme/events.log" && ok "scope refusal logged" || no "no SCOPE-REFUSED event"
grep -q 'evil.example.com' "$TMP/targets/acme/events.log" && ! ls "$TMP/targets/acme/evidence" 2>/dev/null | grep -q 'R3' \
  && ok "no bundle for the out-of-scope probe" || no "R3 produced evidence"
B="$(awk -F'\t' '$1=="R1"{print $8}' "$L")"
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d['survived'] and d['vrt']['severity']=='P2' else 1)" "$TMP/$B/disprove.json" \
  && ok "disprove.json: survived, harness floor P2" || no "disprove.json wrong or missing at $B"

echo "== model calls: no tools, no API key, budget enforced =="
python3 - "$STUB_LOG" <<'PY' && ok "every call: --tools '' --strict-mcp-config --setting-sources '' and no ANTHROPIC_API_KEY" || no "a model call had tools or the API key"
import json, sys
calls = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
calls = [c for c in calls if "-p" in c["argv"]]
def flag(a, f):
    return f in a and a[a.index(f) + 1] == ""
bad = [c for c in calls if c["api_key_seen"] or not flag(c["argv"], "--tools")
       or not flag(c["argv"], "--setting-sources") or "--strict-mcp-config" not in c["argv"] or "--bare" in c["argv"]]
sys.exit(1 if bad or not calls else 0)
PY
OUT="$(rig run --max-calls 1 2>&1)"
case "$OUT" in *"budget reached"*) ok "model-call budget stops the run";; *) no "budget not enforced: $OUT";; esac
[ -s "$TMP/.rig-state/model-calls.jsonl" ] && ok "model calls logged" || no "no model-calls.jsonl"

echo "== report: severity from the harness, then a separate triage pass =="
rig report >/dev/null 2>&1; [ $? -eq 2 ] && ok "report refused while RUNNING" || no "report allowed while RUNNING"
rig release >/dev/null && ok "release -> REPORT" || no "release failed"
rig report >/dev/null 2>&1
R="$TMP/targets/acme/reports/R1.md"
[ -f "$R" ] && ok "reports/R1.md written" || no "no report file"
grep -q 'Severity (harness floor):\*\* P2' "$R" 2>/dev/null && ok "severity line comes from disprove.json" || no "severity line missing"
grep -q 'Pre-submit triage' "$R" 2>/dev/null && ok "triage section appended" || no "no triage section"
grep -q '## Not demonstrated' "$R" 2>/dev/null && ok "not-demonstrated section kept" || no "no not-demonstrated section"

echo "== android: the negative control decides =="
rig disarm >/dev/null
export RIG_PROVE_ANDROID="$HERE/stub_android.py"
cp -R "$ROOT/skills/android-oversecured-method" "$TMP/skills/"
mkdir -p "$TMP/targets/droid"
printf '127.0.0.1\n' > "$TMP/targets/droid/scope.txt"
LA="$TMP/targets/droid/LEDGER-android.tsv"
printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$LA"
for r in D1 D2 D3; do printf '%s\tandroid\tacme://open\tC1\t[Claude]\tOPEN\t\t-\n' "$r" >> "$LA"; done
astatus(){ awk -F'\t' -v id="$1" '$1==id{print $6}' "$LA"; }
rig arm droid >/dev/null && rig method android-oversecured-method >/dev/null && rig begin --no-run >/dev/null
if ! command -v adb >/dev/null 2>&1; then
  rig run >/dev/null 2>&1; [ $? -eq 2 ] && ok "android run refuses with no adb device" || no "android run went ahead with no device"
fi
OUT="$(rig run --no-device-check --max-calls 20 2>&1)"
printf '%s\n' "$OUT" | sed 's/^/    | /'
[ "$(astatus D1)" = "CLOSED-finding" ] && ok "D1: marker vanished without the input -> finding" || no "D1 is $(astatus D1)"
[ "$(astatus D2)" = "CANDIDATE" ] && ok "D2: control that changes the component rejected; row held for you" || no "D2 is $(astatus D2)"
printf '%s' "$OUT" | grep -q 'changes the entry point' && ok "D2 rejection names the reason" || no "D2 reason missing"
[ "$(astatus D3)" = "CLOSED-safe" ] && ok "D3: marker without the input -> refuted, closed safe" || no "D3 is $(astatus D3)"

echo "== disarm =="
rig disarm >/dev/null && rig status | grep -q DISARMED && ok "disarm -> DISARMED" || no "disarm failed"

echo
echo "rig app selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
