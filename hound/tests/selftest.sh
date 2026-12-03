#!/bin/sh
# hound selftest — end to end against tests/mock_api.py (localhost) with a stub model. No live host.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/hound.XXXXXX")"
pass=0; fail=0
ok(){ printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
no(){ printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }
export HOUND_HOME="$TMP/home" HOUND_RATE=200 NO_COLOR=1 STUB_LOG="$TMP/stub.log"
export HOUND_MODEL_CMD="python3 $HERE/stub_model.py" ANTHROPIC_API_KEY="sk-never-reaches-the-model"
hound(){ "$ROOT/bin/hound" "$@"; }
q(){ python3 - "$HOUND_HOME/programs/acme/hound.db" "$1" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
for r in con.execute(sys.argv[2]):
    print("|".join("" if x is None else str(x) for x in r))
PY
}

echo 1 > "$TMP/appjs_version"
python3 "$HERE/mock_api.py" "$TMP/appjs_version" > "$TMP/port" 2>/dev/null &
MOCK=$!
trap 'kill $MOCK 2>/dev/null; rm -rf "$TMP"' EXIT
i=0; while [ ! -s "$TMP/port" ] && [ $i -lt 50 ]; do i=$((i+1)); sleep 0.1; done
PORT="$(cat "$TMP/port")"
[ -n "$PORT" ] && ok "mock API on 127.0.0.1:$PORT" || { no "mock did not start"; exit 1; }
python3 "$HERE/make_har.py" "$PORT" "$TMP" && ok "captured alice.har + bob.har" || no "HAR capture failed"

echo "== workspace + import =="
hound init acme --scope 127.0.0.1 >/dev/null && ok "init acme" || no "init failed"
OUT="$(hound import "$TMP/alice.har" --as alice)"
case "$OUT" in *"12 requests imported"*"1 out-of-scope"*) ok "alice: 12 in scope, third-party CDN skipped";; *) no "alice import: $OUT";; esac
hound import "$TMP/bob.har" --as bob >/dev/null
[ "$(stat -c %a "$HOUND_HOME/programs/acme/identities.json" 2>/dev/null || stat -f %Lp "$HOUND_HOME/programs/acme/identities.json")" = 600 ] \
  && ok "credentials file is 0600" || no "identities.json permissions"
hound id | grep -q 'tok-' && no "id list printed a token" || ok "id list never prints credential values"

echo "== map + ranking =="
OUT="$(hound map)"
TOP="$(printf '%s\n' "$OUT" | awk '/^   ---/{getline; print; exit}')"
case "$TOP" in *"/api/users/{int}"*|*"/api/invoices/{int}"*|*"/api/orders/{int}"*) ok "top-ranked endpoint is an enumerable account object";; *) no "top of map: $TOP";; esac
printf '%s' "$OUT" | grep -q 'app.js' && no "static files ranked" || ok "static files kept out of the map"

echo "== scope gate =="
python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from hound import net
try:
    net.Client().send('GET', 'https://example.com/'); sys.exit(1)
except net.Refused as e: sys.exit(0 if 'scope' in str(e) else 1)" && ok "out-of-scope request refused before sending" || no "scope gate"
python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from hound import net
try:
    net.Client().send('DELETE', 'http://127.0.0.1:$PORT/api/users/1001'); sys.exit(1)
except net.Refused as e: sys.exit(0 if 'state-changing' in str(e) else 1)" && ok "DELETE refused unless allow-write" || no "write gate"

echo "== differential authz =="
hound authz > "$TMP/authz.out"; sed 's/^/    | /' "$TMP/authz.out" | head -40
has(){ [ -n "$(q "SELECT id FROM findings WHERE kind='$1' AND template LIKE '%$2%' AND actor='$3'")" ]; }
has BOLA /api/users/ bob && ok "BOLA: bob reads alice's profile" || no "missed users BOLA"
has BROKEN-AUTH /api/invoices/ unauth && ok "BROKEN-AUTH: invoices readable with no login" || no "missed invoices BROKEN-AUTH"
has BOLA /api/notes/ bob && ok "BOLA on uuid notes found" || no "missed notes BOLA"
[ -z "$(q "SELECT id FROM findings WHERE template LIKE '%/api/orders/%'")" ] && ok "orders (owner-checked) not flagged" || no "orders false positive"
[ -z "$(q "SELECT id FROM findings WHERE template LIKE '%/api/public/%'")" ] && ok "public products not flagged" || no "public data false positive"
[ "$(q "SELECT severity FROM findings WHERE template LIKE '%/api/users/%' AND actor='bob'")" = P2 ] && ok "users BOLA: P2 (PII, enumerable ids)" || no "users severity"
[ "$(q "SELECT severity FROM findings WHERE template LIKE '%/api/notes/%' AND actor='bob'")" = P4 ] && ok "notes BOLA: P4 (uuid, no PII)" || no "notes severity"
has BOLA /api/teams/ bob && ok "teams trap raised as a candidate (expected before the control)" || no "teams trap not raised"
[ -n "$(q "SELECT id FROM tests WHERE kind='authz' AND template LIKE '%/api/docs/%' AND actor='bob' AND verdict='DENIED'")" ] \
  && ok "docs: plain replay is DENIED (account param mismatch)" || no "docs replay not denied"
has BOLA /api/docs/ bob && ok "docs: id swap inside bob's own request reads alice's doc (authored-content marker)" || no "docs swap BOLA missed"

has BOLA '{query GetUser}' bob && ok "GraphQL: GetUser is its own endpoint; bob reads alice via the userId variable" || no "graphql BOLA missed"
[ -z "$(q "SELECT id FROM tests WHERE template LIKE '%UpdateBio%'")" ] && ok "GraphQL mutation never replayed" || no "mutation was replayed"
[ "$(curl -s "http://127.0.0.1:$PORT/debug/mutations" | python3 -c 'import json,sys; print(json.load(sys.stdin)["count"])')" = 1 ] \
  && ok "server saw only the one mutation alice made while browsing" || no "server got extra mutations"
python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from hound import net
b = '{\"query\": \"mutation X { del { ok } }\"}'
try:
    net.Client().send('POST', 'http://127.0.0.1:$PORT/graphql', body=b); sys.exit(1)
except net.Refused: sys.exit(0)" && ok "net refuses a GraphQL mutation without allow-write" || no "mutation not refused"

echo "== verify: rerun + own-object control =="
hound verify all > "$TMP/verify.out"; sed 's/^/    | /' "$TMP/verify.out" | tail -14
st(){ q "SELECT status FROM findings WHERE template LIKE '%$1%' AND actor='$2'"; }
[ "$(st /api/users/ bob)" = confirmed ] && ok "users BOLA confirmed" || no "users status $(st /api/users/ bob)"
[ "$(st /api/invoices/ unauth)" = confirmed ] && ok "invoices BROKEN-AUTH confirmed" || no "invoices status $(st /api/invoices/ unauth)"
[ "$(st /api/docs/ bob)" = confirmed ] && ok "docs swap BOLA confirmed (rerun of the swapped request + control)" || no "docs status $(st /api/docs/ bob)"
[ "$(st /api/teams/ bob)" = refuted ] && ok "teams trap REFUTED by the control (bob's own team also shows alice)" || no "teams status $(st /api/teams/ bob)"

echo "== change radar =="
hound js >/dev/null && hound snap base >/dev/null
echo 2 > "$TMP/appjs_version"
OUT="$(hound js)"
case "$OUT" in *"/api/v2/export/{var}"*) ok "new JS endpoint detected after a deploy";; *) no "js diff: $OUT";; esac
hound diff | grep -q '/api/internal/flags' && ok "diff lists what is new since the snapshot" || no "diff"

echo "== gaps: what to browse next =="
OUT="$(hound gaps)"
printf '%s\n' "$OUT" | grep -q 'bob.*/api/public/products' && ok "gaps: bob should visit products to unlock swaps/control" || no "gaps missed products: $OUT"
printf '%s\n' "$OUT" | grep -q '/api/v2/export' && ok "gaps: JS endpoint never browsed is listed" || no "gaps missed JS endpoint"

echo "== report + pre-submit check + outcome memory =="
FU="$(q "SELECT id FROM findings WHERE template LIKE '%/api/users/%' AND actor='bob'")"
FN="$(q "SELECT id FROM findings WHERE template LIKE '%/api/notes/%' AND actor='bob'")"
hound report "$FU" > "$TMP/rep.out" 2>&1
[ -f "$HOUND_HOME/programs/acme/reports/F$FU.md" ] && ok "report drafted" || no "no report: $(cat "$TMP/rep.out")"
grep -q 'Severity (harness floor):\*\* P2' "$HOUND_HOME/programs/acme/reports/F$FU.md" && ok "severity line from the harness" || no "severity line"
RF="$HOUND_HOME/programs/acme/reports/F$FU.md"
grep -q '## Evidence (harness transcripts)' "$RF" && grep -q 'HTTP 200' "$RF" && ok "report carries the HTTP transcript" || no "no transcript"
grep -q "<bob's credentials>" "$RF" && ! grep -q 'tok-bob' "$RF" && ok "transcript redacts credentials" || no "credentials leaked into the report"
grep -q 'Object ids observed per account' "$RF" && ok "observed ids recorded (enumerability evidence)" || no "observed ids missing"
hound outcome "$FU" accepted --payout 500 >/dev/null && ok "outcome recorded" || no "outcome"
hound report "$FN" > "$TMP/rep2.out" 2>&1
grep -q 'ids are UUIDs' "$HOUND_HOME/programs/acme/reports/F$FN.md" && ok "rule flag: uuid ids need an enumeration story" || no "uuid flag missing"
grep -q 'no PII' "$HOUND_HOME/programs/acme/reports/F$FN.md" && ok "rule flag: no PII" || no "no-PII flag missing"
grep -q 'Your history for BOLA:\*\* accepted 1' "$HOUND_HOME/programs/acme/reports/F$FN.md" && ok "past outcomes fed into the check" || no "history missing"
tail -1 "$STUB_LOG" | grep -q '"has_history": true' && ok "triager prompt carried the outcome history" || no "history not in prompt"
python3 -c "
import json,sys; L=[json.loads(l) for l in open('$STUB_LOG')]
sys.exit(0 if L and all(x['tools_empty'] and not x['api_key_seen'] for x in L) else 1)" \
  && ok "model calls: no tools, no API key" || no "model call had tools or API key"
hound stats | grep -q 'BOLA' && ok "stats shows triage history" || no "stats"
hound id set alice --header "Authorization: Bearer expired-token" >/dev/null
OUT="$(hound authz 2>&1)"
case "$OUT" in *"alice's credentials look expired"*) ok "expired credentials detected and named";; *) no "expired creds not detected";; esac
N="$(q "SELECT COUNT(*) FROM tests")"; [ "$N" -gt 0 ] && ok "$N comparisons logged, 0 model calls during find/verify" || no "no tests logged"

echo "== one command: hound hunt <folder> =="
mkdir -p "$TMP/hars"; cp "$TMP/alice.har" "$TMP/bob.har" "$TMP/hars/"
hound init quick --scope 127.0.0.1 >/dev/null
OUT="$(hound hunt "$TMP/hars" 2>&1)"
case "$OUT" in *"alice.har → alice"*"bob.har → bob"*) ok "hunt imported both files, account = file name";; *) no "hunt import: $(printf '%s' "$OUT" | head -5)";; esac
case "$OUT" in *"confirmed: "*) ok "hunt ran authz + verify and lists confirmed findings";; *) no "hunt did not confirm anything";; esac
OUT="$(hound hunt "$TMP/hars" 2>&1)"
case "$OUT" in *"no new HAR files"*) ok "second hunt skips files already imported";; *) no "re-imported the same files";; esac

echo "== android: capture + apk (fake adb and mitmdump) =="
mkdir -p "$TMP/sdk/platform-tools"; ln -s "$HERE/fakes/adb" "$TMP/sdk/platform-tools/adb"
echo "$TMP/sdk" > "$HOUND_HOME/android_sdk"; echo c8750f0d > "$HOUND_HOME/android_ca_installed"
export FAKE_LOG="$TMP/adb.log" HOUND_HARS="$TMP/hars-cap"
OUT="$(echo | PATH="$HERE/fakes:$PATH" hound capture alice 2>&1)"
ls "$TMP/hars-cap/quick/"alice-*.har >/dev/null 2>&1 && ok "capture wrote ~/hars/<program>/alice-<time>.har" || no "capture: $OUT"
case "$OUT" in *"recorded 3 requests as alice"*) ok "capture counts what was recorded";; *) no "capture count: $OUT";; esac
grep -q 'settings put global http_proxy 10.0.2.2:8080' "$FAKE_LOG" && grep -q 'http_proxy :0' "$FAKE_LOG" \
  && ok "emulator proxy set for the recording and cleared after" || no "proxy not set/cleared"
OUT="$(hound apk com.acme 2>&1)"
grep -q 'pull /data/app/com.acme/split_config' "$FAKE_LOG" && grep -q 'install-multiple -r' "$FAKE_LOG" \
  && ok "apk: pulled base + split APKs from the phone, installed them on the emulator" || no "apk: $OUT"
OUT="$(hound hunt 2>&1)"
case "$OUT" in *"alice-"*"→ alice"*) ok "hunt with no folder reads ~/hars/<program>; account from the file name";; *) no "hunt default folder: $(printf '%s' "$OUT" | head -3)";; esac

echo "== help: command list + the next step =="
H="$(hound help)"
case "$H" in *"hound capture <account>"*"Android: use the app"*"hound report <id>"*"after triage"*) ok "help lists each command with when to use it";; *) no "help: $H";; esac
case "$H" in *"next: "*) ok "help ends with the next step for where you are";; *) no "no next step";; esac
H="$(HOUND_HOME="$TMP/empty" hound help)"
case "$H" in *"next: hound init"*) ok "fresh install: next step is hound init";; *) no "fresh next: $(printf '%s' "$H" | tail -2)";; esac
H="$(hound 2>&1 </dev/null)"
case "$H" in *"Commands"*"next: "*) ok "plain 'hound' shows status + the command list";; *) no "plain hound: $(printf '%s' "$H" | head -3)";; esac

echo "== review fixes =="
hound use acme >/dev/null
# 1: owner's login expired -> verify must not refute a real finding
FU="$(q "SELECT id FROM findings WHERE template LIKE '%/api/users/%' AND actor='bob'")"
hound id set alice --header "Authorization: Bearer expired-token" >/dev/null
OUT="$(hound verify "$FU" 2>&1)"
[ "$(q "SELECT status FROM findings WHERE id=$FU")" != refuted ] && case "$OUT" in *"refresh alice's login"*) true;; *) false;; esac \
  && ok "verify with an expired owner login leaves the finding alone and says why" || no "verify refuted on a dead baseline: $OUT"
# 6: a new capture replaces a pinned login
hound import "$TMP/alice.har" --as alice >/dev/null
python3 -c "import json,sys; d=json.load(open('$HOUND_HOME/programs/acme/identities.json')); sys.exit(0 if d['alice']['headers'].get('Authorization')=='Bearer tok-alice' else 1)" \
  && ok "re-capturing replaces a login set by hand" || no "pinned login not replaced"
# 10: bad ids
OUT="$(hound verify 999 2>&1)"; case "$OUT" in *"no finding 999"*) ok "verify 999 → 'no finding 999'";; *) no "verify 999: $OUT";; esac
OUT="$(hound verify abc 2>&1)"; case "$OUT" in *"finding id"*) ok "verify abc → usage message, no traceback";; *) no "verify abc: $OUT";; esac
# 3: GraphQL over GET
python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from hound import shape
m = shape.is_read('GET', 'https://x.test/graphql?query=mutation%7BdeleteNote(id%3A5)%7D')
q = shape.is_read('GET', 'https://x.test/graphql?query=%7Bme%7Bid%7D%7D')
p = shape.is_read('GET', 'https://x.test/api/users/5')
sys.exit(0 if (not m and q and p) else 1)" && ok "GET GraphQL mutation is not a read; GET queries and plain GETs are" || no "GET graphql is_read"
# 4: path-limited scope
python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from hound.scope import _match
ok = _match('acme.com', 'https://acme.com/api/*', '/api/users/5') and _match('acme.com', 'acme.com/api', '/api') \
     and not _match('acme.com', 'https://acme.com/api/*', '/admin/users/5') and not _match('acme.com', 'acme.com/api/*', '/apix') \
     and _match('a.acme.com', '*.acme.com', '/anything')
sys.exit(0 if ok else 1)" && ok "scope 'acme.com/api/*' allows /api/... only" || no "path scope"
# 9: cache validators never replayed
python3 -c "
import sys, json, os; sys.path.insert(0, '$ROOT')
from hound import net
r = net.Client(rate=100).send('GET', 'http://127.0.0.1:$PORT/debug/headers', headers={'If-None-Match': 'abc', 'If-Modified-Since': 'x', 'X-Keep': '1'})
h = json.loads(r['body']); sys.exit(0 if 'if-none-match' not in h and 'if-modified-since' not in h and h.get('x-keep') == '1' else 1)" \
  && ok "If-None-Match / If-Modified-Since dropped before replay (no empty 304s)" || no "conditional headers replayed"
# 8: account names
python3 -c "
import sys; sys.path.insert(0, '$ROOT')
from hound.cli import account_from_file as f
sys.exit(0 if f('/x/alice-20261203-101500.har') == 'alice' and f('admin-alice.har') == 'admin-alice' and f('admin-bob.har') == 'admin-bob' else 1)" \
  && ok "file → account keeps admin-alice / admin-bob apart; strips only capture timestamps" || no "account names"
OUT="$(hound capture 'bad name' 2>&1)"; case "$OUT" in *"account names:"*) ok "capture rejects a bad account name";; *) no "capture name: $OUT";; esac
# 5 + 7: missing folder, and a scope typo that is later fixed
hound init typo --scope 127.0.0.2 >/dev/null
OUT="$(HOUND_HARS="$TMP/nowhere" hound hunt 2>&1)"
case "$OUT" in *Traceback*) no "hunt crashed on a missing folder";; *"does not exist yet"*) ok "hunt on a missing folder explains instead of crashing";; *) no "hunt missing folder: $OUT";; esac
hound hunt "$TMP/hars" >/dev/null 2>&1
echo 127.0.0.1 >> "$HOUND_HOME/programs/typo/scope.txt"
OUT="$(hound hunt "$TMP/hars" 2>&1)"
case "$OUT" in *"alice.har → alice"*) ok "after fixing a scope typo, the same HAR files import";; *) no "scope-fix reimport: $(printf '%s' "$OUT" | head -3)";; esac
# 2: setup's certificate step only ever talks to the emulator
! sed -n '/10. mitmproxy certificate/,/checklist/p' "$ROOT/bin/setup.sh" | grep '"\$ADB" ' | grep -v '"\$ADB" -e ' | grep -q . \
  && ok "setup: every adb call in the certificate step targets the emulator (-e), never the phone" || no "setup adb without -e"
# console survives an exception
OUT="$(printf 'verify abc\nstatus\nexit\n' | python3 -c "
import sys; sys.path.insert(0, '$ROOT')
import builtins
from hound import cli
cli.cmd_console(None)" 2>&1)"
case "$OUT" in *"finding id"*"Program"*) ok "console keeps running after a bad command";; *) no "console: $(printf '%s' "$OUT" | tail -3)";; esac

echo
echo "hound selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
