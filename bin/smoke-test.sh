#!/bin/sh
# Smoke-test the full workflow end to end without touching a real target:
# scaffold a throwaway target -> arm -> scope-guard (both accounts) ->
# destructive-guard (both) -> scope.py ENTRY gate -> clean up + restore state.
# Exit 0 = all green.
set -u
ROOT="$HOME/bugcrowd"; T="_smoketest"; TD="$ROOT/targets/$T"
PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
no(){ FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m  %s\n' "$1"; }

PRIOR="$(cat "$ROOT/.active-target" 2>/dev/null || true)"

decision(){ # $1=guard script (run via its own shebang)  $2=command  -> ALLOW|ASK|DENY
  printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$2" \
   | BUGCROWD_TARGET="$T" "$1" 2>/dev/null \
   | python3 -c 'import sys,json
try: print(json.load(sys.stdin)["hookSpecificOutput"]["permissionDecision"].upper())
except Exception: print("ALLOW")'
}

echo "── stage 0: scaffold throwaway target (what /load-new-target writes) ──"
mkdir -p "$TD"
printf '%s\n' '*.smoketest-example.com' 'app.smoketest-example.com' > "$TD/scope.txt"
printf '%s\n' 'admin.smoketest-example.com' > "$TD/oos.txt"
{ [ -f "$TD/scope.txt" ] && [ -f "$TD/oos.txt" ]; } && ok "scope slots created" || no "scope slots created"

echo "── stage 1: scope-guard + destructive-guard (one canonical copy) ──"
# Both accounts' settings.json now point at the SINGLE canonical copy under rig/hooks/
# (deployed per-account copies were retired in 0d39395b8). Test that one copy.
HK="$ROOT/rig/hooks"
[ "$(decision "$HK/scope-guard.py" 'curl -s https://app.smoketest-example.com/')" = ALLOW ] \
  && ok "scope-guard: in-scope → ALLOW"  || no "scope-guard: in-scope → ALLOW"
[ "$(decision "$HK/scope-guard.py" 'curl -s https://admin.smoketest-example.com/')" = DENY ] \
  && ok "scope-guard: out-of-scope → DENY" || no "scope-guard: out-of-scope → DENY"
[ "$(decision "$HK/scope-guard.py" 'curl -s https://unrelated-other.com/')" = ASK ] \
  && ok "scope-guard: unknown host → ASK"  || no "scope-guard: unknown host → ASK"
[ "$(decision "$HK/guard-destructive.sh" 'rm -rf /tmp/zzz')" = ASK ] \
  && ok "destructive-guard: rm -rf → ASK"  || no "destructive-guard: rm -rf → ASK"

echo "── stage 2: kernel /arm engages scope-guard (writes .active-target) ──"
# The legacy `arm` zsh lever was retired (0d39395b8); arming is now the kernel ratchet.
# Drive phase-ratchet.py in a sandbox (RIG_REPO/RIG_PHASE_FILE) so real .phase is untouched,
# and assert /arm writes .active-target — the pointer the scope-guard reads to engage scope.
S2TMP="$(mktemp -d "${TMPDIR:-/tmp}/smoke.XXXXXX")"
mkdir -p "$S2TMP/targets/$T"; printf 'app.smoketest-example.com\n' > "$S2TMP/targets/$T/scope.txt"
RIG_REPO="$S2TMP" RIG_PHASE_FILE="$S2TMP/phase-state.json" RIG_PHASE_KEY="$S2TMP/phase.key" \
  sh -c 'printf "{\"expansion_type\":\"slash_command\",\"command_name\":\"arm\",\"command_args\":\"'"$T"'\",\"session_id\":\"SMOKE\"}" | python3 "'"$ROOT"'/rig/kernel/phase-ratchet.py"' >/dev/null 2>&1
av="$(cat "$S2TMP/.active-target" 2>/dev/null | tr -d '\n')"
ph="$(python3 -c "import json;print(json.load(open('$S2TMP/phase-state.json')).get('phase'))" 2>/dev/null)"
{ [ "$av" = "$T" ] && [ "$ph" = ARMED ]; } \
  && ok "kernel /arm → ARMED + .active-target written" || no "kernel /arm (target '$av', phase '$ph')"
rm -rf "$S2TMP"

echo "── stage 3: scope.py ENTRY gate ──"
python3 "$ROOT/rig/scope-gate/scope.py" app.smoketest-example.com --scope "$TD/scope.txt" --oos "$TD/oos.txt" >/dev/null 2>&1 \
  && ok "scope.py: in-scope → green (exit 0)" || no "scope.py: in-scope → green"
python3 "$ROOT/rig/scope-gate/scope.py" admin.smoketest-example.com --scope "$TD/scope.txt" --oos "$TD/oos.txt" >/dev/null 2>&1 \
  && no "scope.py: out-of-scope should be RED" || ok "scope.py: out-of-scope → RED (exit≠0)"

echo "── stage 3b: android engine + static eval (OVAA, no device) ──"
OVAA="$ROOT/practice/ovaa/ovaa-src/app/src/main"
if [ -d "$OVAA" ]; then
  python3 "$ROOT/rig/android/surface-map.py" "$OVAA/AndroidManifest.xml" --target-sdk 28 >/dev/null 2>&1 \
    && ok "android surface-map parses OVAA manifest" || no "android surface-map parses OVAA manifest"
  python3 "$ROOT/skills/android-oversecured-method/eval/run-eval-android.py" --tier static >/dev/null 2>&1 \
    && ok "android static eval: 18/18 anchored + negative-control GREEN" || no "android static eval GREEN"
else
  no "OVAA source missing (practice/ovaa/ovaa-src) — android stage skipped"
fi

  python3 "$ROOT/rig/android/eval/stress-test.py" >/dev/null 2>&1 && ok "android engine robustness: 10/10 degenerate-input stress" || no "android stress-test"

python3 "$ROOT/rig/hooks/test-egress-guard.py" >/dev/null 2>&1 \
  && ok "egress guards: interpreter HTTP is phase-gated + scope-checked (no raw bypass)" \
  || no "egress-guard regression (raw interpreter egress may bypass scope.py)"

echo "── stage 4: cleanup + restore prior state ──"
rm -rf "$TD"
if [ -n "$PRIOR" ]; then printf '%s\n' "$PRIOR" > "$ROOT/.active-target"; else rm -f "$ROOT/.active-target"; fi
{ [ ! -d "$TD" ] && [ "$(cat "$ROOT/.active-target" 2>/dev/null || true)" = "$PRIOR" ]; } \
  && ok "throwaway removed, active target restored to '${PRIOR:-none}'" || no "cleanup/restore"

printf '\n════ %d passed, %d failed ════\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
