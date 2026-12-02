#!/bin/sh
# verify-persistence.sh — run this in a FRESH session/terminal to confirm the rig actually
# persisted and is wired. It tests the things that silently break between sessions.
# Exit 0 = everything a new session needs is in place.
set -u
ROOT="$HOME/bugcrowd"
PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
no(){ FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m  %s\n' "$1"; }

echo "── 1. Stop hook REGISTERED in settings.json (both accounts) ──"
for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  nm=$(basename "$ACCT")
  cmd=$(python3 -c "import json;print(json.load(open('$ACCT/settings.json')).get('hooks',{}).get('Stop',[{}])[0].get('hooks',[{}])[0].get('command',''))" 2>/dev/null)
  stray=$(python3 -c "import json;d=json.load(open('$ACCT/settings.json'));print(','.join(k for k in ('PreToolUse','Stop') if k in d))" 2>/dev/null)
  case "$cmd" in *ledger-guard.py) ok "$nm: hooks.Stop -> ledger-guard.py";; *) no "$nm: Stop hook NOT under hooks{} (got '${cmd:-none}')";; esac
  [ -z "$stray" ] && ok "$nm: no invalid top-level hook keys" || no "$nm: INVALID top-level hook keys present ($stray) — Claude Code will skip this file"
done

echo "── 2. canonical scripts present on disk ──"
for f in rig/hooks/ledger-guard.py rig/hooks/scope-guard.py rig/hooks/guard-destructive.sh rig/android/enumerate.sh rig/verify/prove-android.py; do
  [ -f "$ROOT/$f" ] && ok "present: $f" || no "MISSING: $f"
done

echo "── 3. smoke-test (guards + scope-gate + android engine + stress) ──"
sh "$ROOT/bin/smoke-test.sh" >/tmp/vp_smoke.log 2>&1 && ok "smoke-test GREEN ($(grep -o '[0-9]* passed' /tmp/vp_smoke.log | tail -1))" || no "smoke-test FAILED (see /tmp/vp_smoke.log)"

echo "── 4. ledger-guard actually BLOCKS on an OPEN row, RELEASES when drained ──"
MARKER="$ROOT/rig/hooks/.active-hunt"; STATE="$ROOT/rig/hooks/.active-hunt.state"
SAVED=""; [ -f "$MARKER" ] && SAVED="$(cat "$MARKER")"
SAVED_STATE=""; [ -f "$STATE" ] && SAVED_STATE="$(cat "$STATE")"
TL="$(mktemp)"; printf 'id\tsurface\ttarget\ttechnique\tactor\tstatus\tresult\tevidence\n' > "$TL"
printf 'T1\tx\tx\tx\t[Claude]\tOPEN\t\t-\n' >> "$TL"
printf '%s\n' "$TL" > "$MARKER"; rm -f "$STATE"
echo '{}' | python3 "$ROOT/rig/hooks/ledger-guard.py" >/dev/null 2>&1
[ $? -eq 2 ] && ok "blocks while a row is OPEN (exit 2)" || no "did NOT block on OPEN row"
# a CANDIDATE (passing probe awaiting the §3.4 disprove pass) must also hold the session
sed -i '' 's/\tOPEN\t/\tCANDIDATE\t/' "$TL" 2>/dev/null || sed -i 's/\tOPEN\t/\tCANDIDATE\t/' "$TL"
rm -f "$STATE"
echo '{}' | python3 "$ROOT/rig/hooks/ledger-guard.py" >/dev/null 2>&1
[ $? -eq 2 ] && ok "blocks while a row is CANDIDATE (exit 2)" || no "did NOT block on CANDIDATE row"
# drain it
sed -i '' 's/\tCANDIDATE\t/\tCLOSED-safe\t/' "$TL" 2>/dev/null || sed -i 's/\tCANDIDATE\t/\tCLOSED-safe\t/' "$TL"
rm -f "$STATE"
echo '{}' | python3 "$ROOT/rig/hooks/ledger-guard.py" >/dev/null 2>&1
[ $? -eq 0 ] && ok "releases when ledger drained (exit 0)" || no "did NOT release when drained"
# restore prior marker/state exactly
rm -f "$TL" "$STATE"
if [ -n "$SAVED" ]; then printf '%s\n' "$SAVED" > "$MARKER"; else rm -f "$MARKER"; fi
[ -n "$SAVED_STATE" ] && printf '%s\n' "$SAVED_STATE" > "$STATE"

echo "── 5. hooks POINT at the one canonical repo copy (cache-vs-fresh fix) ──"
for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  nm=$(basename "$ACCT")
  pre=$(python3 -c "import json;print(' '.join(c.get('command','') for m in json.load(open('$ACCT/settings.json')).get('hooks',{}).get('PreToolUse',[]) for c in m.get('hooks',[])))" 2>/dev/null)
  case "$pre" in
    *"$ACCT/hooks/"*)                                        no "$nm: PreToolUse still points at a deployed copy under $ACCT/hooks (stale-copy risk)";;
    *rig/hooks/scope-guard.py*rig/kernel/phase-guard.py*)    ok "$nm: PreToolUse -> repo scope-guard + phase-guard";;
    *)                                                       no "$nm: PreToolUse not fully wired to repo (got: ${pre:-none})";;
  esac
done

echo "── 6. control kernel REGISTERED (ratchet + guard) ──"
for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  nm=$(basename "$ACCT")
  upe=$(python3 -c "import json;print(json.load(open('$ACCT/settings.json')).get('hooks',{}).get('UserPromptExpansion',[{}])[0].get('hooks',[{}])[0].get('command',''))" 2>/dev/null)
  case "$upe" in *phase-ratchet.py) ok "$nm: UserPromptExpansion -> phase-ratchet.py";; *) no "$nm: ratchet NOT registered (got '${upe:-none}')";; esac
  # the typed hunt verbs must be hook-gated too (RUNNING + owner only), not just code-gated
  hv=$(python3 -c "import json;print(' '.join(c.get('command','') for m in json.load(open('$ACCT/settings.json')).get('hooks',{}).get('PreToolUse',[]) if m.get('matcher')=='mcp__hunt__.*' for c in m.get('hooks',[])))" 2>/dev/null)
  case "$hv" in *rig/kernel/phase-guard.py*) ok "$nm: PreToolUse(mcp__hunt__.*) -> phase-guard.py";; *) no "$nm: hunt verbs NOT hook-gated — run install-hooks.sh (got '${hv:-none}')";; esac
done
for f in rig/kernel/phaselib.py rig/kernel/phase-ratchet.py rig/kernel/phase-guard.py; do
  [ -f "$ROOT/$f" ] && ok "present: $f" || no "MISSING: $f"
done

echo "── 7. kernel selftest (ratchet transitions + guard deny/allow) ──"
sh "$ROOT/rig/kernel/selftest.sh" >/tmp/vp_kernel.log 2>&1 && ok "kernel selftest GREEN ($(grep -o '[0-9]* passed' /tmp/vp_kernel.log | tail -1))" || no "kernel selftest FAILED (see /tmp/vp_kernel.log)"

echo "── 7b. hunt MCP registered in each account's user config (the probe verbs exist next session) ──"
for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  nm=$(basename "$ACCT")
  case "$ACCT" in "$HOME/.claude") CJ="$HOME/.claude.json";; *) CJ="$ACCT/.claude.json";; esac
  if [ -f "$CJ" ]; then
    has=$(python3 -c "import json;print('hunt' in (json.load(open('$CJ')).get('mcpServers') or {}))" 2>/dev/null)
    [ "$has" = "True" ] && ok "$nm: hunt MCP registered ($CJ)" || no "$nm: hunt MCP NOT registered — run install-hooks.sh (probe verbs will be missing)"
  else
    no "$nm: no user config at $CJ"
  fi
done

echo "── 8. retire vestigial deployed copies (safe here: a fresh session already runs the repo copy) ──"
removed=0
for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  for stale in "$ACCT/hooks/scope-guard.py" "$ACCT/hooks/guard-destructive.sh" "$ACCT/hooks/__pycache__"; do
    [ -e "$stale" ] && rm -rf "$stale" && { echo "    removed $stale"; removed=1; }
  done
done
[ "$removed" = 1 ] && ok "vestigial copies removed (single canonical copy now)" || ok "no vestigial copies (already clean)"

echo
echo "── 9. project Bash sandbox (decision 1): on, no escape hatch, signing key unreadable ──"
python3 - "$ROOT/.claude/settings.json" <<'PY' && ok "sandbox: enabled, failIfUnavailable, allowUnsandboxedCommands=false, key dir denyRead + Read deny" || no "project sandbox settings missing/weakened (.claude/settings.json)"
import json, sys
s = json.load(open(sys.argv[1])); sb = s["sandbox"]
assert sb["enabled"] is True and sb["failIfUnavailable"] is True and sb["allowUnsandboxedCommands"] is False
assert "~/.config/bugcrowd-rig" in sb["filesystem"]["denyRead"]
assert "Read(~/.config/bugcrowd-rig/**)" in s["permissions"]["deny"]
assert not sb.get("excludedCommands")
PY
[ -f "$ROOT/.claude/settings.local.json" ] && python3 -c "import json,sys;d=json.load(open(sys.argv[1]));sys.exit(1 if 'sandbox' in d else 0)" "$ROOT/.claude/settings.local.json" \
  && ok "settings.local.json does not override the sandbox" || { [ -f "$ROOT/.claude/settings.local.json" ] && no "settings.local.json sets sandbox keys (could weaken it)"; }

printf '════ %d passed, %d failed ════\n' "$PASS" "$FAIL"
echo "NOTE: hook REGISTRATION is proven here; two things only a live session can prove:"
echo "  • Stop hook firing  -> arm a hunt with a real OPEN row and try to end the session."
echo "  • phase ratchet      -> type /arm <target> and confirm PHASE=ARMED + a probe is blocked until /begin."
[ "$FAIL" = 0 ]
