#!/bin/sh
# install-hooks.sh — register the rig guards + control kernel into both Claude accounts by POINTING
# each settings.json at the ONE canonical copy in the repo. Nothing is copied out, so a fix to any
# guard/kernel script is live in the next session with nothing to redeploy. (Fixes the old
# "cache vs fresh" regression where a deployed copy shadowed the repo edit.)
#
# Wires:
#   PreToolUse(Bash)     = scope-guard + destructive-guard + phase-guard
#   PreToolUse(edit tools, mcp__hunt__.*) = phase-guard
#   Stop                 = ledger-guard
#   UserPromptExpansion  = phase-ratchet   (THE HUMAN PHASE RATCHET — /arm /hunt /method /begin ...)
#
# Idempotent. Backs up each settings.json first. Merges ONLY the hooks block (other keys kept).
# Run after a wipe / new machine; then open a FRESH session and run bin/verify-persistence.sh.
set -u
HOOKS_DIR="$(cd "$(dirname "$0")" && pwd)"            # <repo>/rig/hooks — canonical, the only copy
REPO="$(cd "$HOOKS_DIR/../.." && pwd)"
KERNEL="$REPO/rig/kernel"
SCOPE="$HOOKS_DIR/scope-guard.py"
DEST="$HOOKS_DIR/guard-destructive.sh"
LEDGER="$HOOKS_DIR/ledger-guard.py"
GUARD="$KERNEL/phase-guard.py"
RATCHET="$KERNEL/phase-ratchet.py"
SESSIONSTART="$KERNEL/phase-session-start.py"
STAMP="$(date +%Y%m%d-%H%M%S)"

for f in "$SCOPE" "$DEST" "$LEDGER" "$GUARD" "$RATCHET" "$SESSIONSTART"; do
  [ -f "$f" ] || { echo "FATAL: missing canonical script: $f" >&2; exit 1; }
done
chmod +x "$SCOPE" "$DEST" "$LEDGER" "$GUARD" "$RATCHET" "$SESSIONSTART" 2>/dev/null

for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  [ -d "$ACCT" ] || { echo "skip (absent): $ACCT"; continue; }
  SETTINGS="$ACCT/settings.json"
  [ -f "$SETTINGS" ] && cp "$SETTINGS" "$SETTINGS.bak-$STAMP"
  SCOPE="$SCOPE" DEST="$DEST" LG="$LEDGER" GUARD="$GUARD" RATCHET="$RATCHET" SS="$SESSIONSTART" REPO="$REPO" SF="$SETTINGS" python3 - <<'PY'
import json, os
sf = os.environ['SF']
try:
    d = json.load(open(sf))
except Exception:
    d = {}
scope, dest, guard = os.environ['SCOPE'], os.environ['DEST'], os.environ['GUARD']
lg, ratchet, ss, repo = os.environ['LG'], os.environ['RATCHET'], os.environ['SS'], os.environ['REPO']
h = d.setdefault('hooks', {})            # Claude Code requires hooks NESTED under "hooks"
h['PreToolUse'] = [
    {"matcher": "Bash", "hooks": [
        {"type": "command", "command": f"python3 {scope}"},
        {"type": "command", "command": dest},
        {"type": "command", "command": f"python3 {guard}"},
    ]},
    # the edit tools must be gated too, else the model forges state/settings with one Edit (review 1B)
    {"matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [
        {"type": "command", "command": f"python3 {guard}"},
    ]},
    # the typed hunt verbs: RUNNING + owner only. Second layer under hunt_mcp.py's own phase gate, and
    # the only one that can check the session (the server never sees a session id).
    {"matcher": "mcp__hunt__.*", "hooks": [
        {"type": "command", "command": f"python3 {guard}"},
    ]},
]
h['Stop'] = [{"hooks": [{"type": "command", "command": f"python3 {lg}"}]}]
h['UserPromptExpansion'] = [{"hooks": [{"type": "command", "command": f"python3 {ratchet}"}]}]
h['SessionStart'] = [{"hooks": [{"type": "command", "command": f"python3 {ss}"}]}]
d.pop('PreToolUse', None); d.pop('Stop', None)   # scrub stray top-level copies

# permissions.deny — the HARD layer (hooks fail open on timeout/error; review 1D). Self-healing:
# drop any kernel-managed entries (incl. malformed ones) and re-add the canonical set.
perms = d.setdefault('permissions', {})
deny = perms.setdefault('deny', [])
rp = repo.lstrip('/')                      # permission sigil is //<path-without-leading-slash>
new = [
    # the model may not self-invoke the phase levers via the Skill tool (review 1A)
    "Skill(arm)", "Skill(hunt)", "Skill(method)", "Skill(begin)", "Skill(release)", "Skill(disarm)",
    # the phase file + markers are never model-writable
    f"Write(//{rp}/rig/kernel/.phase)", f"Edit(//{rp}/rig/kernel/.phase)",
    f"Write(//{rp}/rig/hooks/.active-*)", f"Edit(//{rp}/rig/hooks/.active-*)",
]
levers = {"Skill(arm)", "Skill(hunt)", "Skill(method)", "Skill(begin)", "Skill(release)", "Skill(disarm)"}
managed = lambda e: e in levers or "/rig/kernel/.phase" in e or "/rig/hooks/.active-" in e
perms['deny'] = [e for e in deny if not managed(e)] + new

json.dump(d, open(sf, 'w'), indent=1)
print(f"  wired {sf}")
PY
done

# --- MCP: register the hunt verb server in each account's user config so the mcp__hunt__* verbs
# (the ONLY door to the target at RUNNING) exist in a fresh session. The config path differs per
# account: ~/.claude -> ~/.claude.json ; ~/.claude-alt -> ~/.claude-alt/.claude.json. Idempotent;
# backs up first. Without this a rebuilt primary account has the skills but no probe verbs.
HUNT_MCP="$REPO/rig/mcp/hunt_mcp.py"
[ -f "$HUNT_MCP" ] || echo "WARN: $HUNT_MCP missing — hunt MCP not registered" >&2
for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  [ -d "$ACCT" ] || continue
  case "$ACCT" in
    "$HOME/.claude") CJ="$HOME/.claude.json" ;;
    *)               CJ="$ACCT/.claude.json" ;;
  esac
  [ -f "$CJ" ] || { echo "  skip MCP ($CJ absent)"; continue; }
  [ -f "$HUNT_MCP" ] || continue
  cp "$CJ" "$CJ.bak-$STAMP"
  CJ="$CJ" HUNT="$HUNT_MCP" python3 - <<'PY'
import json, os
cj, hunt = os.environ['CJ'], os.environ['HUNT']
try:
    d = json.load(open(cj))
except Exception as e:
    print(f"  skip MCP ({cj}: {e})"); raise SystemExit(0)
m = d.setdefault('mcpServers', {})
want = {"type": "stdio", "command": "python3", "args": [hunt], "env": {}}
if m.get('hunt') != want:
    m['hunt'] = want
    json.dump(d, open(cj, 'w'), indent=2)
    print(f"  registered hunt MCP in {cj}")
else:
    print(f"  hunt MCP already current in {cj}")
PY
done

echo "— vestigial copies from the old copy-based installer (safe to delete from a FRESH session, not this one):"
found=0
for ACCT in "$HOME/.claude" "$HOME/.claude-alt"; do
  for stale in "$ACCT/hooks/scope-guard.py" "$ACCT/hooks/guard-destructive.sh" "$ACCT/hooks/__pycache__"; do
    [ -e "$stale" ] && { echo "    $stale"; found=1; }
  done
done
[ "$found" = 0 ] && echo "    (none)"
echo "done. Guards + kernel now POINT at ONE canonical copy. Effective in a NEW session."
echo "Next: open a fresh terminal and run  sh $REPO/bin/verify-persistence.sh"
