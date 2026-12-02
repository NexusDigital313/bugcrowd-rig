#!/bin/zsh
# rig2phone.sh — package the rig MACHINERY (no targets/) into a self-installing
# bundle for Claude Code on Android/Termux. Dereferences symlinks, rewrites
# /Users/jacob -> $HOME on the phone, re-links skills, and merges the rig hooks
# into the phone's ~/.claude/settings.json (without clobbering existing config).
#
# Usage:  rig2phone.sh [output.tgz]      (default: ~/rig-phone.tgz)
set -eu
RIG="$HOME/bugcrowd"
OUT="${1:-$HOME/rig-phone.tgz}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "[rig2phone] staging machinery from $RIG ..."
mkdir -p "$STAGE/bundle/bugcrowd" "$STAGE/bundle/claude"

# 1. machinery subset — dereference symlinks (-h), drop the heavy/per-engagement dirs
tar -ch \
  --exclude=targets --exclude=practice --exclude=tools --exclude=research-drafts \
  --exclude=.git --exclude='*/__pycache__' --exclude='*.pyc' \
  --exclude='rig/kernel/events.log' --exclude='*.bak' --exclude='skills/.trash' \
  -C "$RIG" \
  rig bin skills .scope .rig-state .claude .active-target .gitignore \
  CLAUDE.md STATUS.md WORKFLOW.md RIG-BRIEFING.md gohunt.md \
  2>/dev/null | tar -x -C "$STAGE/bundle/bugcrowd"

# 2. statusline + a trimmed, rig-only settings template (paths rewritten on-device)
cp "$HOME/.claude/statusline.sh" "$STAGE/bundle/claude/statusline.sh"
python3 - "$HOME/.claude/settings.json" "$STAGE/bundle/claude/settings.rig.json" <<'PY'
import json, sys
src, out = sys.argv[1], sys.argv[2]
s = json.load(open(src))
perm = s.get("permissions", {})
rig = {
    "permissions": {
        "allow": [e for e in perm.get("allow", []) if ".claude/**" in e],
        "deny":  [e for e in perm.get("deny", [])
                  if e.startswith("Skill(") or "rig/kernel/.phase" in e or "rig/hooks/.active" in e],
    },
    "hooks": s.get("hooks", {}),
    "statusLine": s.get("statusLine", {}),
}
json.dump(rig, open(out, "w"), indent=2)
print("[rig2phone] trimmed rig settings ->", out)
PY

# 3. the on-device merge helper
cat > "$STAGE/bundle/claude/merge-settings.py" <<'PY'
#!/usr/bin/env python3
# Merge rig hooks/permissions into the phone's ~/.claude/settings.json without clobbering.
import json, os, sys, time
target, rigfile = sys.argv[1], sys.argv[2]
rig = json.load(open(rigfile))
cur = {}
if os.path.exists(target):
    try: cur = json.load(open(target))
    except Exception: cur = {}
    bak = f"{target}.bak.{int(time.time())}"
    json.dump(cur, open(bak, "w"), indent=2); print("  backup ->", bak)

# permissions: union allow/deny
cp = cur.setdefault("permissions", {})
for k in ("allow", "deny"):
    have = cp.setdefault(k, [])
    for e in rig.get("permissions", {}).get(k, []):
        if e not in have: have.append(e)

# hooks: append rig groups per event, de-duped by inner command string
ch = cur.setdefault("hooks", {})
def cmds(group): return {h.get("command") for h in group.get("hooks", [])}
for ev, groups in rig.get("hooks", {}).items():
    dst = ch.setdefault(ev, [])
    existing = set().union(*(cmds(g) for g in dst)) if dst else set()
    for g in groups:
        if not (cmds(g) & existing):
            dst.append(g)

# statusLine: only if the phone doesn't already have one
if "statusLine" not in cur and rig.get("statusLine"):
    cur["statusLine"] = rig["statusLine"]

json.dump(cur, open(target, "w"), indent=2)
print("  merged rig hooks + permissions ->", target)
PY

# 4. the installer the phone runs
cat > "$STAGE/bundle/install.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/bugcrowd"
command -v python3 >/dev/null || { echo "need python3:  pkg install python"; exit 1; }

echo "[rig2phone] installing machinery -> $DEST"
mkdir -p "$DEST"; cp -a "$HERE/bugcrowd/." "$DEST/"

echo "[rig2phone] rewriting /Users/jacob -> $HOME"
grep -rIlZ '/Users/jacob' "$DEST" 2>/dev/null | while IFS= read -r -d '' f; do
  sed -i "s#/Users/jacob#$HOME#g" "$f"
done

chmod +x "$DEST"/bin/* 2>/dev/null || true
chmod +x "$DEST"/rig/hooks/*.sh "$DEST"/rig/hooks/*.py \
         "$DEST"/rig/kernel/*.py "$DEST"/rig/kernel/*.sh 2>/dev/null || true

mkdir -p "$HOME/.claude/skills"
cp "$HERE/claude/statusline.sh" "$HOME/.claude/statusline.sh"
sed -i "s#/Users/jacob#$HOME#g" "$HOME/.claude/statusline.sh"
chmod +x "$HOME/.claude/statusline.sh"

echo "[rig2phone] linking skills -> ~/.claude/skills"
for d in "$DEST"/skills/*/; do [ -d "$d" ] && ln -sfn "$d" "$HOME/.claude/skills/$(basename "$d")"; done

echo "[rig2phone] merging rig hooks into ~/.claude/settings.json"
sed "s#/Users/jacob#$HOME#g" "$HERE/claude/settings.rig.json" > "$HOME/.claude/.settings.rig.json"
python3 "$HERE/claude/merge-settings.py" "$HOME/.claude/settings.json" "$HOME/.claude/.settings.rig.json"
rm -f "$HOME/.claude/.settings.rig.json"

echo
echo "[rig2phone] DONE. Open Claude Code with cwd = $DEST."
echo "            Phase starts DISARMED; arm a target the usual way (/arm)."
SH
chmod +x "$STAGE/bundle/install.sh"

# 5. pack it
tar -czf "$OUT" -C "$STAGE/bundle" .
echo "[rig2phone] bundle -> $OUT ($(du -h "$OUT" | cut -f1))"
