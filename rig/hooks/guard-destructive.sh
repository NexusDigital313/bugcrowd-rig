#!/usr/bin/env bash
# PreToolUse guard (Bash): gate genuinely destructive ops behind an explicit
# confirmation and surface jacob's "verify before deleting" checklist.
#
# Design: only HIGH-RISK patterns (recursive/wildcard delete, find -delete,
# git clean -f, dd/mkfs/shred, writes to /dev) trigger an "ask". A plain
# single-file `rm somefile` passes straight through, respecting jacob's
# "once I'm informed and say go, move fast" preference.
#
# Tune or disable in ~/.claude/settings.json (hooks.PreToolUse). This asks;
# it does not hard-block. Requires jq (already installed).

input=$(cat)
cmd=$(printf '%s' "$input" | jq -r '.tool_input.command // ""' 2>/dev/null)
[ -z "$cmd" ] && exit 0

risk=""
# recursive delete: rm -r / -rf / -fr / -R / --recursive
printf '%s' "$cmd" | grep -Eq '(^|[;&|[:space:]])rm[[:space:]]+(-[[:alnum:]]*[rR]|--recursive)' && risk="recursive delete (rm -r)"
# rm targeting a glob / wildcard
[ -z "$risk" ] && printf '%s' "$cmd" | grep -Eq '(^|[;&|[:space:]])rm[[:space:]][^|;&]*[*?]' && risk="wildcard delete (rm with *?)"
# find ... -delete
[ -z "$risk" ] && printf '%s' "$cmd" | grep -Eq 'find[[:space:]].*-delete([[:space:]]|$)' && risk="find -delete"
# git clean -f
[ -z "$risk" ] && printf '%s' "$cmd" | grep -Eq '(^|[;&|[:space:]])git[[:space:]]+clean[[:space:]][^|;&]*-[[:alnum:]]*f' && risk="git clean -f"
# disk-level ops
[ -z "$risk" ] && printf '%s' "$cmd" | grep -Eq '(^|[;&|[:space:]])(dd|mkfs([.][[:alnum:]]+)?|shred)([[:space:]]|$)' && risk="disk-level op (dd/mkfs/shred)"
# redirect onto a REAL device node — ignore safe pseudo-devices
# (/dev/null, /dev/zero, /dev/random, /dev/urandom, /dev/stdout, /dev/stderr,
#  /dev/tty, /dev/fd/N). Scrub those first so ubiquitous `2>/dev/null` etc.
# never trip this; a write to e.g. /dev/disk0 or /dev/sda still does.
if [ -z "$risk" ]; then
  scrubbed=$(printf '%s' "$cmd" | sed -E 's#[0-9]*>>?[[:space:]]*/dev/(null|zero|random|urandom|stdout|stderr|tty|fd/[0-9]*)##g')
  printf '%s' "$scrubbed" | grep -Eq '>[[:space:]]*/dev/' && risk="write to /dev node"
fi

[ -z "$risk" ] && exit 0

reason="⚠️ Destructive op detected: $risk.
Before proceeding, follow jacob's rules:
1) Say WHAT each target is before removing it.
2) For anything called a 'duplicate', confirm byte-identical with 'cmp -s' first — delete only confirmed-identical copies.
3) Don't overstate reclaimable space: separate true-duplicates vs re-downloadable vs single-copy data.
4) Never touch /Library/User Migration/ (154GB archive) or Jamf/MDM components.
If jacob was already told what this is and said go, approve and proceed — don't re-confirm each step."

jq -n --arg r "$reason" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"ask",permissionDecisionReason:$r}}'
exit 0
