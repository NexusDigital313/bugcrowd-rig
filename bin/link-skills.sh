#!/bin/sh
# Sync the skill source-of-truth (~/bugcrowd/skills) into BOTH Claude accounts
# so each loads identical, current method skills. Idempotent; re-run after adding
# or editing any rig skill.
#
# Safety: a real directory in a destination is replaced with a symlink ONLY when
# it is byte-identical to the source (verified with diff). A real dir that DIFFERS
# is left untouched and reported, so no local work is silently destroyed.
SRC="$HOME/bugcrowd/skills"
SRC_REAL=$(cd "$SRC" 2>/dev/null && pwd -P)

for DST in "$HOME/.claude/skills" "$HOME/.claude-alt/skills"; do
  mkdir -p "$DST"
  printf '\n== %s ==\n' "$DST"
  # HARD GUARD: if this destination resolves to the source (e.g. it is a symlink
  # to ~/bugcrowd/skills, as ~/.claude-alt/skills has been), linking into it would
  # do `ln -sfn $SRC/n $SRC/n` and replace every real skill dir with a self-loop —
  # which is exactly how the whole tree got clobbered. That account already sees the
  # skills directly through the symlink, so there is nothing to do. Skip it.
  DST_REAL=$(cd "$DST" 2>/dev/null && pwd -P)
  if [ "$DST_REAL" = "$SRC_REAL" ]; then
    echo "  SKIP (all) — resolves to the source itself; account already sees skills directly"
    continue
  fi
  for d in "$SRC"/*/; do
    n=$(basename "$d")
    [ "$n" = "synced" ] && continue
    tgt="$DST/$n"
    # Per-entry belt-and-suspenders: never touch an entry that IS the source dir.
    if [ "$tgt" -ef "$SRC/$n" ]; then
      echo "  SKIP     $n — target is the source dir itself"
      continue
    fi
    if [ -L "$tgt" ] || [ ! -e "$tgt" ]; then
      ln -sfn "$SRC/$n" "$tgt" && echo "  linked   $n"
    elif [ -d "$tgt" ]; then
      if diff -rq "$SRC/$n" "$tgt" >/dev/null 2>&1; then
        rm -rf "$tgt" && ln -sfn "$SRC/$n" "$tgt" && echo "  relinked $n (was an identical copy)"
      else
        echo "  SKIP     $n — real dir DIFFERS from source; left as-is (resolve by hand)"
      fi
    fi
  done
done
