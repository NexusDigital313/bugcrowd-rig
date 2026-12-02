#!/usr/bin/env bash
# hunt-watch.sh — live terminal dashboard for the ~/bugcrowd rig hunt.
# Run in its own terminal pane:  sh bin/hunt-watch.sh  [refresh_secs]
# Reads only local state (no network, no target contact) — safe at any phase.
ROOT="${BUGCROWD_ROOT:-$HOME/bugcrowd}"
cd "$ROOT" 2>/dev/null || { echo "no $ROOT"; exit 1; }
ONCE=0
if [ "${1:-}" = "--once" ]; then ONCE=1; INT=0; else INT="${1:-2}"; fi
PH=rig/kernel/.phase

field() { grep -o "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$PH" 2>/dev/null | sed 's/.*:[[:space:]]*"//;s/"$//'; }

bar() { printf '%s\n' "────────────────────────────────────────────────────────────────"; }

while true; do
  phase=$(field phase);  target=$(field target)
  method=$(field method); surface=$(field surface)
  [ -z "$phase" ] && phase="(no phase)"
  ledger="targets/${target}/LEDGER-${surface}.tsv"
  events="targets/${target}/events.log"

  [ "$ONCE" = "1" ] || clear
  printf '\033[1m  RIG HUNT  \033[0m  %s\n' "$(date '+%H:%M:%S')"
  bar
  # phase line, colored by light
  case "$phase" in
    RUNNING) c=32;; ARMED|METHOD|HUNT) c=33;; REPORT) c=36;; *) c=0;; esac
  printf '  phase \033[1;%sm%-8s\033[0m  target \033[1m%s\033[0m  method %s  surface %s\n' \
         "$c" "$phase" "${target:-?}" "${method:--}" "${surface:--}"
  bar

  # ledger tally + the live (OPEN/TESTING/BLOCKED) rows
  if [ -f "$ledger" ]; then
    printf '  ledger: %s\n' "$ledger"
    awk -F'\t' 'NR>1{c[$6]++} END{
      printf "    OPEN %-3d  TESTING %-3d  BLOCKED %-3d  CLOSED-safe %-3d  FINDING %-3d\n",
             c["OPEN"]+0,c["TESTING"]+0,c["BLOCKED"]+0,c["CLOSED-safe"]+0,c["CLOSED-finding"]+0}' "$ledger"
    echo
    awk -F'\t' 'NR>1 && ($6=="OPEN"||$6=="TESTING"){printf "    \033[33m%-5s %-8s\033[0m %.70s\n",$1,$6,$4}' "$ledger"
    awk -F'\t' 'NR>1 && $6=="CLOSED-finding"{printf "    \033[1;31m%-5s FINDING \033[0m %.66s\n",$1,$4}' "$ledger"
    nb=$(awk -F'\t' 'NR>1 && $6=="BLOCKED"' "$ledger" | wc -l | tr -d ' ')
    [ "$nb" -gt 0 ] && printf '    \033[90m%s BLOCKED (see ledger for exact blockers)\033[0m\n' "$nb"
  else
    printf '  (no ledger yet at %s)\n' "$ledger"
  fi
  bar

  # recon stream (anything you tee into targets/<t>/recon/)
  rdir="targets/${target}/recon"
  if [ -d "$rdir" ] && ls "$rdir"/*.txt >/dev/null 2>&1; then
    printf '  recon (%s):\n' "$rdir"
    for f in "$rdir"/*.txt; do
      printf '    %-28s %s lines\n' "$(basename "$f")" "$(wc -l <"$f" | tr -d ' ')"
    done
    bar
  fi

  # last events (the live heartbeat: ARM/HUNT/METHOD/BEGIN/PROBE/BLOCK/RECORD/...)
  if [ -f "$events" ]; then
    printf '  events (tail):\n'
    tail -12 "$events" | sed 's/^/    /' | cut -c1-110
  fi
  bar
  if [ "$ONCE" = "1" ]; then printf '  (--once: single frame)\n'; break; fi
  printf '  refresh %ss · Ctrl-C to quit\n' "$INT"
  sleep "$INT"
done
