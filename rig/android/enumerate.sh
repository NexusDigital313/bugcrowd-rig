#!/bin/sh
# enumerate.sh — run the full Android source->sink engine in one call and seed the ledger.
# Usage: enumerate.sh <apktool_dir_or_manifest> <java_tree> <target_name> [res_dir] [--target-sdk N]
#   env: APK=<path> (default targets/<t>/apk/base.apk)  NO_FLOWDROID=1  FD_TIMEOUT=<sec>  (paths -> targets/<t>/paths.json)
set -eu
RIG="$(cd "$(dirname "$0")/.." && pwd)"          # ~/bugcrowd/rig
WS="$(dirname "$RIG")"                             # ~/bugcrowd
MANIFEST="$1"; JAVA="$2"; TARGET="$3"; RES="${4:-$JAVA/../res}"
shift 3 || true; [ $# -gt 0 ] && case "$1" in --*) : ;; *) shift || true;; esac
OUT="$WS/targets/$TARGET"; mkdir -p "$OUT"
SKILL_MARKER="$RIG/hooks/.active-skill"
if [ ! -f "$SKILL_MARKER" ]; then
  echo "REFUSED: no method armed. Ask jacob to arm it:" >&2
  echo "  /arm <target>, then /hunt, then /method android-oversecured-method" >&2
  exit 3
fi
echo "== armed: $(cat "$SKILL_MARKER") =="
S="$OUT/surface.json"; K="$OUT/sinks.json"; C="$OUT/candidates.json"
APKDIR=$( [ -d "$MANIFEST" ] && echo "$MANIFEST" || dirname "$MANIFEST" )
python3 "$RIG/android/preflight.py" --apk-dir "$APKDIR" --java "$JAVA" --json "$OUT/preflight.json" 2>/dev/null; PKGG=$(python3 -c "import json;print(json.load(open('$OUT/preflight.json')).get('blind') if __import__('os').path.exists('$OUT/preflight.json') else '')" 2>/dev/null)
echo "== surface-map =="; python3 "$RIG/android/surface-map.py" "$MANIFEST" --json "$S" "$@" | tail -3
echo "== sink-scan =="; PKG0=$(python3 -c "import json;s=json.load(open('$S'));print(','.join(s.get('own_prefixes') or [s.get('package') or '']))"); python3 "$RIG/android/sink-scan.py" "$JAVA" --res "$RES" ${PKG0:+--app-pkg "$PKG0"} --json "$K"
PKG=$(python3 -c "import json;print(json.load(open('$S')).get('package') or '')")
# path engine (handoff 02): semgrep taint always; FlowDroid too when the APK is on disk (targets/<t>/apk/base.apk
# or $APK). Big apps: FlowDroid can take 30+ min / 10 GB -- NO_FLOWDROID=1 skips it, FD_TIMEOUT caps the solver.
P="$OUT/paths.json"; APK="${APK:-$OUT/apk/base.apk}"
echo "== dataflow (paths) =="
if [ -z "${NO_FLOWDROID:-}" ] && [ -f "$APK" ]; then
  python3 "$RIG/android/dataflow.py" run --java "$JAVA" --surface "$S" --apk "$APK" --fd-timeout "${FD_TIMEOUT:-900}" --out "$P" | head -20
else
  python3 "$RIG/android/dataflow.py" run --java "$JAVA" --surface "$S" --out "$P" | head -20
fi
EV="$OUT/evidence"
echo "== correlate =="; python3 "$RIG/android/correlate.py" --surface "$S" --sinks "$K" ${PKG:+--pkg "$PKG"} --paths "$P" $( [ -d "$EV" ] && echo --evidence "$EV" ) --json "$C" | head -2
echo "== seed-ledger =="; python3 "$RIG/android/seed-ledger.py" --candidates "$C" --ledger "$OUT/LEDGER-android.tsv"
