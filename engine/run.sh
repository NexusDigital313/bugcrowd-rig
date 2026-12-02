#!/bin/sh
# engine/run.sh — the Android static engine, standalone. Run it whenever you like:
# no arming, no phase, and it NEVER writes a ledger or touches the device or network.
# Same stages as rig/android/enumerate.sh (preflight -> surface-map -> sink-scan -> dataflow -> correlate),
# plus navmap (deeplink routes from res/navigation). The rig keeps its own enumerate.sh (gated, seeds the ledger).
#
# Usage:
#   engine/run.sh <target>                      # uses targets/<target>/android/{apktool,jadx/sources}, apk/base.apk
#   engine/run.sh <target> --no-flowdroid       # semgrep paths only (fast; FlowDroid often dies on big Kotlin apps)
#   engine/run.sh --apktool DIR --java DIR --out DIR [--apk FILE] [--target-sdk N] [--own a.b,c.d]
# Options: --no-flowdroid  --fd-timeout SEC (900)  --cg SPARK|CHA|RTA|VTA (SPARK)  --no-ext (skip semgrep/mobsfscan in sink-scan)
# Output:  targets/<target>/engine/<timestamp>/  (+ a `latest` symlink); summary.txt holds everything printed here.
set -eu
WS="$(cd "$(dirname "$0")/.." && pwd)"
STAGES="$WS/rig/android"          # the stage scripts live here; this runner only calls them
ENG="$WS/engine"

TARGET=""; APKTOOL=""; JAVA=""; RES=""; APK=""; OUT=""
NOFD=""; FDT=900; CG=SPARK; NOEXT=""; SDK=""; OWN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apktool) APKTOOL="$2"; shift 2;;  --java) JAVA="$2"; shift 2;;  --res) RES="$2"; shift 2;;
    --apk) APK="$2"; shift 2;;          --out) OUT="$2"; shift 2;;
    --no-flowdroid) NOFD=1; shift;;     --fd-timeout) FDT="$2"; shift 2;;  --cg) CG="$2"; shift 2;;
    --no-ext) NOEXT=1; shift;;          --target-sdk) SDK="$2"; shift 2;;  --own) OWN="$2"; shift 2;;
    -h|--help) sed -n 2,14p "$0"; exit 0;;
    -*) echo "unknown option $1" >&2; exit 2;;
    *) TARGET="$1"; shift;;
  esac
done

if [ -n "$TARGET" ]; then
  T="$WS/targets/$TARGET"
  [ -d "$T" ] || { echo "no such target: $T" >&2; exit 2; }
  : "${APKTOOL:=$T/android/apktool}"; : "${JAVA:=$T/android/jadx/sources}"; : "${APK:=$T/apk/base.apk}"
  [ -n "$OUT" ] || OUT="$T/engine/$(date +%Y%m%d-%H%M%S)"
fi
[ -n "$APKTOOL" ] && [ -n "$JAVA" ] && [ -n "$OUT" ] || { echo "need <target> or --apktool/--java/--out (see --help)" >&2; exit 2; }
: "${RES:=$APKTOOL/res}"
[ -d "$JAVA" ] || { echo "java tree missing: $JAVA (decompile with jadx first)" >&2; exit 2; }
mkdir -p "$OUT"
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0   # local-only: no calls to semgrep.dev
MANIFEST="$APKTOOL"; [ -f "$APKTOOL/AndroidManifest.xml" ] && MANIFEST="$APKTOOL/AndroidManifest.xml"
S="$OUT/surface.json"; K="$OUT/sinks.json"; P="$OUT/paths.json"; C="$OUT/candidates.json"

{
echo "== engine run $(date '+%F %T')  out=$OUT =="
echo "== preflight =="
python3 "$STAGES/preflight.py" --apk-dir "$APKTOOL" --java "$JAVA" --json "$OUT/preflight.json" 2>&1 | tail -5 || true
if grep -rqs 'com.pairip' "$APKTOOL/AndroidManifest.xml"; then
  echo "  !! pairip wrapper: exported activities' onCreate are VM-hidden. Zero entry->sink paths means NOT VISIBLE, not clean."
  echo "  !! Start from navmap below (deeplink -> Fragment, which is visible code), not from the candidate list."
fi

echo "== surface-map =="
python3 "$STAGES/surface-map.py" "$MANIFEST" --json "$S" ${SDK:+--target-sdk "$SDK"} ${OWN:+--own "$OWN"} > "$OUT/surface.txt"
tail -3 "$OUT/surface.txt"

echo "== navmap (deeplink routes) =="
python3 "$ENG/navmap.py" "$RES" --surface "$S" --json "$OUT/navmap.json" > "$OUT/navmap.txt" 2>&1 || true
head -40 "$OUT/navmap.txt"; echo "  (full list: $OUT/navmap.txt)"

echo "== sink-scan =="
PKG0=$(python3 -c "import json;s=json.load(open('$S'));print(','.join(s.get('own_prefixes') or [s.get('package') or '']))")
python3 "$STAGES/sink-scan.py" "$JAVA" --res "$RES" ${PKG0:+--app-pkg "$PKG0"} ${NOEXT:+--no-ext} --json "$K" > "$OUT/sinks.txt" 2>&1
tail -8 "$OUT/sinks.txt"

echo "== dataflow (paths) =="
if [ -z "$NOFD" ] && [ -f "$APK" ]; then
  python3 "$STAGES/dataflow.py" run --java "$JAVA" --surface "$S" --apk "$APK" --fd-timeout "$FDT" --cg "$CG" --out "$P" 2>&1 | tee "$OUT/dataflow.txt" | head -20
else
  python3 "$STAGES/dataflow.py" run --java "$JAVA" --surface "$S" --no-flowdroid --out "$P" 2>&1 | tee "$OUT/dataflow.txt" | head -20
fi

echo "== correlate =="
PKG=$(python3 -c "import json;print(json.load(open('$S')).get('package') or '')")
EV=""; [ -n "$TARGET" ] && [ -d "$WS/targets/$TARGET/evidence" ] && EV="$WS/targets/$TARGET/evidence"
python3 "$STAGES/correlate.py" --surface "$S" --sinks "$K" ${PKG:+--pkg "$PKG"} --paths "$P" ${EV:+--evidence "$EV"} --json "$C" > "$OUT/correlate.txt" 2>&1
head -2 "$OUT/correlate.txt"
python3 - "$C" <<'PY'
import json, sys, collections
c = json.load(open(sys.argv[1])); leads = c if isinstance(c, list) else c.get('candidates') or []
tier = collections.Counter(l.get('confidence') or '?' for l in leads)
reach = collections.Counter()
for l in leads:
    rs = [(p.get('entry') or {}).get('reach') for p in l.get('paths') or []]
    rs = [r for r in rs if r and r != 'not-a-component']
    reach['exported-entry' if l.get('component') or rs else 'no-entry'] += 1
print(f"  leads: {len(leads)}  by confidence: {dict(tier)}")
print(f"  with an exported entry: {reach['exported-entry']}   no entry found: {reach['no-entry']}")
print("  (no-entry leads are sinks nothing external was shown to reach: read navmap first)")
PY
echo "== done. Nothing was written to any ledger. =="
} 2>&1 | tee "$OUT/summary.txt"

[ -n "$TARGET" ] && ln -sfn "$OUT" "$WS/targets/$TARGET/engine/latest"
exit 0
