#!/bin/sh
# Build the write-up fixture APK (unsigned; static analysis only, never installed).
#   javac (android.jar on cp) -> d8 -> aapt2 link (manifest) -> zip classes.dex in
#   -> jadx + apktool trees, laid out like a real target so the engine runs on it unchanged.
# Output: build/fx.apk, build/jadx/, build/apktool/   (build/ is gitignored)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SDK=${ANDROID_HOME:-$HOME/Library/Android/sdk}
BT=${BT:-$SDK/build-tools/36.0.0}
AJ=${AJ:-$SDK/platforms/android-34/android.jar}
OUT="$HERE/build"
# jadx/apktool create temp dirs under java.io.tmpdir; the default (/var/folders) is not writable in
# the Claude Code sandbox, so honour $TMPDIR.
export JAVA_OPTS="${JAVA_OPTS:-} -Djava.io.tmpdir=${TMPDIR:-/tmp}"
export JADX_OPTS="${JADX_OPTS:-} -Djava.io.tmpdir=${TMPDIR:-/tmp}"

for t in javac java jadx apktool zip; do
  command -v "$t" >/dev/null 2>&1 || { echo "build.sh: missing $t" >&2; exit 2; }
done
[ -f "$AJ" ] || { echo "build.sh: missing $AJ" >&2; exit 2; }
[ -x "$BT/aapt2" ] || { echo "build.sh: missing $BT/aapt2" >&2; exit 2; }

rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex"
find "$HERE/src" -name '*.java' > "$OUT/sources.txt"
javac -nowarn --release 17 -g -cp "$AJ" -d "$OUT/classes" @"$OUT/sources.txt"
# d8 wants the class files; -g above keeps line numbers so path hops carry real lines.
find "$OUT/classes" -name '*.class' > "$OUT/classfiles.txt"
java -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 --lib "$AJ" \
  --output "$OUT/dex" @"$OUT/classfiles.txt"
"$BT/aapt2" link -o "$OUT/fx.apk" -I "$AJ" --manifest "$HERE/AndroidManifest.xml"
(cd "$OUT/dex" && zip -q "$OUT/fx.apk" classes.dex)
jadx -q -d "$OUT/jadx" "$OUT/fx.apk" >/dev/null 2>&1 || true   # jadx exits 1 on any warning
[ -d "$OUT/jadx/sources/com/fx" ] || { echo "build.sh: jadx produced no sources" >&2; exit 1; }
apktool d -q -f -o "$OUT/apktool" "$OUT/fx.apk"
echo "built $OUT/fx.apk ($(find "$OUT/jadx/sources/com" -name '*.java' | wc -l | tr -d ' ') classes decompiled)"
