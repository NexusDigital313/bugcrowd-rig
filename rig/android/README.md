# rig/android — the Toshin/Oversecured source→sink engine

Mechanizes the recall half of the Android method so no *known* vuln class decays out of context
over a long hunt; Claude's reasoning then goes deep per candidate (reachability, bypasses, chains).
Mirrors the web rig's philosophy: the rig does what the model forgets.

## Pipeline
```
surface-map.py  manifest        -> surface.json     (SOURCES: exported/implicit components, deeplinks, grant/exported providers, weak perms)
sink-scan.py    java+res tree   -> sinks.json       (SINKS: regex core + semgrep + mobsfscan enrichment, each tagged by vuln class + file:line)
correlate.py    surface+sinks   -> candidates.json  (sink-ANCHORED matrix: one candidate per real file:line, with confidence high|medium)
seed-ledger.py  candidates      -> LEDGER-android.tsv (every candidate an OPEN row the Stop hook forces to CLOSED/BLOCKED)
```
One shot: `enumerate.sh <apktool_dir|manifest> <jadx_java_tree> <target> [res_dir] [--target-sdk N]`

## Integrity (why "18/18" can't be faked)
`correlate.py` anchors each candidate to the exact sink `file:line`; a component with no dangerous
sink yields nothing (e.g. OVAA's exported `EntranceActivity`). The eval
(`skills/android-oversecured-method/eval/run-eval-android.py --tier static`) asserts each OVAA bug
is anchored in its TRUE file AND that benign files produce no high-confidence candidate (negative
control), and reports precision. A blanket engine fails both.

## EXIT + dynamic
- `rig/verify/prove-android.py` — scope-gate → reproduce on device (adb am/content, or a built
  companion APK) → evidence bundle. No device → a BLOCKED bundle naming the blocker.
- `companion/gen-companion.py` — stamps a per-candidate attacker app for the companion-only classes
  (C5/C6/C7/C8/C10), built with `gradle assembleDebug`.

## One-time device toolchain (for the dynamic tier only; static needs none)
```sh
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools
yes | sdkmanager --sdk_root=$ANDROID_HOME --licenses
sdkmanager --sdk_root=$ANDROID_HOME platform-tools emulator "platforms;android-34" \
  "build-tools;34.0.0" "system-images;android-34;google_apis;arm64-v8a"   # google_apis = rootable (NOT Play)
avdmanager create avd -n rig-avd -k "system-images;android-34;google_apis;arm64-v8a"
$ANDROID_HOME/emulator/emulator -avd rig-avd -no-snapshot &    # then: adb root  (Frida needs root)
```
Installed enrichers/tools: `jadx apktool adb java nuclei semgrep mobsfscan frida gradle`.
Note: root gradle template pins AGP 8.1; if the installed Gradle is much newer, bump AGP in
`companion/template/build.gradle` to a compatible version.
