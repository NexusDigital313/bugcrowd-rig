#!/bin/bash
# hound setup — everything hound needs on a Mac, one step at a time. Every step says what it will do and
# waits for y/n. Anything already in place is skipped, so it is safe to run again.
#
#   bash ~/hound-repo/hound/bin/setup.sh
#
# Steps: link the `hound` command · Homebrew check · mitmproxy · Java · Android SDK + emulator image ·
# the "hound" emulator · mitmproxy's certificate inside that emulator (so app traffic can be recorded).
# HOUND_DRY_RUN=1 prints the commands instead of running them.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
STATE="${HOUND_HOME:-$HOME/.hound}"
API=33                                            # Android 13: rootable Google APIs image, simple cert install
IMG="system-images;android-$API;google_apis;arm64-v8a"
AVD=hound
DRY="${HOUND_DRY_RUN:-}"
mkdir -p "$STATE"

b(){ printf '\033[1m%s\033[0m' "$1"; }
say(){ printf '\033[1;34m[*]\033[0m %s\n' "$1"; }
good(){ printf '\033[1;32m[+]\033[0m %s\n' "$1"; }
warn(){ printf '\033[1;33m[!]\033[0m %s\n' "$1"; }
die(){ printf '\033[1;31m[-]\033[0m %s\n' "$1"; exit 1; }
run(){ if [ -n "$DRY" ]; then echo "    would run: $*"; else "$@"; fi; }
ask(){ # ask "what this step does" -> 0 if yes
  printf '\n\033[1;33m[?]\033[0m %s\n    Do it? [y/N] ' "$1"
  if [ -n "${HOUND_YES:-}" ]; then echo y; return 0; fi
  read -r ans </dev/tty; case "$ans" in y|Y|yes) return 0;; *) say "skipped"; return 1;; esac
}

[ "$(uname -s)" = Darwin ] || [ -n "$DRY" ] || die "this setup is for macOS"
[ "$(uname -m)" = arm64 ] || [ -n "$DRY" ] || warn "not an Apple-silicon Mac: the emulator image is arm64 and will be slow or fail"

# ---------------------------------------------------------------- 1. the hound command
if [ "$(command -v hound 2>/dev/null)" = /usr/local/bin/hound ] && [ -L /usr/local/bin/hound ]; then
  good "hound command already linked"
elif ask "Link the hound command: /usr/local/bin/hound -> $ROOT/bin/hound (asks for your Mac password)"; then
  run sudo mkdir -p /usr/local/bin && run sudo ln -sf "$ROOT/bin/hound" /usr/local/bin/hound && good "hound linked"
fi

# ---------------------------------------------------------------- 2. Homebrew (not installed for you)
if ! command -v brew >/dev/null 2>&1; then
  for p in /opt/homebrew/bin/brew /usr/local/bin/brew; do [ -x "$p" ] && eval "$("$p" shellenv)"; done
fi
command -v brew >/dev/null 2>&1 || [ -n "$DRY" ] || die "Homebrew is missing. Install it from https://brew.sh, then run this again."

# ---------------------------------------------------------------- 3. mitmproxy (records app traffic)
if command -v mitmdump >/dev/null 2>&1; then good "mitmproxy present"
elif ask "Install mitmproxy (brew install mitmproxy) — records the app's traffic as a HAR"; then
  run brew install mitmproxy
fi

# ---------------------------------------------------------------- 4. Java (the Android SDK tools need it)
if /usr/libexec/java_home >/dev/null 2>&1 || java -version >/dev/null 2>&1; then good "Java present"
elif ask "Install Java (brew install --cask temurin) — needed by the Android SDK tools"; then
  run brew install --cask temurin
fi

# ---------------------------------------------------------------- 5. Android SDK
SDK=""
for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk" /opt/homebrew/share/android-commandlinetools \
         /usr/local/share/android-commandlinetools; do
  [ -n "$d" ] && [ -x "$d/cmdline-tools/latest/bin/sdkmanager" ] && { SDK="$d"; break; }
done
if [ -z "$SDK" ]; then
  if ask "Install the Android command-line tools (brew install --cask android-commandlinetools)"; then
    run brew install --cask android-commandlinetools
    for d in /opt/homebrew/share/android-commandlinetools /usr/local/share/android-commandlinetools; do
      [ -x "$d/cmdline-tools/latest/bin/sdkmanager" ] && { SDK="$d"; break; }
    done
  fi
fi
[ -n "$SDK" ] || [ -n "$DRY" ] || die "no Android SDK — install the command-line tools (step above) or Android Studio, then rerun"
SDK="${SDK:-/opt/homebrew/share/android-commandlinetools}"
echo "$SDK" > "$STATE/android_sdk"
export ANDROID_HOME="$SDK" ANDROID_SDK_ROOT="$SDK"
SM="$SDK/cmdline-tools/latest/bin/sdkmanager"; AM="$SDK/cmdline-tools/latest/bin/avdmanager"
ADB="$SDK/platform-tools/adb"; EMU="$SDK/emulator/emulator"
good "Android SDK: $SDK"

if [ -x "$EMU" ] && [ -d "$SDK/system-images/android-$API/google_apis/arm64-v8a" ] && [ -x "$ADB" ]; then
  good "emulator, adb and the Android $API image present"
elif ask "Download adb, the emulator and the Android $API Google APIs image (~2 GB) and accept the SDK licences"; then
  if [ -n "$DRY" ]; then echo "    would run: yes | $SM --licenses"; else yes | "$SM" --licenses >/dev/null; fi
  run "$SM" "platform-tools" "emulator" "platforms;android-$API" "$IMG"
fi

# ---------------------------------------------------------------- 6. the "hound" emulator
if "$EMU" -list-avds 2>/dev/null | grep -qx "$AVD"; then good "emulator \"$AVD\" exists"
elif ask "Create an emulator named \"$AVD\" (Pixel 6, Android $API, Google APIs — rootable, no Play Store)"; then
  if [ -n "$DRY" ]; then echo "    would run: echo no | $AM create avd -n $AVD -k $IMG -d pixel_6"
  else echo no | "$AM" create avd -n "$AVD" -k "$IMG" -d pixel_6 >/dev/null && good "emulator created"; fi
fi

# ---------------------------------------------------------------- 7. mitmproxy certificate inside the emulator
CA="$HOME/.mitmproxy/mitmproxy-ca-cert.pem"
if [ ! -f "$CA" ] && command -v mitmdump >/dev/null 2>&1; then
  say "creating mitmproxy's certificate (first run of mitmdump, 3 seconds)"
  if [ -z "$DRY" ]; then mitmdump -q -p 18080 >/dev/null 2>&1 & MP=$!; sleep 3; kill "$MP" 2>/dev/null; fi
fi
if [ -f "$STATE/android_ca_installed" ]; then
  good "certificate already installed in the emulator"
elif [ ! -f "$CA" ] && [ -z "$DRY" ]; then
  warn "no mitmproxy certificate yet — install mitmproxy (step 3), then rerun"
elif ask "Install mitmproxy's certificate as a system certificate inside the \"$AVD\" emulator (boots it, ~2 minutes; your phone is not touched)"; then
  HASH="$( [ -n "$DRY" ] && echo c8750f0d || openssl x509 -inform PEM -subject_hash_old -in "$CA" | head -1)"
  boot(){ # boot the emulator writable and wait for it
    run "$EMU" -avd "$AVD" -writable-system -no-snapshot-load -no-boot-anim >/dev/null 2>&1 &
    [ -n "$DRY" ] && return 0
    "$ADB" wait-for-device
    until [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do sleep 2; done
  }
  wait_boot(){ [ -n "$DRY" ] && return 0; "$ADB" wait-for-device
    until [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do sleep 2; done; }
  boot
  run "$ADB" root; sleep 2
  run "$ADB" disable-verity          # first remount on a fresh image needs verity off + a reboot
  run "$ADB" remount
  run "$ADB" reboot; wait_boot
  run "$ADB" root; sleep 2
  run "$ADB" remount
  run "$ADB" push "$CA" "/system/etc/security/cacerts/$HASH.0"
  run "$ADB" shell chmod 644 "/system/etc/security/cacerts/$HASH.0"
  run "$ADB" reboot; wait_boot
  if [ -n "$DRY" ] || "$ADB" shell ls "/system/etc/security/cacerts/$HASH.0" >/dev/null 2>&1; then
    echo "$HASH" > "$STATE/android_ca_installed"; good "certificate installed (emulator must always start writable: hound capture does that)"
  else
    warn "the certificate did not stick — run this again; if it keeps failing, tell Claude what the last lines said"
  fi
  run "$ADB" emu kill
fi

cat <<EOF

$(b "Done.") What you type from now on:
  hound init <program> --scope <host>      once per program
  hound apk <package>                      copy the app from your phone (USB debugging on) to the emulator
  hound capture alice                      record yourself using the app as alice; press Enter when done
  hound capture bob                        same as bob
  hound hunt                               test everything you recorded
Websites: save a HAR from Chrome instead of capture (see README).
EOF
