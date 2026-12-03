#!/bin/bash
# hound setup — everything hound needs on a Mac, one step at a time. Every step says what it will do and
# waits for y/n. Anything already in place is skipped, so it is safe to run again.
#
#   bash ~/hound-repo/hound/bin/setup.sh
#
# Steps: disk space · Apple Command Line Tools · Homebrew · Python 3.9+ · the `hound` command · mitmproxy ·
# OpenSSL · Java · Android SDK + emulator image · the "hound" emulator · mitmproxy's certificate inside it.
# Ends with a checklist of every dependency.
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

# ---------------------------------------------------------------- 0. disk space (the Android image is ~2 GB, ~8 GB with the emulator)
FREE_GB=$(df -g "$HOME" 2>/dev/null | awk 'NR==2{print $4}')
[ -z "$FREE_GB" ] && FREE_GB=$(df -k "$HOME" | awk 'NR==2{print int($4/1048576)}')
if [ "${FREE_GB:-99}" -lt 8 ]; then warn "only ${FREE_GB} GB free on your disk: the Android parts need about 8 GB"; else good "disk: ${FREE_GB} GB free"; fi

# ---------------------------------------------------------------- 1. Apple Command Line Tools (git, python3, compilers)
if xcode-select -p >/dev/null 2>&1 || [ -n "$DRY" ]; then
  [ -n "$DRY" ] && ! xcode-select -p >/dev/null 2>&1 && ask "Install Apple's Command Line Tools (git, Python 3)" && run xcode-select --install
  xcode-select -p >/dev/null 2>&1 && good "Command Line Tools present"
elif ask "Install Apple's Command Line Tools (git, Python 3). A macOS window opens: click Install and wait"; then
  xcode-select --install >/dev/null 2>&1
  say "waiting for the Command Line Tools install to finish (this can take 5-15 minutes)..."
  until xcode-select -p >/dev/null 2>&1; do sleep 10; done
  good "Command Line Tools installed"
else
  die "hound needs the Command Line Tools (git and Python 3). Run this again when you are ready."
fi

# ---------------------------------------------------------------- 2. Homebrew
brew_env(){ for p in /opt/homebrew/bin/brew /usr/local/bin/brew; do [ -x "$p" ] && eval "$("$p" shellenv)" && return 0; done; return 1; }
command -v brew >/dev/null 2>&1 || brew_env
if command -v brew >/dev/null 2>&1; then good "Homebrew present"
elif ask "Install Homebrew (the official installer from brew.sh; asks for your Mac password)"; then
  if [ -n "$DRY" ]; then echo '    would run: /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
  else
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" </dev/tty || die "Homebrew install failed"
    brew_env
    PROFILE="$HOME/.zprofile"
    if grep -qs 'brew shellenv' "$PROFILE"; then
      good "Homebrew already in $PROFILE"
    elif [ -L "$PROFILE" ]; then
      warn "$PROFILE is a symlink (shared config): not editing it. Add this line in the file it points to:"
      echo '      eval "$(/opt/homebrew/bin/brew shellenv)"'
    elif ask "Add Homebrew to your shell ($PROFILE) so new Terminal windows find it"; then
      echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> "$PROFILE"
    fi
  fi
fi
command -v brew >/dev/null 2>&1 || [ -n "$DRY" ] || die "Homebrew is needed for the rest. Run this again when you want to continue."

# ---------------------------------------------------------------- 3. Python 3.9+ (hound itself)
PYOK=$(python3 -c 'import sys; print(int(sys.version_info >= (3, 9)))' 2>/dev/null || echo 0)
if [ "$PYOK" = 1 ]; then good "Python $(python3 -c 'import platform; print(platform.python_version())')"
elif ask "Install Python 3 (brew install python) — hound needs 3.9 or newer"; then
  run brew install python
fi

# ---------------------------------------------------------------- 4. the hound command
if [ "$(command -v hound 2>/dev/null)" = /usr/local/bin/hound ] && [ -L /usr/local/bin/hound ]; then
  good "hound command already linked"
elif ask "Link the hound command: /usr/local/bin/hound -> $ROOT/bin/hound (asks for your Mac password)"; then
  run sudo mkdir -p /usr/local/bin && run sudo ln -sf "$ROOT/bin/hound" /usr/local/bin/hound && good "hound linked"
fi

# ---------------------------------------------------------------- 5. mitmproxy (records app traffic)
if command -v mitmdump >/dev/null 2>&1; then good "mitmproxy present"
elif ask "Install mitmproxy — records the app's traffic as a HAR"; then
  if [ -n "$DRY" ]; then echo "    would run: brew install mitmproxy  (or the cask if the formula is gone)"
  else brew install mitmproxy || brew install --cask mitmproxy; fi
fi

# ---------------------------------------------------------------- 6. OpenSSL that knows -subject_hash_old (names the cert for Android)
OSSL=openssl
if ! echo | openssl x509 -subject_hash_old -noout >/dev/null 2>&1 && \
   ! openssl x509 -help 2>&1 | grep -q subject_hash_old; then
  for o in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do [ -x "$o" ] && OSSL="$o"; done
  if [ "$OSSL" = openssl ] && ask "Install OpenSSL 3 (brew install openssl@3) — macOS's built-in one cannot name the certificate for Android"; then
    run brew install openssl@3
    for o in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do [ -x "$o" ] && OSSL="$o"; done
  fi
fi
good "openssl: $OSSL"

# ---------------------------------------------------------------- 7. Java (the Android SDK tools need it)
if /usr/libexec/java_home >/dev/null 2>&1 || java -version >/dev/null 2>&1; then good "Java present"
elif ask "Install Java (brew install --cask temurin) — needed by the Android SDK tools"; then
  run brew install --cask temurin
fi
JH=$(/usr/libexec/java_home 2>/dev/null) && export JAVA_HOME="$JH"

# ---------------------------------------------------------------- 8. Android SDK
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

# ---------------------------------------------------------------- 9. the "hound" emulator
if "$EMU" -list-avds 2>/dev/null | grep -qx "$AVD"; then good "emulator \"$AVD\" exists"
elif ask "Create an emulator named \"$AVD\" (Pixel 6, Android $API, Google APIs — rootable, no Play Store)"; then
  if [ -n "$DRY" ]; then echo "    would run: echo no | $AM create avd -n $AVD -k $IMG -d pixel_6"
  else echo no | "$AM" create avd -n "$AVD" -k "$IMG" -d pixel_6 >/dev/null && good "emulator created"; fi
fi

# ---------------------------------------------------------------- 10. mitmproxy certificate inside the emulator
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
  HASH="$( [ -n "$DRY" ] && echo c8750f0d || "$OSSL" x509 -inform PEM -subject_hash_old -in "$CA" | head -1)"
  boot(){ # boot the emulator writable and wait for it
    run "$EMU" -avd "$AVD" -writable-system -no-snapshot-load -no-boot-anim >/dev/null 2>&1 &
    [ -n "$DRY" ] && return 0
    "$ADB" -e wait-for-device
    until [ "$("$ADB" -e shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do sleep 2; done
  }
  wait_boot(){ [ -n "$DRY" ] && return 0; "$ADB" -e wait-for-device
    until [ "$("$ADB" -e shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do sleep 2; done; }
  boot
  run "$ADB" -e root; sleep 2
  run "$ADB" -e disable-verity          # first remount on a fresh image needs verity off + a reboot
  run "$ADB" -e remount
  run "$ADB" -e reboot; wait_boot
  run "$ADB" -e root; sleep 2
  run "$ADB" -e remount
  run "$ADB" -e push "$CA" "/system/etc/security/cacerts/$HASH.0"
  run "$ADB" -e shell chmod 644 "/system/etc/security/cacerts/$HASH.0"
  run "$ADB" -e reboot; wait_boot
  if [ -n "$DRY" ] || "$ADB" -e shell ls "/system/etc/security/cacerts/$HASH.0" >/dev/null 2>&1; then
    echo "$HASH" > "$STATE/android_ca_installed"; good "certificate installed (emulator must always start writable: hound capture does that)"
  else
    warn "the certificate did not stick — run this again; if it keeps failing, tell Claude what the last lines said"
  fi
  run "$ADB" -e emu kill
fi

# ---------------------------------------------------------------- checklist
echo
printf '\033[1m%s\033[0m\n' "Checklist"
ck(){ if eval "$2" >/dev/null 2>&1; then printf '  \033[1;32m✓\033[0m %s\n' "$1"; else printf '  \033[1;31m✗\033[0m %s  — %s\n' "$1" "$3"; MISSING=1; fi; }
MISSING=""
ck "Command Line Tools"  'xcode-select -p'                                      "rerun setup"
ck "Homebrew"            'command -v brew'                                      "rerun setup"
ck "Python 3.9+"         'python3 -c "import sys; assert sys.version_info >= (3, 9)"' "rerun setup"
ck "hound command"       'command -v hound'                                     "rerun setup (step: link the hound command)"
ck "mitmproxy"           'command -v mitmdump'                                  "rerun setup"
ck "Java"                '/usr/libexec/java_home || java -version'              "rerun setup"
ck "Android SDK + adb"   '[ -x "$ADB" ]'                                        "rerun setup"
ck "emulator \"$AVD\""  '"$EMU" -list-avds | grep -qx "$AVD"'                 "rerun setup"
ck "certificate in emulator" '[ -f "$STATE/android_ca_installed" ]'            "rerun setup (last step)"
[ -n "$MISSING" ] && warn "websites work without the Android parts; Android capture needs every line above"

echo
good "Setup done. Here is what you type from now on (run 'hound' any time to see it again):"
"$ROOT/bin/hound" help
