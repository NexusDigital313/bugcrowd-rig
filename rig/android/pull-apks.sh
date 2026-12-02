#!/bin/sh
# pull-apks.sh — copy an installed app's APKs (base + ALL splits) off a device into targets/<t>/apk/
# and report the build type. Read-only on the device (pm list / pm path / pull); nothing is installed,
# launched, or changed. Works from a Claude session (adb server on localhost); pulling from a personal
# phone is fine (read-only), but any dynamic TESTING is emulator-only.
#
# Usage: rig/android/pull-apks.sh <serial> <package-grep>
#   e.g. rig/android/pull-apks.sh emulator-5554 acme
#   -> targets/<full.package.name>/apk/{base.apk,split_*.apk,SHA256SUMS}, plus a build-type line per package.
#   Rename the dir to the target name you onboard (e.g. targets/acme); the full package name never collides
#   (com.acme.app vs com.acme.app.teams).
#
# Fixes vs the one-liner: pins ONE device (-s); strips the \r adb shell adds; pulls every split (native libs
# such as libflutter.so live in split_config.<abi>.apk, not base.apk); the build-type fallback actually fires.
set -eu
SERIAL="${1:?serial (adb devices)}"; PAT="${2:?package grep pattern}"
WS="$(cd "$(dirname "$0")/../.." && pwd)"
A="adb -s $SERIAL"

PKGS=$($A shell pm list packages | tr -d '\r' | cut -d: -f2 | grep -i -- "$PAT" || true)
[ -n "$PKGS" ] || { echo "no installed package matches '$PAT' on $SERIAL" >&2; exit 1; }
echo "matched packages (check each is an in-scope app before using it):"; echo "$PKGS" | sed 's/^/  /'

for p in $PKGS; do
  dir="$WS/targets/$p/apk"; mkdir -p "$dir"
  for path in $($A shell pm path "$p" | tr -d '\r' | cut -d: -f2); do
    $A pull "$path" "$dir/$(basename "$path")" >/dev/null
  done
  kind=$(for f in "$dir"/*.apk; do unzip -l "$f" 2>/dev/null; done \
         | grep -Eo 'libflutter\.so|index\.android\.bundle|libreactnativejni\.so|libhermes\.so|libmonodroid\.so|libil2cpp\.so|assets/www/cordova\.js' \
         | sort -u | tr '\n' ' ')
  ver=$($A shell dumpsys package "$p" | tr -d '\r' | sed -n 's/^ *versionName=//p' | head -1)
  echo "== $p  v${ver:-?}  -> $dir  ($(ls "$dir" | wc -l | tr -d ' ') apk)  build: ${kind:-native Java/Kotlin}"
  (cd "$dir" && shasum -a 256 ./*.apk > SHA256SUMS)
done
