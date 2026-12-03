"""android — record an Android app's traffic as a HAR, and copy an app from your phone to the emulator.

Uses what bin/setup.sh installed: the "hound" emulator (mitmproxy's certificate inside it) and mitmdump.
The emulator is always started writable (the certificate lives on the system partition) and pointed at
mitmdump with a proxy setting that is cleared again when the capture ends.
"""
import os
import shutil
import signal
import subprocess
import sys
import time

from . import db

AVD = os.environ.get("HOUND_AVD", "hound")
PORT = int(os.environ.get("HOUND_PROXY_PORT", "8080"))


class AndroidError(Exception):
    pass


def sdk():
    for d in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"), _saved_sdk(),
              os.path.expanduser("~/Library/Android/sdk"), "/opt/homebrew/share/android-commandlinetools"):
        if d and os.path.exists(os.path.join(d, "platform-tools", "adb")):
            return d
    raise AndroidError("Android SDK not found — run the setup: bash ~/hound-repo/hound/bin/setup.sh")


def _saved_sdk():
    try:
        with open(os.path.join(db.HOME, "android_sdk")) as f:
            return f.read().strip()
    except OSError:
        return None


def adb(*args, check=True, timeout=120):
    r = subprocess.run([os.path.join(sdk(), "platform-tools", "adb")] + list(args), capture_output=True, text=True,
                       timeout=timeout)
    if check and r.returncode != 0:
        raise AndroidError("adb %s failed: %s" % (" ".join(args), (r.stderr or r.stdout).strip()[:300]))
    return r.stdout


def emulator_running():
    return any(ln.startswith("emulator-") and ln.rstrip().endswith("device")
               for ln in adb("devices").splitlines()[1:])


def phone_connected():
    return any(ln.strip() and not ln.startswith("emulator-") and ln.rstrip().endswith("device")
               for ln in adb("devices").splitlines()[1:])


def start_emulator(say=print, timeout=240):
    if emulator_running():
        return
    if not os.path.exists(os.path.join(db.HOME, "android_ca_installed")):
        raise AndroidError("the emulator has no mitmproxy certificate yet — run the setup first")
    say("starting the \"%s\" emulator (about a minute)" % AVD)
    subprocess.Popen([os.path.join(sdk(), "emulator", "emulator"), "-avd", AVD, "-writable-system",
                      "-no-snapshot-load", "-no-boot-anim"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
    adb("-e", "wait-for-device", timeout=timeout)
    t0 = time.time()
    while adb("-e", "shell", "getprop", "sys.boot_completed", check=False).strip() != "1":
        if time.time() - t0 > timeout:
            raise AndroidError("emulator did not finish booting in %ds" % timeout)
        time.sleep(2)


def capture(account, program, say=print, warn=print, wait=input):
    """Record the app's traffic while you use it as `account`. Returns (har_path, entries)."""
    if not shutil.which("mitmdump"):
        raise AndroidError("mitmdump not found — run the setup (it installs mitmproxy)")
    out_dir = os.path.join(os.environ.get("HOUND_HARS") or os.path.expanduser("~/hars"), program)
    os.makedirs(out_dir, exist_ok=True)
    har = os.path.join(out_dir, "%s-%s.har" % (account, time.strftime("%Y%m%d-%H%M%S")))
    start_emulator(say)
    mp = subprocess.Popen(["mitmdump", "-q", "-p", str(PORT), "--set", "hardump=" + har],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(1.5)
    if mp.poll() is not None:
        raise AndroidError("mitmdump stopped at once: %s" % (mp.stderr.read() or "")[-300:].strip())
    adb("-e", "shell", "settings", "put", "global", "http_proxy", "10.0.2.2:%d" % PORT)
    try:
        say("recording. In the emulator, log in to the app as %s and use it: open your profile, orders, "
            "messages, settings; create a few things with unique text." % account)
        wait("    Press Enter when you are done... ")
    finally:
        adb("-e", "shell", "settings", "put", "global", "http_proxy", ":0", check=False)
        mp.send_signal(signal.SIGINT)            # mitmdump writes the HAR on shutdown
        try:
            mp.wait(timeout=30)
        except subprocess.TimeoutExpired:
            mp.kill()
    if not os.path.exists(har):
        raise AndroidError("no HAR was written — did the app make any requests? If it shows connection errors, "
                           "it may pin its certificate (a separate setup).")
    import json
    with open(har) as f:
        n = len(json.load(f).get("log", {}).get("entries", []))
    if n == 0:
        warn("the recording is empty: the app sent nothing through the proxy (it may pin its certificate)")
    return har, n


def copy_app(package, say=print):
    """Pull an installed app (all split APKs) from the USB-connected phone and install it on the emulator."""
    if not phone_connected():
        raise AndroidError("no phone over USB — plug it in, turn on USB debugging, and accept the prompt on the phone")
    paths = [ln.split(":", 1)[1].strip() for ln in adb("-d", "shell", "pm", "path", package).splitlines()
             if ln.startswith("package:")]
    if not paths:
        raise AndroidError("%s is not installed on the phone" % package)
    dest = os.path.join(db.HOME, "apks", package)
    os.makedirs(dest, exist_ok=True)
    local = []
    for p in paths:
        f = os.path.join(dest, os.path.basename(p))
        adb("-d", "pull", p, f, timeout=600)
        local.append(f)
    say("pulled %d APK file%s from the phone" % (len(local), "" if len(local) == 1 else "s"))
    start_emulator(say)
    adb("-e", "install-multiple", "-r", *local, timeout=600)
    return local
