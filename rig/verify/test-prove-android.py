#!/usr/bin/env python3
"""test-prove-android.py — prove-android.py device pinning + PoC allow-list (review 2026-12-01, finding 10).

Runs prove-android.py against a FAKE `adb` placed first on PATH (it logs every call and fakes
`devices` / `getprop`). No real device is ever contacted. Bundles go to a throwaway RIG_REPO.
Prints "test-prove-android: N passed, M failed"; exits non-zero on failure.
"""
import os, subprocess, sys, tempfile, shutil, stat

HERE = os.path.dirname(os.path.abspath(__file__))
PROVE = os.path.join(HERE, "prove-android.py")
T = tempfile.mkdtemp()
BIN = os.path.join(T, "bin")
LOG = os.path.join(T, "adb.log")
os.makedirs(BIN)
PHONE, EMU = "R5CT123PHONE", "emulator-5554"

FAKE = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
open(os.environ["FAKE_ADB_LOG"], "a").write("\x1f".join(a) + "\n")
if a == ["devices"]:
    print("List of devices attached")
    for s in filter(None, os.environ.get("FAKE_DEVICES", "").split(",")):
        print(s + "\tdevice")
elif len(a) >= 5 and a[0] == "-s" and a[2:5] == ["shell", "getprop", "ro.kernel.qemu"]:
    print("1" if a[1] in os.environ.get("FAKE_QEMU", "").split(",") else "")
elif "shell" in a:
    print("Starting: Intent { fake }")
'''
p = os.path.join(BIN, "adb")
open(p, "w").write(FAKE)
os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)

passed = failed = 0
n = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("  FAIL %s %s" % (name, detail))


def run(devices, qemu="", pin=None, extra=None):
    global n
    n += 1
    if os.path.exists(LOG):
        os.remove(LOG)
    env = dict(os.environ, PATH=BIN + os.pathsep + os.environ.get("PATH", ""), FAKE_ADB_LOG=LOG,
               FAKE_DEVICES=",".join(devices), FAKE_QEMU=qemu, RIG_REPO=T)
    env.pop("RIG_ANDROID_SERIAL", None)
    if pin:
        env["RIG_ANDROID_SERIAL"] = pin
    args = [sys.executable, PROVE, "--class", "C1_deeplink", "--target", "t", "--name", "tpa%d" % n,
            "--pkg", "com.x", "--practice-pkg", "com.x"] + (extra or ["--poc", "am start -d rig://x"])
    r = subprocess.run(args, env=env, capture_output=True, text=True, timeout=60)
    calls = [l.split("\x1f") for l in open(LOG).read().splitlines()] if os.path.exists(LOG) else []
    return r.returncode, calls, r.stdout + r.stderr


def touches(calls, serial):
    return any(serial in c for c in calls)


def all_pinned(calls, serial):
    """Every call other than the `devices` listing and emulator getprop probes targets `serial`."""
    for c in calls:
        if c == ["devices"] or c[2:5] == ["shell", "getprop", "ro.kernel.qemu"]:
            continue
        if c[:2] != ["-s", serial]:
            return False
    return True


# A: only a physical phone attached, nothing pinned -> BLOCKED, the phone is never touched.
rc, calls, out = run([PHONE])
check("phone only, unpinned -> BLOCKED rc3", rc == 3, "rc=%s %s" % (rc, out[-200:]))
check("phone only, unpinned -> phone never touched (not even getprop)", not touches(calls, PHONE), calls)

# B: phone + emulator -> the emulator is used, every device call is pinned to it.
rc, calls, out = run([PHONE, EMU], qemu=EMU)
check("phone+emulator -> PASS on emulator", rc == 0, "rc=%s %s" % (rc, out[-200:]))
check("phone+emulator -> phone never touched", not touches(calls, PHONE), calls)
check("phone+emulator -> every call has -s emulator", all_pinned(calls, EMU), calls)
check("phone+emulator -> logcat -c went to the emulator only",
      ["-s", EMU, "logcat", "-c"] in calls and not any(c[:2] == ["logcat", "-c"] for c in calls))

# C: explicit pin to a physical test device is honoured.
rc, calls, out = run([PHONE, EMU], qemu=EMU, pin=PHONE)
check("pinned physical serial -> used", rc == 0 and all_pinned(calls, PHONE), "rc=%s" % rc)
check("pinned physical serial -> emulator untouched", not any(c[:2] == ["-s", EMU] for c in calls), calls)

# D: pinned but not attached -> BLOCKED.
rc, calls, out = run([EMU], qemu=EMU, pin="ZZZ999")
check("pinned serial absent -> BLOCKED rc3", rc == 3, "rc=%s" % rc)
check("pinned serial absent -> nothing run on the emulator", not any(c[:2] == ["-s", EMU] and "getprop" not in c for c in calls), calls)

# E: a device NAMED like an emulator whose qemu prop says otherwise is not an emulator.
rc, calls, out = run(["emulator-5556"], qemu="")
check("spoofed emulator name (qemu!=1) -> BLOCKED", rc == 3, "rc=%s" % rc)
check("spoofed emulator -> only getprop asked", all(c == ["devices"] or "getprop" in c for c in calls), calls)

# F-I: PoC allow-list — refused BEFORE any device contact.
for label, extra in [
    ("poc not am/content", ["--poc", "rm -rf /sdcard"]),
    ("poc chained with ;", ["--poc", "am start -d rig://x; rm -rf /sdcard"]),
    ("poc chained with &&", ["--poc", "content query --uri content://x && reboot"]),
    ("poc with $(…)", ["--poc", "am start -d $(cat /data/x)"]),
    ("poc with redirect", ["--poc", "content read --uri content://x > /sdcard/y"]),
    ("launch not am/content", ["--companion-apk", "/nonexistent.apk", "--launch", "pm clear com.x"]),
    ("frida-trigger not am/content", ["--frida-script", "/nonexistent.js", "--frida-trigger", "input tap 1 1"]),
]:
    rc, calls, out = run([EMU], qemu=EMU, extra=extra)
    check("%s -> refused rc2" % label, rc == 2, "rc=%s %s" % (rc, out[-160:]))
    check("%s -> no adb call at all" % label, calls == [], calls)

# J: metacharacters INSIDE quotes are data, not chaining — allowed, and passed through quoted.
rc, calls, out = run([EMU], qemu=EMU, extra=["--poc", "am start -d 'https://x.test/?a=1&b=2'"])
check("quoted & inside the URI -> allowed", rc == 0, "rc=%s %s" % (rc, out[-200:]))
shell = [c for c in calls if c[:3] == ["-s", EMU, "shell"] and "getprop" not in c]
check("quoted & passed as one quoted arg", shell and "'https://x.test/?a=1&b=2'" in shell[-1][-1], shell)

shutil.rmtree(T, ignore_errors=True)
for f in os.listdir("/tmp"):
    if f.startswith("tpa") and f.endswith("-logcat.txt"):
        try:
            os.remove(os.path.join("/tmp", f))
        except OSError:
            pass
print("test-prove-android: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
