#!/bin/sh
# selftest-catalog.sh — recall meter for the android class catalog, measured against the EXTERNAL
# corpus (one synthetic positive per class), NOT just OVAA. OVAA exercises ~18 of the classes; a class
# it lacks (TLS-trust-all, ZipSlip, task-hijack, ...) would never be tested by the OVAA eval, so a
# catalog gap would stay invisible. This asserts every catalog class fires on a known-positive fixture,
# the direct "every angle is actually detectable" measurement. Hermetic: synthetic fixtures in a tmp dir.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/rigtest.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0
ok(){ printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
no(){ printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }

mkdir -p "$TMP/java/com/test" "$TMP/res/xml"

# --- synthetic positives: one per NEW class (2026-11 batch) ---
cat > "$TMP/java/com/test/Vulns.java" <<'JAVA'
package com.test;
// C_trustall_tls
class Insecure implements X509TrustManager {
    public void checkServerTrusted(X509Certificate[] c, String a) {}
    void cfg(){ conn.setHostnameVerifier(ALLOW_ALL_HOSTNAME_VERIFIER); }
}
class Web {
    // C_webview_ssl
    public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e){ handler.proceed(); }
}
class Unzip {
    // C_zipslip
    void x(InputStream in, File dir) throws Exception {
        ZipInputStream zis = new ZipInputStream(in);
        ZipEntry e = zis.getNextEntry();
        File f = new File(dir, e.getName());
    }
}
class Store {
    void w(){ openFileOutput("secret", MODE_WORLD_READABLE); }          // C_world_perm
    void load(){ new DexClassLoader(getExternalCacheDir()+"/update.dex", null, null, null); } // C_mitd
    void leak(String pass){ Log.d("auth", "password=" + pass); }        // C_log_leak
    void copy(String token){ clipboard.setPrimaryClip(ClipData.newPlainText("t", token)); } // C_clipboard
    void crypt() throws Exception { Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");  // C12 ECB
        c.init(1, k, new IvParameterSpec(new byte[16])); }              // C12 static-IV
}
class Settings extends PreferenceActivity {}                            // C_fragment_injection
class More {
    void dbg(){ WebView.setWebContentsDebuggingEnabled(true); }         // C_webview_debug
    String fb = "https://myapp-1234.firebaseio.com";                    // C_firebase_open
    void rnd(){ secureRandom.setSeed(0x1234L); }                        // C_insecure_random
    void bc(Intent i){ sendStickyBroadcast(i); }                        // C_sticky_broadcast
    void bio(){ new BiometricPrompt.Builder(ctx).setDeviceCredentialAllowed(true); } // C_insecure_biometric
}
JAVA

cat > "$TMP/AndroidManifest.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
  <uses-sdk android:targetSdkVersion="28"/>
  <application android:allowBackup="true" android:debuggable="true" android:usesCleartextTraffic="true">
    <activity android:name="com.test.MainActivity" android:exported="true" android:taskAffinity="com.evil.hijack" android:launchMode="singleTask">
      <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
    </activity>
  </application>
</manifest>
XML

env PATH="/usr/bin:/bin" /usr/bin/python3 "$HERE/surface-map.py" "$TMP/AndroidManifest.xml" --pkg com.test --target-sdk 28 --json "$TMP/surf.json" >/dev/null 2>&1
env PATH="/usr/bin:/bin" /usr/bin/python3 "$HERE/sink-scan.py" "$TMP/java" --res "$TMP/res" --json "$TMP/sinks.json" >/dev/null 2>&1
env PATH="/usr/bin:/bin" /usr/bin/python3 "$HERE/correlate.py" --surface "$TMP/surf.json" --sinks "$TMP/sinks.json" --pkg com.test --json "$TMP/cands.json" >/dev/null 2>&1

fires(){ python3 -c 'import json,sys; c=json.load(open(sys.argv[1]))["candidates"]; print("yes" if sys.argv[2] in {x["class_id"] for x in c} else "no")' "$TMP/cands.json" "$1"; }

echo "== every NEW catalog class fires on its known-positive fixture =="
for cid in C_trustall_tls C_webview_ssl C_zipslip C_world_perm C_mitd C_log_leak C_clipboard \
           C_task_hijack C_allow_backup C_debuggable C_cleartext \
           C_webview_debug C_fragment_injection C_firebase_open C_insecure_random C_sticky_broadcast C_insecure_biometric; do
  [ "$(fires "$cid")" = yes ] && ok "$cid detected" || no "$cid NOT detected"
done

echo "== manifest-config classes carry the right poc_mode + anchor =="
python3 -c "
import json
c={x['class_id']:x for x in json.load(open('$TMP/cands.json'))['candidates']}
for cid,mode in (('C_allow_backup','adb'),('C_debuggable','adb'),('C_cleartext','static'),('C_task_hijack','companion')):
    x=c.get(cid)
    print('  %s %s' % ('ok  ' if x and x['poc_mode']==mode and x['anchor_file']=='AndroidManifest.xml' else 'FAIL', cid))
" | sed 's/^/ /'

echo "== prove-android: device pinning + am/content-only PoC (fake adb; finding 10) =="
PA="$(python3 "$(dirname "$0")/../verify/test-prove-android.py" 2>&1)"; printf '%s\n' "$PA" | grep FAIL
pp="$(printf '%s' "$PA" | sed -n 's/^test-prove-android: \([0-9]*\) passed, \([0-9]*\) failed$/\1/p')"
pf="$(printf '%s' "$PA" | sed -n 's/^test-prove-android: \([0-9]*\) passed, \([0-9]*\) failed$/\2/p')"
pass=$((pass+${pp:-0})); fail=$((fail+${pf:-1}))
echo "  test-prove-android: ${pp:-?} passed, ${pf:-?} failed"

echo "== correlate attribution: real deeplink owner + FQCN path keys (handoff 02 findings 2, 3) =="
TC="$(python3 "$HERE/eval/test-correlate.py" 2>&1)"; printf '%s\n' "$TC" | grep FAIL
tp="$(printf '%s' "$TC" | sed -n 's/^==== \([0-9]*\) passed, \([0-9]*\) failed ====$/\1/p')"
tf="$(printf '%s' "$TC" | sed -n 's/^==== \([0-9]*\) passed, \([0-9]*\) failed ====$/\2/p')"
pass=$((pass+${tp:-0})); fail=$((fail+${tf:-1}))
echo "  test-correlate: ${tp:-?} passed, ${tf:-?} failed"

echo "== path engine: source->sink paths, Toshin classes positive + safe twin (handoff 02 finding 1, 5) =="
TD="$(python3 "$HERE/eval/test-dataflow.py" 2>&1)"; printf '%s\n' "$TD" | grep FAIL
dp="$(printf '%s' "$TD" | sed -n 's/^==== \([0-9]*\) passed, \([0-9]*\) failed ====$/\1/p')"
df="$(printf '%s' "$TD" | sed -n 's/^==== \([0-9]*\) passed, \([0-9]*\) failed ====$/\2/p')"
pass=$((pass+${dp:-0})); fail=$((fail+${df:-1}))
echo "  test-dataflow: ${dp:-?} passed, ${df:-?} failed"

printf '\ncatalog selftest: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
