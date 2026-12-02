package com.fx;
import android.app.Activity; import android.os.Bundle;
public class TrustCallerActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String caller = getCallingPackage();
        if (caller != null && caller.startsWith("com.fx")) {
            setResult(RESULT_OK, new android.content.Intent().putExtra("session", "secret-session"));
        }
        finish();
    }
}
