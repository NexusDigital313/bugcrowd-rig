package com.fx;
import android.app.Activity; import android.content.pm.PackageManager; import android.os.Bundle;
public class VerifyCallerActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String caller = getCallingPackage();
        if (caller != null && getPackageManager().checkSignatures(getPackageName(), caller) == PackageManager.SIGNATURE_MATCH) {
            setResult(RESULT_OK);
        }
        finish();
    }
}
