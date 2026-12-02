package com.fx;
import android.app.Activity; import android.os.Bundle; import android.webkit.CookieManager;
public class CookieActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String attackerControlledUrl = getIntent().getDataString();
        CookieManager.getInstance().setCookie(attackerControlledUrl, "token=secret");
    }
}
