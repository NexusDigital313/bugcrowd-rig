package com.fx;
import android.app.Activity; import android.content.Intent; import android.os.Bundle;
public class ProxyActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        startActivity((Intent) getIntent().getParcelableExtra("extra_intent"));
    }
}
