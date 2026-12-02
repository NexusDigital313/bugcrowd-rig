package com.fx;
import android.app.Activity; import android.content.Intent; import android.os.Bundle;
public class ShareTextActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent intent = getIntent();
        if (Intent.ACTION_SEND.equals(intent.getAction())) {
            setTitle(intent.getStringExtra(Intent.EXTRA_TEXT));
        }
    }
}
