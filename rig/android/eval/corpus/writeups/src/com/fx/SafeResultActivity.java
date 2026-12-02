package com.fx;
import android.app.Activity; import android.content.Intent; import android.os.Bundle;
public class SafeResultActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent intent = new Intent();
        intent.putExtra("value", getIntent().getStringExtra("value"));
        setResult(-1, intent);
        finish();
    }
}
