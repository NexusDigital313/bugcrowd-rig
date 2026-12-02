package com.fx;
import android.app.Activity; import android.os.Bundle;
public class ResultActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setResult(-1, getIntent());
        finish();
    }
}
