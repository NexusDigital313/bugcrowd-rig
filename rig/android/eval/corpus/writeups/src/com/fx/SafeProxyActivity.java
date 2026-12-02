package com.fx;
import android.app.Activity; import android.content.Intent; import android.os.Bundle;
public class SafeProxyActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent next = new Intent(this, AuthWebActivity.class);
        next.putExtra("title", "hello");
        startActivity(next);
    }
}
