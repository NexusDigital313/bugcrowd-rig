package com.fx;
import android.app.Activity; import android.content.Intent; import android.net.Uri; import android.os.Bundle; import java.io.*;
public class ShareActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent intent = getIntent();
        if (Intent.ACTION_SEND.equals(intent.getAction())) {
            Uri uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            try {
                InputStream in = getContentResolver().openInputStream(uri);
                Util.copy(in, new File(getExternalCacheDir(), "shared"));
            } catch (IOException e) { }
        }
    }
}
