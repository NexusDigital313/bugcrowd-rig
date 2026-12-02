package com.fx;
import android.app.Activity; import android.content.Intent; import android.net.Uri; import android.os.Bundle; import java.io.*;
public class PickActivity extends Activity {
    protected void onCreate(Bundle b) { super.onCreate(b); startActivityForResult(new Intent(Intent.ACTION_PICK), 1337); }
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (resultCode == RESULT_OK) cacheIt(data.getData());
    }
    private void cacheIt(Uri uri) {
        try (InputStream in = getContentResolver().openInputStream(uri)) { Util.copy(in, new File(getExternalCacheDir(), "temp")); } catch (IOException e) { }
    }
}
