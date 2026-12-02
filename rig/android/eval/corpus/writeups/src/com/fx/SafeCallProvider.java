package com.fx;
import android.content.ContentProvider; import android.content.ContentValues; import android.database.Cursor; import android.net.Uri; import android.os.Bundle;
public class SafeCallProvider extends ContentProvider {
    public Bundle call(String method, String arg, Bundle extras) {
        Bundle out = new Bundle();
        if ("version".equals(method)) out.putString("version", "1.0");
        return out;
    }
    public boolean onCreate() { return true; }
    public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
    public String getType(Uri u) { return null; }
    public Uri insert(Uri u, ContentValues v) { return null; }
    public int delete(Uri u, String s, String[] a) { return 0; }
    public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
