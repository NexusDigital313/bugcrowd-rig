package com.fx;
import android.content.ContentProvider; import android.content.ContentValues; import android.database.Cursor; import android.net.Uri; import android.os.Bundle; import java.io.*;
public class CallProvider extends ContentProvider {
    public Bundle call(String method, String arg, Bundle extras) {
        if ("export".equals(method)) {
            try { Util.copy(new FileInputStream(new File(getContext().getFilesDir(), "db.sqlite")), new File(arg)); } catch (IOException e) { }
        }
        return null;
    }
    public boolean onCreate() { return true; }
    public Cursor query(Uri u, String[] p, String s, String[] a, String o) { return null; }
    public String getType(Uri u) { return null; }
    public Uri insert(Uri u, ContentValues v) { return null; }
    public int delete(Uri u, String s, String[] a) { return 0; }
    public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
