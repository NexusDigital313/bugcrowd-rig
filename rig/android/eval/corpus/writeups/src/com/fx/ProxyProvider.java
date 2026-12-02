package com.fx;
import android.content.ContentProvider; import android.content.ContentValues; import android.database.Cursor; import android.net.Uri;
public class ProxyProvider extends ContentProvider {
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        Uri newUri = Uri.parse(uri.getQueryParameter("uri"));
        return getContext().getContentResolver().query(newUri, projection, selection, selectionArgs, sortOrder);
    }
    public boolean onCreate() { return true; }
    public String getType(Uri u) { return null; }
    public Uri insert(Uri u, ContentValues v) { return null; }
    public int delete(Uri u, String s, String[] a) { return 0; }
    public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
