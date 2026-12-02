package com.fx;
import android.content.ContentProvider; import android.content.ContentValues; import android.database.Cursor; import android.database.sqlite.SQLiteDatabase; import android.net.Uri;
public class SafeSqlProvider extends ContentProvider {
    private SQLiteDatabase db;
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return db.rawQuery("SELECT * FROM notes WHERE id = ?", new String[]{ uri.getLastPathSegment() });
    }
    public boolean onCreate() { return true; }
    public String getType(Uri u) { return null; }
    public Uri insert(Uri u, ContentValues v) { return null; }
    public int delete(Uri u, String s, String[] a) { return 0; }
    public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
