package com.fx;
import java.util.HashMap; import java.util.Map; import java.io.*; import android.content.Context;
public class Util {
    public static Map<String,String> authHeaders(String token) { Map<String,String> h = new HashMap<>(); h.put("Authorization", "Bearer " + token); return h; }
    public static void copy(InputStream in, File out) throws IOException {
        try (OutputStream o = new FileOutputStream(out)) { byte[] b = new byte[4096]; int n; while ((n = in.read(b)) > 0) o.write(b, 0, n); }
    }
}
