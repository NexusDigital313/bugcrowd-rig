package com.fx;
import android.content.Context; import android.content.Intent; import android.net.Uri; import android.webkit.WebView; import android.webkit.WebViewClient;
public class SafeWebClient extends WebViewClient {
    private final Context ctx;
    public SafeWebClient(Context c) { ctx = c; }
    public boolean shouldOverrideUrlLoading(WebView view, String url) {
        if (url.startsWith("mailto:")) {
            ctx.startActivity(new Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:support@example.com")));
            return true;
        }
        return false;
    }
}
