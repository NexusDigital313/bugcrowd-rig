package com.fx;
import android.content.Context; import android.content.Intent; import android.webkit.WebView; import android.webkit.WebViewClient;
public class IntentWebClient extends WebViewClient {
    private final Context ctx;
    public IntentWebClient(Context c) { ctx = c; }
    public boolean shouldOverrideUrlLoading(WebView view, String url) {
        if (url.startsWith("intent://")) {
            try { ctx.startActivity(Intent.parseUri(url, Intent.URI_INTENT_SCHEME)); } catch (Exception e) { }
            return true;
        }
        return false;
    }
}
