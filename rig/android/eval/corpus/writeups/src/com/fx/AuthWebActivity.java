package com.fx;
import android.app.Activity; import android.os.Bundle; import android.webkit.WebView;
public class AuthWebActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        WebView webView = new WebView(this);
        String url = getIntent().getData().getQueryParameter("url");
        webView.loadUrl(url, Util.authHeaders("tok"));
    }
}
