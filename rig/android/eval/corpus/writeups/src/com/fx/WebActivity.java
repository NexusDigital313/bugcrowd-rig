package com.fx;
import android.app.Activity; import android.os.Bundle; import android.webkit.WebView;
public class WebActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        WebView webView = new WebView(this);
        webView.getSettings().setJavaScriptEnabled(true);
        webView.loadUrl(getIntent().getDataString());
    }
}
