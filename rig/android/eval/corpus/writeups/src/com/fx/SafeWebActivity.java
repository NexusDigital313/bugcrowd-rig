package com.fx;
import android.app.Activity; import android.os.Bundle; import android.webkit.WebView;
public class SafeWebActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        WebView webView = new WebView(this);
        webView.getSettings().setJavaScriptEnabled(true);
        webView.loadUrl("file:///android_asset/about.html");
    }
}
