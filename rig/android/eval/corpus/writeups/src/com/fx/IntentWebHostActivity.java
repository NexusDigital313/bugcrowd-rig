package com.fx;
import android.app.Activity; import android.os.Bundle; import android.webkit.WebView;
public class IntentWebHostActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        WebView webView = new WebView(this);
        webView.setWebViewClient(new IntentWebClient(this));
        webView.loadUrl("https://www.example.com/");
    }
}
