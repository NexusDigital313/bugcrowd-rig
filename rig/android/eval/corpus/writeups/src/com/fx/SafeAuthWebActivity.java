package com.fx;
import android.app.Activity; import android.os.Bundle; import android.webkit.WebView;
public class SafeAuthWebActivity extends Activity {
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        WebView webView = new WebView(this);
        String page = getIntent().getData().getQueryParameter("page");
        setTitle(page);
        webView.loadUrl("https://help.example.com/", Util.authHeaders("tok"));
    }
}
