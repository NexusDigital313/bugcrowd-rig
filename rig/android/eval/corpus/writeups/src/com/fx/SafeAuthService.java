package com.fx;
import android.app.Service; import android.content.Intent; import android.os.IBinder;
public class SafeAuthService extends Service {
    public IBinder onBind(Intent i) { return new SafeAuthenticator(this).getIBinder(); }
}
