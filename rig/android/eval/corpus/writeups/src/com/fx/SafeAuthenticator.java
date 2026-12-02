package com.fx;
import android.accounts.*; import android.content.Context; import android.content.Intent; import android.os.Bundle;
public class SafeAuthenticator extends AbstractAccountAuthenticator {
    private final Context ctx;
    public SafeAuthenticator(Context c) { super(c); ctx = c; }
    public Bundle addAccount(AccountAuthenticatorResponse response, String accountType, String authTokenType, String[] features, Bundle options) {
        Intent next = new Intent(ctx, AuthWebActivity.class);
        Bundle result = new Bundle();
        result.putParcelable(AccountManager.KEY_INTENT, next);
        return result;
    }
    public Bundle editProperties(AccountAuthenticatorResponse r, String t) { return null; }
    public Bundle confirmCredentials(AccountAuthenticatorResponse r, Account a, Bundle o) { return null; }
    public Bundle getAuthToken(AccountAuthenticatorResponse r, Account a, String t, Bundle o) { return null; }
    public String getAuthTokenLabel(String t) { return null; }
    public Bundle updateCredentials(AccountAuthenticatorResponse r, Account a, String t, Bundle o) { return null; }
    public Bundle hasFeatures(AccountAuthenticatorResponse r, Account a, String[] f) { return null; }
}
