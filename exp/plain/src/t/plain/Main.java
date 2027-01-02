package t.plain;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public class Main extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        for (String key : new String[] {"always_on_vpn_app", "always_on_vpn_lockdown"}) {
            try {
                android.util.Log.i("tplain", key + "=" + android.provider.Settings.Secure.getString(getContentResolver(), key));
            } catch (Exception e) {
                android.util.Log.i("tplain", key + ": " + e);
            }
        }
        startForegroundService(new Intent(this, Hold.class));
        finish();
    }
}
