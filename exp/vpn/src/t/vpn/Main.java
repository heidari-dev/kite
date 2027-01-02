package t.vpn;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.util.Log;

public class Main extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String clip = getIntent().getStringExtra("clip");
        if (clip != null) {
            getSystemService(android.content.ClipboardManager.class).setPrimaryClip(android.content.ClipData.newPlainText("", clip));
            finish();
            return;
        }
        if (VpnService.prepare(this) != null) Log.e("tvpn", "not allowed");
        startService(new Intent(this, Vpn.class).setAction(getIntent().getStringExtra("do")));
        finish();
    }
}
