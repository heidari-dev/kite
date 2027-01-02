package t.vpn;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.inputmethodservice.InputMethodService;
import android.os.Build;
import android.util.Log;
import android.view.inputmethod.InputConnection;

/** A keyboard that types what a broadcast says, in hexadecimal code points, one key after another. */
public class Keys extends InputMethodService {
    private final BroadcastReceiver keys = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            InputConnection to = getCurrentInputConnection();
            Log.i("tvpn", "types into " + to);
            for (String key : intent.getStringExtra("keys").split("-")) {
                if (to != null) to.commitText(new String(Character.toChars(Integer.parseInt(key, 16))), 1);
            }
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        IntentFilter typed = new IntentFilter("t.keys");
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(keys, typed, Context.RECEIVER_EXPORTED);
        else registerReceiver(keys, typed);
    }
}
