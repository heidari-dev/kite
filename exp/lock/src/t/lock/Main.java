package t.lock;

import java.lang.reflect.Method;
import java.util.Collections;

/** Root: sets the always-on VPN with or without "Block connections without VPN", as Android's settings do. Main PACKAGE|- BLOCK */
public class Main {
    public static void main(String[] a) throws Exception {
        String pkg = "-".equals(a[0]) ? null : a[0];
        for (String[] s : new String[][] {{"vpn_management", "android.net.IVpnManager"}, {"connectivity", "android.net.IConnectivityManager"}}) {
            Object binder = Class.forName("android.os.ServiceManager").getMethod("getService", String.class).invoke(null, s[0]);
            if (binder == null) continue;
            Object api = Class.forName(s[1] + "$Stub").getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, binder);
            for (Method m : api.getClass().getMethods()) {
                if (!m.getName().equals("setAlwaysOnVpnPackage")) continue;
                System.out.println(s[0] + " " + m.invoke(api, 0, pkg, Boolean.parseBoolean(a[1]), Collections.emptyList()));
                return;
            }
        }
        System.out.println("no such call");
    }
}
