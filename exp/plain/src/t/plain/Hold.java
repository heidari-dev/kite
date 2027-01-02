package t.plain;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.IBinder;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;

/** Four open connections in the VPN, tied to it, that this app never closes: whatever ends them is the system. */
public class Hold extends Service {
    private final List<Socket> all = new ArrayList<>();
    private volatile boolean began;

    @Override
    public IBinder onBind(Intent intent) { return null; }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        NotificationChannel c = new NotificationChannel("c", "c", NotificationManager.IMPORTANCE_LOW);
        getSystemService(NotificationManager.class).createNotificationChannel(c);
        startForeground(1, new Notification.Builder(this, "c").setSmallIcon(android.R.drawable.ic_menu_info_details).build());
        if (!began) {
            began = true;
            for (int n = 0; n < 4; n++) new Thread(this::run).start();
        }
        return START_STICKY;
    }

    private Network vpn() {
        ConnectivityManager c = getSystemService(ConnectivityManager.class);
        for (Network n : c.getAllNetworks()) {
            NetworkCapabilities is = c.getNetworkCapabilities(n);
            if (is != null && is.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return n;
        }
        return null;
    }

    private void run() {
        while (true) {
            Network n = vpn();
            if (n != null) {
                Socket s = new Socket();
                synchronized (all) { all.add(s); }
                try {
                    n.bindSocket(s);
                    s.connect(new InetSocketAddress("25.1.1.1", 8444), 3000);
                    s.getOutputStream().write("GET /stream HTTP/1.0\r\n\r\n".getBytes());
                    byte[] b = new byte[65536];
                    while (s.getInputStream().read(b) > 0) { }
                } catch (Exception e) {
                    // left as it is, and not closed
                }
            }
            try { Thread.sleep(300); } catch (InterruptedException e) { return; }
        }
    }
}
