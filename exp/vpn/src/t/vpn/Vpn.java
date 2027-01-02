package t.vpn;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;

/** Every packet of the phone, as it is, in a datagram to the computer that runs the emulator. */
public class Vpn extends VpnService {
    private volatile ParcelFileDescriptor tun;
    private volatile DatagramSocket socket;
    private volatile String how;

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && "off".equals(intent.getAction())) {
            end();
            stopSelf();
        } else if (tun == null) {
            how = intent == null ? "on" : intent.getAction();
            // Android itself starts it, as the always-on VPN: only the test of that setting does so.
            android.content.SharedPreferences last = getSharedPreferences("how", 0);
            if ("android.net.VpnService".equals(how)) how = last.getString("how", "on");
            else last.edit().putString("how", how).commit();
            new Thread(this::run).start();
        }
        return START_STICKY;
    }

    private synchronized void end() {
        try {
            if (tun != null) tun.close();
            if (socket != null) socket.close();
        } catch (Exception e) {
            Log.e("tvpn", "end", e);
        }
        tun = null;
        socket = null;
    }

    /** A new one after the phone changed networks, as any VPN app does. */
    private DatagramSocket dial() throws Exception {
        DatagramSocket s = new DatagramSocket();
        protect(s);
        s.connect(InetAddress.getByName("10.0.2.2"), 5555);
        s.send(new DatagramPacket(new byte[1], 1));
        return s;
    }

    private void send(byte[] b, int n) throws Exception {
        for (int i = 0; tun != null; i++) {
            try {
                socket.send(new DatagramPacket(b, n));
                return;
            } catch (Exception e) {
                Log.i("tvpn", "send " + i + ": " + e);
                try {
                    DatagramSocket old = socket;
                    socket = dial();
                    old.close();
                } catch (Exception again) {
                    Thread.sleep(200);
                }
            }
        }
    }

    private void run() {
        try {
            socket = dial();
            Builder make = new Builder().setSession("test").addAddress("10.99.0.2", 32).setMtu(1400).setBlocking(true);
            // "few" takes only its own network, "skip" everything but Kite.
            if ("few".equals(how)) make.addRoute("10.99.0.0", 24);
            // All but 10.0.0.0/8, as a VPN app that allows the local network does.
            else if ("lan".equals(how)) {
                int[] skip = {10, 8};
                for (int bits = 1; bits <= skip[1]; bits++) {
                    int net = (skip[0] << 24 ^ 1 << 32 - bits) & -1 << 32 - bits;
                    make.addRoute(InetAddress.getByAddress(new byte[] {(byte) (net >>> 24), 0, 0, 0}), bits);
                }
                make.addRoute("10.99.0.0", 24).addDnsServer("10.99.0.1");
            } else make.addRoute("0.0.0.0", 0).addDnsServer("10.99.0.1");
            if ("bypass".equals(how)) make.allowBypass();
            if ("skip".equals(how)) make.addDisallowedApplication("io.github.heidaridev.kite");
            ParcelFileDescriptor t = make.establish();
            tun = t;
            FileInputStream in = new FileInputStream(t.getFileDescriptor());
            FileOutputStream out = new FileOutputStream(t.getFileDescriptor());
            new Thread(() -> {
                byte[] b = new byte[2000];
                while (tun == t) {
                    try {
                        DatagramPacket p = new DatagramPacket(b, b.length);
                        socket.receive(p);
                        out.write(b, 0, p.getLength());
                    } catch (Exception e) {
                        Log.i("tvpn", "receive: " + e);
                        try { Thread.sleep(100); } catch (InterruptedException i) { return; }
                    }
                }
            }).start();
            // So that a download that only arrives also notices a new network.
            new Thread(() -> {
                try {
                    while (tun == t) { send(new byte[1], 1); Thread.sleep(1000); }
                } catch (Exception e) {
                    Log.i("tvpn", "beat: " + e);
                }
            }).start();
            byte[] b = new byte[2000];
            int n;
            while (tun == t && (n = in.read(b)) >= 0) if (n > 0) send(b, n);
        } catch (Exception e) {
            Log.e("tvpn", "up", e);
        }
    }

    @Override
    public void onRevoke() {
        end();
    }
}
