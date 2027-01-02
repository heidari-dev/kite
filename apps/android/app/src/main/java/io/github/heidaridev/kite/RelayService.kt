package io.github.heidaridev.kite

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.text.format.Formatter
import io.github.heidaridev.kite.ffi.Relay
import io.github.heidaridev.kite.ffi.Stats
import java.util.concurrent.Executors

/**
 * Keeps the relay running in the background. The relay opens its sockets in this process, so they
 * go wherever the phone's own traffic goes, VPN included.
 */
class RelayService : Service() {

    private val handler = Handler(Looper.getMainLooper())
    @Volatile
    private var running: Relay? = null
    private var shown = ""
    private var previous: Stats? = null
    private var previousAt = 0L
    private var wifiAt = 0L
    private var wifiLock: WifiManager.WifiLock? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var network: PhoneNetwork? = null

    private val tick = object : Runnable {
        override fun run() {
            handler.postDelayed(this, update())
        }
    }

    /**
     * The cable to a computer was pulled out. adb does not always close its connection then, so the relay
     * is told. Two signs, because phones differ: the USB link, and power that came over USB. A charger
     * that goes while adb runs over WiFi is neither.
     */
    private val cable = object : BroadcastReceiver() {
        private val signs = HashMap<String?, Boolean>()

        override fun onReceive(context: Context, intent: Intent) {
            val plugged = if (intent.action == USB_STATE) {
                intent.getBooleanExtra(USB_CONNECTED, false)
            } else {
                intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) == BatteryManager.BATTERY_PLUGGED_USB
            }
            if (signs.put(intent.action, plugged) == true && !plugged) {
                worker.execute { running?.unplugged() }
            }
        }
    }
    private var watchingCable = false

    private val open by lazy {
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
    }

    private val stop by lazy {
        PendingIntent.getService(
            this, 1, Intent(this, RelayService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE,
        )
    }

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(base.createConfigurationContext(Theme.english()))
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (active === this) return START_NOT_STICKY
        active = this
        error = null
        try {
            startInForeground()
            hold()
        } catch (e: RuntimeException) {
            // Android 12+ refuses a start from the background, and 14+ a missing type permission.
            fail(e)
            return START_NOT_STICKY
        }
        val unplugged = IntentFilter(USB_STATE).apply { addAction(Intent.ACTION_BATTERY_CHANGED) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(cable, unplugged, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(cable, unplugged)
        }
        watchingCable = true
        handler.removeCallbacks(tick)
        handler.post(tick)
        val network = PhoneNetwork(this) { running }
        this.network = network
        val context = applicationContext
        worker.execute {
            if (active !== this) return@execute
            try {
                val key = Store.privateKey(context)
                val peers = Store.peers(context)
                names = Store.names(context)
                val started = try {
                    Relay.start(SOCKET_NAME, key, peers)
                } finally {
                    key.fill(0)
                }
                // As in the phone's settings, which most makers fill with the model.
                started.setName(
                    Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME)?.takeIf { it.isNotBlank() }
                        ?: Build.MODEL.orEmpty(),
                )
                paired = peers
                loaded = true
                running = started
                network.look()
                if (active === this) WifiShare.sync(context, started)
            } catch (e: Exception) {
                fail(e)
            } catch (e: LinkageError) {
                fail(e) // libkite_ffi.so missing or built for another ABI
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        if (active === this) active = null
        connectedSince = 0L
        if (watchingCable) unregisterReceiver(cable)
        watchingCable = false
        handler.removeCallbacks(tick)
        network?.close()
        network = null
        release()
        val context = applicationContext
        worker.execute {
            val stopped = running
            running = null
            // Before anything the tunnels run through goes: the computers hear that the user meant it.
            stopped?.leave()
            // Then the root gate, before the socket it uses is free for another app.
            WifiShare.sync(context, null)
            if (stopped != null) {
                guarded { save(context, stopped) }
                stopped.close()
            }
        }
        super.onDestroy()
    }

    /**
     * With the screen off the radio drops into power save and the CPU sleeps between packets, which
     * slows the tunnel. FULL_HIGH_PERF is used on every version: LOW_LATENCY only takes effect while
     * the app is in front and the screen is on.
     */
    @Suppress("DEPRECATION")
    private fun hold() {
        if (wifiLock == null) {
            wifiLock = getSystemService(WifiManager::class.java)
                .createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "kite:wifi")
                .apply { setReferenceCounted(false) }
        }
        if (wakeLock == null) {
            wakeLock = getSystemService(PowerManager::class.java)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "kite:relay")
                .apply { setReferenceCounted(false) }
        }
        wifiLock?.acquire()
        wakeLock?.acquire()
    }

    private fun release() {
        wifiLock?.takeIf { it.isHeld }?.release()
        wakeLock?.takeIf { it.isHeld }?.release()
    }

    private fun fail(e: Throwable) {
        handler.post {
            if (active === this) {
                error = e.message ?: e.javaClass.simpleName
                stopSelf()
            }
        }
    }

    /**
     * Refreshes the notification when its text changed and returns when to look again: every
     * second while bytes move, every few seconds otherwise.
     */
    private fun update(): Long {
        val stats = try {
            running?.stats()
        } catch (e: IllegalStateException) {
            null // stopped between the check and the call
        }
        var moved = false
        val text = if (stats == null) {
            getString(R.string.notification_starting)
        } else {
            val now = SystemClock.elapsedRealtime()
            val elapsed = now - previousAt
            val last = previous?.takeIf { elapsed > 0 }
            previous = stats
            previousAt = now
            // From the computer's side: it downloads what the relay sends it.
            val down = if (last == null) 0L else (stats.bytesOut - last.bytesOut).toLong() * 1000 / elapsed
            val up = if (last == null) 0L else (stats.bytesIn - last.bytesIn).toLong() * 1000 / elapsed
            moved = down > 0 || up > 0
            val computers = stats.tunnels.toInt()
            if (computers == 0) {
                connectedSince = 0L
            } else if (connectedSince == 0L) {
                connectedSince = now
            }
            if (computers == 0) {
                getString(R.string.notification_waiting)
            } else {
                resources.getQuantityString(
                    R.plurals.notification_active, computers, computers, speed(down), speed(up),
                )
            }
        }
        if (text != shown) {
            shown = text
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
        }
        // A pairing that finished while the screen was off must reach the disk too.
        if (stats != null) savePeers(this)
        // Networks come and go: follow them, so the listener ends with the network it is on.
        val now = SystemClock.elapsedRealtime()
        if (stats != null && now - wifiAt >= WIFI_MS && WifiShare.enabled(this)) {
            wifiAt = now
            syncWifi(this)
        }
        return if (moved || stats == null) BUSY_MS else IDLE_MS
    }

    private fun speed(bytesPerSecond: Long) =
        getString(R.string.speed, Formatter.formatFileSize(this, bytesPerSecond))

    private fun notification(text: String): Notification {
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(text)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, getString(R.string.stop), stop).build())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    private fun startInForeground() {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW),
        )
        shown = getString(R.string.notification_starting)
        val notification = notification(shown)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        /** The abstract socket `kite connect --usb` opens through adb. */
        const val SOCKET_NAME = "kite"
        const val ACTION_STOP = "io.github.heidaridev.kite.STOP"
        /** UsbManager's own names for these are hidden; the broadcast is not. */
        private const val USB_STATE = "android.hardware.usb.action.USB_STATE"
        private const val USB_CONNECTED = "connected"
        private const val CHANNEL = "relay"
        private const val NOTIFICATION_ID = 1
        private const val BUSY_MS = 1000L
        private const val IDLE_MS = 5000L

        /** How often the phone's networks are looked at while WiFi sharing is on. */
        private const val WIFI_MS = 4000L

        /**
         * Starts and stops run here one after another, off the main thread: stopping waits for the
         * relay thread, and a start must not race the socket name a stopping relay still holds.
         */
        private val worker = Executors.newSingleThreadExecutor()

        @Volatile
        private var active: RelayService? = null

        val relay: Relay? get() = active?.running

        @Volatile
        var error: String? = null
            private set

        /** The service was started and has not been destroyed; the relay may still be starting. */
        val serving: Boolean get() = active != null

        /** The paired computers' keys as last known and written; the relay's list while it runs. */
        @Volatile
        var paired: List<ByteArray> = emptyList()
            private set

        /** [paired] has been read from the disk at least once. */
        @Volatile
        var loaded = false
            private set

        /** What the paired computers call themselves, by [id]. */
        @Volatile
        var names: Map<String, String> = emptyMap()
            private set

        fun id(key: ByteArray): String = key.joinToString("") { "%02x".format(it) }

        /** When the first computer of the current run of connections came in (elapsedRealtime), or 0. Main thread. */
        var connectedSince = 0L

        /** Reads the stored computers once, so the list shows before the first start. */
        fun load(context: Context) {
            val app = context.applicationContext
            worker.execute {
                try {
                    guarded {
                        names = Store.names(app)
                        if (relay == null) paired = Store.peers(app)
                    }
                } finally {
                    loaded = true
                }
            }
        }

        /** Writes the paired computers if a pairing or removal changed them. */
        fun savePeers(context: Context) {
            val app = context.applicationContext
            worker.execute { guarded { save(app) } }
        }

        /** Applies the WiFi switch and the current networks to the running relay. */
        fun syncWifi(context: Context) {
            val app = context.applicationContext
            worker.execute { WifiShare.sync(app, relay) }
        }

        /** Unpairs a computer, running or not. Its open tunnel ends right away. */
        fun removePeer(context: Context, key: ByteArray) {
            val app = context.applicationContext
            worker.execute {
                guarded {
                    val running = relay
                    if (running != null) {
                        running.removePeer(key)
                        save(app, running)
                    } else {
                        val rest = Store.peers(app).filterNot { it.contentEquals(key) }
                        Store.savePeers(app, rest)
                        paired = rest
                        names = names - id(key)
                        Store.saveNames(app, names)
                    }
                }
            }
        }

        /**
         * A failed read or write of the stored computers must not end the process. It is not a
         * start error, so the screen does not show it; the next save tries again.
         */
        private fun guarded(block: () -> Unit) {
            try {
                block()
            } catch (e: Exception) {
                // shortcut: a disk that keeps failing is silent, when the app gets a log, report it there
            }
        }

        private fun save(context: Context, running: Relay? = relay) {
            val peers = running?.peers() ?: return
            // One that has not connected since the start keeps the name it had.
            val told = peers.mapNotNull { key ->
                val name = running.computerName(key) ?: names[id(key)]
                name?.let { id(key) to it }
            }.toMap()
            if (told != names) {
                Store.saveNames(context, told)
                names = told
            }
            val saved = paired
            if (peers.size == saved.size && peers.zip(saved).all { (a, b) -> a.contentEquals(b) }) return
            Store.savePeers(context, peers)
            paired = peers
        }
    }
}
