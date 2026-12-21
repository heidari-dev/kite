package io.github.heidaridev.kite

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.system.ErrnoException
import android.system.OsConstants
import io.github.heidaridev.kite.ffi.Relay
import io.github.heidaridev.kite.ffi.RelayException
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Sharing over WiFi: lets the relay listen on the phone's addresses on WiFi, hotspot and ethernet
 * networks, never on mobile data or a VPN, and announces it as `_kite._tcp` while it does. It is
 * off until the user turns it on, and it only runs while the relay does.
 */
internal object WifiShare {

    private const val PREFS = "wifi"
    private const val KEY = "share"
    private const val ROOT = "root"

    /** Starts of the root gate that fail one after another before it is given up. */
    private const val MAX_GATE_FAILURES = 3

    /** The `address:port` pairs the relay listens on now. */
    @Volatile
    var listening: List<String> = emptyList()
        private set

    /** Why the relay could not listen, or null. */
    @Volatile
    var error: String? = null
        private set

    /** A VPN on this phone keeps computers on WiFi and the hotspot from reaching the relay. */
    @Volatile
    var blockedByVpn = false
        private set

    /** Root could take them in, and the user has not refused it. */
    val rootCanHelp: Boolean get() = RootGate.available && !refused

    @Volatile
    private var refused = false

    /** False from the switch being turned until the relay has answered, so the screen shows no stale line. */
    @Volatile
    var synced = false
        private set

    // The two below belong to the service's worker thread.
    private var wanted: List<String>? = null
    private var advert: Advert? = null
    private var gate: RootGate? = null
    private var gateFailures = 0

    // Read from the main thread every second; the file is read once.
    @Volatile
    private var cached: Boolean? = null

    @Volatile
    private var cachedRoot: Boolean? = null

    fun enabled(context: Context): Boolean =
        cached ?: context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY, false)
            .also { cached = it }

    fun setEnabled(context: Context, on: Boolean) {
        cached = on
        synced = false
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY, on).apply()
    }

    /** Whether to use root when a VPN blocks WiFi; off until the user asks for it. */
    fun rootEnabled(context: Context): Boolean =
        cachedRoot ?: context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(ROOT, false)
            .also { cachedRoot = it }

    fun setRootEnabled(context: Context, on: Boolean) {
        cachedRoot = on
        if (on) refused = false
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(ROOT, on).apply()
    }

    /**
     * Makes the relay listen on the current addresses, or on none when sharing is off or `relay` is
     * null. Cheap when nothing changed, so it can run every few seconds. Worker thread only.
     */
    fun sync(context: Context, relay: Relay?) {
        // The user's choice, unlike a network that went away: those computers must not dial again.
        if (relay != null && listening.isNotEmpty() && !enabled(context)) relay.leaveWifi()
        val blocked = relay != null && vpnBlocks(context)
        val want = if (relay != null && enabled(context)) addresses(context) else emptyList()
        try {
            if (syncGate(context, relay, want, blocked)) return
        } catch (e: Exception) {
            // Its socket is taken, for one. The relay's own listeners take over, and the screen says what blocks them.
            dropGate(context)
        }
        // Also while the switch is off: the first steps say it before WiFi is chosen.
        blockedByVpn = blocked
        if (relay == null) {
            wanted = null
            synced = false
        } else if (want == wanted && error == null) {
            // Nothing to redo, but a switch toggled since the last pass is answered all the same.
            synced = true
            return
        } else {
            wanted = want
        }
        try {
            val up = relay?.shareWifi(want) ?: emptyList()
            listening = up
            error = null
            // An address that did not bind (a hotspot not ready yet) is tried again at the next look.
            if (up.size < want.size) wanted = null
            if (up.isEmpty()) {
                advert?.close()
                advert = null
            } else if (advert == null) {
                advert = Advert(context, up.first().substringAfterLast(':').toInt())
            }
        } catch (e: Exception) {
            // The relay says why: a taken port, or it was stopped in the meantime.
            listening = emptyList()
            error = (e as? RelayException.Io)?.reason ?: e.message ?: e.javaClass.simpleName
            advert?.close()
            advert = null
        }
        synced = relay != null
    }

    /**
     * Runs the root gate while it is needed, and says whether it carries WiFi now. Once up it stays
     * until the addresses change or sharing ends, so a VPN that reconnects does not cut anyone off.
     */
    private fun syncGate(context: Context, relay: Relay?, want: List<String>, blocked: Boolean): Boolean {
        val running = gate
        val use = relay != null && want.isNotEmpty() && rootEnabled(context) && (blocked || running != null)
        if (running != null && (!use || running.addresses != want || running.state == RootGate.State.FAILED)) {
            running.stop()
            gate = null
            relay?.shareGate(null)
            // The relay's own listeners are set up from scratch below.
            wanted = null
            if (running.state == RootGate.State.FAILED && use) {
                gateFailures++
                if (!running.ran || gateFailures >= MAX_GATE_FAILURES) {
                    dropGate(context)
                    return false
                }
            }
        }
        if (!use || relay == null) return false
        if (gate == null) {
            synced = false
            listening = emptyList()
            // The gate needs the relay's port.
            relay.shareWifi(emptyList())
            relay.shareGate(RootGate.SOCKET)
            val app = context.applicationContext
            gate = RootGate(app, want) { RelayService.syncWifi(app) }
        }
        blockedByVpn = false
        error = null
        if (gate?.state == RootGate.State.UP) {
            gateFailures = 0
            listening = want.map { "$it:47810" }
            if (advert == null) advert = Advert(context, 47810)
            synced = true
        }
        return true
    }

    /** Root is not asked for again until the user switches it on again. */
    private fun dropGate(context: Context) {
        gate?.stop()
        gate = null
        gateFailures = 0
        wanted = null
        refused = true
        setRootEnabled(context, false)
    }

    /**
     * Android 10 and newer drop every packet that reaches an app from outside a VPN, if the VPN
     * covers the app, takes all traffic and does not let apps bypass it. The app cannot see those
     * packets go, but it can see all three conditions. Loopback, so USB, is not affected. All
     * traffic means a default route for IPv4 or IPv6 on Android 10, and for both from 11 on, where a
     * family the VPN leaves unreachable counts too.
     */
    private fun vpnBlocks(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || !filtersPackets()) return false
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION") // there is no other list of every network
        val networks = connectivity.allNetworks.mapNotNull { network ->
            connectivity.getNetworkCapabilities(network)?.let { network to it }
        }
        val takesAll = networks.any { (network, caps) ->
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@any false
            val routes = connectivity.getLinkProperties(network)?.routes.orEmpty()
            if (Build.VERSION.SDK_INT == Build.VERSION_CODES.Q) return@any routes.any { it.isDefaultRoute }
            routes.filter { it.destination.prefixLength == 0 }.distinctBy { it.destination.address.javaClass }.size == 2 &&
                // A VPN that leaves some addresses out is not filtered.
                (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || routes.none { it.type == RouteInfo.RTN_THROW })
        }
        if (!takesAll) return false
        val other = networks.firstOrNull { (_, caps) ->
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
        }?.first ?: return false
        return try {
            // Nothing is sent: choosing a network is what such a VPN forbids.
            DatagramSocket().use { other.bindSocket(it) }
            false
        } catch (e: IOException) {
            (e.cause as? ErrnoException)?.errno == OsConstants.EPERM
        }
    }

    /** The filter needs eBPF, which Android uses from Linux 4.9 on; phones from before 2018 often have an older one. */
    private fun filtersPackets(): Boolean {
        val version = System.getProperty("os.version").orEmpty().split('.', '-').mapNotNull { it.toIntOrNull() }
        val major = version.getOrNull(0) ?: return true
        return major > 4 || major == 4 && (version.getOrNull(1) ?: 0) >= 9
    }

    /**
     * The private IPv4 addresses of interfaces that are up and are WiFi, ethernet, hotspot or
     * tethering ones, and not the phone's mobile data or a VPN. It is an allow-list: an interface
     * counts when the system lists it as a WiFi or ethernet network, or when its name is a usual
     * hotspot or tethering one (a hotspot has no network of its own in ConnectivityManager), and
     * the system does not list it as cellular or VPN. Anything unknown is left out. The relay
     * checks the addresses again.
     */
    private fun addresses(context: Context): List<String> {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val allow = HashSet<String>()
        val skip = HashSet<String>()
        @Suppress("DEPRECATION") // there is no other list of every network
        for (network in connectivity.allNetworks) {
            val caps = connectivity.getNetworkCapabilities(network) ?: continue
            val name = connectivity.getLinkProperties(network)?.interfaceName ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            ) {
                skip.add(name)
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
            ) {
                allow.add(name)
            }
        }
        val found = ArrayList<String>()
        try {
            for (nic in NetworkInterface.getNetworkInterfaces()?.asSequence().orEmpty()) {
                val name = nic.name
                if (!nic.isUp || nic.isLoopback || nic.isPointToPoint || name in skip) continue
                if (name !in allow && HOTSPOT_PREFIXES.none { name.startsWith(it) }) continue
                for (address in nic.inetAddresses) {
                    if (address is Inet4Address && address.isSiteLocalAddress) address.hostAddress?.let(found::add)
                }
            }
        } catch (e: java.net.SocketException) {
            return emptyList() // no list now; the next look tries again
        }
        return found.distinct().sorted()
    }

    /** Names of the interfaces a hotspot, WiFi Direct and USB or ethernet tethering use. */
    private val HOTSPOT_PREFIXES = listOf("ap", "swlan", "wlan", "softap", "p2p", "rndis", "ncm", "eth")

    /**
     * `_kite._tcp` with a version in the TXT record and nothing else: a key or name there would
     * let anyone who listens on the network follow the phone from one network to the next.
     * Best effort: a computer can still be given the address by hand.
     */
    private class Advert(context: Context, port: Int) : NsdManager.RegistrationListener {
        private val nsd = context.getSystemService(NsdManager::class.java)

        @Volatile
        private var registered = false

        @Volatile
        private var closed = false

        init {
            val info = NsdServiceInfo().apply {
                serviceName = "Kite"
                serviceType = "_kite._tcp"
                setPort(port)
                setAttribute("v", "1")
            }
            try {
                nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, this)
            } catch (e: RuntimeException) {
                closed = true
            }
        }

        fun close() {
            closed = true
            if (registered) unregister()
        }

        private fun unregister() {
            try {
                registered = false
                nsd.unregisterService(this)
            } catch (e: IllegalArgumentException) {
                // not registered any more
            }
        }

        override fun onServiceRegistered(info: NsdServiceInfo) {
            registered = true
            // Closed before the system finished registering.
            if (closed) unregister()
        }

        override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {}
        override fun onServiceUnregistered(info: NsdServiceInfo) {}
        override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) {}
    }
}
