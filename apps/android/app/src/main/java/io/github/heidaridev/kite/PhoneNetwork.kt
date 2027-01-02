package io.github.heidaridev.kite

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import io.github.heidaridev.kite.ffi.Relay
import io.github.heidaridev.kite.ffi.VpnFacts
import io.github.heidaridev.kite.ffi.VpnNetwork
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.HttpsURLConnection

/**
 * Tells the computers whether the phone's VPN carries their connections, and whether the Internet works.
 *
 * For the second Android's own word is not enough: it says "connected" with a used-up data plan, and "no
 * Internet" where only its check address is blocked. What counts is whether anything comes back to the
 * computers. When nothing does for a while, this asks a few well-known sites itself, so that one dead
 * server is not taken for a dead Internet.
 */
internal class PhoneNetwork(context: Context, private val relay: () -> Relay?) : AutoCloseable {

    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val thread = HandlerThread("kite-network").apply { start() }
    private val handler = Handler(thread.looper)
    private val checker = Executors.newSingleThreadExecutor()

    // A lookup that gets no answer holds its thread for longer than a check waits.
    private val sites = Executors.newFixedThreadPool(2 * SITES.size)

    // The ones below belong to `thread`.
    private var network: Network? = null

    private var vpn: Carrier? = null
    private var stale = false
    private var offlineSince = 0L
    private var down = false
    private var throughVpn = false
    private var checking = false
    private var nextCheck = 0L

    private val tick = object : Runnable {
        override fun run() {
            handler.removeCallbacks(this)
            try {
                relay()?.let { look(it) }
            } catch (e: IllegalStateException) {
                // the relay stopped meanwhile
            } catch (e: RejectedExecutionException) {
                // closed meanwhile
            } catch (e: SecurityException) {
                // some Android 11 phones refuse to tell of their networks now and then; the next look tries again
            }
            handler.postDelayed(this, LOOK_MS)
        }
    }

    /** What the computers are told, and the screen of this phone shows. */
    private fun tell(relay: Relay, vpn: Boolean, noInternet: Boolean) {
        relay.tellNetwork(vpn, noInternet)
        vpnCarries = vpn && !noInternet
    }

    /** Follows the network of this app, which is the VPN's only if the VPN covers the app. */
    private val changes = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = changed()
        override fun onLost(network: Network) = changed()
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = changed()
    }

    init {
        handler.post(tick)
        connectivity.registerDefaultNetworkCallback(changes, handler)
    }

    /** Looks now: the relay has started. */
    fun look() {
        handler.post { changed() }
    }

    private fun changed() {
        stale = true
        tick.run()
    }

    override fun close() {
        vpnCarries = false
        connectivity.unregisterNetworkCallback(changes)
        handler.removeCallbacksAndMessages(null)
        thread.quit()
        checker.shutdownNow()
        sites.shutdownNow()
    }

    private fun look(relay: Relay) {
        val alone = relay.stats().tunnels == 0u
        if (alone) {
            offlineSince = 0L
            vpnCarries = false
        }
        if (alone && !stale) return // nobody to tell
        // First: a tunnel that goes out through the VPN only has to know which one that is.
        val carrier = carrier(relay)
        if (carrier != vpn) {
            relay.setVpn(carrier?.let { Path(it.network) }, VpnFacts(carrier?.addresses.orEmpty(), carrier?.card.orEmpty(), carrier?.dns.orEmpty()))
            vpn = carrier
        }
        stale = false
        if (alone) return
        val now = SystemClock.elapsedRealtime()
        val active = connectivity.activeNetwork
        if (active != network) {
            // What did not come back through the old one says nothing about this one.
            network = active
            nextCheck = 0L
            relay.internetWorks()
        }
        // One without Internet often makes the phone try another, which then has to prove itself. With a VPN
        // coming or going it is another question.
        val through = carrier != null
        if (through != throughVpn) down = false
        throughVpn = through
        if (!online()) {
            if (offlineSince == 0L) offlineSince = now
            val lasts = now - offlineSince >= OFFLINE_MS
            // A VPN without a network under it carries nothing.
            tell(relay, !lasts && through, lasts)
            return
        }
        offlineSince = 0L
        val silence = relay.silence().toLong()
        if (down && relay.dataSince()) down = false
        // The pause is for one dead server that is asked again and again while nothing else is.
        if ((down || silence >= SILENCE_MS) && (now >= nextCheck || !down && relay.dataSince()) && !checking) check(relay)
        tell(relay, through, down)
    }

    /** Whether the phone has any network to the Internet, other than a VPN that needs one itself. */
    private fun online(): Boolean = networks().any { (_, capabilities) ->
        !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    /**
     * The VPN that the relay's connections leave through: one may be on and leave this app out, or take
     * only a few addresses. So it is the address they leave from that counts.
     */
    private fun carrier(relay: Relay): Carrier? {
        val sources = relay.sourceAddresses()
        if (sources.isEmpty()) return null
        val from = sources.map { InetAddress.getByName(it) }
        val network = networks().firstOrNull { (network, capabilities) ->
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                connectivity.getLinkProperties(network)?.linkAddresses.orEmpty().map { it.address }.containsAll(from)
        }?.first
        return network?.let {
            val link = connectivity.getLinkProperties(it)
            Carrier(it, sources, link?.interfaceName.orEmpty(), link?.dnsServers.orEmpty().mapNotNull { server -> server.hostAddress })
        }
    }

    /** A VPN that carries the relay, the relay's addresses in it, its interface and its name servers. */
    private data class Carrier(val network: Network, val addresses: List<String>, val card: String, val dns: List<String>)

    /** The network of a VPN, for the relay: once it is gone nothing on it works, and nothing takes another way. */
    private class Path(private val network: Network) : VpnNetwork {
        override fun tie(fd: Int): Boolean = try {
            // A copy of the descriptor is the same socket.
            ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
            true
        } catch (e: Exception) {
            false
        }
    }

    private fun networks(): List<Pair<Network, NetworkCapabilities>> {
        @Suppress("DEPRECATION") // there is no other list of every network
        return connectivity.allNetworks.mapNotNull { network ->
            connectivity.getNetworkCapabilities(network)?.let { network to it }
        }
    }

    private fun check(relay: Relay) {
        checking = true
        val about = network
        checker.execute {
            val works = try {
                about != null && anySiteAnswers(about)
            } catch (e: RejectedExecutionException) {
                return@execute // closed meanwhile
            }
            handler.post {
                checking = false
                if (about != network) return@post
                nextCheck = SystemClock.elapsedRealtime() + if (works) WORKS_MS else DOWN_MS
                try {
                    if (works) {
                        relay.internetWorks()
                        down = false
                    } else if (!down && relay.silence() > 0uL) {
                        down = true
                        relay.awaitData()
                    }
                } catch (e: IllegalStateException) {
                    return@post // the relay stopped meanwhile
                }
                tick.run()
            }
        }
    }

    private fun anySiteAnswers(network: Network): Boolean = try {
        sites.invokeAny(SITES.map { Callable { answers(network, it) } }, CHECK_MS, TimeUnit.MILLISECONDS)
        true
    } catch (e: ExecutionException) {
        false
    } catch (e: TimeoutException) {
        false
    } catch (e: InterruptedException) {
        false
    }

    /** Throws unless the site itself answers. It proves who it is, so an operator's page in its place does not count. */
    private fun answers(network: Network, site: String) {
        // On this network and no other, also when it goes away meanwhile.
        val connection = network.openConnection(URL(site), Proxy.NO_PROXY) as HttpsURLConnection
        try {
            connection.requestMethod = "HEAD"
            // Android's own names the phone's model.
            connection.setRequestProperty("User-Agent", "Mozilla/5.0")
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = CHECK_MS.toInt()
            connection.readTimeout = CHECK_MS.toInt()
            if (connection.responseCode <= 0) throw IOException("no answer")
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        /** The phone's VPN carries a computer's connections, and something comes back through it. */
        @Volatile
        var vpnCarries = false
            private set

        /** Of different owners, since any of them may be blocked where the phone is. */
        private val SITES = listOf(
            "https://www.google.com/generate_204",
            "https://www.cloudflare.com/cdn-cgi/trace",
            "https://www.microsoft.com/robots.txt",
        )

        private const val LOOK_MS = 1000L

        /** Longer than a change from WiFi to mobile data takes. */
        private const val OFFLINE_MS = 10_000L

        /** With [CHECK_MS] it takes 13 to 14 s until the computer says that there is no Internet. */
        private const val SILENCE_MS = 6000L
        private const val CHECK_MS = 7000L

        /** Until the next check, after one that found the Internet and one that did not. */
        private const val WORKS_MS = 30_000L
        private const val DOWN_MS = 10_000L
    }
}
