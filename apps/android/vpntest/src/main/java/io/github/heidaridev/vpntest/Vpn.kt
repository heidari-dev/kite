package io.github.heidaridev.vpntest

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream

/** Starts the VPN in the mode the `mode` extra names. */
class Start : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        go(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        go(intent)
    }

    private fun go(intent: Intent) {
        Log.i("VPNTEST", "prepare: ${VpnService.prepare(this)}")
        startService(Intent(this, Vpn::class.java).putExtra("mode", intent.getStringExtra("mode")))
    }
}

/** A VPN that swallows every packet. */
class Vpn : VpnService() {
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val mode = intent?.getStringExtra("mode") ?: "off"
        tun?.close()
        tun = null
        if (mode == "off") {
            stopSelf()
            return START_NOT_STICKY
        }
        val b = Builder().setSession(mode).addAddress("10.99.0.2", 32).addDnsServer("1.1.1.1")
        val all4 = mode !in setOf("split", "split4", "split-no6")
        // "Allow LAN" as many apps do it: everything but the private ranges.
        if (all4) b.addRoute("0.0.0.0", 0) else b.addRoute("0.0.0.0", 1).addRoute("128.0.0.0", 2)
        when (mode) {
            "v4", "split-no6" -> Unit
            "v4-allow6" -> b.allowFamily(android.system.OsConstants.AF_INET6)
            "split" -> b.addAddress("fd99::2", 128).addRoute("2000::", 3)
            else -> b.addAddress("fd99::2", 128).addRoute("::", 0)
        }
        if (mode == "bypass") b.allowBypass()
        if (mode == "without-companion") b.addDisallowedApplication("io.github.heidaridev.companion")
        if (mode == "exclude-route" && android.os.Build.VERSION.SDK_INT >= 33) {
            b.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("192.168.0.0"), 16))
        }
        val fd = b.establish()
        Log.i("VPNTEST", "established $mode: $fd")
        tun = fd
        if (fd != null) {
            Thread {
                val buf = ByteArray(65536)
                try {
                    FileInputStream(fd.fileDescriptor).use { while (it.read(buf) >= 0) Unit }
                } catch (e: Exception) {
                    Log.i("VPNTEST", "ended: $e")
                }
            }.start()
        }
        return START_NOT_STICKY
    }
}
