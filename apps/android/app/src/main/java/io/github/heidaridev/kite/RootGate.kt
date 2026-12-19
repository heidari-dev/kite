package io.github.heidaridev.kite

import android.content.Context
import android.os.Build
import android.os.Process
import java.io.File
import java.io.IOException

/**
 * Runs `kite-gate` with `su` on a rooted phone: it listens on WiFi and the hotspot where a VPN keeps
 * this app out, and brings the computers to the relay's [SOCKET]. It starts as root, becomes the
 * shell user before it accepts anything, and ends when this app closes its input or dies.
 */
internal class RootGate(context: Context, val addresses: List<String>, private val changed: () -> Unit) {

    enum class State { STARTING, UP, FAILED }

    @Volatile
    var state = State.STARTING
        private set

    /** The gate itself ran, so `su` was allowed: what went wrong may pass, such as an address that just changed. */
    @Volatile
    var ran = false
        private set

    @Volatile
    private var process: java.lang.Process? = null

    @Volatile
    private var stopped = false

    init {
        val command = command(context, addresses)
        // su waits for the user's answer, so this has a thread of its own.
        Thread({
            try {
                val started = ProcessBuilder("su", "-c", command).redirectErrorStream(true).start()
                process = started
                if (stopped) started.outputStream.close()
                val out = started.inputStream.bufferedReader()
                // The first line is "ready", or why not: the gate's own words start with its name.
                val first = out.readLine()
                ran = first == "ready" || first?.startsWith("kite-gate:") == true
                if (first == "ready" && !stopped) {
                    state = State.UP
                    changed()
                    while (out.readLine() != null) Unit
                }
            } catch (e: IOException) {
                // no su after all
            }
            state = State.FAILED
            if (!stopped) changed()
        }, "kite-gate").start()
    }

    fun stop() {
        stopped = true
        try {
            process?.outputStream?.close()
        } catch (e: IOException) {
            // it is gone already
        }
    }

    companion object {
        /** The relay's abstract socket for the gate; not the USB one. */
        const val SOCKET = "kite-gate"
        private const val PORT = 47810

        /** There is an `su` this app may run. Some root managers hide it until the user allows the app. */
        val available: Boolean by lazy {
            System.getenv("PATH").orEmpty().split(':').any { it.isNotEmpty() && File(it, "su").canExecute() }
        }

        /** The system's linker runs the program straight from the APK, which only Android can write. */
        private fun command(context: Context, addresses: List<String>): String {
            val wide = Process.is64Bit()
            val abi = if (wide) Build.SUPPORTED_64_BIT_ABIS.first() else Build.SUPPORTED_32_BIT_ABIS.first()
            val program = "${context.applicationInfo.sourceDir}!/lib/$abi/libkite_gate.so"
            val arguments = addresses.joinToString(" ") { "$it:$PORT" }
            return "exec /system/bin/linker${if (wide) "64" else ""} '$program' $SOCKET $arguments"
        }
    }
}
