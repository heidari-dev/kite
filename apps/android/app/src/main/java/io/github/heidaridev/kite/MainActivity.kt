package io.github.heidaridev.kite

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.text.format.Formatter
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import io.github.heidaridev.kite.ffi.Relay
import io.github.heidaridev.kite.ffi.Stats
import io.github.heidaridev.kite.ffi.fingerprint

class MainActivity : Activity() {

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var kite: KiteView
    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var speed: TextView
    private lateinit var toggle: Button
    private lateinit var usbHelp: Button
    private lateinit var detailsToggle: Button
    private lateinit var errorDetails: TextView
    private lateinit var pairing: TextView
    private lateinit var codeView: TextView
    private lateinit var wifi: Switch
    private lateinit var wifiLine: TextView
    private lateinit var computersTitle: TextView
    private lateinit var noComputers: TextView
    private lateinit var computers: LinearLayout
    private var listed: List<ByteArray> = emptyList()
    private var asking: AlertDialog? = null
    private var asked: String? = null
    private var battery: AlertDialog? = null
    private var usbGuide: AlertDialog? = null
    private var removing: AlertDialog? = null
    private var showDetails = false
    private var openedAt = 0L
    private var sawCode = false
    private var pausedSharing = false
    private var connectingUntil = 0L

    // Throughput, from the byte counters of the last two looks; bytes per second.
    private var lastAt = 0L
    private var lastIn = 0L
    private var lastOut = 0L
    private var down = 0L
    private var up = 0L

    private val refresh = object : Runnable {
        override fun run() {
            show()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The pairing code is shown here; keep it out of screenshots and the recents preview. Only
        // a debuggable build started with this extra (scripts/android-screens.sh) skips it, because
        // screencap shows a secure window black.
        val screenshots = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 &&
            intent.getBooleanExtra("screenshots", false)
        if (!screenshots) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        setContentView(R.layout.activity_main)
        kite = findViewById(R.id.kite)
        status = findViewById(R.id.status)
        detail = findViewById(R.id.detail)
        speed = findViewById(R.id.speed)
        toggle = findViewById(R.id.toggle)
        usbHelp = findViewById(R.id.usb_help)
        detailsToggle = findViewById(R.id.details_toggle)
        errorDetails = findViewById(R.id.error_details)
        pairing = findViewById(R.id.pairing)
        codeView = findViewById(R.id.code)
        wifi = findViewById(R.id.wifi)
        val advanced = findViewById<View>(R.id.advanced_settings)
        findViewById<Button>(R.id.advanced).setOnClickListener {
            val show = advanced.visibility != View.VISIBLE
            advanced.visibility = if (show) View.VISIBLE else View.GONE
            (it as Button).setText(if (show) R.string.hide_advanced else R.string.advanced)
        }
        wifiLine = findViewById(R.id.wifi_line)
        computersTitle = findViewById(R.id.computers_title)
        noComputers = findViewById(R.id.no_computers)
        computers = findViewById(R.id.computers)
        fitToScreen()
        wifi.isChecked = WifiShare.enabled(this)
        wifi.setOnCheckedChangeListener { _, on ->
            WifiShare.setEnabled(this, on)
            RelayService.syncWifi(this)
            handler.postDelayed({ show() }, 200)
        }
        toggle.setOnClickListener {
            val relay = RelayService.relay
            if (!RelayService.serving || relay == null) {
                pausedSharing = false
                start()
            } else if (relay.stats().tunnels > 0u) {
                pausedSharing = true
                stop()
            } else if (openedAt != 0L || connectingUntil > SystemClock.elapsedRealtime()) {
                relay.cancelRequest()
                openedAt = 0L
                connectingUntil = 0L
            } else when (relay.discoveredComputer()) {
                true -> if (relay.requestConnect()) {
                    connectingUntil = SystemClock.elapsedRealtime() + 15_000L
                }
                false -> {
                    relay.openPairing()
                    openedAt = SystemClock.elapsedRealtime()
                }
                null -> Unit
            }
            handler.postDelayed({ show() }, 200)
        }
        detailsToggle.setOnClickListener {
            showDetails = !showDetails
            show()
        }
        usbHelp.setOnClickListener { showUsbGuide() }
        RelayService.load(this)
    }

    /** One column of at most 480dp, with the kite as large as the width and the height allow. */
    private fun fitToScreen() {
        val metrics = resources.displayMetrics
        val dp = metrics.density
        val column = minOf(metrics.widthPixels, (480 * dp).toInt())
        findViewById<View>(R.id.content).layoutParams.width = column
        findViewById<View>(R.id.bar).layoutParams.width = column
        val side = minOf(column - (48 * dp).toInt(), (metrics.heightPixels * 0.26f).toInt(), (200 * dp).toInt())
        kite.layoutParams.width = side
        kite.layoutParams.height = side
    }

    override fun onStart() {
        super.onStart()
        kite.resume()
    }

    override fun onStop() {
        kite.pause()
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        if (!pausedSharing && !RelayService.serving && RelayService.error == null) {
            startForegroundService(Intent(this, RelayService::class.java))
        }
        lastAt = 0L // the time since the last look is not a measuring window
        handler.post(refresh)
    }

    override fun onPause() {
        RelayService.relay?.setUsbPairingForeground(false)
        usbDialog?.dismiss()
        handler.removeCallbacksAndMessages(null)
        // The request stays pending on the phone; it is asked again when the app is back.
        asking?.dismiss()
        battery?.dismiss()
        usbGuide?.dismiss()
        removing?.dismiss()
        super.onPause()
    }

    private fun start() {
        startForegroundService(Intent(this, RelayService::class.java))
        // The relay runs without it; it only lets the notification, and its Stop button, show.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
        } else {
            askBatteryOptimisation()
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        askBatteryOptimisation()
    }

    private fun stop() {
        startService(Intent(this, RelayService::class.java).setAction(RelayService.ACTION_STOP))
    }

    /** Once: Android may stop a background app with the screen off, which cuts the computer's link. */
    private fun askBatteryOptimisation() {
        val prefs = getPreferences(MODE_PRIVATE)
        if (getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName) ||
            prefs.getBoolean(BATTERY_ASKED, false) || isFinishing || isDestroyed || battery != null
        ) {
            return
        }
        // Asked once: any answer ends the question, closing the app does not.
        val answered = { prefs.edit().putBoolean(BATTERY_ASKED, true).apply() }
        battery = AlertDialog.Builder(this)
            .setTitle(R.string.battery_title)
            .setMessage(R.string.battery_message)
            .setPositiveButton(R.string.allow) { _, _ ->
                answered()
                try {
                    startActivity(
                        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")),
                    )
                } catch (e: ActivityNotFoundException) {
                    // Some builds have no such screen; sharing works without it.
                }
            }
            .setNegativeButton(R.string.not_now) { _, _ -> answered() }
            .setOnDismissListener { battery = null }
            .show()
    }

    private fun showUsbGuide() {
        usbGuide = AlertDialog.Builder(this)
            .setTitle(R.string.usb_help)
            .setMessage(R.string.usb_steps)
            .setPositiveButton(R.string.developer_options) { _, _ -> openDeveloperOptions() }
            .setNegativeButton(android.R.string.ok, null)
            .setOnDismissListener { usbGuide = null }
            .show()
    }

    private fun openDeveloperOptions() {
        try {
            startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
        } catch (e: ActivityNotFoundException) {
            // Hidden until Developer options is turned on, and missing on some builds.
            try {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            } catch (_: ActivityNotFoundException) {
                // No settings screen to open.
            }
        }
    }

    /** Removing a computer means pairing it again, so the user is asked first. */
    private fun confirmRemove(key: ByteArray, name: String) {
        removing?.dismiss()
        val dialog = AlertDialog.Builder(this)
            .setTitle(getString(R.string.remove_title, name))
            .setMessage(R.string.remove_message)
            .setPositiveButton(R.string.remove) { _, _ -> RelayService.removePeer(this, key) }
            .setNegativeButton(R.string.cancel, null)
            .setOnDismissListener { removing = null }
            .create()
        // A dialog is its own window, so the activity's FLAG_SECURE does not cover it.
        dialog.window?.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        dialog.show()
        removing = dialog
    }

    /** A computer that reached the phone asks to pair; only the user's yes lets it go on. */
    private fun ask(relay: Relay, fingerprint: String) {
        asked = fingerprint
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.allow_title)
            .setMessage(getString(R.string.allow_message, fingerprint))
            .setCancelable(false)
            .setPositiveButton(R.string.allow) { _, _ -> answer(relay, fingerprint, true) }
            .setNegativeButton(R.string.deny) { _, _ -> answer(relay, fingerprint, false) }
            .setOnDismissListener { asking = null }
            .create()
        // A dialog is its own window, so the activity's FLAG_SECURE does not cover it.
        dialog.window?.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        dialog.show()
        // Another app drawing over the dialog must not be able to press Allow for the user.
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).filterTouchesWhenObscured = true
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).filterTouchesWhenObscured = true
        asking = dialog
    }

    /** The answer names the computer the dialog showed; the relay ignores it if another waits now. */
    private fun answer(relay: Relay, fingerprint: String, allow: Boolean) {
        try {
            relay.answerPairing(fingerprint, allow)
        } catch (e: IllegalStateException) {
            // stopped while the dialog was open
        }
    }

    private var usbDialog: AlertDialog? = null
    private var usbAttempt: ULong? = null
    private var codeFeedback = false

    private fun showUsbCode(relay: Relay, id: ULong) {
        val input = PairingCodeInput(this)
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.usb_code_title)
            .setMessage(R.string.usb_code_message)
            .setView(input)
            .setPositiveButton(R.string.connect, null)
            .setNegativeButton(R.string.cancel) { _, _ -> relay.answerUsbPairing(id, null) }
            .setOnCancelListener { relay.answerUsbPairing(id, null) }
            .setOnDismissListener { usbDialog = null; codeFeedback = false }
            .create()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.show()
        val confirm = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
        var remaining = 3
        val submit = {
            val code = input.editor.text.toString()
            if (!codeFeedback && code.length == 6) {
                val accepted = try {
                    relay.answerUsbPairing(id, code) == true
                } catch (_: IllegalStateException) {
                    false
                }
                codeFeedback = true
                confirm.isEnabled = false
                input.editor.isEnabled = false
                input.paint(accepted)
                if (accepted) {
                    dialog.setMessage(getString(R.string.code_accepted))
                } else {
                    remaining--
                    val canRetry = remaining > 0 && relay.usbPairingRequest()?.id == id
                    val message = if (canRetry) resources.getQuantityString(
                        R.plurals.usb_code_retries, remaining, remaining,
                    ) else getString(R.string.usb_code_invalid)
                    input.editor.error = message
                    dialog.setMessage(message)
                    input.performHapticFeedback(
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) android.view.HapticFeedbackConstants.REJECT
                        else android.view.HapticFeedbackConstants.LONG_PRESS,
                    )
                    if (android.animation.ValueAnimator.areAnimatorsEnabled()) {
                        val distance = resources.displayMetrics.density * 4
                        android.animation.ObjectAnimator.ofFloat(input, View.TRANSLATION_X, 0f, -distance, distance, 0f)
                            .setDuration(150).start()
                    }
                    input.announceForAccessibility(message)
                    if (canRetry) {
                        handler.postDelayed({
                            if (usbDialog == dialog) {
                                input.editor.text.clear()
                                input.editor.error = null
                                input.editor.isEnabled = true
                                confirm.isEnabled = true
                                input.paint()
                                input.editor.requestFocus()
                                codeFeedback = false
                            }
                        }, 300)
                    } else {
                        handler.postDelayed({ dialog.dismiss() }, 2200)
                    }
                }
                if (accepted) {
                    input.announceForAccessibility(getString(R.string.code_ok))
                    handler.postDelayed({ dialog.dismiss() }, 650)
                }
            } else if (!codeFeedback) {
                input.editor.error = getString(R.string.usb_code_hint)
            }
            Unit
        }
        confirm.filterTouchesWhenObscured = true
        confirm.setOnClickListener { submit() }
        input.editor.setOnEditorActionListener { _, action, _ ->
            if (action != android.view.inputmethod.EditorInfo.IME_ACTION_DONE) false else { submit(); true }
        }
        input.editor.requestFocus()
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).filterTouchesWhenObscured = true
        usbDialog = dialog
    }

    private fun show() {
        val serving = RelayService.serving
        val relay = if (serving) RelayService.relay else null
        relay?.setUsbPairingForeground(true)
        val usbRequest = relay?.usbPairingRequest()
        if (!codeFeedback && usbRequest?.id != usbAttempt) {
            usbDialog?.dismiss()
            usbAttempt = usbRequest?.id
        }
        if (relay != null && usbRequest != null && !usbRequest.verified && usbDialog == null) {
            usbGuide?.dismiss()
            showUsbCode(relay, usbRequest.id)
        }
        val shown = try {
            relay?.let { Triple(it.stats(), it.pairingCode(), it.pairingRequest()) }
        } catch (e: IllegalStateException) {
            null // stopped between the check and the call
        }
        val stats = shown?.first
        val code = shown?.second
        val request = shown?.third
        // The request ended (answered elsewhere, expired, hung up) or is another computer now.
        if (request != asked) asking?.dismiss()
        if (relay != null && request != null && asking == null) {
            usbGuide?.dismiss()
            ask(relay, request)
        }
        val peers = RelayService.paired
        showComputers(peers)
        computersTitle.visibility = if (stats != null || peers.isNotEmpty()) View.VISIBLE else View.GONE
        noComputers.visibility = if (stats != null && peers.isEmpty()) View.VISIBLE else View.GONE
        measure(stats)

        val tunnels = stats?.tunnels?.toInt() ?: 0
        val discovered = relay?.discoveredComputer()
        if (tunnels > 0 || stats == null) connectingUntil = 0L
        val connecting = SystemClock.elapsedRealtime() < connectingUntil
        val error = if (stats == null) RelayService.error else null
        kite.setTarget(
            when {
                error != null -> KiteView.State.ERROR
                stats == null -> if (serving) KiteView.State.CONNECTING else KiteView.State.DISCONNECTED
                tunnels > 0 -> KiteView.State.CONNECTED
                connecting -> KiteView.State.CONNECTING
                else -> KiteView.State.DISCONNECTED
            },
        )
        status.update(
            when {
                error != null -> getString(R.string.status_error)
                stats == null -> getString(if (serving) R.string.status_starting else R.string.status_stopped)
                tunnels > 0 -> resources.getQuantityString(R.plurals.status_running, tunnels, tunnels)
                connecting -> getString(R.string.connecting)
                discovered == true -> getString(R.string.ready_to_connect)
                discovered == false -> getString(R.string.ready_to_pair)
                else -> getString(R.string.status_waiting)
            },
        )
        // The words of the failure are for a bug report: one plain sentence first, the rest on request.
        if (error == null) showDetails = false
        detail.update(
            when {
                error != null -> getString(R.string.error_plain)
                tunnels == 0 && discovered == null && (stats != null || !pausedSharing) ->
                    getString(if (wifi.isChecked) R.string.hint_wifi else R.string.hint_usb)
                else -> ""
            },
        )
        detailsToggle.update(if (error == null) "" else getString(if (showDetails) R.string.hide_details else R.string.show_details))
        errorDetails.update(if (showDetails) error ?: "" else "")

        speed.update(if (tunnels > 0) getString(R.string.speeds, rate(down), rate(up)) else "")
        // The hint lasts as long as the relay keeps pairing open, or until the code has come and gone.
        if (code != null) sawCode = true else if (sawCode) { sawCode = false; openedAt = 0L }
        if (stats == null) openedAt = 0L
        val open = openedAt != 0L && SystemClock.elapsedRealtime() - openedAt <= PAIRING_OPEN_MS
        if (!open) openedAt = 0L
        val action = when {
            error != null -> R.string.try_again
            tunnels > 0 -> R.string.disconnect
            usbRequest != null -> 0
            connecting || code != null || open -> R.string.cancel
            discovered == true -> R.string.connect
            discovered == false -> R.string.pair
            pausedSharing -> R.string.start
            else -> 0
        }
        toggle.update(if (action == 0) "" else getString(action))
        toggle.look(filled = tunnels == 0)
        usbHelp.visibility = if (tunnels == 0 && discovered == null && !wifi.isChecked) View.VISIBLE else View.GONE
        pairing.update(
            when {
                code != null -> getString(R.string.pairing_type)
                open -> getString(R.string.pairing_open)
                else -> ""
            },
        )
        val wifiError = WifiShare.error
        val wifiUp = WifiShare.listening
        wifiLine.update(
            when {
                !wifi.isChecked -> ""
                stats == null -> getString(R.string.wifi_after_start)
                !WifiShare.synced -> ""
                wifiError != null -> getString(R.string.wifi_error, wifiError)
                wifiUp.isEmpty() -> getString(R.string.wifi_no_network)
                else -> getString(R.string.wifi_listening, wifiUp.joinToString(", "))
            },
        )
        codeView.update(code?.chunked(3)?.joinToString(" ") ?: "")
        // A screen reader would read "123 456" as two numbers.
        codeView.contentDescription = code?.toList()?.joinToString(" ")
    }

    /** Filled for the next step, an outline otherwise; set only when it changes, which keeps the ripple. */
    private fun Button.look(filled: Boolean) {
        if (tag == filled) return
        tag = filled
        setBackgroundResource(if (filled) R.drawable.bg_button_primary else R.drawable.bg_button_outline)
        setTextColor(getColor(if (filled) R.color.kite_on_button else R.color.kite_button))
    }

    /** Bytes per second since the last look, from the relay's counters. */
    private fun measure(stats: Stats?) {
        if (stats == null) {
            lastAt = 0L
            down = 0L
            up = 0L
            kite.setThroughput(0f)
            return
        }
        val now = SystemClock.elapsedRealtime()
        // A look a moment after the last one (a button press) would divide a few packets by a tiny time.
        if (lastAt != 0L && now - lastAt < MEASURE_MS) return
        val bytesIn = stats.bytesIn.toLong()
        val bytesOut = stats.bytesOut.toLong()
        if (lastAt != 0L && now > lastAt) {
            // The computer downloads what the relay sends it.
            down = ((bytesOut - lastOut) * 1000 / (now - lastAt)).coerceAtLeast(0L)
            up = ((bytesIn - lastIn) * 1000 / (now - lastAt)).coerceAtLeast(0L)
        }
        lastAt = now
        lastIn = bytesIn
        lastOut = bytesOut
        kite.setThroughput((down + up) * 8f / 1_000_000f)
    }

    private fun rate(bytesPerSecond: Long) =
        getString(R.string.speed, Formatter.formatFileSize(this, bytesPerSecond))

    /** Rebuilds the list only when the paired computers changed. */
    private fun showComputers(keys: List<ByteArray>) {
        if (keys.size == listed.size && keys.zip(listed).all { (a, b) -> a.contentEquals(b) }) return
        listed = keys
        computers.removeAllViews()
        for (key in keys) {
            val name = fingerprint(key) ?: "?"
            val row = layoutInflater.inflate(R.layout.item_computer, computers, false)
            row.findViewById<TextView>(R.id.name).text = name
            row.findViewById<Button>(R.id.remove).apply {
                contentDescription = getString(R.string.remove_computer, name)
                setOnClickListener { confirmRemove(key, name) }
            }
            computers.addView(row)
        }
    }

    /** Sets text only when it changed, so a live region is not announced every second; empty hides it. */
    private fun TextView.update(value: String) {
        if (text.toString() != value) text = value
        visibility = if (value.isEmpty()) View.GONE else View.VISIBLE
    }

    private companion object {
        const val BATTERY_ASKED = "battery_asked"

        /** How long the relay keeps pairing open; the hint goes away with it. */
        const val PAIRING_OPEN_MS = 120_000L

        /** The shortest window the speed is measured over; motion.md samples at most twice a second. */
        const val MEASURE_MS = 900L
    }
}
