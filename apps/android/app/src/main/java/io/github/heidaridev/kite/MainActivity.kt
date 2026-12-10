package io.github.heidaridev.kite

import android.Manifest
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Paint
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import android.text.format.Formatter
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import io.github.heidaridev.kite.ffi.Relay
import io.github.heidaridev.kite.ffi.Stats
import io.github.heidaridev.kite.ffi.UsbPairingRequest
import io.github.heidaridev.kite.ffi.fingerprint

/**
 * The one screen. The kite starts and stops sharing. A computer pairs by showing a code that the
 * user types here; the phone keeps it only after the user also clicks Done on the computer.
 */
class MainActivity : Activity() {

    /** A computer's request to pair over USB, as the card shows it. */
    private class Attempt(val relay: Relay, val request: UsbPairingRequest) {
        var triesLeft = 3
        /** The code matched; the computer's Done is still to come. */
        var accepted = false
        var retrying = false
        /** When the card closes after the last message; 0 while the attempt runs. */
        var closeAt = 0L
    }

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var home: View
    private lateinit var settings: View
    private lateinit var kite: KiteView
    private lateinit var bar: View
    private lateinit var action: Button
    private lateinit var card: View
    private lateinit var input: PairingCodeInput
    private lateinit var feedback: TextView
    private lateinit var wifi: Switch
    private lateinit var computers: LinearLayout
    private var listed: List<ByteArray> = emptyList()
    private var asking: AlertDialog? = null
    private var asked: String? = null
    private var removing: AlertDialog? = null
    private var attempt: Attempt? = null
    private var shake: ObjectAnimator? = null
    private var backCallback: Any? = null
    private var screenshots = false
    private var resumed = false
    private var showDetails = false
    private var startError: String? = null
    private var startUntil = 0L
    private var stopping = false
    private var addUntil = 0L
    private var openedOn: Relay? = null
    private var peerCount = 0
    private var connectUntil = 0L
    private var hadTunnel = false
    private var notice = 0
    private var actionId = 0
    private var usbPlugged = false
    /** The configuration the views were built with; see [onConfigurationChanged]. */
    private lateinit var built: Configuration

    // Throughput, from the byte counters of the last two looks; bytes per second.
    private var lastAt = 0L
    private var lastIn = 0L
    private var lastOut = 0L
    private var down = 0L
    private var up = 0L

    private val refresh = object : Runnable {
        override fun run() {
            show()
            handler.postDelayed(this, REFRESH_MS)
        }
    }

    /** USB power is half of the "plug in" step; the battery broadcast says where the power comes from. */
    private val power = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            usbPlugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) == BatteryManager.BATTERY_PLUGGED_USB
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A debuggable build started with this extra (scripts/android-screens.sh) skips FLAG_SECURE on
        // the pairing card, because screencap shows a secure window black.
        screenshots = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 &&
            intent.getBooleanExtra("screenshots", false)
        built = Configuration(resources.configuration)
        setContentView(R.layout.activity_main)
        home = findViewById(R.id.home)
        settings = findViewById(R.id.settings_view)
        kite = findViewById(R.id.kite)
        bar = findViewById(R.id.bar)
        action = findViewById(R.id.action)
        card = findViewById(R.id.pairing_card)
        input = findViewById(R.id.code_input)
        feedback = findViewById(R.id.pairing_feedback)
        wifi = findViewById(R.id.wifi)
        computers = findViewById(R.id.computers)
        showSettings(savedInstanceState?.getBoolean("settings") == true)
        fitToScreen()

        wifi.isChecked = WifiShare.enabled(this)
        wifi.setOnCheckedChangeListener { _, on ->
            WifiShare.setEnabled(this, on)
            RelayService.syncWifi(this)
            show()
        }
        kite.setOnClickListener { togglePower() }
        action.setOnClickListener { runAction() }
        input.onComplete = ::submitCode
        findViewById<View>(R.id.open_settings).setOnClickListener {
            showSettings(true)
            show()
        }
        findViewById<View>(R.id.back).setOnClickListener {
            showSettings(false)
            show()
        }
        findViewById<View>(R.id.details_toggle).setOnClickListener {
            showDetails = !showDetails
            show()
        }
        findViewById<View>(R.id.step2).findViewById<TextView>(R.id.step_link).apply {
            text = getString(R.string.developer_options)
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            setOnClickListener { openDeveloperOptions() }
        }
        findViewById<View>(R.id.usb_help).setOnClickListener { openDeveloperOptions() }
        findViewById<View>(R.id.add_computer).setOnClickListener { addComputer() }
        findViewById<View>(R.id.share_wifi).setOnClickListener { wifi.isChecked = true }
        findViewById<View>(R.id.background_help).setOnClickListener {
            try {
                startActivity(
                    Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")),
                )
            } catch (_: ActivityNotFoundException) {
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
            }
        }
        findViewById<View>(R.id.notification_help).setOnClickListener {
            startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
        }
        findViewById<View>(R.id.copy_diagnostics).setOnClickListener {
            val details = findViewById<TextView>(R.id.diagnostics_text).text
            val clip = ClipData.newPlainText(getText(R.string.diagnostics), details)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
            getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
            // Android 13 and later confirm a copy on their own.
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                Toast.makeText(this, R.string.details_copied, Toast.LENGTH_SHORT).show()
            }
        }
        RelayService.load(this)
    }

    /** One column of at most 480dp, clear of the system bars and the keyboard; the kite gets a third of the height. */
    private fun fitToScreen() {
        val root = findViewById<View>(R.id.root)
        val dp = resources.displayMetrics.density
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
            root.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                val ime = insets.getInsets(WindowInsets.Type.ime())
                view.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
                WindowInsets.CONSUMED
            }
        }
        root.addOnLayoutChangeListener { _, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom ->
            val width = right - left
            val height = bottom - top
            if (width == oldRight - oldLeft && height == oldBottom - oldTop) return@addOnLayoutChangeListener
            val column = minOf(width, (480 * dp).toInt())
            for (id in intArrayOf(R.id.home_header, R.id.home_content, R.id.bar, R.id.settings_header, R.id.settings_content)) {
                val view = findViewById<View>(id)
                if (view.layoutParams.width != column) {
                    view.layoutParams = view.layoutParams.apply { this.width = column }
                }
            }
            kite.layoutParams = kite.layoutParams.apply {
                this.height = (height * .3f).toInt().coerceIn((116 * dp).toInt(), (236 * dp).toInt())
            }
        }
    }

    /**
     * A theme switch or a new font or display size would recreate the activity and end a code entry,
     * so the manifest keeps the activity; it rebuilds itself here once no code entry is on screen.
     */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        restyleWhenIdle()
    }

    private fun restyleWhenIdle() {
        val look = ActivityInfo.CONFIG_UI_MODE or ActivityInfo.CONFIG_FONT_SCALE or ActivityInfo.CONFIG_DENSITY
        if (built.diff(resources.configuration) and look != 0 && resumed && card.visibility != View.VISIBLE) {
            recreate()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean("settings", settings.visibility == View.VISIBLE)
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        lastAt = 0L // the time since the last look is not a measuring window
        kite.resume()
        val filter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        val battery = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(power, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(power, filter)
        }
        usbPlugged = battery?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) == BatteryManager.BATTERY_PLUGGED_USB
        clearSecureAfterDraw()
        handler.post(refresh)
        restyleWhenIdle()
    }

    override fun onPause() {
        resumed = false
        unregisterReceiver(power)
        kite.pause()
        // The relay ends a code entry that is not in front of the user.
        RelayService.relay?.setUsbPairingForeground(false)
        if (attempt?.closeAt == 0L) notice = R.string.pairing_ended
        handler.removeCallbacksAndMessages(null)
        hidePairing(keepSecure = true)
        // A request to allow stays pending on the phone; it is asked again when the app is back.
        asking?.dismiss()
        removing?.dismiss()
        super.onPause()
    }

    @Deprecated("Android 13 and later go through the callback of syncBack.")
    override fun onBackPressed() {
        if (!goBack()) super.onBackPressed()
    }

    /** Back closes Settings or cancels a pairing; otherwise it leaves the app. */
    private fun goBack(): Boolean {
        when {
            settings.visibility == View.VISIBLE -> showSettings(false)
            card.visibility == View.VISIBLE && actionId == R.string.cancel -> runAction()
            else -> return false
        }
        show()
        return true
    }

    /** Android 13 and later only call back while a callback is registered, so it is there only when back has work. */
    private fun syncBack() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val wanted = settings.visibility == View.VISIBLE ||
            (card.visibility == View.VISIBLE && actionId == R.string.cancel)
        val registered = backCallback as OnBackInvokedCallback?
        if (wanted == (registered != null)) return
        if (registered != null) {
            onBackInvokedDispatcher.unregisterOnBackInvokedCallback(registered)
            backCallback = null
        } else {
            val callback = OnBackInvokedCallback { goBack() }
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback)
            backCallback = callback
        }
    }

    private fun showSettings(open: Boolean) {
        if (open && card.visibility == View.VISIBLE) return
        val shown = if (open) settings else home
        val hidden = if (open) home else settings
        val moving = shown.visibility != View.VISIBLE && resumed && ValueAnimator.areAnimatorsEnabled()
        hidden.animate().cancel()
        hidden.alpha = 1f
        hidden.translationX = 0f
        hidden.visibility = View.GONE
        shown.visibility = View.VISIBLE
        if (moving) {
            // Settings comes in from the end side and home returns from the start, like a pushed screen.
            val toEnd = open != (shown.layoutDirection == View.LAYOUT_DIRECTION_RTL)
            shown.alpha = 0f
            shown.translationX = SCREEN_SHIFT_DP * resources.displayMetrics.density * if (toEnd) 1 else -1
            shown.animate().alpha(1f).translationX(0f).setDuration(SCREEN_MS).setInterpolator(KiteMotion.OUT).start()
        }
        if (open) findViewById<View>(R.id.back).requestFocus() else home.requestFocus()
    }

    /** The kite is the power button, like a VPN app's: it starts sharing, or stops it. */
    private fun togglePower() {
        notice = 0
        if (RelayService.serving) {
            stopping = true
            stopService(Intent(this, RelayService::class.java))
        } else {
            startSharing()
        }
        show()
    }

    private fun startSharing() {
        if (startUntil != 0L) return
        startError = null
        try {
            startForegroundService(Intent(this, RelayService::class.java))
            startUntil = SystemClock.elapsedRealtime() + RELAY_START_MS
        } catch (e: RuntimeException) {
            startError = e.message ?: e.javaClass.simpleName
            return
        }
        // The relay runs without it; it only lets the notification, and its Stop button, show.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
        }
    }

    /** Opens pairing for two minutes, for a second computer; the first one needs no tap. */
    private fun addComputer() {
        notice = 0
        if (!RelayService.serving) startSharing()
        addUntil = SystemClock.elapsedRealtime() + PAIRING_OPEN_MS
        openedOn = null
        show()
    }

    /** The button in the bar: whatever [show] put there. */
    private fun runAction() {
        val relay = RelayService.relay
        notice = 0
        when (actionId) {
            R.string.try_again -> startSharing()
            // Over USB only: the relay asks just the paired computer that probed on the cable.
            R.string.connect -> if (relay?.requestConnect() == true) {
                connectUntil = SystemClock.elapsedRealtime() + CONNECT_MS
            }
            R.string.cancel -> {
                attempt?.takeIf { it.relay === relay && !it.accepted }?.let { relay?.answerUsbPairing(it.request.id, null) }
                // Also ends a code that already matched, an open slot and a connect request.
                relay?.cancelRequest()
                addUntil = 0L
                connectUntil = 0L
                hidePairing()
            }
        }
        show()
    }

    private fun show() {
        if (!resumed) return
        val now = SystemClock.elapsedRealtime()
        val serving = RelayService.serving
        val relay = RelayService.relay
        if (serving || RelayService.error != null) {
            startUntil = 0L
        } else if (startUntil != 0L && now >= startUntil) {
            startUntil = 0L
            startError = getString(R.string.relay_timeout)
        }
        if (!serving) stopping = false
        val error = startError ?: RelayService.error
        val stats = relay?.stats()
        val tunnels = stats?.tunnels?.toInt() ?: 0
        // The relay's own list: the saved copy lags a new pairing, which would open pairing again.
        val peers = relay?.peers() ?: RelayService.paired
        val discovered = relay?.discoveredComputer()
        val adb = Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        val wifiReady = wifi.isChecked && serving && WifiShare.synced && WifiShare.listening.isNotEmpty()

        if (peers.size > peerCount) addUntil = 0L // the new computer is in
        peerCount = peers.size
        if (addUntil != 0L && (now >= addUntil || !serving)) addUntil = 0L
        if (relay != null) {
            relay.setUsbPairingForeground(true)
            // Open while no computer is paired, so the first one pairs without a tap here.
            if (peers.isEmpty() || (addUntil != 0L && openedOn !== relay)) {
                relay.openPairing()
                openedOn = relay
            }
        }
        // The relay drops the request by itself after its 15 seconds.
        if (connectUntil != 0L && (tunnels > 0 || relay == null || now >= connectUntil)) {
            if (tunnels == 0 && relay != null) notice = R.string.connect_timeout
            connectUntil = 0L
        }

        val legacy = relay?.pairingRequest()
        if (legacy != asked) asking?.dismiss()
        if (relay != null && legacy != null && asking == null) {
            showSettings(false)
            ask(relay, legacy)
        }
        renderPairing(relay, relay?.usbPairingRequest(), relay?.pairingCode(), now)
        val pairing = card.visibility == View.VISIBLE

        val dropped = hadTunnel && tunnels == 0 && serving && !stopping
        hadTunnel = tunnels > 0
        if (dropped) notice = R.string.link_lost
        if (tunnels > 0) notice = 0
        val connecting = connectUntil != 0L
        kite.setTarget(
            when {
                error != null -> KiteView.State.ERROR
                tunnels > 0 && !stopping -> KiteView.State.CONNECTED
                dropped -> KiteView.State.DROPPED
                connecting -> KiteView.State.CONNECTING
                else -> KiteView.State.DISCONNECTED
            },
        )
        kite.setAction(getString(if (serving && !stopping) R.string.stop else R.string.start))
        measure(stats)

        label(
            R.id.status,
            getString(
                when {
                    error != null -> R.string.status_error
                    !serving || stopping -> R.string.status_stopped
                    tunnels > 0 -> R.string.connected
                    pairing -> R.string.pairing_title
                    connecting -> R.string.connecting
                    relay == null -> R.string.status_starting
                    else -> R.string.status_waiting
                },
            ),
        )
        label(
            R.id.detail,
            when {
                error != null -> getString(R.string.error_plain)
                stopping -> ""
                tunnels > 0 -> resources.getQuantityString(R.plurals.sharing_count, tunnels, tunnels)
                pairing || notice == 0 -> ""
                else -> getString(notice)
            },
        )
        val speed = findViewById<TextView>(R.id.speed)
        if (tunnels > 0 && !stopping) {
            val download = rate(down)
            val upload = rate(up)
            speed.update(getString(R.string.speeds, download, upload))
            val spoken = getString(R.string.speeds_spoken, download, upload)
            if (speed.contentDescription != spoken) speed.contentDescription = spoken
        } else {
            speed.update("")
            speed.contentDescription = null
        }

        // The words of a failure are for a bug report: one plain sentence first, the rest on request.
        val wifiError = WifiShare.error.takeIf { wifi.isChecked && serving && WifiShare.synced }
        val diagnostics = error ?: wifiError
        if (error == null) showDetails = false
        label(R.id.details_toggle, if (error == null) "" else getString(if (showDetails) R.string.hide_details else R.string.show_details))
        label(R.id.error_details, if (showDetails) error.orEmpty() else "")
        label(R.id.diagnostics_text, diagnostics.orEmpty())
        findViewById<View>(R.id.diagnostics).visibility = if (diagnostics == null) View.GONE else View.VISIBLE

        val guide = !pairing && tunnels == 0 && error == null && !stopping
        findViewById<View>(R.id.steps).visibility = if (guide) View.VISIBLE else View.GONE
        if (guide) showSteps(serving, adb, (adb && usbPlugged) || discovered != null || wifiReady, peers.isNotEmpty())

        val section = !pairing && peers.isNotEmpty()
        findViewById<View>(R.id.computers_section).visibility = if (section) View.VISIBLE else View.GONE
        if (section) {
            showComputers(peers)
            val adding = addUntil != 0L
            // One cable, one computer: with it taken, the next one comes over WiFi.
            val cableTaken = tunnels > 0 && adb && usbPlugged
            findViewById<View>(R.id.add_computer).visibility = if (adding) View.GONE else View.VISIBLE
            label(
                R.id.add_hint,
                when {
                    !adding -> ""
                    cableTaken -> getString(R.string.add_hint_wifi)
                    else -> getString(R.string.add_hint)
                },
            )
            findViewById<View>(R.id.share_wifi).visibility =
                if (adding && cableTaken && !wifi.isChecked) View.VISIBLE else View.GONE
        }

        actionId = when {
            stopping -> 0
            pairing -> if (attempt?.let { it.closeAt != 0L } == true) 0 else R.string.cancel
            addUntil != 0L || connecting -> R.string.cancel
            error != null -> R.string.try_again
            serving && tunnels == 0 && discovered == true -> R.string.connect
            else -> 0
        }
        bar.visibility = if (actionId == 0) View.GONE else View.VISIBLE
        if (actionId != 0) {
            action.update(getString(actionId))
            action.look(filled = actionId != R.string.cancel)
        }
        findViewById<View>(R.id.open_settings).isEnabled = !pairing
        if (settings.visibility == View.VISIBLE) {
            label(
                R.id.wifi_line,
                when {
                    !wifi.isChecked -> ""
                    !serving -> getString(R.string.wifi_after_start)
                    !WifiShare.synced -> getString(R.string.status_starting)
                    wifiError != null -> getString(R.string.wifi_error)
                    wifiReady -> getString(R.string.wifi_listening, WifiShare.listening.joinToString(", "))
                    else -> getString(R.string.wifi_no_network)
                },
            )
        }
        syncBack()
    }

    /**
     * The card follows the relay: a computer's code to type (USB), or, the older way, a code for the
     * user to type on the computer. A matched code is not a pairing yet: only the computer's key in
     * the relay's list, which lands there after Done on the computer, is.
     */
    private fun renderPairing(relay: Relay?, request: UsbPairingRequest?, code: String?, now: Long) {
        val current = attempt
        if (current != null) {
            if (current.closeAt != 0L) {
                if (now < current.closeAt) return
                hidePairing()
            } else if (current.relay === relay && request?.id == current.request.id) {
                return // waiting for the code, or for Done on the computer
            } else if (current.accepted && current.relay === relay &&
                current.relay.peers().any { fingerprint(it) == current.request.fingerprint }
            ) {
                closeAttempt(current, R.string.paired, success = true)
                RelayService.savePeers(this)
                return
            } else {
                closeAttempt(current, R.string.pairing_ended, success = false)
                return
            }
        }
        if (relay != null && request != null && !request.verified) {
            showSettings(false)
            attempt = Attempt(relay, request)
            notice = 0
            label(R.id.pairing_instruction, getString(R.string.usb_code_message))
            label(R.id.pairing_fingerprint, getString(R.string.computer_fingerprint, request.fingerprint))
            setCode(null)
            feedback.update("")
            input.clear()
            input.visibility = View.VISIBLE
            revealPairing()
            input.focusEditor()
        } else if (code != null) {
            if (card.visibility != View.VISIBLE) showSettings(false)
            label(R.id.pairing_instruction, getString(R.string.pairing_type))
            label(R.id.pairing_fingerprint, "")
            input.visibility = View.GONE
            revealPairing()
            setCode(code)
        } else if (card.visibility == View.VISIBLE) {
            hidePairing()
        }
    }

    private fun setCode(code: String?) {
        val view = findViewById<TextView>(R.id.phone_code)
        view.update(code?.chunked(3)?.joinToString(" ").orEmpty())
        // A screen reader would read "123 456" as two numbers.
        val spoken = code?.toList()?.joinToString(" ")
        if (view.contentDescription?.toString() != spoken) view.contentDescription = spoken
    }

    private fun revealPairing() {
        if (card.visibility == View.VISIBLE) return
        // The code is on screen: keep it out of screenshots, screen sharing and the recents preview.
        if (!screenshots) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        // The user reads the code off the computer and clicks Done there; a screen timeout must not end it.
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        card.visibility = View.VISIBLE
        if (ValueAnimator.areAnimatorsEnabled()) {
            card.alpha = 0f
            card.animate().alpha(1f).setDuration(CARD_FADE_MS).setInterpolator(KiteMotion.OUT).start()
        }
    }

    private fun hidePairing(keepSecure: Boolean = false) {
        if (card.visibility != View.VISIBLE) return
        attempt = null
        shake?.cancel()
        input.translationX = 0f
        hideKeyboard()
        input.visibility = View.GONE
        input.clear()
        setCode(null)
        feedback.update("")
        card.animate().cancel()
        card.alpha = 1f
        card.visibility = View.GONE
        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        if (!keepSecure) {
            clearSecureAfterDraw()
            handler.post(::restyleWhenIdle)
        }
    }

    private fun clearSecureAfterDraw() {
        if (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE == 0) return
        // Leave the last frame that contained a code protected until it has been replaced.
        home.postOnAnimation {
            home.postOnAnimation {
                if (resumed && card.visibility != View.VISIBLE) {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }
        }
    }

    private fun submitCode(code: String) {
        val current = attempt ?: return
        if (!resumed || current.relay !== RelayService.relay) return
        if (current.accepted || current.retrying || current.closeAt != 0L) return
        when (current.relay.answerUsbPairing(current.request.id, code)) {
            true -> {
                current.accepted = true
                input.enabled(false)
                input.paint(true)
                feedback.setTextColor(getColor(R.color.kite_success))
                feedback.update(getString(R.string.code_ok))
                input.performHapticFeedback(
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) HapticFeedbackConstants.CONFIRM
                    else HapticFeedbackConstants.VIRTUAL_KEY,
                )
                hideKeyboard()
            }
            false -> {
                current.triesLeft--
                rejectCode()
                if (current.triesLeft <= 0) {
                    closeAttempt(current, R.string.pairing_ended, success = false)
                } else {
                    input.enabled(false)
                    input.paint(false)
                    feedback.setTextColor(getColor(R.color.kite_error))
                    feedback.update(resources.getQuantityString(R.plurals.usb_code_retries, current.triesLeft, current.triesLeft))
                    current.retrying = true
                    handler.postDelayed({
                        if (attempt === current && current.closeAt == 0L) {
                            current.retrying = false
                            input.clear()
                            input.focusEditor()
                        }
                    }, RETRY_MS)
                }
            }
            null -> closeAttempt(current, R.string.pairing_ended, success = false)
        }
        show()
    }

    /** Shows the last word of an attempt, then closes the card. */
    private fun closeAttempt(current: Attempt, message: Int, success: Boolean) {
        current.closeAt = SystemClock.elapsedRealtime() + if (success) PAIRED_MS else ENDED_MS
        input.enabled(false)
        input.paint(success)
        feedback.setTextColor(getColor(if (success) R.color.kite_success else R.color.kite_error))
        feedback.update(getString(message))
        hideKeyboard()
        // A code that never matched is ended here; after a match the computer ends it.
        if (!current.accepted && current.relay === RelayService.relay) {
            current.relay.answerUsbPairing(current.request.id, null)
        }
        notice = if (success) 0 else message
    }

    private fun rejectCode() {
        if (ValueAnimator.areAnimatorsEnabled()) {
            val d = resources.displayMetrics.density
            shake?.cancel()
            shake = ObjectAnimator.ofFloat(input, View.TRANSLATION_X, 0f, -6 * d, 5 * d, -3 * d, 2 * d, 0f)
                .setDuration(SHAKE_MS).apply { interpolator = KiteMotion.LINEAR }.also { it.start() }
        }
        // A view's haptic feedback needs no VIBRATE permission.
        input.performHapticFeedback(
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) HapticFeedbackConstants.REJECT
            else HapticFeedbackConstants.LONG_PRESS,
        )
    }

    private fun hideKeyboard() {
        getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(input.windowToken, 0)
    }

    /** The first-run card: the step to do now is marked, a finished one has a tick. */
    private fun showSteps(serving: Boolean, adb: Boolean, plugged: Boolean, paired: Boolean) {
        val now = if (!serving) 0 else if (!plugged) 1 else 2
        step(R.id.step1, 0, now, serving, R.string.step_start, getString(R.string.step_start_text))
        step(R.id.step2, 1, now, plugged, R.string.step_plug, getString(if (adb) R.string.step_plug_on else R.string.step_plug_text))
        step(
            R.id.step3, 2, now, false, R.string.step_open,
            getString(if (paired) R.string.step_open_paired else R.string.step_open_text),
        )
        findViewById<View>(R.id.step2).findViewById<TextView>(R.id.step_link).visibility =
            if (!adb && !plugged) View.VISIBLE else View.GONE
    }

    private fun step(id: Int, index: Int, now: Int, done: Boolean, title: Int, text: String) {
        val row = findViewById<View>(id)
        val current = index == now
        val name = getString(title)
        row.findViewById<TextView>(R.id.step_title).update(name)
        row.findViewById<TextView>(R.id.step_text).update(text)
        row.findViewById<TextView>(R.id.marker).apply {
            update(if (done) "✓" else (index + 1).toString())
            setBackgroundResource(
                if (done) R.drawable.bg_marker_done else if (current) R.drawable.bg_marker_current else R.drawable.bg_marker,
            )
            setTextColor(getColor(if (done) R.color.kite_bg else R.color.kite_text))
        }
        row.setBackgroundResource(if (current) R.drawable.bg_step_current else R.drawable.bg_step)
        val description = getString(R.string.step_description, index + 1, name, text) +
            if (done) " " + getString(R.string.step_done) else if (current) " " + getString(R.string.step_current) else ""
        if (row.contentDescription?.toString() != description) row.contentDescription = description
    }

    private fun label(id: Int, value: String) = findViewById<TextView>(id).update(value)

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

    /** Filled for a step forward, an outline for Cancel; set only when it changes, which keeps the ripple. */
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
                filterTouchesWhenObscured = true
                setOnClickListener { confirmRemove(key, name) }
            }
            computers.addView(row)
        }
    }

    /** Sets text only when it changed, so a live region is not announced every refresh; empty hides it. */
    private fun TextView.update(value: String) {
        if (text.toString() != value) text = value
        visibility = if (value.isEmpty()) View.GONE else View.VISIBLE
    }

    private companion object {
        /** How long a tap on Add computer keeps pairing open; the relay's own window is as long. */
        const val PAIRING_OPEN_MS = 120_000L
        /** The relay keeps a connect request this long. */
        const val CONNECT_MS = 15_000L
        /** The shortest window the speed is measured over; motion.md samples at most twice a second. */
        const val MEASURE_MS = 900L
        const val RELAY_START_MS = 5000L
        const val REFRESH_MS = 500L
        const val RETRY_MS = 250L
        const val PAIRED_MS = 1200L
        const val ENDED_MS = 2500L
        const val CARD_FADE_MS = 120L
        const val SHAKE_MS = 180L
        const val SCREEN_MS = 200L
        const val SCREEN_SHIFT_DP = 16
    }
}
