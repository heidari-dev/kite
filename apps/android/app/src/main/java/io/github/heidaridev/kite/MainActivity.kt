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
import android.graphics.Typeface
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.text.SpannableString
import android.text.Spanned
import android.text.style.AbsoluteSizeSpan
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.text.style.TypefaceSpan
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.RadioGroup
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
 * The one screen. While no computer is paired it walks through three steps: tap the kite (start
 * sharing), pick USB or WiFi, then type the code the computer shows. After that it is home: the
 * kite starts and stops sharing. The phone keeps a computer only after the user also clicks Done
 * on the computer.
 */
class MainActivity : Activity() {

    /** A computer's request to pair, as step 3 shows it. */
    private class Attempt(val relay: Relay, val request: UsbPairingRequest) {
        var triesLeft = 3
        /** The code matched; the computer's Done is still to come. */
        var accepted = false
        var retrying = false
        /** When the boxes clear after the last message; 0 while the attempt runs. */
        var closeAt = 0L
    }

    private enum class Way { NONE, USB, WIFI }

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var home: View
    private lateinit var settings: View
    private lateinit var content: View
    private lateinit var kite: KiteView
    private lateinit var ring: RingView
    private lateinit var tapHint: TextView
    private lateinit var bar: View
    private lateinit var action: Button
    private lateinit var input: PairingCodeInput
    private lateinit var feedback: TextView
    private lateinit var need: TextView
    private lateinit var wifi: Switch
    private lateinit var root: Switch
    private lateinit var background: Switch
    private lateinit var computers: LinearLayout
    private var listed: List<ByteArray> = emptyList()
    private var listedNames = emptyMap<String, String>()
    private var asking: AlertDialog? = null
    private var asked: String? = null
    private var removing: AlertDialog? = null
    private var attempt: Attempt? = null
    private var shake: ObjectAnimator? = null
    private var blink: ObjectAnimator? = null
    private var backCallback: Any? = null
    private var screenshots = false
    private var resumed = false
    private var showDetails = false
    private var startError: String? = null
    private var startUntil = 0L
    private var stopping = false
    private var addUntil = 0L
    private var openedOn: Relay? = null
    private var connectUntil = 0L
    private var hadTunnel = false
    private var notice = 0
    private var actionId = 0
    private var usbPlugged = false
    private var needOpensDeveloperOptions = false
    private var needOpensVpnHelp = false

    /** When step 2 last asked whether a VPN blocks WiFi. */
    private var vpnAskedAt = 0L
    private var secureClearing = false
    /** The configuration the views were built with; see [onConfigurationChanged]. */
    private lateinit var built: Configuration

    /** The step on screen: 0 for home, else 1 to 3. */
    private var step = 0
    private var shownStep = -1
    /** The steps came from "Add another computer", so they end at home, not at step 1. */
    private var adding = false
    private var way = Way.NONE
    /** How many computers were paired when the steps began; one more ends them. */
    private var peersAtStart = 0
    /** The user went back from step 3, so a plugged-in cable no longer picks USB for them. */
    private var chooseByHand = false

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

    /** USB power plus USB debugging means a cable to a computer, which picks USB in step 2. */
    private val power = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            usbPlugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) == BatteryManager.BATTERY_PLUGGED_USB
        }
    }

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(base)
        applyOverrideConfiguration(Theme.override(base))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A debuggable build started with this extra (scripts/android-screens.sh) skips FLAG_SECURE on
        // the code step, because screencap shows a secure window black.
        screenshots = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 &&
            intent.getBooleanExtra("screenshots", false)
        built = Configuration(resources.configuration)
        setContentView(R.layout.activity_main)
        if (Build.VERSION.SDK_INT == Build.VERSION_CODES.O && !Theme.dark(this)) darkNavigationIcons()
        home = findViewById(R.id.home)
        settings = findViewById(R.id.settings_view)
        content = findViewById(R.id.home_content)
        kite = findViewById(R.id.kite)
        ring = findViewById(R.id.ring)
        tapHint = findViewById(R.id.tap_hint)
        bar = findViewById(R.id.bar)
        action = findViewById(R.id.action)
        input = findViewById(R.id.code_input)
        feedback = findViewById(R.id.pairing_feedback)
        need = findViewById(R.id.need)
        wifi = findViewById(R.id.wifi)
        root = findViewById(R.id.root_gate)
        background = findViewById(R.id.background)
        computers = findViewById(R.id.computers)
        savedInstanceState?.let {
            step = it.getInt("step")
            adding = it.getBoolean("adding")
            way = Way.entries[it.getInt("way")]
            peersAtStart = it.getInt("peersAtStart")
            chooseByHand = it.getBoolean("chooseByHand")
            connectUntil = it.getLong("connectUntil")
        }
        showSettings(savedInstanceState?.getBoolean("settings") == true)
        fitToScreen()

        wifi.isChecked = WifiShare.enabled(this)
        wifi.setOnCheckedChangeListener { _, on ->
            WifiShare.setEnabled(this, on)
            RelayService.syncWifi(this)
            show()
        }
        root.isChecked = WifiShare.rootEnabled(this)
        root.setOnCheckedChangeListener { _, on ->
            if (on == WifiShare.rootEnabled(this)) return@setOnCheckedChangeListener
            WifiShare.setRootEnabled(this, on)
            RelayService.syncWifi(this)
            show()
        }
        background.isChecked = keepsRunning()
        // The switch shows what Android allows; a change asks Android, and the answer shows on return.
        background.setOnCheckedChangeListener { _, on -> if (on != keepsRunning()) batterySettings(on) }
        findViewById<RadioGroup>(R.id.theme).check(if (Theme.dark(this)) R.id.theme_dark else R.id.theme_light)
        findViewById<View>(R.id.theme_light).setOnClickListener { pickTheme(false) }
        findViewById<View>(R.id.theme_dark).setOnClickListener { pickTheme(true) }
        kite.setOnClickListener { togglePower() }
        findViewById<View>(R.id.choose_usb).setOnClickListener { choose(Way.USB) }
        findViewById<View>(R.id.choose_wifi).setOnClickListener { choose(Way.WIFI) }
        need.setOnClickListener {
            if (needOpensDeveloperOptions) openDeveloperOptions() else if (needOpensVpnHelp) showVpnHelp()
        }
        findViewById<View>(R.id.wifi_line).apply {
            setOnClickListener { showVpnHelp() }
            isClickable = false
        }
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
        findViewById<View>(R.id.usb_help).setOnClickListener { openDeveloperOptions() }
        findViewById<View>(R.id.guide).setOnClickListener { openGuide() }
        label(R.id.version, getString(R.string.version, packageManager.getPackageInfo(packageName, 0).versionName))
        findViewById<View>(R.id.add_computer).setOnClickListener { addComputer() }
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

    /** Android 8.0 has no windowLightNavigationBar for the theme: Back and Home would be white on the light page. */
    @Suppress("DEPRECATION")
    private fun darkNavigationIcons() {
        window.decorView.apply { systemUiVisibility = systemUiVisibility or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR }
    }

    /** One column of at most 480dp, clear of the system bars and the keyboard; the round kite gets about a third of the height. */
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
            // The margins, and the ring around it.
            val side = minOf((height * .3f).toInt(), column - (60 * dp).toInt())
                .coerceIn((116 * dp).toInt(), (236 * dp).toInt())
            kite.layoutParams = kite.layoutParams.apply {
                this.width = side
                this.height = side
            }
        }
    }

    /** Also keeps a pick of what already shows, so the system no longer changes it. */
    private fun pickTheme(dark: Boolean) {
        Theme.pick(this, dark)
        if (Theme.dark(this) != dark) recreate()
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
        if (built.diff(resources.configuration) and look != 0 && resumed && step != 3) recreate()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean("settings", settings.visibility == View.VISIBLE)
        outState.putInt("step", step)
        outState.putBoolean("adding", adding)
        outState.putInt("way", way.ordinal)
        outState.putInt("peersAtStart", peersAtStart)
        outState.putBoolean("chooseByHand", chooseByHand)
        // Counted from boot; after a restart of the phone nothing is saved here.
        outState.putLong("connectUntil", connectUntil)
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        lastAt = 0L // the time since the last look is not a measuring window
        kite.resume()
        ring.setActive(true)
        val filter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        val battery = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(power, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(power, filter)
        }
        usbPlugged = battery?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) == BatteryManager.BATTERY_PLUGGED_USB
        handler.post(refresh)
        restyleWhenIdle()
    }

    override fun onPause() {
        resumed = false
        unregisterReceiver(power)
        kite.pause()
        ring.setActive(false)
        // The relay ends a code entry that is not in front of the user, unless the code already matched.
        RelayService.relay?.setUsbPairingForeground(false)
        val current = attempt
        if (current != null && !current.accepted && current.closeAt == 0L) {
            notice = R.string.pairing_ended
            resetCode()
        }
        handler.removeCallbacksAndMessages(null)
        syncBlink(false)
        hideKeyboard()
        // A request to allow stays pending on the phone; it is asked again when the app is back.
        asking?.dismiss()
        removing?.dismiss()
        super.onPause()
    }

    @Deprecated("Android 13 and later go through the callback of syncBack.")
    override fun onBackPressed() {
        if (!goBack()) super.onBackPressed()
    }

    /** Back closes Settings, cancels a code step, or leaves "Add another computer"; otherwise it leaves the app. */
    private fun goBack(): Boolean {
        when {
            settings.visibility == View.VISIBLE -> showSettings(false)
            step == 3 && attempt?.closeAt?.let { it != 0L } != true -> cancelCode()
            step == 2 && adding -> endSteps()
            else -> return false
        }
        show()
        return true
    }

    private fun backHasWork() = settings.visibility == View.VISIBLE ||
        (step == 3 && attempt?.closeAt?.let { it != 0L } != true) || (step == 2 && adding)

    /** Android 13 and later only call back while a callback is registered, so it is there only when back has work. */
    private fun syncBack() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val wanted = backHasWork()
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
        if (open && step == 3) return
        val shown = if (open) settings else home
        val hidden = if (open) home else settings
        val moving = shown.visibility != View.VISIBLE && resumed && ValueAnimator.areAnimatorsEnabled()
        hidden.animate().cancel()
        hidden.alpha = 1f
        hidden.translationX = 0f
        hidden.visibility = View.GONE
        shown.visibility = View.VISIBLE
        if (moving) {
            // Settings comes in from the right and home returns from the left, like a pushed screen.
            shown.alpha = 0f
            shown.translationX = SCREEN_SHIFT_DP * resources.displayMetrics.density * if (open) 1 else -1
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
            if (step == 1) step = 2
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

    /**
     * Step 2's answer. WiFi turns on Share over WiFi and opens pairing for two minutes: the only
     * way pairing opens, because anything on the network could take an open slot. USB needs no open
     * slot; the computer's request is shown only while this screen is in front.
     */
    private fun choose(chosen: Way) {
        notice = 0
        way = chosen
        step = 3
        if (chosen == Way.WIFI) {
            // The card said "Needs root": su asks now.
            if (WifiShare.blockedByVpn && WifiShare.rootCanHelp) WifiShare.setRootEnabled(this, true)
            if (!wifi.isChecked) wifi.isChecked = true else RelayService.syncWifi(this)
            addUntil = SystemClock.elapsedRealtime() + PAIRING_OPEN_MS
            openedOn = null
        }
        show()
    }

    /** Settings' "Add another computer": steps 2 and 3 again, ending at home. */
    private fun addComputer() {
        notice = 0
        showSettings(false)
        if (!RelayService.serving) startSharing()
        adding = true
        peersAtStart = (RelayService.relay?.peers() ?: RelayService.paired).size
        way = Way.NONE
        chooseByHand = false
        step = 2
        show()
    }

    private fun endSteps() {
        step = 0
        adding = false
        way = Way.NONE
        chooseByHand = false
        addUntil = 0L
        resetCode()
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
            R.string.cancel -> cancelCode()
        }
        show()
    }

    /** Cancel, or back on the code step (also once the code matched, where no button shows). */
    private fun cancelCode() {
        val relay = RelayService.relay
        attempt?.takeIf { it.relay === relay && !it.accepted }?.let { relay?.answerUsbPairing(it.request.id, null) }
        // Also ends a code that already matched, an open slot and a connect request.
        relay?.cancelRequest()
        addUntil = 0L
        connectUntil = 0L
        if (step != 3) return
        if (adding) {
            endSteps()
        } else {
            resetCode()
            step = 2
            way = Way.NONE
            chooseByHand = true
        }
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
        val starting = (serving || startUntil != 0L) && !stopping
        val error = startError ?: RelayService.error
        val stats = relay?.stats()
        val tunnels = stats?.tunnels?.toInt() ?: 0
        // The relay's own list: the saved copy lags a new pairing.
        val peers = relay?.peers() ?: RelayService.paired
        val discovered = relay?.discoveredComputer()
        val ready = discovered == true || relay?.pairedComputerNearby() == true
        // The computer's user can turn off "Let the phone start the connection"; Connect would do nothing.
        val askable = relay?.computerTakesRequests() == true
        val adb = usbDebugging()
        val wifiError = WifiShare.error.takeIf { wifi.isChecked && serving && WifiShare.synced }
        val noWifi = wifi.isChecked && serving && WifiShare.synced && wifiError == null && WifiShare.listening.isEmpty()
        val blocked = serving && WifiShare.blockedByVpn
        val vpnBlocks = blocked && wifi.isChecked && WifiShare.listening.isNotEmpty()

        // Which step: the first run until a computer is paired, or "Add another computer".
        if (step == 0 && (relay != null || RelayService.loaded) && peers.isEmpty()) {
            step = 1
            peersAtStart = 0
        }
        // A computer removed in Settings meanwhile must not hide the new one.
        if (peers.size < peersAtStart) peersAtStart = peers.size
        if (step != 0 && peers.size > peersAtStart) {
            RelayService.savePeers(this)
            endSteps()
        }
        if (step == 1 && starting) step = 2
        if (step >= 2 && !starting) {
            if (adding) endSteps() else step = 1
            way = Way.NONE
            addUntil = 0L
            chooseByHand = false
            resetCode()
        }
        // Not for "Add another computer": with a cable in, WiFi could not be picked, and the computer that
        // waits on WiFi would be refused.
        if (step == 2 && way == Way.NONE && !adding && !chooseByHand && adb == true && usbPlugged) {
            showSettings(false)
            way = Way.USB
            step = 3
        }
        if (addUntil != 0L && now >= addUntil) {
            addUntil = 0L
            // Pairing over WiFi closed unused: choosing WiFi again opens it again.
            if (step == 3 && way == Way.WIFI && attempt == null && relay?.pairingCode() == null) {
                step = 2
                way = Way.NONE
            }
        }
        if (relay != null) {
            relay.setUsbPairingForeground(true)
            if (addUntil != 0L && openedOn !== relay) {
                relay.openPairing()
                openedOn = relay
            }
        }
        if (RelayService.connectedSince == 0L && tunnels > 0) RelayService.connectedSince = now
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
        val code = relay?.pairingCode()
        renderPairing(relay, relay?.usbPairingRequest(), code, now)
        val pairing = step == 3
        val accepted = attempt?.accepted == true && attempt?.closeAt == 0L
        syncWindow(pairing)
        if (step != shownStep) {
            // A new step fades in where the last one was; nothing moves.
            if (shownStep != -1 && ValueAnimator.areAnimatorsEnabled()) {
                content.alpha = 0f
                content.animate().alpha(1f).setDuration(STEP_FADE_MS).setInterpolator(KiteMotion.OUT).start()
            }
            shownStep = step
        }
        showStepper()

        val dropped = hadTunnel && tunnels == 0 && serving && !stopping
        hadTunnel = tunnels > 0
        if (dropped) notice = R.string.link_lost
        if (tunnels > 0 && step == 0) notice = 0
        val connecting = connectUntil != 0L
        ring.visibility = if (step <= 1) View.VISIBLE else View.GONE
        ring.show(
            when {
                error != null -> RingView.State.ERROR
                stopping || !serving -> RingView.State.OFF
                tunnels > 0 -> RingView.State.CONNECTED
                connecting -> RingView.State.CONNECTING
                else -> RingView.State.WAITING
            },
        )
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
        // Off says one thing, like step 1: what to tap.
        val off = step <= 1 && !starting && error == null
        tapHint.visibility = if (off || step == 1 && error == null) View.VISIBLE else View.GONE
        syncBlink(tapHint.visibility == View.VISIBLE)

        val status = findViewById<TextView>(R.id.status)
        status.setTextColor(getColor(if (accepted) R.color.kite_success else R.color.kite_text))
        label(
            R.id.status,
            when {
                step == 1 -> if (error != null) getString(R.string.status_error) else ""
                step == 2 -> getString(R.string.choose)
                accepted -> getString(R.string.code_accepted)
                pairing -> getString(R.string.open_kite)
                error != null -> getString(R.string.status_error)
                off -> ""
                connecting -> getString(R.string.connecting)
                relay == null -> getString(R.string.status_starting)
                tunnels > 0 -> getString(R.string.status_connected)
                ready -> getString(R.string.status_ready)
                else -> getString(R.string.status_waiting)
            },
        )
        label(
            R.id.detail,
            when {
                step == 2 -> ""
                accepted && way == Way.USB -> getString(R.string.finishes_itself)
                accepted -> emphasized(R.string.click_done, R.string.done)
                pairing && code != null -> getString(R.string.pairing_type)
                pairing -> emphasized(R.string.open_kite_hint, R.string.pair_this_phone)
                error != null -> getString(R.string.error_plain)
                step == 1 -> ""
                off -> ""
                tunnels > 0 -> connectedLine(tunnels, stats?.usbTunnels?.toInt() ?: 0, now)
                vpnBlocks -> getString(R.string.wifi_blocked)
                // What to do comes before what happened: there is no Connect here to do it with.
                discovered == true && !askable -> getString(R.string.connect_there_or_allow)
                notice != 0 -> getString(notice)
                connecting || relay == null -> ""
                discovered == true -> getString(R.string.usb)
                // Over WiFi only the computer starts a connection.
                ready -> getString(R.string.connect_there)
                else -> getString(R.string.open_kite)
            },
        )
        // Nothing is said in any other state: a VPN that is off is no fault.
        val carries = step == 0 && error == null && tunnels > 0 && !stopping && PhoneNetwork.vpnCarries
        label(R.id.vpn_chip, if (carries) resources.getQuantityString(R.plurals.uses_your_vpn, tunnels) else "")
        findViewById<View>(R.id.choices).visibility = if (step == 2) View.VISIBLE else View.GONE
        if (step == 2) {
            // With the switch off nothing else looks at the networks.
            if (now - vpnAskedAt >= VPN_LOOK_MS) {
                vpnAskedAt = now
                RelayService.syncWifi(this)
            }
            noteOnWifi(if (!blocked) 0 else if (WifiShare.rootCanHelp) R.string.needs_root else R.string.blocked_by_vpn)
        }
        input.visibility = if (pairing && code == null && !accepted) View.VISIBLE else View.GONE
        // After a code entry ended, its last word stays under the empty boxes until a new one starts.
        if (pairing && attempt == null) {
            feedback.setTextColor(getColor(R.color.kite_error))
            feedback.update(if (notice == R.string.pairing_ended) getString(notice) else "")
        }

        // At most one line, for something the chosen way still lacks.
        val waitsForCable = pairing && way == Way.USB && attempt == null
        // Not known: said only where the cable is waited for, and only until a computer shows up.
        val checkAdb = adb == null && waitsForCable && discovered == null
        needOpensDeveloperOptions = adb == false && (step == 2 || waitsForCable) || checkAdb
        needOpensVpnHelp = !needOpensDeveloperOptions && if (step == 2) blocked else vpnBlocks && tunnels == 0 &&
            (step == 0 && error == null || pairing && way == Way.WIFI)
        label(
            R.id.need,
            when {
                checkAdb -> getString(R.string.check_usb_debugging)
                needOpensDeveloperOptions -> getString(R.string.need_usb_debugging)
                pairing && way == Way.WIFI && noWifi -> getString(R.string.need_wifi)
                needOpensVpnHelp && pairing -> getString(R.string.wifi_blocked_fix)
                needOpensVpnHelp -> getString(R.string.how_to_fix)
                else -> ""
            },
        )
        need.isClickable = needOpensDeveloperOptions || needOpensVpnHelp

        // The words of a failure are for a bug report: one plain sentence first, the rest on request.
        val diagnostics = error ?: wifiError
        if (error == null) showDetails = false
        label(R.id.details_toggle, if (error == null) "" else getString(if (showDetails) R.string.hide_details else R.string.show_details))
        label(R.id.error_details, if (showDetails) error.orEmpty() else "")
        label(R.id.diagnostics_text, diagnostics.orEmpty())
        findViewById<View>(R.id.diagnostics).visibility = if (diagnostics == null) View.GONE else View.VISIBLE
        label(
            R.id.stop_hint,
            when {
                step != 0 || !serving || stopping || error != null || connecting -> ""
                tunnels > 0 -> getString(R.string.disconnect_hint)
                else -> getString(R.string.stop_hint)
            },
        )

        actionId = when {
            stopping -> 0
            pairing -> if (accepted || attempt?.closeAt?.let { it != 0L } == true) 0 else R.string.cancel
            step != 0 -> 0
            connecting -> R.string.cancel
            error != null -> R.string.try_again
            serving && tunnels == 0 && discovered == true && askable -> R.string.connect
            else -> 0
        }
        bar.visibility = if (actionId == 0) View.GONE else View.VISIBLE
        if (actionId != 0) {
            action.update(getString(actionId))
            action.look(filled = actionId != R.string.cancel)
        }
        findViewById<View>(R.id.open_settings).isEnabled = !pairing
        if (settings.visibility == View.VISIBLE) {
            findViewById<View>(R.id.computers_section).visibility = if (peers.isEmpty()) View.GONE else View.VISIBLE
            showComputers(peers)
            label(
                R.id.wifi_line,
                when {
                    wifiError != null -> getString(R.string.wifi_error)
                    noWifi -> getString(R.string.need_wifi)
                    vpnBlocks -> getString(R.string.wifi_blocked_fix)
                    wifi.isChecked && serving && WifiShare.synced ->
                        getString(R.string.wifi_address, WifiShare.listening.joinToString { it.substringBeforeLast(':') })
                    else -> ""
                },
            )
            findViewById<TextView>(R.id.wifi_line).takeIf { it.isClickable != vpnBlocks }?.apply {
                isClickable = vpnBlocks
                setTextColor(getColor(if (vpnBlocks) R.color.kite_button else R.color.kite_text_secondary))
                minHeight = if (vpnBlocks) dp(48) else 0
            }
            val rooted = WifiShare.rootEnabled(this)
            root.visibility = if (RootGate.available || rooted) View.VISIBLE else View.GONE
            // Switched off again when su refuses.
            if (root.isChecked != rooted) root.isChecked = rooted
            val keeps = keepsRunning()
            if (background.isChecked != keeps) background.isChecked = keeps
        }
        syncBack()
    }

    /** "USB · 12 min": the way and how long, from the first computer of this run. */
    private fun connectedLine(tunnels: Int, usbTunnels: Int, now: Long): String {
        val via = getString(
            when {
                usbTunnels <= 0 -> R.string.wifi
                usbTunnels >= tunnels -> R.string.usb
                else -> R.string.usb_and_wifi
            },
        )
        val minutes = ((now - RelayService.connectedSince) / 60_000L).coerceAtLeast(1L)
        val time = if (minutes < 60) {
            getString(R.string.minutes, minutes.toInt())
        } else {
            getString(R.string.hours, (minutes / 60).toInt(), (minutes % 60).toInt())
        }
        return if (tunnels == 1) {
            val name = RelayService.relay?.connectedComputers()?.singleOrNull()?.let { RelayService.names[RelayService.id(it)] }
            val line = getString(R.string.connected_one, via, time)
            if (name == null) line else "$name\n$line"
        } else {
            getString(R.string.connected_many, tunnels, via, time)
        }
    }

    /** The template with [word] in semi-bold and the text colour, one shade darker than the rest. */
    private fun emphasized(template: Int, word: Int): CharSequence {
        val bold = getString(word)
        val text = getString(template, bold)
        val start = text.indexOf(bold)
        if (start < 0) return text
        val end = start + bold.length
        return SpannableString(text).apply {
            setSpan(ForegroundColorSpan(getColor(R.color.kite_text)), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            val weight = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                TypefaceSpan(Typeface.create(Typeface.DEFAULT, SEMI_BOLD, false))
            } else {
                StyleSpan(Typeface.BOLD)
            }
            setSpan(weight, start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
    }

    /** Three dots joined by lines: a finished step is filled, the current one ringed in the accent. */
    private fun showStepper() {
        val stepper = findViewById<View>(R.id.stepper)
        stepper.visibility = if (step == 0) View.GONE else View.VISIBLE
        if (step == 0) return
        val dots = intArrayOf(R.id.dot1, R.id.dot2, R.id.dot3)
        dots.forEachIndexed { index, id ->
            val n = index + 1
            findViewById<View>(id).setBackgroundResource(
                when {
                    n < step -> R.drawable.bg_dot_done
                    n == step -> R.drawable.bg_dot_current
                    else -> R.drawable.bg_dot
                },
            )
        }
        for ((n, id) in listOf(1 to R.id.line1, 2 to R.id.line2)) {
            val line = findViewById<View>(id)
            val done = step > n
            line.setBackgroundColor(getColor(if (done) R.color.kite_button else R.color.kite_line))
            line.alpha = if (done) 1f else .45f
        }
        val spoken = getString(R.string.stepper, step)
        if (stepper.contentDescription != spoken) stepper.contentDescription = spoken
    }

    /** "Tap the kite" blinks softly in step 1 and while Kite is off; never with animations off or out of sight. */
    private fun syncBlink(on: Boolean) {
        if (on && resumed && ValueAnimator.areAnimatorsEnabled()) {
            if (blink == null) {
                blink = ObjectAnimator.ofFloat(tapHint, View.ALPHA, 1f, BLINK_LOW).apply {
                    duration = BLINK_MS
                    repeatMode = ObjectAnimator.REVERSE
                    repeatCount = ObjectAnimator.INFINITE
                    interpolator = KiteMotion.SINE
                    start()
                }
            }
        } else if (blink != null) {
            blink?.cancel()
            blink = null
            tapHint.alpha = 1f
        }
    }

    /**
     * Step 3 follows the relay: a computer's code to type, or, the older way, a code for the user to
     * type on the computer. A matched code is not a pairing yet: only the computer's key in the
     * relay's list, which lands there after Done on the computer, is; [show] then goes home.
     */
    private fun renderPairing(relay: Relay?, request: UsbPairingRequest?, code: String?, now: Long) {
        val current = attempt
        if (current != null) {
            if (current.closeAt != 0L) {
                if (now < current.closeAt) return
                resetCode()
            } else if (current.relay === relay && request?.id == current.request.id) {
                return // waiting for the code, or for Done on the computer
            } else if (current.accepted && current.relay === relay &&
                current.relay.peers().any { fingerprint(it) == current.request.fingerprint }
            ) {
                // Paired. [show] sees a new computer by itself, but not one this phone knew already:
                // removed on the computer only, it is no longer in the computer's list, still in ours.
                RelayService.savePeers(this)
                endSteps()
                return
            } else {
                closeAttempt(current, R.string.pairing_ended)
                return
            }
        }
        if (relay != null && request != null) {
            if (step != 3) {
                // The computer asked on its own (Pair this phone over a cable, or over WiFi one that forgot
                // this phone): this is step 3.
                showSettings(false)
                if (step == 0) {
                    adding = true
                    peersAtStart = relay.peers().size
                }
                if (way == Way.NONE) way = if (request.overUsb) Way.USB else Way.WIFI
                step = 3
            }
            val started = Attempt(relay, request)
            attempt = started
            notice = 0
            setCode(null)
            feedback.update("")
            input.clear()
            if (request.verified) {
                started.accepted = true
                input.enabled(false)
            } else {
                input.visibility = View.VISIBLE
                input.focusEditor()
            }
        } else if (current == null) {
            setCode(code)
            if (code == null) input.enabled(false)
        }
    }

    private fun setCode(code: String?) {
        val view = findViewById<TextView>(R.id.phone_code)
        view.update(code?.chunked(3)?.joinToString(" ").orEmpty())
        // A screen reader would read "123 456" as two numbers.
        val spoken = code?.toList()?.joinToString(" ")
        if (view.contentDescription?.toString() != spoken) view.contentDescription = spoken
    }

    /** The code step keeps the screen on and stays out of screenshots, screen sharing and recents. */
    private fun syncWindow(pairing: Boolean) {
        if (pairing) {
            if (!screenshots) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            return
        }
        val flags = window.attributes.flags
        if (flags and WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON != 0) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            handler.post(::restyleWhenIdle)
        }
        // Leave the last frame that held a code protected until it has been replaced; a pause in
        // between leaves the flag for the next look to clear.
        if (flags and WindowManager.LayoutParams.FLAG_SECURE != 0 && !secureClearing) {
            secureClearing = true
            home.postOnAnimation {
                home.postOnAnimation {
                    secureClearing = false
                    if (resumed && step != 3) window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }
        }
    }

    /** Empty boxes again, waiting for the computer's next request. */
    private fun resetCode() {
        attempt = null
        shake?.cancel()
        input.translationX = 0f
        hideKeyboard()
        input.clear()
        input.enabled(false)
        setCode(null)
        feedback.update("")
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
                feedback.update("")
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
                    closeAttempt(current, R.string.pairing_ended)
                } else {
                    input.enabled(false)
                    input.paint(false)
                    feedback.setTextColor(getColor(R.color.kite_error))
                    feedback.update(resources.getQuantityString(R.plurals.usb_code_retries, current.triesLeft, current.triesLeft))
                    current.retrying = true
                    // Going back to the boxes is spoken too, over the tries that are left.
                    val spoken = getSystemService(AccessibilityManager::class.java).isTouchExplorationEnabled
                    handler.postDelayed({
                        if (attempt === current && current.closeAt == 0L) {
                            current.retrying = false
                            input.clear()
                            input.focusEditor()
                        }
                    }, if (spoken) RETRY_SPOKEN_MS else RETRY_MS)
                }
            }
            null -> closeAttempt(current, R.string.pairing_ended)
        }
        show()
    }

    /** Shows the last word of an attempt on red boxes, then clears them for the next one. */
    private fun closeAttempt(current: Attempt, message: Int) {
        current.closeAt = SystemClock.elapsedRealtime() + ENDED_MS
        // A code that never matched is ended here; after a match the computer ends it.
        if (!current.accepted && current.relay === RelayService.relay) {
            current.relay.answerUsbPairing(current.request.id, null)
        }
        current.accepted = false
        input.enabled(false)
        input.paint(false)
        feedback.setTextColor(getColor(R.color.kite_error))
        feedback.update(getString(message))
        hideKeyboard()
        notice = message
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

    /** A faint line under "WiFi" on its card, or none for 0. The card keeps its height: the line takes padding. */
    private fun noteOnWifi(note: Int) {
        val card = findViewById<Button>(R.id.choose_wifi)
        if ((card.tag ?: 0) == note) return
        card.tag = note
        val name = getString(R.string.wifi)
        card.text = if (note == 0) name else SpannableString("$name\n${getString(note)}").apply {
            setSpan(AbsoluteSizeSpan(12, true), name.length, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                setSpan(TypefaceSpan(Typeface.DEFAULT), name.length, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
            setSpan(ForegroundColorSpan(getColor(R.color.kite_text_secondary)), name.length, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        card.setPadding(card.paddingLeft, dp(if (note == 0) 24 else 14), card.paddingRight, dp(if (note == 0) 20 else 10))
        card.compoundDrawableTintList = getColorStateList(if (note == 0) R.color.kite_text else R.color.kite_line)
    }

    /** What to switch on in the VPN app, by name for the ones that are installed and have such a setting. */
    private fun showVpnHelp() {
        val known = VPN_LAN_SETTINGS.mapNotNull { (id, setting) ->
            try {
                "${packageManager.getApplicationLabel(packageManager.getApplicationInfo(id, 0))}: $setting"
            } catch (e: PackageManager.NameNotFoundException) {
                null
            }
        }
        val steps = getString(R.string.vpn_help)
        AlertDialog.Builder(this)
            .setTitle(R.string.vpn_help_title)
            .setMessage(if (known.isEmpty()) steps else "$steps\n\n${known.joinToString("\n")}")
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun label(id: Int, value: CharSequence) = findViewById<TextView>(id).update(value)

    private fun keepsRunning() = getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)

    /** On: Android's own yes/no dialog. Off: Android's battery list, since only the user can take it back. */
    private fun batterySettings(on: Boolean) {
        val intent = if (on) {
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))
        } else {
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        }
        try {
            startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
        }
    }

    /** Kite itself sends nothing: the browser opens the page. */
    private fun openGuide() {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(GUIDE)))
        } catch (e: ActivityNotFoundException) {
            // No browser on this phone.
        }
    }

    /**
     * Whether USB debugging is on, or null when Android does not say: later builds of 17 (seen on 37.2, not
     * on 37.0) tell every app 0, on or off.
     */
    private fun usbDebugging(): Boolean? = when {
        Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) == 1 -> true
        Build.VERSION.SDK_INT >= HIDES_USB_DEBUGGING -> null
        else -> false
    }

    private fun openDeveloperOptions() {
        // While they are hidden Android only says "Please enable developer options first", not how.
        if (Settings.Global.getInt(contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1) {
            openSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
            return
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.developer_help_title)
            .setMessage(R.string.developer_help)
            .setPositiveButton(R.string.about_phone) { _, _ -> openSettings(Settings.ACTION_DEVICE_INFO_SETTINGS) }
            .apply {
                // These may tell 0 for options that are on, as for USB debugging.
                if (Build.VERSION.SDK_INT >= HIDES_USB_DEBUGGING) {
                    setNegativeButton(R.string.developer_options) { _, _ ->
                        openSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
                    }
                } else {
                    setNegativeButton(R.string.cancel, null)
                }
            }
            .show()
    }

    private fun openSettings(page: String) {
        try {
            startActivity(Intent(page))
        } catch (e: ActivityNotFoundException) {
            // Missing on some builds.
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

    /** Bytes per second since the last look, from the relay's counters; the kite's tail follows it. */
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

    /** Rebuilds the list only when the paired computers changed. */
    private fun showComputers(keys: List<ByteArray>) {
        val names = RelayService.names
        if (names == listedNames && keys.size == listed.size && keys.zip(listed).all { (a, b) -> a.contentEquals(b) }) return
        listed = keys
        listedNames = names
        computers.removeAllViews()
        keys.forEachIndexed { index, key ->
            val print = fingerprint(key) ?: "?"
            val name = names[RelayService.id(key)]
                ?: if (keys.size == 1) getString(R.string.computer_name) else getString(R.string.computer_numbered, index + 1)
            val row = layoutInflater.inflate(R.layout.item_computer, computers, false)
            row.findViewById<TextView>(R.id.name).text = name
            row.findViewById<TextView>(R.id.fingerprint).text = print
            row.findViewById<Button>(R.id.remove).apply {
                contentDescription = getString(R.string.remove_computer, "$name, $print")
                filterTouchesWhenObscured = true
                setOnClickListener { confirmRemove(key, name) }
            }
            computers.addView(row)
        }
    }

    /** Sets text only when it changed, so a live region is not announced every refresh; empty hides it. */
    private fun TextView.update(value: CharSequence) {
        if (text.toString() != value.toString()) text = value
        visibility = if (value.isEmpty()) View.GONE else View.VISIBLE
    }

    private companion object {
        /** How long choosing WiFi keeps pairing open; the relay's own window is as long. */
        const val PAIRING_OPEN_MS = 120_000L
        const val GUIDE = "https://github.com/heidari-dev/kite/blob/main/docs/guides/README.md"
        /** Android 17. */
        const val HIDES_USB_DEBUGGING = 37
        /** The relay keeps a connect request this long. */
        const val CONNECT_MS = 15_000L
        /** The shortest window the speed is measured over; motion.md samples at most twice a second. */
        const val MEASURE_MS = 900L
        const val RELAY_START_MS = 5000L
        const val REFRESH_MS = 500L
        const val RETRY_MS = 250L
        const val RETRY_SPOKEN_MS = 2500L
        const val ENDED_MS = 2500L
        const val STEP_FADE_MS = 160L
        /** Half a blink of "Tap the kite": down to [BLINK_LOW] and back takes twice this. */
        const val BLINK_MS = 800L
        const val BLINK_LOW = .4f
        const val SHAKE_MS = 180L
        const val SCREEN_MS = 200L
        const val SCREEN_SHIFT_DP = 16
        const val SEMI_BOLD = 600
        const val VPN_LOOK_MS = 4000L

        /** What the setting that lets the local network through is called, for the packages in the manifest's queries. */
        val VPN_LAN_SETTINGS = listOf(
            "com.windscribe.vpn" to "Allow LAN traffic",
            "net.mullvad.mullvadvpn" to "Local network sharing",
            "ch.protonvpn.android" to "LAN connections (paid plans)",
            "com.nordvpn.android" to "Local network discovery",
            "com.surfshark.vpnclient.android" to "Discover on LAN",
            "com.v2ray.ang" to "Bypass LAN in VPN mode",
            "com.github.metacubex.clash.meta" to "Bypass Private Network",
            "moe.nb4a" to "Bypass LAN",
            "io.nekohasekai.sfa" to "Allow Bypass",
            "app.hiddify.com" to "in Excluded ranges (from version 6.1), add 192.168.0.0/16, 10.0.0.0/8 and 172.16.0.0/12",
        )
    }
}
