package io.github.heidaridev.kite

import android.content.Context
import android.content.res.Configuration
import java.util.Locale

/** Light or dark, as picked in Settings. Until the first pick the system decides. */
object Theme {
    private const val PREFS = "theme"
    private const val DARK = "dark"

    fun dark(context: Context): Boolean =
        context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES

    fun pick(context: Context, dark: Boolean) {
        prefs(context).edit().putBoolean(DARK, dark).apply()
    }

    /** The app is in English on every phone: a phone in Persian or Arabic would write the numbers in its own digits. */
    fun english() = Configuration().apply {
        setLocale(Locale.ENGLISH)
        // Up to Android 11 the system's formatter looks at this one, not at the configuration.
        Locale.setDefault(Locale.ENGLISH)
    }

    /** What an activity adds to the system's configuration: the language and, after a pick, the look. */
    fun override(context: Context): Configuration {
        val prefs = prefs(context)
        // What is not set here stays "undefined", so the system's.
        val config = english()
        if (prefs.contains(DARK)) {
            config.uiMode =
                if (prefs.getBoolean(DARK, false)) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO
        }
        return config
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
