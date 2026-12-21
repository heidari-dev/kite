package io.github.heidaridev.kite

import android.content.Context
import android.content.res.Configuration

/** Light or dark, as picked in Settings. Until the first pick the system decides. */
object Theme {
    private const val PREFS = "theme"
    private const val DARK = "dark"

    fun dark(context: Context): Boolean =
        context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES

    fun pick(context: Context, dark: Boolean) {
        prefs(context).edit().putBoolean(DARK, dark).apply()
    }

    /** What an activity adds to the system's configuration; null before the first pick. */
    fun override(context: Context): Configuration? {
        val prefs = prefs(context)
        if (!prefs.contains(DARK)) return null
        val night = if (prefs.getBoolean(DARK, false)) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO
        // Only the night bits: the rest of an override configuration stays "undefined", so the system's.
        return Configuration().apply { uiMode = night }
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
