package io.github.heidaridev.kite

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.text.TextWatcher
import android.text.Editable

internal class PairingCodeInput(context: Context) : FrameLayout(context) {
    val editor = EditText(context).apply {
        inputType = InputType.TYPE_CLASS_NUMBER
        imeOptions = EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        filters = arrayOf(
            InputFilter { source, start, end, _, _, _ ->
                val inserted = source.subSequence(start, end)
                val clean = inserted.filterNot(Char::isWhitespace)
                if (clean.length == inserted.length) null else clean
            },
            InputFilter.LengthFilter(6),
        )
        setSingleLine(true)
        setTextColor(Color.TRANSPARENT)
        setHintTextColor(Color.TRANSPARENT)
        hint = context.getText(R.string.usb_code_hint)
        setBackgroundColor(Color.TRANSPARENT)
        isCursorVisible = false
        filterTouchesWhenObscured = true
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }

    private val digitRow = LinearLayout(context).apply {
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
    }
    private val digits = List(6) { index ->
        TextView(context).apply {
            gravity = Gravity.CENTER
            typeface = Typeface.MONOSPACE
            textSize = 22f
            setTextColor(context.getColor(R.color.kite_text))
            digitRow.addView(this, LinearLayout.LayoutParams(0, LayoutParams.MATCH_PARENT, 1f).apply {
                if (index > 0) marginStart = dp(4)
            })
        }
    }

    init {
        setPadding(dp(24), dp(4), dp(24), dp(4))
        val height = maxOf(dp(52), (resources.displayMetrics.scaledDensity * 31).toInt())
        addView(digitRow, LayoutParams(LayoutParams.MATCH_PARENT, height))
        addView(editor, LayoutParams(LayoutParams.MATCH_PARENT, height))
        editor.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence, start: Int, before: Int, count: Int) = paint()
            override fun afterTextChanged(s: Editable) = Unit
        })
        editor.setOnFocusChangeListener { _, _ -> paint() }
        paint()
    }

    fun paint(accepted: Boolean? = null) {
        val typed = editor.text
        digits.forEachIndexed { index, digit ->
            val focused = editor.hasFocus() && index == typed.length.coerceAtMost(5)
            val outline = when (accepted) {
                true -> R.color.kite_success
                false -> R.color.kite_error
                null -> if (focused) R.color.kite_button else R.color.kite_line
            }
            digit.text = typed.getOrNull(index)?.toString().orEmpty()
            digit.background = GradientDrawable().apply {
                cornerRadius = dp(6).toFloat()
                setColor(context.getColor(R.color.kite_surface))
                setStroke(dp(if (focused || accepted != null) 2 else 1), context.getColor(outline))
            }
        }
    }

    private fun dp(value: Int) = (resources.displayMetrics.density * value + .5f).toInt()
}
