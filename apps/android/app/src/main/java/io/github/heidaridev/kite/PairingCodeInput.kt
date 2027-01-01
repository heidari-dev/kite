package io.github.heidaridev.kite

import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.Editable
import android.text.InputFilter
import android.text.InputType
import android.text.TextWatcher
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView

internal class PairingCodeInput @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : FrameLayout(context, attrs) {
    var onComplete: (String) -> Unit = {}
    private var result: Boolean? = null

    // One native editor keeps the six visual slots together for the IME, paste and TalkBack.
    private val editor = object : EditText(context) {
        override fun onTextContextMenuItem(id: Int): Boolean {
            if (id == android.R.id.copy || id == android.R.id.cut || id == android.R.id.shareText) return false
            if (id == android.R.id.paste || id == android.R.id.pasteAsPlainText) {
                val clipboard = this.context.getSystemService(ClipboardManager::class.java)
                val item = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)
                val clip = item?.text?.takeIf { it.length <= 32 }
                    ?.filterNot(Char::isWhitespace)?.let(::plainDigits)
                if (clip?.length == CODE_LENGTH && clip.all { it in '0'..'9' }) {
                    text.replace(0, text.length, clip)
                    return true
                }
            }
            return super.onTextContextMenuItem(id)
        }

        override fun onSelectionChanged(start: Int, end: Int) {
            super.onSelectionChanged(start, end)
            if (this@PairingCodeInput.isLaidOut) paint(result)
        }
    }.apply {
        inputType = InputType.TYPE_CLASS_NUMBER
        imeOptions = EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
            EditorInfo.IME_FLAG_NO_EXTRACT_UI
        filters = arrayOf(
            InputFilter { source, start, end, _, _, _ ->
                val inserted = source.subSequence(start, end)
                val clean = plainDigits(inserted).filter { it in '0'..'9' }
                if (clean.contentEquals(inserted)) null else clean
            },
            InputFilter.LengthFilter(CODE_LENGTH),
        )
        setSingleLine(true)
        setSaveEnabled(false)
        setTextColor(Color.TRANSPARENT)
        setHintTextColor(Color.TRANSPARENT)
        hint = context.getText(R.string.usb_code_hint)
        setBackgroundColor(Color.TRANSPARENT)
        isCursorVisible = false
        filterTouchesWhenObscured = true
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
    }

    private val digitRow = LinearLayout(context).apply {
        layoutDirection = LAYOUT_DIRECTION_LTR
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
    }
    private val digits = List(CODE_LENGTH) { index ->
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
        setPadding(dp(4), dp(4), dp(4), dp(4))
        val height = maxOf(dp(52), (resources.displayMetrics.scaledDensity * 31).toInt())
        addView(digitRow, LayoutParams(LayoutParams.MATCH_PARENT, height))
        addView(editor, LayoutParams(LayoutParams.MATCH_PARENT, height))
        editor.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence, start: Int, before: Int, count: Int) = paint(result)
            override fun afterTextChanged(s: Editable) {
                if (s.length == CODE_LENGTH) onComplete(s.toString())
            }
        })
        editor.setOnFocusChangeListener { _, _ -> paint(result) }
        editor.setOnEditorActionListener { _, action, _ ->
            if (action != EditorInfo.IME_ACTION_DONE) return@setOnEditorActionListener false
            val typed = editor.text
            if (typed.length == CODE_LENGTH) onComplete(typed.toString())
            true
        }
        paint()
    }

    fun clear() {
        result = null
        editor.text.clear()
        enabled(true)
        paint()
    }

    fun enabled(enabled: Boolean) {
        editor.isEnabled = enabled
    }

    fun focusEditor() {
        editor.requestFocus()
        post {
            if (!isShown || !editor.isEnabled || !editor.hasFocus()) return@post
            requestRectangleOnScreen(Rect(0, 0, width, height), true)
            context.getSystemService(InputMethodManager::class.java).showSoftInput(editor, InputMethodManager.SHOW_IMPLICIT)
        }
    }

    fun paint(accepted: Boolean? = null) {
        result = accepted
        val typed = editor.text
        digits.forEachIndexed { index, digit ->
            val focused = editor.hasFocus() && index == editor.selectionEnd.coerceIn(0, CODE_LENGTH - 1)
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

    private companion object {
        const val CODE_LENGTH = 6

        /** [text] with 0 to 9 for the digits that Persian and Arabic keyboards write. */
        fun plainDigits(text: CharSequence) = text.map {
            when (it) {
                in '\u06f0'..'\u06f9' -> '0' + (it - '\u06f0')
                in '\u0660'..'\u0669' -> '0' + (it - '\u0660')
                else -> it
            }
        }.joinToString("")
    }

    private fun dp(value: Int) = (resources.displayMetrics.density * value + .5f).toInt()
}
