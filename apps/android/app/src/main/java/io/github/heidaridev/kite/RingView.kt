package io.github.heidaridev.kite

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.util.AttributeSet
import android.view.animation.LinearInterpolator
import android.widget.FrameLayout

/** A ring around the kite in the colour of the state. The words under it say the same. */
class RingView @JvmOverloads constructor(context: Context, attrs: AttributeSet? = null) :
    FrameLayout(context, attrs) {

    enum class State(val color: Int) {
        OFF(R.color.ring_off),
        WAITING(R.color.ring_waiting),
        CONNECTING(R.color.ring_waiting),
        CONNECTED(R.color.ring_connected),
        ERROR(R.color.kite_error),
    }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeWidth = WIDTH_DP * resources.displayMetrics.density
    }
    private var state = State.OFF
    private var active = false

    /** Turns the arc while connecting; only then, and only while the user can see it. */
    private val turn = ValueAnimator.ofFloat(0f, 360f).apply {
        duration = TURN_MS
        repeatCount = ValueAnimator.INFINITE
        interpolator = LinearInterpolator()
        addUpdateListener { invalidate() }
    }

    init {
        setWillNotDraw(false)
        // For the focus line: the kite inside takes the focus.
        setAddStatesFromChildren(true)
    }

    fun show(next: State) {
        if (next == state) return
        state = next
        syncTurn()
        invalidate()
    }

    /** Whether the activity is in front; nothing moves behind the lock screen or another app. */
    fun setActive(on: Boolean) {
        active = on
        syncTurn()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val edge = paint.strokeWidth
        if (state == State.CONNECTING) {
            paint.color = context.getColor(R.color.kite_step_current)
            canvas.drawOval(edge, edge, width - edge, height - edge, paint)
            paint.color = context.getColor(state.color)
            // With animations off the arc stands still.
            val at = if (turn.isStarted) turn.animatedValue as Float else 0f
            canvas.drawArc(edge, edge, width - edge, height - edge, at - 90f, 90f, false, paint)
        } else {
            paint.color = context.getColor(state.color)
            canvas.drawOval(edge, edge, width - edge, height - edge, paint)
        }
        if (android.R.attr.state_focused in drawableState) {
            paint.color = context.getColor(R.color.kite_text)
            canvas.drawOval(edge, edge, width - edge, height - edge, paint)
        }
    }

    override fun drawableStateChanged() {
        super.drawableStateChanged()
        invalidate()
    }

    override fun onVisibilityAggregated(isVisible: Boolean) {
        super.onVisibilityAggregated(isVisible)
        syncTurn()
    }

    override fun onDetachedFromWindow() {
        turn.cancel()
        super.onDetachedFromWindow()
    }

    private fun syncTurn() {
        if (active && state == State.CONNECTING && isShown && ValueAnimator.areAnimatorsEnabled()) {
            if (!turn.isStarted) turn.start()
        } else {
            turn.cancel()
        }
    }

    private companion object {
        const val WIDTH_DP = 4
        const val TURN_MS = 1200L
    }
}
