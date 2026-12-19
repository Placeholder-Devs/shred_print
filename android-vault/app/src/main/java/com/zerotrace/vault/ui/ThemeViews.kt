package com.zerotrace.vault.ui

import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.view.View
import android.widget.TextView
import androidx.annotation.ColorRes
import androidx.core.content.ContextCompat
import com.zerotrace.vault.R

/** Kiosk palette tones for banners and status chips. */
enum class Tone { OK, WARN, BAD, INFO, NEUTRAL }

/** Small helpers that paint views with the kiosk palette (res/values/colors.xml). */
object ThemeViews {

    /** Rounded rectangle filled with [fillRes] and a 1dp border in [strokeRes]. */
    fun rounded(
        context: Context,
        @ColorRes fillRes: Int,
        @ColorRes strokeRes: Int? = null,
        radiusDp: Float = 8f
    ): GradientDrawable {
        val density = context.resources.displayMetrics.density
        return GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusDp * density
            setColor(ContextCompat.getColor(context, fillRes))
            if (strokeRes != null) {
                setStroke(density.toInt().coerceAtLeast(1), ContextCompat.getColor(context, strokeRes))
            }
        }
    }

    /** Paints a banner/chip TextView in the given tone. */
    fun applyTone(view: TextView, tone: Tone) {
        val (fill, text) = when (tone) {
            Tone.OK -> R.color.ok_bg to R.color.ok
            Tone.WARN -> R.color.warn_bg to R.color.warn
            Tone.BAD -> R.color.bad_bg to R.color.bad
            Tone.INFO -> R.color.mag_bg to R.color.mag
            Tone.NEUTRAL -> R.color.paper to R.color.ink2
        }
        view.background = rounded(view.context, fill, null)
        view.setTextColor(ContextCompat.getColor(view.context, text))
    }

    /** Shows [view] with [message] in [tone], or hides it when [message] is null. */
    fun showBanner(view: TextView, message: String?, tone: Tone) {
        if (message.isNullOrBlank()) {
            view.visibility = View.GONE
            return
        }
        view.text = message
        applyTone(view, tone)
        view.visibility = View.VISIBLE
    }
}
