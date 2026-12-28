/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.annotation.SuppressLint
import android.content.Context
import android.util.AttributeSet
import android.view.MotionEvent
import androidx.core.widget.NestedScrollView

/**
 * The verification results over the media in the photo viewer. They are as high as their content,
 * up to [maxHeightShare] of the height the parent offers, and scroll beyond that.
 */
class ResultsScrollView(context: Context, attrs: AttributeSet?) : NestedScrollView(context, attrs) {

    /** The part of the offered height the results may take, from 0 to 1. */
    var maxHeightShare: Float = 1f
        set(value) {
            field = value
            requestLayout()
        }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val mode = MeasureSpec.getMode(heightMeasureSpec)
        val limited = if (mode == MeasureSpec.UNSPECIFIED) {
            heightMeasureSpec
        } else {
            MeasureSpec.makeMeasureSpec((MeasureSpec.getSize(heightMeasureSpec) * maxHeightShare).toInt(), mode)
        }
        super.onMeasure(widthMeasureSpec, limited)
    }

    /**
     * Results that fit do not take the touch: it goes on to the media below, whose playback
     * controls lie under them.
     */
    @SuppressLint("ClickableViewAccessibility") // The view scrolls; it has no click of its own.
    override fun onTouchEvent(event: MotionEvent): Boolean {
        val scrolls = canScrollVertically(1) || canScrollVertically(-1)
        if (event.actionMasked == MotionEvent.ACTION_DOWN && !scrolls) return false
        return super.onTouchEvent(event)
    }
}
