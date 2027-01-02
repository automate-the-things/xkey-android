// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.content.Context
import android.content.SharedPreferences
import android.graphics.Typeface
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.ViewTreeObserver
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.StringRes
import androidx.core.content.edit
import androidx.core.view.ViewCompat
import com.automatethethings.xkey.R
import com.google.android.material.button.MaterialButton

/**
 * Tells the user which file formats of this version a later version stops reading, and what to do
 * with such files: decrypt `.xkeyenc` files first, and sign photos and `.xkeysig` files again
 * after the update.
 *
 * The notice is a card that the file operation screen, the photo viewer and Settings put at the
 * top of their content. It is dismissed once for all of them: the flag is in a preferences file of
 * its own. The notice only informs; it reads and changes no file and no format.
 */
class FormatChangeNotice(
    private val context: Context,
    private val preferences: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
) {

    /**
     * Puts the card at the top of [content], or does nothing when the user has dismissed the
     * notice. A card that is still on a screen below goes away when that screen is used again.
     */
    fun showIn(content: ViewGroup) {
        val card = createCard() ?: return
        content.addView(card, 0)
    }

    /** The card, or null when the user has dismissed the notice. */
    fun createCard(): View? {
        if (isDismissed()) return null

        val padding = UIHelpers.dpToPxInt(context, PADDING_DP)
        val column = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding, padding, padding)
        }
        val card = PremiumCardFactory.createOutlinedCard(context).apply {
            // Only the button acts; the card itself is not a control.
            PremiumCardFactory.setNonInteractive(this)
            addView(column)
        }
        column.addView(createTitle())
        column.addView(createText(R.string.format_change_notice_encrypted))
        column.addView(createText(R.string.format_change_notice_signed))
        column.addView(createDismissButton { if (dismiss()) remove(card) })

        card.addOnAttachStateChangeListener(DropWhenDismissed(card))
        return card
    }

    private fun isDismissed(): Boolean = preferences.getBoolean(KEY_DISMISSED, false)

    /**
     * Stores that the user dismissed the notice and returns whether that is on disk. A failed
     * write leaves the new value in memory, so it is taken back there: the notice stays.
     */
    private fun dismiss(): Boolean {
        val written = preferences.edit().putBoolean(KEY_DISMISSED, true).commit()
        if (!written) preferences.edit { remove(KEY_DISMISSED) }
        return written
    }

    private fun remove(card: View) {
        (card.parent as? ViewGroup)?.removeView(card)
    }

    /**
     * Removes [card] when its window gets the focus after the notice was dismissed on another
     * screen. It listens to the window only while the card is attached to it, so the window does
     * not keep a card that has left it.
     */
    private inner class DropWhenDismissed(private val card: View) :
        View.OnAttachStateChangeListener, ViewTreeObserver.OnWindowFocusChangeListener {

        private var observer: ViewTreeObserver? = null

        override fun onViewAttachedToWindow(view: View) {
            observer = view.viewTreeObserver.also { it.addOnWindowFocusChangeListener(this) }
        }

        override fun onViewDetachedFromWindow(view: View) {
            observer?.takeIf { it.isAlive }?.removeOnWindowFocusChangeListener(this)
            observer = null
        }

        override fun onWindowFocusChanged(hasFocus: Boolean) {
            if (hasFocus && isDismissed()) remove(card)
        }
    }

    private fun createTitle(): TextView = TextView(context).apply {
        setText(R.string.format_change_notice_title)
        textSize = TITLE_SIZE_SP
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(
            UIHelpers.resolveThemeColor(context, com.google.android.material.R.attr.colorOnSurface)
        )
        ViewCompat.setAccessibilityHeading(this, true)
    }

    private fun createText(@StringRes text: Int): TextView = TextView(context).apply {
        setText(text)
        textSize = TEXT_SIZE_SP
        setTextColor(
            UIHelpers.resolveThemeColor(
                context,
                com.google.android.material.R.attr.colorOnSurfaceVariant
            )
        )
        setPadding(0, UIHelpers.dpToPxInt(context, TEXT_GAP_DP), 0, 0)
    }

    private fun createDismissButton(onClick: () -> Unit): MaterialButton =
        MaterialButton(context, null, androidx.appcompat.R.attr.borderlessButtonStyle)
            .apply {
                setText(R.string.format_change_notice_dismiss)
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { gravity = Gravity.END }
                setOnClickListener { onClick() }
            }

    companion object {
        /** The preferences file of the notice; it holds only [KEY_DISMISSED]. */
        internal const val PREFS_NAME = "format_change_notice"
        internal const val KEY_DISMISSED = "dismissed"

        private const val PADDING_DP = 16
        private const val TEXT_GAP_DP = 8
        private const val TITLE_SIZE_SP = 16f
        private const val TEXT_SIZE_SP = 14f
    }
}
