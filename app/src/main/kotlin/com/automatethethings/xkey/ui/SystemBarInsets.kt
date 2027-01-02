// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.ui

import android.app.Activity
import android.app.Application
import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.Bundle
import android.view.View
import androidx.annotation.ColorInt
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.automatethethings.xkey.credential.ui.CredentialSelectorActivity
import java.util.Collections
import java.util.WeakHashMap
import kotlin.reflect.KClass

/**
 * The one place a screen is kept clear of the system bars, the display cutout
 * and the keyboard. From Android 15 on every window is drawn edge to edge: the
 * system no longer insets the content, resizes the window for the keyboard, or
 * paints the theme's bar colours. This pads each activity's content view
 * instead, and paints the theme's bar colours behind the bars, so the bar
 * icons stay readable. Older versions still do all of that themselves, so
 * nothing changes there.
 *
 * Registered once in the Application's onCreate. A new activity is covered
 * unless it is in [EXCLUDED]. The listener goes on when the activity first
 * starts: by then its content is set, which it is not in onActivityCreated.
 *
 * Only the content view's padding and background are set. Its visibility
 * belongs to [com.automatethethings.xkey.lock.AppLockGate], and the window's
 * flags to [SecureScreens]. A dialog is a window of its own and is not
 * reached from here.
 */
internal object SystemBarInsets : Application.ActivityLifecycleCallbacks {

    /** The activities left alone, each with its reason. */
    val EXCLUDED: Set<KClass<out Activity>> = setOf(
        // Handles its own insets and draws its app bar behind the status bar.
        MainActivity::class,
        // Transparent host of a system prompt: a painted strip would show over the app behind.
        TransparentBiometricActivity::class,
        // Transparent host of a system prompt: a painted strip would show over the app behind.
        CryptoSigningActivity::class,
        // Transparent host of a system prompt: a painted strip would show over the app behind.
        CredentialSelectorActivity::class,
    )

    private val COVERED_TYPES = WindowInsetsCompat.Type.systemBars() or
        WindowInsetsCompat.Type.displayCutout() or
        WindowInsetsCompat.Type.ime()

    private val installed: MutableSet<Activity> = Collections.newSetFromMap(WeakHashMap())

    /** Whether Android [sdk] draws this app's windows edge to edge by itself. */
    fun enforcesEdgeToEdge(sdk: Int): Boolean = sdk >= Build.VERSION_CODES.VANILLA_ICE_CREAM

    override fun onActivityStarted(activity: Activity) {
        if (!enforcesEdgeToEdge(Build.VERSION.SDK_INT) || activity::class in EXCLUDED) return
        val content = activity.findViewById<View>(android.R.id.content) ?: return
        if (!installed.add(activity)) return
        // The strips and the listener hold colours only, never the activity.
        val strips = BarStrips(
            UIHelpers.resolveThemeColor(activity, android.R.attr.statusBarColor),
            UIHelpers.resolveThemeColor(activity, android.R.attr.navigationBarColor)
        )
        content.background = strips
        ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
            val covered = insets.getInsets(COVERED_TYPES)
            view.setPadding(covered.left, covered.top, covered.right, covered.bottom)
            strips.show(
                insets.getInsets(WindowInsetsCompat.Type.statusBars()),
                insets.getInsets(WindowInsetsCompat.Type.navigationBars())
            )
            // Consumed, so a screen's own fitsSystemWindows adds nothing on top.
            WindowInsetsCompat.Builder(insets).setInsets(COVERED_TYPES, Insets.NONE).build()
        }
        ViewCompat.requestApplyInsets(content)
    }

    override fun onActivityDestroyed(activity: Activity) {
        installed.remove(activity)
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}

    override fun onActivityResumed(activity: Activity) {}

    override fun onActivityPaused(activity: Activity) {}

    override fun onActivityStopped(activity: Activity) {}

    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}

    /**
     * The strips behind the status bar and the navigation bar, which sits at
     * the bottom or, in landscape, at a side. As large as the bars: the
     * keyboard does not grow them.
     */
    private class BarStrips(
        @ColorInt private val statusColor: Int,
        @ColorInt private val navigationColor: Int
    ) : Drawable() {

        private val paint = Paint()
        private var status = Insets.NONE
        private var navigation = Insets.NONE

        fun show(status: Insets, navigation: Insets) {
            if (status == this.status && navigation == this.navigation) return
            this.status = status
            this.navigation = navigation
            invalidateSelf()
        }

        override fun draw(canvas: Canvas) {
            val left = bounds.left.toFloat()
            val top = bounds.top.toFloat()
            val right = bounds.right.toFloat()
            val bottom = bounds.bottom.toFloat()
            paint.color = navigationColor
            canvas.drawRect(left, top, left + navigation.left, bottom, paint)
            canvas.drawRect(right - navigation.right, top, right, bottom, paint)
            canvas.drawRect(left, bottom - navigation.bottom, right, bottom, paint)
            paint.color = statusColor
            canvas.drawRect(left, top, right, top + status.top, paint)
        }

        override fun setAlpha(alpha: Int) = Unit

        override fun setColorFilter(colorFilter: ColorFilter?) = Unit

        @Deprecated("Deprecated in Java")
        override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
    }
}
