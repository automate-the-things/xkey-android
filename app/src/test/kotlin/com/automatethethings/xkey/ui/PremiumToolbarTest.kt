// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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

import android.app.Application
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.View
import android.widget.LinearLayout
import androidx.appcompat.app.ActionBar
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.automatethethings.xkey.R
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * [PremiumToolbar.install] builds the gradient app bar the screens share: both
 * overloads, with and without a subtitle, on the primary and the tertiary accent.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PremiumToolbarTest {

    /** A themed activity whose root column already holds one view, as a screen's does. */
    class HostActivity : AppCompatActivity() {
        lateinit var root: LinearLayout
        lateinit var existing: View

        override fun onCreate(savedInstanceState: Bundle?) {
            setTheme(R.style.Theme_xKey)
            super.onCreate(savedInstanceState)
            root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            existing = View(this)
            root.addView(existing)
            setContentView(root)
        }
    }

    private lateinit var activity: HostActivity
    private var onPrimary = 0

    @Before
    fun setUp() {
        activity = Robolectric.buildActivity(HostActivity::class.java).setup().get()
        onPrimary = ContextCompat.getColor(activity, R.color.on_primary)
    }

    @Test
    fun `resource overload builds the bar with its subtitle`() {
        val installed = PremiumToolbar.install(
            activity = activity,
            parent = activity.root,
            titleRes = R.string.key_vault_title,
            subtitleRes = R.string.key_vault_subtitle
        )

        assertBar(installed, "Key Vault", PremiumToolbar.Accent.PRIMARY)
        assertSubtitle(installed, "Manage your cryptographic keys")
    }

    @Test
    fun `resource overload without a subtitle builds a title-only bar`() {
        val installed = PremiumToolbar.install(
            activity = activity,
            parent = activity.root,
            titleRes = R.string.key_vault_title
        )

        assertBar(installed, "Key Vault", PremiumToolbar.Accent.PRIMARY)
        assertNull(installed.subtitleView)
        assertEquals(1, installed.container.childCount)
    }

    @Test
    fun `text overload builds the bar with its subtitle on the tertiary accent`() {
        val installed = PremiumToolbar.install(
            activity = activity,
            parent = activity.root,
            title = "Slot 9a",
            subtitle = "Authentication certificate",
            accent = PremiumToolbar.Accent.TERTIARY
        )

        assertBar(installed, "Slot 9a", PremiumToolbar.Accent.TERTIARY)
        assertSubtitle(installed, "Authentication certificate")
    }

    @Test
    fun `text overload without a subtitle builds a title-only bar`() {
        val installed = PremiumToolbar.install(
            activity = activity,
            parent = activity.root,
            title = "Slot 9a"
        )

        assertBar(installed, "Slot 9a", PremiumToolbar.Accent.PRIMARY)
        assertNull(installed.subtitleView)
        assertEquals(1, installed.container.childCount)
    }

    @Test
    fun `the subtitle view can be updated after install`() {
        val installed = PremiumToolbar.install(
            activity = activity,
            parent = activity.root,
            title = "Passwords",
            subtitle = "Loading"
        )

        installed.subtitleView!!.text = "3 entries"

        assertEquals("3 entries", (installed.container.getChildAt(1) as android.widget.TextView).text.toString())
    }

    private fun assertBar(
        installed: PremiumToolbar.Installed,
        title: String,
        accent: PremiumToolbar.Accent
    ) {
        val root = activity.root
        assertEquals(2, root.childCount)
        assertSame(activity.existing, root.getChildAt(0))
        assertSame(installed.container, root.getChildAt(1))

        val container = installed.container
        assertEquals(LinearLayout.VERTICAL, container.orientation)
        val gradient = container.background as GradientDrawable
        assertEquals(GradientDrawable.Orientation.LEFT_RIGHT, gradient.orientation)
        assertArrayEquals(
            intArrayOf(
                ContextCompat.getColor(activity, accent.startColor),
                ContextCompat.getColor(activity, accent.endColor)
            ),
            gradient.colors
        )

        val toolbar = installed.toolbar
        assertSame(toolbar, container.getChildAt(0))
        assertEquals(UIHelpers.resolveActionBarSize(activity), toolbar.layoutParams.height)
        assertEquals(Color.TRANSPARENT, (toolbar.background as ColorDrawable).color)
        assertEquals(0f, toolbar.elevation)
        assertEquals(title, toolbar.title.toString())

        val actionBar = activity.supportActionBar
        assertNotNull(actionBar)
        assertEquals(title, actionBar!!.title.toString())
        assertTrue(actionBar.displayOptions and ActionBar.DISPLAY_HOME_AS_UP != 0)
        assertTrue(actionBar.displayOptions and ActionBar.DISPLAY_SHOW_HOME != 0)
        assertNotNull(toolbar.navigationIcon)
    }

    private fun assertSubtitle(installed: PremiumToolbar.Installed, text: String) {
        val subtitle = installed.subtitleView
        assertNotNull(subtitle)
        assertEquals(2, installed.container.childCount)
        assertSame(subtitle, installed.container.getChildAt(1))
        assertEquals(text, subtitle!!.text.toString())
        val metrics = activity.resources.displayMetrics
        assertEquals(
            TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 14f, metrics),
            subtitle.textSize,
            0.01f
        )
        assertEquals(UIHelpers.applyAlpha(onPrimary, 0.85f), subtitle.currentTextColor)
        assertEquals(UIHelpers.dpToPxInt(activity, 72), subtitle.paddingLeft)
        assertEquals(0, subtitle.paddingTop)
        assertEquals(UIHelpers.dpToPxInt(activity, 16), subtitle.paddingRight)
        assertEquals(UIHelpers.dpToPxInt(activity, 12), subtitle.paddingBottom)
    }
}
