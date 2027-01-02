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
import android.content.Context
import android.os.Looper
import android.view.ViewGroup
import androidx.core.widget.NestedScrollView
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.storage.XKeyDatabase
import com.google.android.material.bottomnavigation.BottomNavigationView
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.concurrent.atomic.AtomicReference

/**
 * The home screen's scroll viewport ends at the top of the bottom navigation
 * bar, and keeps doing so when the bar's height changes after the first
 * layout, as it does when a gesture-navigation inset arrives late.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class MainActivityScrollViewportTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        val database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        install(database)
    }

    @After
    fun tearDown() {
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    /** Makes [db] the instance [XKeyDatabase.getInstance] returns. */
    @Suppress("UNCHECKED_CAST")
    private fun install(db: XKeyDatabase) {
        val field = XKeyDatabase::class.java.getDeclaredField("instanceRef").apply { isAccessible = true }
        (field.get(null) as AtomicReference<XKeyDatabase?>).set(db)
    }

    private fun idleMainLooper() {
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun MainActivity.bar() = findViewById<BottomNavigationView>(R.id.bottomNavigation)

    private fun MainActivity.scrollBottomMargin() =
        (findViewById<NestedScrollView>(R.id.nestedScrollView).layoutParams as ViewGroup.MarginLayoutParams)
            .bottomMargin

    @Test
    fun `the scroll viewport follows a bottom navigation height change after the first layout`() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            idleMainLooper()

            var firstHeight = 0
            scenario.onActivity { activity ->
                firstHeight = activity.bar().height
                assertTrue("the bottom navigation was never laid out", firstHeight > 0)
                assertEquals(
                    "the viewport does not end at the bar after the first layout",
                    firstHeight,
                    activity.scrollBottomMargin(),
                )
            }

            // A late gesture-navigation inset: the bar takes more bottom padding
            // and grows, after the first layout has finished.
            val inset = 48
            scenario.onActivity { activity ->
                val bar = activity.bar()
                bar.setPadding(bar.paddingLeft, bar.paddingTop, bar.paddingRight, bar.paddingBottom + inset)
                bar.requestLayout()
            }
            idleMainLooper()

            scenario.onActivity { activity ->
                val newHeight = activity.bar().height
                assertNotEquals("the bar's height did not change", firstHeight, newHeight)
                assertEquals(
                    "the viewport does not follow the bar's new height",
                    newHeight,
                    activity.scrollBottomMargin(),
                )
            }
        }
    }
}
