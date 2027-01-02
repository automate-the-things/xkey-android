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

import android.app.Application
import android.app.Dialog
import android.os.Looper
import android.view.WindowManager
import androidx.activity.ComponentActivity
import com.automatethethings.xkey.applock.LockWipeRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/**
 * [SecureScreens.show] is the one place a secret screen's dialog is shown,
 * and it closes that dialog on the next app lock through the real
 * [LockWipeRegistry]; the registration goes away with the dialog.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SecureScreensLockDismissTest {

    private lateinit var controller: ActivityController<ComponentActivity>

    @Before
    fun setUp() {
        LockWipeRegistry.clear()
        controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
    }

    @After
    fun tearDown() {
        if (!controller.get().isDestroyed) controller.pause().stop().destroy()
        idle()
        LockWipeRegistry.clear()
    }

    @Test
    fun aLockClearsThenDismissesTheShownDialog() {
        val dialog = Dialog(controller.get())
        var shownWhenCleared: Boolean? = null
        var dismissed = 0
        SecureScreens.show(dialog) { shownWhenCleared = it.isShowing }
        dialog.setOnDismissListener { dismissed++ }
        assertTrue(dialog.isShowing)
        assertTrue(secure(dialog))

        LockWipeRegistry.wipeAll()
        idle()

        assertEquals("cleared while still showing", true, shownWhenCleared)
        assertFalse(dialog.isShowing)
        assertEquals("the caller's dismiss listener ran once", 1, dismissed)
        assertTrue("the lock's dismiss is dropped", registered().isEmpty())
    }

    @Test
    fun aDismissedDialogLeavesNoLockDismissBehind() {
        val dialog = SecureScreens.show(Dialog(controller.get()))
        idle()
        assertEquals(1, registered().size)

        dialog.dismiss()
        idle()

        assertTrue(registered().isEmpty())
    }

    @Test
    fun aDialogDismissedBeforeItsFirstFrameIsDroppedByTheNextShow() {
        // Never attached, so its window reports no detach.
        SecureScreens.show(Dialog(controller.get())).dismiss()
        assertEquals(1, registered().size)

        val next = SecureScreens.show(Dialog(controller.get()))
        idle()

        assertEquals(1, registered().size)
        next.dismiss()
        idle()
        assertTrue(registered().isEmpty())
    }

    @Test
    fun aDestroyedScreenLeavesNoLockDismissBehind() {
        SecureScreens.show(Dialog(controller.get()))
        assertEquals(1, registered().size)

        controller.pause().stop().destroy()
        idle()

        assertTrue(registered().isEmpty())
    }

    @Test
    fun eachShownDialogIsDismissedOnTheLock() {
        val first = SecureScreens.show(Dialog(controller.get()))
        val second = SecureScreens.show(Dialog(controller.get()))

        LockWipeRegistry.wipeAll()
        idle()

        assertFalse(first.isShowing)
        assertFalse(second.isShowing)
    }

    private fun idle() = shadowOf(Looper.getMainLooper()).idle()

    private fun registered(): Set<String> =
        LockWipeRegistry.registeredNames().filter { it.startsWith("SecureScreens.") }.toSet()

    private fun secure(dialog: Dialog): Boolean =
        dialog.window!!.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
}
