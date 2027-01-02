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
import com.automatethethings.xkey.testing.MainLooperWait
import com.google.android.material.snackbar.Snackbar
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/** What [HeldMessages] keeps a reference to while messages wait for each other. */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class HeldMessagesTest {

    private lateinit var controller: ActivityController<DesktopBackupDialogsTestHost.HostActivity>
    private val messages = HeldMessages()

    @Before
    fun openScreen() {
        // The SnackbarManager outlives each test.
        DesktopKeysTestService.resetSnackbars()
        controller = Robolectric.buildActivity(DesktopBackupDialogsTestHost.HostActivity::class.java).setup()
    }

    @After
    fun closeScreen() {
        controller.pause().stop().destroy()
        DesktopKeysTestService.resetSnackbars()
    }

    @Test
    fun `a message that waits behind another one is held until it is dismissed`() {
        val first = shownFirst()
        val second = message("second")

        messages.show(second)
        assertFalse("the second message waits", second.isShown)
        assertSame("the waiting message is held", second, messages.held)

        first.dismiss()
        waitUntilOnScreen(second)
        assertSame("the message on the screen is held", second, messages.held)

        second.dismiss()
        MainLooperWait.until("a dismissed message is let go") { messages.held == null }
    }

    @Test
    fun `a message that takes the place of a waiting one is held instead`() {
        val first = shownFirst()
        val replaced = message("replaced")
        val third = message("third")

        messages.show(replaced)
        messages.show(third)
        assertSame("the newest message is held", third, messages.held)

        first.dismiss()
        waitUntilOnScreen(third)
        third.dismiss()
        MainLooperWait.until("nothing is held after the last message") { messages.held == null }
        assertFalse("the replaced message never comes up", replaced.isShownOrQueued)
    }

    @Test
    fun `the late dismissal of an older message leaves the newer one held`() {
        var firstDismissed = false
        val first = message("first")
        // Callbacks run newest first: this one runs after the holder's own.
        first.addCallback(object : Snackbar.Callback() {
            override fun onDismissed(dismissed: Snackbar?, event: Int) {
                firstDismissed = true
            }
        })
        messages.show(first)
        waitUntilOnScreen(first)

        first.dismiss()
        val second = message("second")
        messages.show(second)
        assertFalse("the first message is still on its way out", firstDismissed)

        MainLooperWait.until("the first message is dismissed") { firstDismissed }
        assertSame("the newer message is still held", second, messages.held)
    }

    @Test
    fun `nothing is held after the only message is dismissed`() {
        val only = shownFirst()
        assertSame("the message on the screen is held", only, messages.held)

        only.dismiss()
        MainLooperWait.until("a dismissed message is let go") { messages.held == null }
        assertNull(messages.held)
    }

    /** A first message, shown through [messages] and on the screen. */
    private fun shownFirst(): Snackbar = message("first").also {
        messages.show(it)
        waitUntilOnScreen(it)
    }

    private fun message(text: String): Snackbar =
        Snackbar.make(controller.get().root, text, Snackbar.LENGTH_INDEFINITE)

    private fun waitUntilOnScreen(message: Snackbar) =
        MainLooperWait.until("the message is on the screen") { message.view.isShown }
}
