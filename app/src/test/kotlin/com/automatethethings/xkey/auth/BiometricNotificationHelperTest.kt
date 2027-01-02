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
package com.automatethethings.xkey.auth

import android.app.Application
import android.app.NotificationManager
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Duration

/**
 * Each request's notification expires and cancels on its own: the helper's
 * timer for one request takes down only that request's notification, and the
 * system's timeout is a backstop due after the helper's, so the two never
 * race for the same notification.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class BiometricNotificationHelperTest {

    private val first = NotificationKeys.wakeOnly("expiryTest-a")
    private val second = NotificationKeys.wakeOnly("expiryTest-b")
    private val third = NotificationKeys.wakeOnly("expiryTest-c")

    private val app = RuntimeEnvironment.getApplication()
    private val notificationManager = app.getSystemService(NotificationManager::class.java)
    private val helper = BiometricNotificationHelper(app)

    @After
    fun tearDown() {
        listOf(first, second, third).forEach {
            helper.cancelNotification(it)
            PromptOwnership.process.end(it)
        }
    }

    private fun show(key: String, timeoutMs: Long, timedOut: MutableList<String>) {
        PromptOwnership.process.enqueue(key, clock = CoroutineScope(Job()), onQueueExpired = {}) {}
        try {
            assertEquals(PromptOwnership.State.ACTIVE, PromptOwnership.process.state(key))
            helper.showBiometricRequiredNotification(
                operationType = "sign",
                rpName = key,
                requestId = key,
                timeoutMs = timeoutMs,
                onTimeout = { timedOut += key }
            )
        } finally {
            PromptOwnership.process.end(key)
        }
    }

    private fun postedUnder(key: String) = notificationManager.activeNotifications.firstOrNull { it.tag == key }

    private fun advance(ms: Long) = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(ms))

    @Test
    fun `different requests expire and cancel independently`() {
        val timedOut = mutableListOf<String>()
        show(first, 600L, timedOut)
        show(second, 600L, timedOut)
        show(third, 1_500L, timedOut)

        advance(600L)

        assertEquals(listOf(first, second), timedOut)
        assertNull(postedUnder(first))
        assertNull(postedUnder(second))
        assertNotNull("the others' expiry took down the third request's notification", postedUnder(third))

        helper.cancelNotification(third)
        advance(1_500L)

        assertEquals("the third request's callback ran after its cancel", listOf(first, second), timedOut)
        assertNull(postedUnder(third))
    }

    @Test
    fun `the system timeout falls after the helper's own expiry`() {
        val timedOut = mutableListOf<String>()
        show(first, 600L, timedOut)

        val timeoutAfter = postedUnder(first)!!.notification.timeoutAfter
        assertEquals(BiometricNotificationHelper.systemTimeoutAfter(600L), timeoutAfter)
        assertTrue(
            "the system timeout ($timeoutAfter ms) would race the helper's 600 ms expiry",
            timeoutAfter >= 600L + BiometricNotificationHelper.SYSTEM_TIMEOUT_GRACE_MS
        )
    }
}
