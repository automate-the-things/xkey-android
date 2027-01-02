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

import android.widget.TextView
import com.automatethethings.xkey.storage.KeyStoreSyncManager
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.ScreenWork
import io.mockk.coEvery
import io.mockk.mockkConstructor
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.shadows.ShadowLog

/** The key screen when a wait inside the key sync runs out of time, and when the screen itself ends. */
@RunWith(RobolectricTestRunner::class)
class KeySyncTimeoutTest : WriteFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val timeout = runBlocking {
        try {
            withTimeout(1) { awaitCancellation() }
        } catch (e: TimeoutCancellationException) {
            e
        }
    }

    private fun syncLogs() = ShadowLog.getLogs()
        .filter { it.tag == "KeyManagementActivity" && it.msg.startsWith("Key sync failed") }.map { it.msg }

    @Test
    fun `a key sync that timed out still lists the keys`() {
        store()
        mockkConstructor(KeyStoreSyncManager::class)
        coEvery { anyConstructed<KeyStoreSyncManager>().syncAll() } answers { throw timeout }

        val controller = open(KeyManagementActivity::class.java)
        awaitText(controller, ROW)

        val texts = views(controller.get().window.decorView).filterIsInstance<TextView>().map { it.text.toString() }
        assertTrue("the timeout is not shown", texts.none { "Timed out" in it })
        assertEquals(listOf("Key sync failed: TimeoutCancellationException"), syncLogs())
    }

    @Test
    fun `a screen closed during the key sync logs no failed sync`() {
        store()
        val started = CompletableDeferred<Unit>()
        val ended = CompletableDeferred<Unit>()
        mockkConstructor(KeyStoreSyncManager::class)
        coEvery { anyConstructed<KeyStoreSyncManager>().syncAll() } coAnswers {
            started.complete(Unit)
            try {
                awaitCancellation()
            } finally {
                ended.complete(Unit)
            }
        }

        val controller = open(KeyManagementActivity::class.java)
        await("the sync starts") { started.isCompleted }
        controller.pause().stop().destroy()
        await("the sync ends") { ended.isCompleted }
        ScreenWork.awaitEnd(controller.get())

        assertEquals(emptyList<String>(), syncLogs())
    }
}
