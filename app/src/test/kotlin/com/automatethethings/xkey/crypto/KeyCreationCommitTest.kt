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
package com.automatethethings.xkey.crypto

import android.util.Log
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import io.mockk.verify
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * A key whose commit fails is removed, and a removal that fails is logged
 * whether the discard throws or reports [GeneratedKeyDiscard.FAILED]: the
 * hardware and ML-DSA discards report a failed removal as a result, not a
 * throw, and that result is never dropped.
 */
class KeyCreationCommitTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val warnings = mutableListOf<String>()

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.w(any<String>(), any<String>()) } answers { warnings += secondArg<String>(); 0 }
    }

    @After
    fun tearDown() {
        unmockkStatic(Log::class)
    }

    @Test
    fun aDiscardThatReportsFailedIsLoggedAsTheRollbackWarning() = runTest {
        val failure = commitThatFails(discard = { GeneratedKeyDiscard.FAILED })

        assertEquals("the commit's own failure reaches the caller", "commit failed", failure?.message)
        assertEquals(1, warnings.count { it.contains("Could not remove uncommitted key $KEY_ID") })
    }

    @Test
    fun aDiscardThatThrowsIsLoggedAsTheRollbackWarning() = runTest {
        val failure = commitThatFails(discard = { throw IllegalStateException("keystore busy") })

        assertEquals("commit failed", failure?.message)
        assertEquals(1, warnings.count { it.contains("Could not remove uncommitted key $KEY_ID") })
    }

    @Test
    fun aDiscardThatRemovesTheKeyLogsNoWarning() = runTest {
        for (result in listOf(GeneratedKeyDiscard.DELETED, GeneratedKeyDiscard.ABSENT, Unit)) {
            warnings.clear()
            commitThatFails(discard = { result })
            assertTrue("$result was logged as a failed removal: $warnings", warnings.none { it.contains("Could not remove") })
        }
        verify(exactly = 0) { Log.w(any<String>(), match<String> { it.contains("Could not remove") }) }
    }

    private suspend fun commitThatFails(discard: () -> Any?): Throwable? = runCatching {
        createKeyAndCommit<Unit, Unit>(
            KeyPolicyStore.KeyMaterialHeld(KEY_ID),
            generate = {},
            discard = { discard() },
            commit = { throw IllegalStateException("commit failed") },
            audit = {}
        )
    }.exceptionOrNull()

    private companion object {
        const val KEY_ID = "new-key"
    }
}
