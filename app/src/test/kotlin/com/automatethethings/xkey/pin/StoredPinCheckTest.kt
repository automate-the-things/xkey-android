/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.pin

import android.app.Application
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.automatethethings.xkey.settings.PinSettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The check of a stored PIN that
 * `PinHasherInstrumentedTest.storedPinCheckAndVaultVerifierTimingsWithTheCompiledCode`
 * times: [PinManager.verifySOPIN] over a settings file of its own, with a
 * refused wrong PIN read as false.
 *
 * The device test reaches it through `Argon2TestEntry.withStoredPin`, which no
 * unit test is compiled with. So this class makes the same calls itself: it
 * shows how [PinManager] answers them, and not that `withStoredPin` is right.
 * Bouncy Castle computes the hashes here.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class StoredPinCheckTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private val manager by lazy {
        // An empty file, as withStoredPin makes it.
        val file = tmp.newFile("pin.preferences_pb")
        PinManager(PinSettingsRepository(PreferenceDataStoreFactory.create(scope = scope) { file }), { false })
    }

    @After
    fun closeTheSettings() {
        PinHasher.observer = null
        scope.cancel()
    }

    private fun check(entered: String): Boolean = try {
        runBlocking { manager.verifySOPIN(entered) }
    } catch (_: PinIncorrectException) {
        false
    }

    @Test
    fun `a wrong PIN is refused and a right one accepted by the check that is timed`() {
        runBlocking { manager.setSOPIN(null, PIN) }

        assertTrue("the stored PIN was refused", check(PIN))
        assertFalse("a wrong PIN was accepted", check(WRONG_PIN))
        assertTrue("the stored PIN was refused after a wrong one", check(PIN))
    }

    @Test
    fun `only a wrong PIN counts as refused, and any other failure is thrown`() {
        assertThrows(PinRequiredException::class.java) { check(PIN) }

        runBlocking { manager.setSOPIN(null, PIN) }
        repeat(MAX_ATTEMPTS) { assertFalse(check(WRONG_PIN)) }

        assertThrows(PinLockedException::class.java) { check(PIN) }
    }

    /** The device test fails a timed run that is not exactly one derivation. */
    @Test
    fun `the check of the right PIN is one derivation`() {
        runBlocking { manager.setSOPIN(null, PIN) }
        val derivations = mutableListOf<String>()
        PinHasher.observer = { derivations.add(it) }

        assertTrue(check(PIN))

        assertEquals(listOf(PinHasher.BOUNCY_CASTLE), derivations)
    }

    private companion object {
        const val PIN = "123456"
        const val WRONG_PIN = "123457"

        /** What a settings file without a value of its own gives. */
        const val MAX_ATTEMPTS = 5
    }
}
