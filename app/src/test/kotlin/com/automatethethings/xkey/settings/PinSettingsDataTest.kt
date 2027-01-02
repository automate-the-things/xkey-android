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
package com.automatethethings.xkey.settings

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.stringPreferencesKey
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Unit tests for [PinSettingsData].
 *
 * This is the persisted PKCS#11-style PIN state (SO PIN and User PIN hashes,
 * salts, attempt counters and lockout deadlines). The defaults are the security
 * posture of a freshly installed app, so they are pinned explicitly: no PIN
 * set, no material stored, no attempts burned, backoff on.
 *
 * [PinSettingsRepository] needs Jetpack DataStore; its read/write behaviour is
 * exercised through the mocked repository in `PinManagerTest` and by
 * instrumented tests. The storage of the derivation records is tested here, on
 * a DataStore over a temporary file.
 */
class PinSettingsDataTest {

    @get:Rule
    val folder = TemporaryFolder()

    @Test
    fun `a fresh install has no PIN configured and no material stored`() {
        val settings = PinSettingsData()

        assertFalse(settings.soPinSet)
        assertFalse(settings.userPinSet)
        assertNull(settings.soPinHashBase64)
        assertNull(settings.userPinHashBase64)
        assertNull(settings.soPinSaltBase64)
        assertNull(settings.userPinSaltBase64)
        assertNull(settings.soPinDerivation)
        assertNull(settings.userPinDerivation)
    }

    /** [block] on a repository over a settings file of its own. */
    private fun withRepository(block: suspend (PinSettingsRepository, DataStore<Preferences>) -> Unit) = runBlocking {
        val job = Job()
        try {
            val file = File(folder.newFolder(), "pin_settings.preferences_pb")
            val store = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
            block(PinSettingsRepository(store), store)
        } finally {
            job.cancelAndJoin()
        }
    }

    /** Both PINs with a hash, a salt and a derivation record. */
    private val stored = PinSettingsData(
        soPinSet = true,
        userPinSet = true,
        soPinHashBase64 = "c28gaGFzaA==",
        userPinHashBase64 = "dXNlciBoYXNo",
        soPinSaltBase64 = "c28gc2FsdA==",
        userPinSaltBase64 = "dXNlciBzYWx0",
        soPinDerivation = "so record",
        userPinDerivation = "user record"
    )

    @Test
    fun `each PIN's derivation is stored under its own key and read back`() = withRepository { repository, store ->
        assertNull(repository.getSettings().soPinDerivation)
        assertNull(repository.getSettings().userPinDerivation)

        repository.updateSettings(stored)

        assertEquals(stored, repository.getSettings())
        val preferences = store.data.first()
        assertEquals("so record", preferences[stringPreferencesKey("so_pin_derivation")])
        assertEquals("user record", preferences[stringPreferencesKey("user_pin_derivation")])

        repository.updateSettings(stored.copy(soPinDerivation = null, userPinDerivation = null))

        assertNull(repository.getSettings().soPinDerivation)
        assertNull(repository.getSettings().userPinDerivation)
    }

    @Test
    fun `a hash or a salt written alone clears that PIN's derivation and no other`() = withRepository { repository, _ ->
        val soCleared = stored.copy(soPinDerivation = null)
        val userCleared = stored.copy(userPinDerivation = null)
        val cases = listOf<Pair<suspend () -> Unit, PinSettingsData>>(
            suspend { repository.updateSoPinHashBase64("bmV3") } to soCleared.copy(soPinHashBase64 = "bmV3"),
            suspend { repository.updateSoPinSaltBase64("bmV3") } to soCleared.copy(soPinSaltBase64 = "bmV3"),
            suspend { repository.updateUserPinHashBase64("bmV3") } to userCleared.copy(userPinHashBase64 = "bmV3"),
            suspend { repository.updateUserPinSaltBase64("bmV3") } to userCleared.copy(userPinSaltBase64 = "bmV3")
        )
        for ((write, expected) in cases) {
            repository.updateSettings(stored)
            write()
            assertEquals(expected, repository.getSettings())
        }
    }

    @Test
    fun `a fresh install has no failed attempts and no lockout`() {
        val settings = PinSettingsData()

        assertEquals(0, settings.failedSoPinAttempts)
        assertEquals(0, settings.failedUserPinAttempts)
        assertEquals(0L, settings.soPinLockedUntil)
        assertEquals(0L, settings.userPinLockedUntil)
    }

    @Test
    fun `default lockout policy is five attempts, five minutes, backoff on`() {
        val settings = PinSettingsData()

        assertEquals(5, settings.maxPinAttempts)
        assertEquals(300, settings.lockoutDurationSeconds)
        assertTrue("exponential backoff must be on by default", settings.backoffEnabled)
    }
}
