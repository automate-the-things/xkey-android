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
package com.automatethethings.xkey.credential

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.settings.RunPreferences
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented tests for [CredentialProviderSettingsRepository].
 *
 * The repository is DataStore-backed, so it needs a device. Its default is the
 * one that matters: the credential provider is **off** until the user turns it
 * on, because a passkey provider that opts itself in would start intercepting
 * WebAuthn ceremonies the user never asked xKey to handle.
 *
 * Each test has a settings file of its own ([RunPreferences]), so it starts
 * empty and the choice made in the app stays as it is.
 */
@RunWith(AndroidJUnit4::class)
class CredentialProviderSettingsRepositoryTest {

    private lateinit var context: Context
    private lateinit var repository: CredentialProviderSettingsRepository
    private lateinit var preferences: RunPreferences

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        preferences = RunPreferences(context.cacheDir, "CredentialProviderSettingsRepositoryTest")
        repository = CredentialProviderSettingsRepository(context, preferences.store)
    }

    @After
    fun tearDown() {
        preferences.close()
    }

    // -------------------------------------------------------------------------
    // Defaults
    // -------------------------------------------------------------------------

    @Test
    fun freshStore_leavesTheProviderDisabled() = runBlocking {
        assertFalse(repository.getSettings().isEnabled)
    }

    // -------------------------------------------------------------------------
    // Round trip
    // -------------------------------------------------------------------------

    @Test
    fun setEnabled_canTurnTheProviderBackOff() = runBlocking {
        repository.setEnabled(true)
        repository.setEnabled(false)

        assertFalse(repository.getSettings().isEnabled)
    }

    @Test
    fun clearSettings_returnsTheProviderToItsDisabledDefault() = runBlocking {
        repository.setEnabled(true)

        repository.clearSettings()

        assertFalse(repository.getSettings().isEnabled)
    }

    @Test
    fun aSecondRepositoryInstanceSeesTheSameStoredValue() = runBlocking {
        repository.setEnabled(true)

        val second = CredentialProviderSettingsRepository(context, preferences.store)
        assertTrue(second.getSettings().isEnabled)
        val restarted = CredentialProviderSettingsRepository(context, preferences.reopen())
        assertTrue("the value is in the file", restarted.getSettings().isEnabled)
    }

    // -------------------------------------------------------------------------
    // Feature availability
    // -------------------------------------------------------------------------

    @Test
    fun isFeatureAvailable_tracksTheAndroid14Requirement() {
        assertEquals(
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE,
            repository.isFeatureAvailable()
        )
    }
}
