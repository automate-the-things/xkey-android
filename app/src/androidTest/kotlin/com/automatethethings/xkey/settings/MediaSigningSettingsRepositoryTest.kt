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
package com.automatethethings.xkey.settings

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.audit.NoAuditEntries
import com.automatethethings.xkey.audit.RunAuditRows
import com.automatethethings.xkey.audit.names
import com.automatethethings.xkey.storage.XKeyDatabase
import kotlin.concurrent.thread
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented tests for [MediaSigningSettingsRepository].
 *
 * `MediaSigningSettingsTest` covers the data class; the repository needs
 * DataStore. Each test starts on an empty file of its own ([RunPreferences]), so
 * the settings of the app are never touched.
 *
 * The clearing branch matters: an unset signing key must come back as null, not
 * as the empty string, because [MediaSigningService] treats a non-null key id
 * as "sign with this" and would then look up a key that cannot exist.
 */
@RunWith(AndroidJUnit4::class)
class MediaSigningSettingsRepositoryTest {

    /** The changes are made in the store of the test, so the log of the app says nothing of them. */
    @get:Rule
    val noAuditEntries = NoAuditEntries()

    private lateinit var repository: MediaSigningSettingsRepository
    private lateinit var preferences: RunPreferences

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        preferences = RunPreferences(context.cacheDir, "MediaSigningSettingsRepositoryTest")
        repository = MediaSigningSettingsRepository(preferences.store)
    }

    @After
    fun tearDown() {
        preferences.close()
    }

    @Test
    fun freshStore_yieldsDocumentedDefaults() = runBlocking {
        val settings = repository.getSettings()

        assertEquals(MediaSigningSettingsData(), settings)
        assertFalse(settings.autoSignEnabled)
        assertNull(settings.signingKeyId)
        assertTrue(settings.signPhotos)
        assertTrue(settings.signVideos)
    }

    @Test
    fun updateSettings_roundTripsEveryField() = runBlocking {
        val written = MediaSigningSettingsData(
            autoSignEnabled = true,
            signingKeyId = "media-key-${System.nanoTime()}",
            signPhotos = false,
            signVideos = true
        )

        repository.updateSettings(written)

        assertEquals(written, repository.getSettings())
    }

    @Test
    fun updateSettings_removesTheKeyIdWhenItIsNull() = runBlocking {
        repository.setSigningKeyId("media-key-${System.nanoTime()}")

        repository.updateSettings(MediaSigningSettingsData(autoSignEnabled = true))

        val settings = repository.getSettings()
        assertNull(settings.signingKeyId)
        assertTrue(settings.autoSignEnabled)
    }

    @Test
    fun setAutoSignEnabled_persistsBothWays() = runBlocking {
        repository.setAutoSignEnabled(true)
        assertTrue(repository.getSettings().autoSignEnabled)

        repository.setAutoSignEnabled(false)

        assertFalse(repository.getSettings().autoSignEnabled)
    }

    /** Shows that [NoAuditEntries] holds over the log the app really keeps. */
    @Test
    fun aChangeInTheStoreOfTheTestLeavesNoAuditEntry() = runBlocking {
        val log = XKeyDatabase.getInstance(ApplicationProvider.getApplicationContext()).auditLogDao()
        val before = log.getByOperationType(AuditOperationType.SETTINGS_CHANGED).map { it.id }

        repository.setAutoSignEnabled(true)
        // Written from another thread, so it comes. The entry of the test would have come with it.
        val marker = "no-audit-entries-${System.nanoTime()}"
        val rows = RunAuditRows(XKeyDatabase.getInstance(ApplicationProvider.getApplicationContext()))
        rows.expect(AuditOperationType.SETTINGS_CHANGED, marker)
        thread { AuditLogger.logSettingsChanged(settingName = marker, newValue = "true") }.join()
        withTimeoutOrNull(5_000) {
            while (rows.rows(AuditOperationType.SETTINGS_CHANGED, marker).isEmpty()) delay(20)
        }
        val added = log.getByOperationType(AuditOperationType.SETTINGS_CHANGED).filter { it.id !in before }
        rows.removeExpected()

        assertTrue("the log of the app does not write", added.any { it.names(marker) })
        assertFalse("the change of the test is in the log", added.any { it.names("mediaAutoSign") })
    }

    @Test
    fun setSigningKeyId_roundTripsAndClears() = runBlocking {
        val keyId = "media-key-${System.nanoTime()}"

        repository.setSigningKeyId(keyId)
        assertEquals(keyId, repository.getSettings().signingKeyId)

        repository.setSigningKeyId(null)

        assertNull(repository.getSettings().signingKeyId)
    }

    @Test
    fun mediaTypeToggles_persistIndependently() = runBlocking {
        repository.setSignPhotos(false)
        repository.setSignVideos(false)

        val bothOff = repository.getSettings()
        assertFalse(bothOff.signPhotos)
        assertFalse(bothOff.signVideos)

        repository.setSignPhotos(true)

        val photosOnly = repository.getSettings()
        assertTrue(photosOnly.signPhotos)
        assertFalse(photosOnly.signVideos)
    }
}
