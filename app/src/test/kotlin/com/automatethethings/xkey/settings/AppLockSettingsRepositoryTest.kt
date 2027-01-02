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

import android.app.Application
import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * [AppLockSettingsRepository] on a file-backed Preferences DataStore: the
 * defaults of an empty store, clamping on write, values read back through a
 * new repository on the same file, the audit entry of each change, and
 * [AppLockSettingsData.applyTo] feeding the lock machine.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockSettingsRepositoryTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val inserted = mutableListOf<AuditLogEntity>()
    private val jobs = mutableListOf<Job>()
    private lateinit var file: File
    private lateinit var repository: AppLockSettingsRepository

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    private fun open(): DataStore<Preferences> {
        val job = Job().also { jobs += it }
        return PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
    }

    /** Closes the current store and reads the file through a new repository. */
    private suspend fun reopened(): AppLockSettingsRepository {
        jobs.last().cancelAndJoin()
        repository = AppLockSettingsRepository(open())
        return repository
    }

    @Before
    fun setUp() {
        val dao = mockk<AuditLogDao>(relaxed = true)
        coEvery { dao.insert(any()) } answers {
            inserted += firstArg<AuditLogEntity>()
            inserted.size.toLong()
        }
        holder<AuditLogDao>("daoRef").set(dao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        file = tmp.newFile("app_lock_settings.preferences_pb").apply { delete() }
        repository = AppLockSettingsRepository(open())
    }

    @After
    fun tearDown() {
        runBlocking { jobs.forEach { it.cancelAndJoin() } }
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
    }

    @Test
    fun defaultsAreFiveMinutesAndScreenOffOn() = runBlocking {
        val settings = repository.getSettings()

        assertEquals(5, settings.idleTimeoutMinutes)
        assertTrue(settings.lockOnScreenOff)
        assertEquals(AppLockSettingsData(), settings)
    }

    @Test
    fun outOfRangeTimeoutIsStoredClamped() = runBlocking {
        repository.updateIdleTimeout(0)
        assertEquals(1, reopened().getSettings().idleTimeoutMinutes)

        repository.updateIdleTimeout(61)
        assertEquals(60, reopened().getSettings().idleTimeoutMinutes)

        repository.updateIdleTimeout(30)
        assertEquals(30, reopened().getSettings().idleTimeoutMinutes)
    }

    @Test
    fun valuesSurviveANewRepositoryInstance() = runBlocking {
        repository.updateIdleTimeout(15)
        repository.updateLockOnScreenOff(false)

        val settings = reopened().getSettings()

        assertEquals(15, settings.idleTimeoutMinutes)
        assertFalse(settings.lockOnScreenOff)
    }

    @Test
    fun startupCopyIsNullUntilSavedAndThenHoldsTheSavedSealValues() = runBlocking {
        val prefs = RuntimeEnvironment.getApplication()
            .getSharedPreferences("seal_startup_test", Context.MODE_PRIVATE)
        repository = AppLockSettingsRepository(open(), AppSealStartupSettings(prefs))

        // Nothing saved: no copy, so start-up keeps the defaults (both off).
        assertNull(AppSealStartupSettings(prefs).read())
        assertNull(AppLockSettingsData().sealTimeoutHours)
        assertFalse(AppLockSettingsData().sealOnReboot)

        repository.updateSealTimeout(30)
        repository.updateSealOnReboot(true)

        val saved = AppSealStartupSettings(prefs).read()
        assertEquals(TimeUnit.HOURS.toMillis(AppLockSettingsData.MAX_SEAL_TIMEOUT_HOURS.toLong()), saved?.sealTimeoutMs)
        assertEquals(true, saved?.sealOnReboot)

        repository.updateSealTimeout(null)
        repository.updateSealOnReboot(false)

        val off = AppSealStartupSettings(prefs).read()
        assertNull(off?.sealTimeoutMs)
        assertEquals(false, off?.sealOnReboot)
    }

    @Test
    fun startupCopyWriteKeepsBothSealValues() {
        val prefs = RuntimeEnvironment.getApplication()
            .getSharedPreferences("seal_startup_write_test", Context.MODE_PRIVATE)

        AppSealStartupSettings(prefs).write(AppLockSettingsData(sealTimeoutHours = 6, sealOnReboot = true).effective(null))

        val read = AppSealStartupSettings(prefs).read()
        assertEquals(TimeUnit.HOURS.toMillis(6), read?.sealTimeoutMs)
        assertEquals(true, read?.sealOnReboot)
    }

    @Test
    fun eachChangeIsAuditedOnceAndNoOpWritesAreNot() = runBlocking {
        repository.updateIdleTimeout(10)
        repository.updateIdleTimeout(10)
        repository.updateLockOnScreenOff(false)

        assertEquals(2, inserted.size)
        inserted.forEach { assertEquals(AuditOperationType.SETTINGS_CHANGED, it.operationType) }
        val timeout = JSONObject(inserted[0].details!!)
        assertEquals("appLockIdleTimeoutMinutes", timeout.getString("setting"))
        assertEquals("5", timeout.getString("oldValue"))
        assertEquals("10", timeout.getString("newValue"))
        val screenOff = JSONObject(inserted[1].details!!)
        assertEquals("appLockOnScreenOff", screenOff.getString("setting"))
        assertEquals("true", screenOff.getString("oldValue"))
        assertEquals("false", screenOff.getString("newValue"))
    }

    @Test
    fun applyToSetsTheMachineTimeoutAndScreenOffFlag() {
        val machine = AppLockMachine { 0L }

        AppLockSettingsData(idleTimeoutMinutes = 20, lockOnScreenOff = false).applyTo(machine)

        assertEquals(20, machine.idleTimeoutMinutes)
        assertFalse(machine.lockOnScreenOff)
    }
}
