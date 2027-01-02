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

package com.automatethethings.xkey.lock

import android.app.Application
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.mockk
import com.automatethethings.xkey.testing.releaseMocks
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * The seal's triggers: the two settings (both off by default), the seal
 * timeout, and what the app does at process start with and without a keyring.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppSealTriggersTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val job = Job()
    private lateinit var dir: File
    private var now = 1_000L

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        holder<AuditLogDao>("daoRef").set(mockk(relaxed = true))
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        AppLock.resetForTest()
        dir = tmp.newFolder("app_seal")
    }

    @After
    fun tearDown() {
        runBlocking { job.cancelAndJoin() }
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        FakeAndroidKeyStore.clear()
        releaseMocks()
    }

    private fun store(): DataStore<Preferences> {
        val file = File(tmp.root, "app_lock_settings.preferences_pb")
        return PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
    }

    @Test
    fun settingsAreOffByDefaultAndReachTheSeal() = runBlocking {
        val repository = AppLockSettingsRepository(store())
        val defaults = repository.getSettings()
        assertNull(defaults.sealTimeoutHours)
        assertFalse(defaults.sealOnReboot)
        defaults.applyToSeal()
        assertNull(AppSeal.sealTimeoutMs)
        assertFalse(AppSeal.sealOnReboot)

        repository.updateSealTimeout(30)
        repository.updateSealOnReboot(true)
        val set = repository.getSettings()
        assertEquals(24, set.sealTimeoutHours)
        assertTrue(set.sealOnReboot)
        set.applyToSeal()
        assertEquals(TimeUnit.HOURS.toMillis(24), AppSeal.sealTimeoutMs)
        assertTrue(AppSeal.sealOnReboot)

        repository.updateSealTimeout(null)
        assertNull(repository.getSettings().sealTimeoutHours)
    }

    @Test
    fun timeoutSealsAfterTheIdleTime() {
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 1 }))
        assertTrue(AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { 1 })))
        AppSeal.sealTimeoutMs = TimeUnit.HOURS.toMillis(1)

        now += TimeUnit.MINUTES.toMillis(59)
        assertFalse(AppSeal.checkTimeout())
        AppSeal.touch()
        now += TimeUnit.MINUTES.toMillis(59)
        assertFalse(AppSeal.checkTimeout())
        now += TimeUnit.MINUTES.toMillis(2)
        assertTrue(AppSeal.checkTimeout())
        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
    }

    @Test
    fun timeoutWithTheScreenLockRemovedKeepsTheDataKeyUntilTheLockIsBack() {
        var lockSet = true
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 1 }))
        assertTrue(AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { 1 }, screenLockSet = { lockSet })))
        AppSeal.sealTimeoutMs = TimeUnit.HOURS.toMillis(1)
        lockSet = false
        FakeAndroidKeyStore.keys.remove(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS)

        now += TimeUnit.HOURS.toMillis(2)
        assertFalse(AppSeal.checkTimeout())
        assertFalse(AppSeal.isSealed)
        assertFalse(AppSeal.state.isSealed)

        lockSet = true
        now += TimeUnit.HOURS.toMillis(2)
        assertTrue(AppSeal.checkTimeout())
        assertTrue(AppSeal.isSealed)
        AppSeal.unsealWith(AppSealKeyring.installed()!!.unsealCipher())
        assertFalse(AppSeal.isSealed)
    }

    @Test
    fun startAfterTheScreenLockWasRemovedAndSetAgainRewrapsAndResumes() {
        earlierProcess()
        FakeAndroidKeyStore.keys.remove(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS)

        assertTrue(AppSeal.resumeAtLaunch(AppSealKeyring(dir, bootCount = { 1 }), 1, sealOnReboot = false))
        assertFalse(AppSeal.isSealed)
        assertTrue(AppSeal.seal(SealReason.ACTION))
        AppSeal.unsealWith(AppSealKeyring.installed()!!.unsealCipher())
        assertFalse(AppSeal.isSealed)
    }

    @Test
    fun timeoutOffNeverSeals() {
        AppSeal.start(AppSealState(clock = { now }, bootCount = { 1 }))
        AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { 1 }))
        now += TimeUnit.DAYS.toMillis(30)
        assertFalse(AppSeal.checkTimeout())
        assertFalse(AppSeal.isSealed)
    }

    @Test
    fun noKeyringOnDiskInstallsNothingAtStart() {
        assertFalse(AppSeal.resumeAtLaunch(AppSealKeyring(dir, bootCount = { 1 }), 1, false))
        assertNull(AppSealKeyring.installed())
        assertFalse(AppSeal.isSealed)
    }

    @Test
    fun firstStartWithScreenLockCreatesAndInstallsUnsealed() {
        val keyring = AppSealKeyring(dir, bootCount = { 1 })
        assertTrue(AppSeal.createAtLaunch(keyring))
        assertSame(keyring, AppSealKeyring.installed())
        assertFalse(AppSeal.isSealed)
        assertFalse(AppSeal.state.isSealed)
    }

    /** A keyring created in an earlier process at boot 1, then the process ends. */
    private fun earlierProcess() {
        AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { 1 }))
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
    }

    @Test
    fun sameBootResumesUnsealed() {
        earlierProcess()
        assertTrue(AppSeal.resumeAtLaunch(AppSealKeyring(dir, bootCount = { 1 }), 1, sealOnReboot = false))
        assertFalse(AppSeal.isSealed)
    }

    @Test
    fun sameBootWithSealOnRebootStartsSealed() {
        earlierProcess()
        assertTrue(AppSeal.resumeAtLaunch(AppSealKeyring(dir, bootCount = { 1 }), 1, sealOnReboot = true))
        assertTrue(AppSeal.isSealed)
        assertTrue(AppSeal.state.isSealed)
    }

    @Test
    fun rebootWithSealOnRebootStartsSealed() {
        earlierProcess()
        assertTrue(AppSeal.resumeAtLaunch(AppSealKeyring(dir, bootCount = { 2 }), 2, sealOnReboot = true))
        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.REBOOT, AppSeal.state.reason)
    }

    @Test
    fun rebootWithSealOnRebootOffResumes() {
        earlierProcess()
        assertTrue(AppSeal.resumeAtLaunch(AppSealKeyring(dir, bootCount = { 2 }), 2, sealOnReboot = false))
        assertFalse(AppSeal.isSealed)
    }
}
