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
import android.content.SharedPreferences
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.policy.SealTimeout
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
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
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * The start-up copy of the seal values under an app lock policy: it holds the
 * values in force, so a policy seal on reboot or a timed policy seal starts
 * the app sealed after a reboot even with the user's seal on reboot off, and
 * removing the policy returns it to the user's values. The user's stored
 * values never change. The launch half runs [AppSealStartupValues.resumeAtLaunch],
 * the code `Application.onCreate` runs, with an injected boot count.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppSealStartupPolicyTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val job = Job()
    private val policy = MutableStateFlow<AppLockPolicy?>(null)
    private lateinit var dir: File
    private lateinit var prefs: SharedPreferences
    private lateinit var copy: AppSealStartupSettings
    private lateinit var repository: AppLockSettingsRepository

    private val onReboot = AppLockPolicy(sealTimeout = SealTimeout.OnReboot)
    private val after30Minutes = AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofMinutes(30)))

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
        dir = tmp.newFolder("app_seal")
        prefs = RuntimeEnvironment.getApplication()
            .getSharedPreferences("seal_startup_policy_test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        copy = AppSealStartupSettings(prefs)
        val file = File(tmp.root, "app_lock_settings.preferences_pb")
        val store = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
        repository = AppLockSettingsRepository(store, copy, policy)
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

    /** What the app's settings collector does on each change of the settings in force. */
    private fun followSettings() = runBlocking { copy.write(repository.getEffectiveSettings()) }

    /** A keyring created in an earlier process, in boot 1. */
    private fun earlierProcess() {
        AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { 1 }))
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
    }

    /** A launch in [boot] from the copy, as `Application.onCreate` runs it. */
    private fun launchIn(boot: Int) {
        val values = copy.read() ?: error("no start-up copy written")
        assertTrue(values.resumeAtLaunch(AppSealKeyring(dir, bootCount = { boot }), boot))
    }

    @Test
    fun policyOnRebootStartsSealedAfterRebootWithUserOff() = runBlocking {
        repository.updateSealOnReboot(false)
        policy.value = onReboot
        followSettings()

        assertEquals(true, copy.read()?.sealOnReboot)
        assertFalse(repository.getSettings().sealOnReboot)

        earlierProcess()
        launchIn(boot = 2)

        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.REBOOT, AppSeal.state.reason)
    }

    @Test
    fun timedPolicySealStartsSealedAfterRebootAndAppliesItsTimeout() = runBlocking {
        repository.updateSealOnReboot(false)
        policy.value = after30Minutes
        followSettings()

        val read = copy.read()
        assertEquals(true, read?.sealOnReboot)
        assertEquals(TimeUnit.MINUTES.toMillis(30), read?.sealTimeoutMs)
        assertEquals(AppLockSettingsData(), repository.getSettings())

        earlierProcess()
        launchIn(boot = 2)

        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.REBOOT, AppSeal.state.reason)
        assertEquals(TimeUnit.MINUTES.toMillis(30), AppSeal.sealTimeoutMs)
    }

    @Test
    fun aSaveUnderThePolicyWritesTheValuesInForce() = runBlocking {
        policy.value = onReboot
        repository.updateSealOnReboot(false)
        repository.updateSealTimeout(6)

        val read = copy.read()
        assertEquals(true, read?.sealOnReboot)
        assertEquals(TimeUnit.HOURS.toMillis(6), read?.sealTimeoutMs)
        assertFalse(repository.getSettings().sealOnReboot)
        assertEquals(6, repository.getSettings().sealTimeoutHours)
    }

    @Test
    fun removingThePolicyReturnsTheCopyToTheUserValues() = runBlocking {
        repository.updateSealOnReboot(false)
        repository.updateSealTimeout(4)
        policy.value = after30Minutes
        followSettings()
        assertEquals(true, copy.read()?.sealOnReboot)

        policy.value = null
        followSettings()

        val read = copy.read()
        assertEquals(false, read?.sealOnReboot)
        assertEquals(TimeUnit.HOURS.toMillis(4), read?.sealTimeoutMs)
        assertEquals(AppLockSettingsData(sealTimeoutHours = 4), repository.getSettings())

        earlierProcess()
        launchIn(boot = 2)

        assertFalse(AppSeal.isSealed)
    }

    @Test
    fun noPolicyAndUserOffResumesUnsealedAfterReboot() = runBlocking {
        repository.updateSealOnReboot(false)
        followSettings()

        earlierProcess()
        launchIn(boot = 2)

        assertFalse(AppSeal.isSealed)
    }

    @Test
    fun copyFromAnOlderVersionReadsItsWholeHours() {
        prefs.edit()
            .putInt("seal_timeout_hours", 3)
            .putBoolean("seal_on_reboot", true)
            .commit()

        val read = copy.read()
        assertEquals(TimeUnit.HOURS.toMillis(3), read?.sealTimeoutMs)
        assertEquals(true, read?.sealOnReboot)
    }

    @Test
    fun hourFieldHoldsTheTimeoutInForceInWholeHoursAtLeastOne() {
        policy.value = after30Minutes
        followSettings()
        assertEquals(1, prefs.getInt("seal_timeout_hours", -1))

        policy.value = null
        followSettings()
        assertEquals(0, prefs.getInt("seal_timeout_hours", -1))
        assertNull(copy.read()?.sealTimeoutMs)
    }
}
