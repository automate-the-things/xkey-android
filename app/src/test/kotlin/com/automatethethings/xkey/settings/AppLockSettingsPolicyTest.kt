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
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.policy.SealTimeout
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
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
import org.robolectric.annotation.Config
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference

/**
 * [AppLockSettingsRepository.effectiveSettingsFlow] under an app lock policy:
 * the policy tightens the settings in force, never rewrites the stored user
 * values, and a screen-off "off" is refused while the policy forces it on.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockSettingsPolicyTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val inserted = mutableListOf<AuditLogEntity>()
    private val job = Job()
    private val policy = MutableStateFlow<AppLockPolicy?>(null)
    private lateinit var repository: AppLockSettingsRepository

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        val dao = mockk<AuditLogDao>(relaxed = true)
        coEvery { dao.insert(any()) } answers {
            inserted += firstArg<AuditLogEntity>()
            inserted.size.toLong()
        }
        holder<AuditLogDao>("daoRef").set(dao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        val file = tmp.newFile("app_lock_settings.preferences_pb").apply { delete() }
        val store = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
        repository = AppLockSettingsRepository(store, policyFlow = policy)
    }

    @After
    fun tearDown() {
        runBlocking { job.cancelAndJoin() }
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
    }

    @Test
    fun capBelowUserWins() = runBlocking {
        repository.updateIdleTimeout(30)
        policy.value = AppLockPolicy(maxIdleTimeout = Duration.ofMinutes(5))

        val effective = repository.getEffectiveSettings()
        assertEquals(5, effective.idleTimeoutMinutes)
        assertEquals(5, effective.idleTimeoutCapMinutes)
        assertEquals("the stored user value is not rewritten", 30, repository.getSettings().idleTimeoutMinutes)
    }

    @Test
    fun userBelowCapWins() = runBlocking {
        repository.updateIdleTimeout(3)
        policy.value = AppLockPolicy(maxIdleTimeout = Duration.ofMinutes(10))

        assertEquals(3, repository.getEffectiveSettings().idleTimeoutMinutes)
    }

    @Test
    fun capFlooredToWholeMinutes() = runBlocking {
        repository.updateIdleTimeout(30)
        policy.value = AppLockPolicy(maxIdleTimeout = Duration.ofSeconds(90))

        assertEquals(1, repository.getEffectiveSettings().idleTimeoutMinutes)
    }

    @Test
    fun noPolicyKeepsUserValue() = runBlocking {
        repository.updateIdleTimeout(20)
        repository.updateLockOnScreenOff(false)
        repository.updateSealTimeout(6)

        val effective = repository.getEffectiveSettings()
        assertEquals(repository.getSettings().effective(null), effective)
        assertEquals(20, effective.idleTimeoutMinutes)
        assertFalse(effective.lockOnScreenOff)
        assertEquals(Duration.ofHours(6).toMillis(), effective.sealTimeoutMs)
        assertFalse(effective.sealOnReboot)
        assertFalse(effective.requestsAllowedWhileLocked)
        assertNull(effective.idleTimeoutCapMinutes)
        assertFalse(effective.lockOnScreenOffForced)
    }

    @Test
    fun capRemovedRestoresUserValue() = runBlocking {
        repository.updateIdleTimeout(30)
        policy.value = AppLockPolicy(maxIdleTimeout = Duration.ofMinutes(5))
        assertEquals(5, repository.getEffectiveSettings().idleTimeoutMinutes)

        policy.value = null

        assertEquals(30, repository.getEffectiveSettings().idleTimeoutMinutes)
    }

    @Test
    fun forcedScreenOffIgnoresUserOff() = runBlocking {
        repository.updateLockOnScreenOff(false)
        policy.value = AppLockPolicy(lockOnScreenOff = true)

        val effective = repository.getEffectiveSettings()
        assertTrue(effective.lockOnScreenOff)
        assertTrue(effective.lockOnScreenOffForced)
        assertFalse("the stored user value is not rewritten", repository.getSettings().lockOnScreenOff)

        policy.value = AppLockPolicy(lockOnScreenOff = false)
        assertFalse("false in the policy forces nothing", repository.getEffectiveSettings().lockOnScreenOff)
    }

    @Test
    fun setScreenOffOffRefusedWhenForced() = runBlocking {
        policy.value = AppLockPolicy(lockOnScreenOff = true)
        inserted.clear()

        assertFalse(repository.updateLockOnScreenOff(false))

        assertTrue(repository.getSettings().lockOnScreenOff)
        assertEquals("a refused write is not audited", 0, inserted.size)
        assertTrue("turning it on is still stored", repository.updateLockOnScreenOff(true))

        policy.value = null
        assertTrue(repository.updateLockOnScreenOff(false))
        assertFalse(repository.getSettings().lockOnScreenOff)
    }

    @Test
    fun policySealShorterThanUserWins() = runBlocking {
        repository.updateSealTimeout(2)
        policy.value = AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofMinutes(45)))

        assertEquals(Duration.ofMinutes(45).toMillis(), repository.getEffectiveSettings().sealTimeoutMs)
        assertEquals("the stored user value is not rewritten", 2, repository.getSettings().sealTimeoutHours)

        policy.value = AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofHours(5)))
        assertEquals("the user's shorter timeout wins", Duration.ofHours(2).toMillis(), repository.getEffectiveSettings().sealTimeoutMs)

        repository.updateSealTimeout(null)
        assertEquals("a policy seal holds with the user's off", Duration.ofHours(5).toMillis(), repository.getEffectiveSettings().sealTimeoutMs)
    }

    @Test
    fun timedPolicySealSetsSealOnReboot() = runBlocking {
        assertFalse(repository.getSettings().sealOnReboot)

        policy.value = AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofHours(1)))
        assertTrue(repository.getEffectiveSettings().sealOnReboot)

        policy.value = AppLockPolicy(sealTimeout = SealTimeout.OnReboot)
        val onReboot = repository.getEffectiveSettings()
        assertTrue(onReboot.sealOnReboot)
        assertNull("on_reboot sets no idle seal", onReboot.sealTimeoutMs)

        policy.value = AppLockPolicy()
        assertFalse(repository.getEffectiveSettings().sealOnReboot)
        assertFalse("the stored user value is not rewritten", repository.getSettings().sealOnReboot)
    }

    @Test
    fun policySealValuesAreReportedApartFromTheUsers() = runBlocking {
        repository.updateSealTimeout(2)
        repository.updateSealOnReboot(true)
        policy.value = AppLockPolicy()
        val free = repository.getEffectiveSettings()
        assertNull("the user's own seal time is not the policy's", free.policySealTimeoutMs)
        assertFalse("the user's own switch is not forced", free.sealOnRebootForced)

        policy.value = AppLockPolicy(sealTimeout = SealTimeout.After(Duration.ofHours(5)))
        val timed = repository.getEffectiveSettings()
        assertEquals("the policy's time, also when the user's is shorter", Duration.ofHours(5).toMillis(), timed.policySealTimeoutMs)
        assertTrue(timed.sealOnRebootForced)

        policy.value = AppLockPolicy(sealTimeout = SealTimeout.OnReboot)
        val onReboot = repository.getEffectiveSettings()
        assertNull(onReboot.policySealTimeoutMs)
        assertTrue(onReboot.sealOnRebootForced)
    }

    @Test
    fun policyRequestsWhileLockedKeepsUnsetApartFromFalse() = runBlocking {
        assertNull(repository.getEffectiveSettings().policyRequestsWhileLocked)

        policy.value = AppLockPolicy()
        assertNull(repository.getEffectiveSettings().policyRequestsWhileLocked)

        policy.value = AppLockPolicy(allowRequestsWhileLocked = false)
        assertEquals(false, repository.getEffectiveSettings().policyRequestsWhileLocked)

        policy.value = AppLockPolicy(allowRequestsWhileLocked = true)
        assertEquals(true, repository.getEffectiveSettings().policyRequestsWhileLocked)
    }
}
