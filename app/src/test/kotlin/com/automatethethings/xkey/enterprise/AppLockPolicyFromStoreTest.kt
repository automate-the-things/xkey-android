// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.app.Application
import android.content.Context
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.settings.AppLockSettingsData
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.settings.EffectiveAppLockSettings
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.mockk
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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

/**
 * A signed policy applied to the real [EnterprisePolicyStore] reaches the app
 * lock settings in force through [AppLockPolicySource]: the four fields
 * tighten the user's settings without rewriting them, a later policy takes
 * effect while the settings are collected, and a store that no longer opens
 * gives the strictest values.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockPolicyFromStoreTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private val job = Job()
    private lateinit var policyFile: File
    private lateinit var settingsFile: File

    private object NoAudit : PolicyAuditSink {
        override fun applied(
            serial: Long,
            orgId: String,
            source: PolicySourceKind,
            keyId: String,
            origin: String?,
        ) = Unit

        override fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?, origin: String?) = Unit

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) = Unit
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        holder<AuditLogDao>("daoRef").set(mockk<AuditLogDao>(relaxed = true))
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        policyFile = File(tmp.newFolder("policy"), EnterprisePolicyStore.FILE_NAME)
        settingsFile = File(tmp.newFolder("settings"), "app_lock_settings.preferences_pb")
    }

    @After
    fun tearDown() {
        runBlocking { job.cancelAndJoin() }
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun store() = EnterprisePolicyStore(policyFile, clock, NoAudit)

    /** One repository over one settings file, reading the policy in force from [store]. */
    private fun repository(store: EnterprisePolicyStore): AppLockSettingsRepository {
        val dataStore = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { settingsFile }
        return AppLockSettingsRepository(dataStore, policyFlow = AppLockPolicySource.policies(context) { store })
    }

    /** A policy file signed by the security officer key, setting the four app lock fields. */
    private fun appLockPolicy(serial: Long, allowRequestsWhileLocked: Boolean): ByteArray = sign(
        payload(
            serial,
            extra = "\"phone_max_idle_timeout\":\"5m\"," +
                "\"phone_seal_timeout\":\"1h30m\"," +
                "\"phone_lock_on_screen_off\":true," +
                "\"phone_allow_requests_while_locked\":$allowRequestsWhileLocked",
        ),
        soKey,
    )

    private fun EnterprisePolicyStore.importNow(bytes: ByteArray): ApplyResult = runBlocking {
        applyPolicy(bytes, PolicySourceKind.USER_IMPORT, managedPin = null, offeredKey = spki(soKey))
    }

    private fun assertApplied(result: ApplyResult) =
        assertTrue("policy applied: $result", result is ApplyResult.Applied)

    private suspend fun AppLockSettingsRepository.userIdle30ScreenOffOff() {
        updateIdleTimeout(30)
        assertTrue(updateLockOnScreenOff(false))
    }

    private fun assertTightened(effective: EffectiveAppLockSettings, requestsAllowedWhileLocked: Boolean) {
        assertEquals(5, effective.idleTimeoutMinutes)
        assertEquals(5, effective.idleTimeoutCapMinutes)
        assertTrue(effective.lockOnScreenOff)
        assertTrue(effective.lockOnScreenOffForced)
        assertEquals(90L * 60 * 1000, effective.sealTimeoutMs)
        assertTrue("a timed seal also seals at boot", effective.sealOnReboot)
        assertEquals(requestsAllowedWhileLocked, effective.requestsAllowedWhileLocked)
    }

    @Test
    fun emptyStoreKeepsUserSettings() = runBlocking {
        val repository = repository(store())
        repository.userIdle30ScreenOffOff()

        val effective = repository.getEffectiveSettings()

        assertEquals(30, effective.idleTimeoutMinutes)
        assertNull(effective.idleTimeoutCapMinutes)
        assertFalse(effective.lockOnScreenOff)
        assertFalse(effective.lockOnScreenOffForced)
        assertNull(effective.sealTimeoutMs)
        assertFalse(effective.sealOnReboot)
        assertFalse(effective.requestsAllowedWhileLocked)
    }

    @Test
    fun appliedPolicyTightensTheSettingsInForce() = runBlocking {
        val store = store()
        val repository = repository(store)
        repository.userIdle30ScreenOffOff()

        assertApplied(store.importNow(appLockPolicy(serial = 1, allowRequestsWhileLocked = false)))

        assertTightened(repository.getEffectiveSettings(), requestsAllowedWhileLocked = false)
        assertEquals(
            "the stored user values are not rewritten",
            AppLockSettingsData(idleTimeoutMinutes = 30, lockOnScreenOff = false),
            repository.settingsFlow.first(),
        )
    }

    @Test
    fun policyAppliedWhileCollectingTakesEffect() = runBlocking {
        val store = store()
        val repository = repository(store)
        repository.userIdle30ScreenOffOff()
        val values = Channel<EffectiveAppLockSettings>(Channel.UNLIMITED)
        val collector = launch(Dispatchers.IO) { repository.effectiveSettingsFlow.collect { values.send(it) } }
        try {
            val before = withTimeout(TIMEOUT_MS) { values.receive() }
            assertEquals(30, before.idleTimeoutMinutes)
            assertFalse(before.lockOnScreenOff)

            assertApplied(store.importNow(appLockPolicy(serial = 1, allowRequestsWhileLocked = false)))

            assertTightened(withTimeout(TIMEOUT_MS) { values.receive() }, requestsAllowedWhileLocked = false)
        } finally {
            collector.cancel()
        }
    }

    @Test
    fun requestsWhileLockedFollowThePolicy() = runBlocking {
        val store = store()
        val repository = repository(store)
        assertApplied(store.importNow(appLockPolicy(serial = 1, allowRequestsWhileLocked = false)))
        assertFalse(repository.getEffectiveSettings().requestsAllowedWhileLocked)

        assertApplied(store.importNow(appLockPolicy(serial = 2, allowRequestsWhileLocked = true)))

        assertTightened(repository.getEffectiveSettings(), requestsAllowedWhileLocked = true)
    }

    @Test
    fun unreadableStoreGivesStrictest() = runBlocking {
        assertApplied(store().importNow(appLockPolicy(serial = 1, allowRequestsWhileLocked = true)))
        val sealingKeys = FakeAndroidKeyStore.keys.keys
            .filter { it.startsWith(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX) }
        assertTrue("the store sealed its record", sealingKeys.isNotEmpty())
        sealingKeys.forEach { FakeAndroidKeyStore.keys.remove(it) }

        val reopened = store()
        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        val repository = repository(reopened)
        repository.updateIdleTimeout(30)

        val effective = repository.getEffectiveSettings()

        assertEquals(1, AppLockPolicySource.STRICTEST.maxIdleTimeoutMinutes)
        assertEquals(1, effective.idleTimeoutMinutes)
        assertTrue(effective.lockOnScreenOff)
        assertTrue(effective.lockOnScreenOffForced)
        assertNull(effective.sealTimeoutMs)
        assertTrue(effective.sealOnReboot)
        assertFalse(effective.requestsAllowedWhileLocked)
    }

    private companion object {
        const val TIMEOUT_MS = 10_000L
    }
}
