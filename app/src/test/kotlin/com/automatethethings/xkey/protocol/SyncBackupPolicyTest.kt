// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.backup.BackupStore
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.sync.SyncEngine
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import io.mockk.verify
import java.io.File
import java.time.Instant
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The enterprise policy's store-sync and desktop-backup locks over the
 * handler: `local.syncTrustStore`, `local.syncOATH` and `local.syncPasswords`
 * when `phone_allow_store_sync` is false, and `local.createBackup` (and
 * [BackupStore.store] itself) when `phone_allow_desktop_backup` is false, are
 * refused with [ErrorCodes.OPERATION_DENIED] and one POLICY_DENIED row;
 * nothing is merged, gathered, sent or stored. An unreadable policy refuses
 * both.
 *
 * [SyncEngine] is a constructor mock, as in [SyncAuditTest]; backups go to a
 * temporary files directory.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SyncBackupPolicyTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var context: Context
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)

        mockkObject(AuditLogger)
        every { AuditLogger["log"](any<AuditLogEntity>()) } returns Unit
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just runs

        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)

        mockkConstructor(SyncEngine::class)
        coEvery { anyConstructed<SyncEngine>().markSynced() } returns Unit
        coEvery { anyConstructed<SyncEngine>().mergeCertificates(any()) } returns
            SyncEngine.CertCounts(added = 1, skipped = 0)
        coEvery { anyConstructed<SyncEngine>().gatherCertificates() } returns
            JSONArray().put(JSONObject().put("pem", CERT))
        coEvery { anyConstructed<SyncEngine>().mergeOath(any()) } returns
            SyncEngine.ItemCounts(added = 1, updated = 0, skipped = 0)
        coEvery { anyConstructed<SyncEngine>().gatherOath() } returns
            JSONArray().put(JSONObject().put("id", "o1").put("secret", SECRET))
        coEvery { anyConstructed<SyncEngine>().mergePasswords(any()) } returns
            SyncEngine.ItemCounts(added = 1, updated = 0, skipped = 0)
        coEvery { anyConstructed<SyncEngine>().gatherPasswords() } returns
            JSONArray().put(JSONObject().put("id", "p1").put("password", SECRET))

        Dispatchers.setMain(UnconfinedTestDispatcher())

        context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.NotPaired
        every { pairedDevices.lookupDevice(PEER) } returns
            DeviceLookup.Paired(PairedDeviceData(PEER, "Desktop", 0L))

        handler = RequestHandler(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices
        )
        handler.setConnectedDevicePublicKeyHex(PEER)
        handler.enterprisePolicy = policy
        // The app lock starts locked, and locked it refuses these requests.
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    // --- store sync -------------------------------------------------

    @Test
    fun aForbiddenTrustStoreSyncMergesAndSendsNothing() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowStoreSync = false))

        val raw = call(MethodNames.LOCAL_SYNC_TRUST_STORE, JSONObject().put("certificates", JSONArray()))

        assertRefused(raw, SYNC_REASON, MethodNames.LOCAL_SYNC_TRUST_STORE)
        assertFalse("certificate in the refusal", CERT in raw)
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().mergeCertificates(any()) }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().gatherCertificates() }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().markSynced() }
        verify(exactly = 0) {
            AuditLogger.logTrustStoreSyncPerformed(any(), any(), any(), any(), any(), any(), any(), any(), any())
        }
    }

    @Test
    fun aForbiddenOathSyncMergesAndSendsNothing() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowStoreSync = false))

        val raw = call(MethodNames.LOCAL_SYNC_OATH, JSONObject().put("credentials", JSONArray()))

        assertRefused(raw, SYNC_REASON, MethodNames.LOCAL_SYNC_OATH)
        assertFalse("secret in the refusal", SECRET in raw)
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().mergeOath(any()) }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().gatherOath() }
        verify(exactly = 0) {
            AuditLogger.logOathSyncPerformed(any(), any(), any(), any(), any(), any(), any(), any(), any())
        }
    }

    @Test
    fun aForbiddenPasswordSyncMergesAndSendsNothing() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowStoreSync = false))

        val raw = call(MethodNames.LOCAL_SYNC_PASSWORDS, JSONObject().put("passwords", JSONArray()))

        assertRefused(raw, SYNC_REASON, MethodNames.LOCAL_SYNC_PASSWORDS)
        assertFalse("password in the refusal", SECRET in raw)
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().mergePasswords(any()) }
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().gatherPasswords() }
        verify(exactly = 0) {
            AuditLogger.logPasswordSyncPerformed(any(), any(), any(), any(), any(), any(), any(), any(), any())
        }
    }

    @Test
    fun anUnreadablePolicyRefusesStoreSync() = runTest {
        policy.value = EffectivePolicy.Unreadable

        val raw = call(MethodNames.LOCAL_SYNC_OATH, JSONObject().put("credentials", JSONArray()))

        assertRefused(raw, "enterprise policy unreadable: store sync refused", MethodNames.LOCAL_SYNC_OATH)
        coVerify(exactly = 0) { anyConstructed<SyncEngine>().mergeOath(any()) }
    }

    @Test
    fun anAllowedStoreSyncStillRuns() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowStoreSync = true))

        val response = Response.fromJson(
            call(MethodNames.LOCAL_SYNC_OATH, JSONObject().put("credentials", JSONArray())).toByteArray()
        )

        assertNull(response.error)
        coVerify(exactly = 1) { anyConstructed<SyncEngine>().mergeOath(any()) }
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    // --- desktop backup ---------------------------------------------

    @Test
    fun aForbiddenBackupStoresNothing() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowDesktopBackup = false))

        val raw = call(MethodNames.LOCAL_CREATE_BACKUP, JSONObject().put("backup_data", PAYLOAD_B64))

        assertRefused(raw, BACKUP_REASON, MethodNames.LOCAL_CREATE_BACKUP)
        assertNoBackupStored()
        verify(exactly = 0) { AuditLogger.logBackupCreated(any(), any(), any(), any()) }
    }

    @Test
    fun anUnreadablePolicyRefusesBackup() = runTest {
        policy.value = EffectivePolicy.Unreadable

        val raw = call(MethodNames.LOCAL_CREATE_BACKUP, JSONObject().put("backup_data", PAYLOAD_B64))

        assertRefused(raw, "enterprise policy unreadable: desktop backup refused", MethodNames.LOCAL_CREATE_BACKUP)
        assertNoBackupStored()
    }

    @Test
    fun anAllowedBackupIsStored() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowDesktopBackup = true))

        val response = Response.fromJson(
            call(MethodNames.LOCAL_CREATE_BACKUP, JSONObject().put("backup_data", PAYLOAD_B64)).toByteArray()
        )

        assertNull(response.error)
        assertTrue("no backup stored", storedFiles().isNotEmpty())
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    @Test
    fun theBackupStoreItselfRefusesAForbiddenBackup() = runTest {
        val store = BackupStore(
            context,
            enterprisePolicy = MutableStateFlow(applied(PhonePolicy(phoneAllowDesktopBackup = false)))
        )

        try {
            store.store("", Base64.getDecoder().decode(PAYLOAD_B64))
            fail("a forbidden backup was stored")
        } catch (e: PolicyLockedException) {
            assertEquals(BACKUP_REASON, e.message)
        }
        assertNoBackupStored()
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    // --- helpers ----------------------------------------------------

    private fun assertRefused(raw: String, reason: String, method: String) {
        val response = Response.fromJson(raw.toByteArray())
        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals(reason, response.error?.message)
        assertNull(response.result)
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), PEER, any(), reason, method) }
    }

    private fun storedFiles(): List<File> =
        File(tmp.root, "backups").walkTopDown().filter { it.isFile }.toList()

    private fun assertNoBackupStored() {
        assertEquals("backup written", emptyList<File>(), storedFiles())
    }

    private suspend fun call(method: String, params: JSONObject): String =
        withContext(RequestHandler.servedConnection(SessionBindingProvider { null }, PEER, "test:connection")) {
            String(handler.handleRawRequest(Request(id = 1, method = method, params = params).toJson()))
        }

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = phone
        )
    )

    private companion object {
        val PEER = "bb22".repeat(16)
        const val CERT = "MIIBcertificatebody"
        const val SECRET = "JBSWY3DPEHPK3PXP"
        val PAYLOAD_B64: String = Base64.getEncoder().encodeToString(ByteArray(32) { (it * 7 + 3).toByte() })
        const val SYNC_REASON = "enterprise policy does not allow store sync"
        const val BACKUP_REASON = "enterprise policy does not allow desktop backup"
    }
}
