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
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKey
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import com.automatethethings.xkey.testing.releaseMocks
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
import java.security.KeyStore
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
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The enterprise policy's sharing and export locks over the handler:
 * `local.setKeyPolicy` to a sharing policy the policy does not list, and
 * `local.importSharedKey` releasing a software key's secret material when
 * export is forbidden, are refused with [ErrorCodes.OPERATION_DENIED] and
 * one POLICY_DENIED row; nothing is stored or sent.
 *
 * The database, the software key store and the Android edges are mocked,
 * as in [ImportSharedKeyRefusalTest].
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SharingExportPolicyTest {

    private lateinit var keyDao: KeyDao
    private lateinit var handler: RequestHandler
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)
    private val policies = mockk<KeyPolicyDao>(relaxed = true) {
        coEvery { deletion(any()) } returns null
        coEvery { policyRow(any()) } returns null
    }

    @get:Rule
    val tmp = TemporaryFolder()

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

        mockkStatic(android.util.Base64::class)
        every { android.util.Base64.encodeToString(any(), any()) } answers {
            Base64.getEncoder().encodeToString(firstArg<ByteArray>())
        }

        mockkObject(AuditLogger)
        every { AuditLogger["log"](any<AuditLogEntity>()) } returns Unit
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just runs

        keyDao = mockk(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns policies
        val grants = mockk<KeySharingPolicyDao>(relaxed = true)
        coEvery { grants.isKeySharedWithPeer(any(), any()) } returns false
        coEvery { grants.isPeerGranted(any(), any()) } returns false
        every { database.keySharingPolicyDao() } returns grants
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } returns false
        every { anyConstructed<SoftwareKeyStore>().put(any()) } just runs

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        com.automatethethings.xkey.crypto.PqcSoftwareKeyStore.clearSharedForTest()
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.NotPaired
        every { pairedDevices.lookupDevice(PEER) } returns DeviceLookup.Paired(PairedDeviceData(PEER, "Desktop", 0L))
        every { pairedDevices.isRevocationPending(any()) } returns false
        every { pairedDevices.isDeviceKnown(any()) } answers { firstArg<String>() == PEER }

        val keystoreManager = mockk<KeystoreManager>(relaxed = true)
        every { keystoreManager.getPublicKeyPEM(any(), any(), any()) } returns null
        every { keystoreManager.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystoreManager.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        handler = RequestHandler(
            context = context,
            keystoreManager = keystoreManager,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices
        )
        handler.setConnectedDevicePublicKeyHex(PEER)
        handler.enterprisePolicy = policy
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
        com.automatethethings.xkey.crypto.PqcSoftwareKeyStore.clearSharedForTest()
    }

    // --- sharing ----------------------------------------------------

    @Test
    fun anUnlistedSharingPolicyIsRefused() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowedSharingPolicies = listOf("PRIVATE")))
        coEvery { keyDao.getByKeyId(KEY_ID) } returns row(SharingPolicyType.PRIVATE)

        val response = setKeyPolicy(shareable = true)

        val reason = "enterprise policy does not allow sharing policy ALL_PEERS"
        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals(reason, response.error?.message)
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logPolicyDenied(any(), any(), PEER, any(), reason, MethodNames.LOCAL_SET_KEY_POLICY)
        }
        coVerify(exactly = 0) { policies.setKeyPolicy(any(), any()) }
        coVerify(exactly = 0) { policies.putPolicyRow(any()) }
    }

    @Test
    fun anUnreadablePolicyKeepsKeysPrivate() = runTest {
        policy.value = EffectivePolicy.Unreadable
        coEvery { keyDao.getByKeyId(KEY_ID) } returns row(SharingPolicyType.PRIVATE)

        val response = setKeyPolicy(shareable = true)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals("enterprise policy unreadable: keys stay private", response.error?.message)
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { policies.setKeyPolicy(any(), any()) }
    }

    // --- export -----------------------------------------------------

    @Test
    fun aForbiddenExportSendsNoMaterial() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowKeyExport = false))
        givenSoftwareKey()

        val bytes = served()
        val response = Response.fromJson(bytes)

        val reason = "enterprise policy does not allow key export"
        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals(reason, response.error?.message)
        assertNull(response.result)
        assertFalse("material in the refusal", Base64.getEncoder().encodeToString(secret()) in String(bytes))
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
        verify(exactly = 1) {
            AuditLogger.logPolicyDenied(any(), any(), PEER, any(), reason, MethodNames.LOCAL_IMPORT_SHARED_KEY)
        }
    }

    @Test
    fun anAllowedExportSendsTheMaterial() = runTest {
        policy.value = applied(PhonePolicy(phoneAllowKeyExport = true))
        givenSoftwareKey()

        val response = Response.fromJson(served())

        assertEquals(Base64.getEncoder().encodeToString(secret()), response.result!!.getString("wrapped_key"))
        verify(exactly = 0) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    // --- helpers ----------------------------------------------------

    private suspend fun setKeyPolicy(shareable: Boolean): Response = Response.fromJson(
        handler.handleRawRequest(
            Request(
                id = 1,
                method = MethodNames.LOCAL_SET_KEY_POLICY,
                params = JSONObject().put("keyId", KEY_ID).put("shareable", shareable)
            ).toJson(),
            SessionBindingProvider { null },
            PEER
        )
    )

    private fun givenSoftwareKey() {
        every { anyConstructed<SoftwareKeyStore>().get(KEY_ID) } answers {
            SoftwareKey(
                keyId = KEY_ID,
                algorithm = "AES",
                keyType = "symmetric",
                keySize = 256,
                exportable = true,
                shareable = true,
                material = secret()
            )
        }
        coEvery { keyDao.getByKeyId(KEY_ID) } returns row(SharingPolicyType.ALL_PEERS)
    }

    private fun row(policy: SharingPolicyType) = KeyEntity(
        keyId = KEY_ID,
        keyType = "symmetric",
        algorithm = "AES",
        label = KEY_ID,
        keySizeBits = 256,
        exportable = true,
        shareable = policy != SharingPolicyType.PRIVATE,
        sharingPolicy = policy,
        source = "software"
    )

    private suspend fun served(): ByteArray = com.automatethethings.xkey.remote.SharePermissionLedger.withReplyScope {
        withContext(RequestHandler.servedConnection(SessionBindingProvider { null }, PEER, "test:connection")) {
            handler.handleRawRequest(
                Request(
                    id = 1,
                    method = MethodNames.LOCAL_IMPORT_SHARED_KEY,
                    params = JSONObject().put("key_id", KEY_ID)
                ).toJson()
            )
        }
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
            phone = phone,
        )
    )

    private companion object {
        const val KEY_ID = "shared-sym"
        const val PEER = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"

        fun secret() = ByteArray(32) { (0x40 + it).toByte() }
    }
}
