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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.CredentialMetadataDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.CredentialMetadataEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * A FIDO2 key row that names no relying party is the row a key sync writes
 * for a credential the legacy generateKey made, and that credential stays
 * the desktop's own key. But the row alone does not say so: in a store
 * where the same key's credential metadata names a relying party, the key
 * is a passkey, and the RP-less row must not exempt it from the passkey's
 * sharing policy. Listing and signing both read the same decision.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class MixedStorePasskeyRowTest {

    private lateinit var keystore: KeystoreManager
    private lateinit var handler: RequestHandler
    private val rows = mutableMapOf<String, KeyEntity>()
    private val metadata = mutableMapOf<String, CredentialMetadataEntity>()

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

        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } returns null
        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } answers { rows[firstArg()] }
        coEvery { keyDao.getAll() } answers { rows.values.toList() }
        val grants = mockk<KeySharingPolicyDao>(relaxed = true)
        coEvery { grants.isPeerGranted(any(), any()) } returns false
        val credentials = mockk<CredentialMetadataDao>(relaxed = true)
        coEvery { credentials.getByCredentialId(any()) } answers { metadata[firstArg()] }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keyDao
            every { keySharingPolicyDao() } returns grants
            every { credentialMetadataDao() } returns credentials
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        keystore = mockk(relaxed = true)
        every { keystore.soleKind(any()) } returns UserKeyKind.CREDENTIAL
        coEvery { keystore.signWithoutBiometric(any(), any(), any()) } returns ByteArray(64) { 7 }
        every { keystore.listCredentials() } returns listOf(PRIVATE_ID, SELECTED_ID, LEGACY_ID)

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = SessionAuthManager(clock = { 0L }),
            pairedDeviceRepository = mockk<PairedDeviceRepository>(relaxed = true) {
                every { lookupDevice(any()) } returns DeviceLookup.Paired(
                    mockk<PairedDeviceData>(relaxed = true) {
                        every { deviceName } returns "Desktop"
                        every { requireAttestationForKeyUse } returns false
                    }
                )
            },
        )
        handler.updateSettings(
            BiometricSettingsData(
                uvPolicy = UserVerificationPolicy.REQUIRED,
                authMode = BiometricAuthMode.TIME_WINDOW,
            )
        )

        // The mixed store: RP-less FIDO2 rows whose keys' credential
        // metadata names a relying party.
        rows[PRIVATE_ID] = rpLessRow(PRIVATE_ID, SharingPolicyType.PRIVATE)
        metadata[PRIVATE_ID] = passkeyMetadata(PRIVATE_ID)
        rows[SELECTED_ID] = rpLessRow(SELECTED_ID, SharingPolicyType.SELECTED_PEERS)
        metadata[SELECTED_ID] = passkeyMetadata(SELECTED_ID)
        // A true legacy credential: the synced RP-less row, no metadata.
        rows[LEGACY_ID] = rpLessRow(LEGACY_ID, SharingPolicyType.PRIVATE)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun `an RP-less row of a passkey is refused to legacy sign`() = runTest {
        for (id in listOf(PRIVATE_ID, SELECTED_ID)) {
            val response = sign(id)

            assertEquals("legacy sign of $id", ErrorCodes.OPERATION_DENIED, response.error?.code)
            coVerify(exactly = 0) { keystore.signWithoutBiometric(id, any(), any()) }
            coVerify(exactly = 0) { keystore.sign(id, any(), any(), any(), any(), any(), any()) }
        }
    }

    @Test
    fun `an RP-less row of a passkey is not listed`() = runTest {
        val legacy = listKeys()
        val local = localListKeys()

        for (id in listOf(PRIVATE_ID, SELECTED_ID)) {
            assertFalse("legacy listKeys lists $id", id in legacy)
            assertFalse("local.listKeys lists $id", id in local)
        }
    }

    @Test
    fun `a true legacy row with no metadata keeps its exemption`() = runTest {
        assertNull(sign(LEGACY_ID).error)
        assertTrue("legacy listKeys lists the legacy credential", LEGACY_ID in listKeys())
        assertTrue("local.listKeys lists the legacy credential", LEGACY_ID in localListKeys())
    }

    private fun rpLessRow(id: String, policy: SharingPolicyType) = KeyEntity(
        id = id.hashCode().toLong(),
        keyId = id,
        keyType = KeyTypes.FIDO2,
        algorithm = "ES256",
        label = "FIDO2 Credential",
        keySizeBits = 256,
        shareable = policy != SharingPolicyType.PRIVATE,
        sharingPolicy = policy,
        source = "local"
    )

    private fun passkeyMetadata(id: String) = CredentialMetadataEntity(
        credentialId = id, rpId = "example.com", rpName = "Example", userId = "u1",
        userName = "user@example.com", userDisplayName = "User", publicKeyCose = ByteArray(77) { 1 }
    )

    private suspend fun call(method: String, params: JSONObject?): Response {
        val raw = withContext(
            RequestHandler.servedConnection(SessionBindingProvider { null }, PEER, "usb:one")
        ) {
            handler.handleRawRequest(Request(id = 1, method = method, params = params).toJson())
        }
        return Response.fromJson(raw)
    }

    private suspend fun sign(id: String): Response = call(
        MethodNames.SIGN,
        JSONObject()
            .put("credentialId", id)
            .put("dataHash", Base64.getEncoder().encodeToString(ByteArray(32) { 1 }))
            .put("userVerificationRequired", false)
    )

    private suspend fun listKeys(): List<String> {
        val response = call(MethodNames.LIST_KEYS, JSONObject())
        assertNull(response.error)
        val array = response.result!!.getJSONArray("credentials")
        return (0 until array.length()).map { array.getString(it) }
    }

    private suspend fun localListKeys(): List<String> {
        val response = call(MethodNames.LOCAL_LIST_KEYS, JSONObject())
        assertNull(response.error)
        val array = response.result!!.getJSONArray("keys")
        return (0 until array.length()).map { array.getJSONObject(it).getString("keyId") }
    }

    private companion object {
        const val PEER = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        const val PRIVATE_ID = "mixed-private"
        const val SELECTED_ID = "mixed-selected"
        const val LEGACY_ID = "legacy-synced"
    }
}
