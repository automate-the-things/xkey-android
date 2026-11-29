/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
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
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.unmockkAll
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
 * A paired desktop uses a passkey through the legacy `sign` and `listKeys`
 * methods only when the passkey's sharing policy lets that desktop use it,
 * as `local.listFido2Credentials` and `local.signFido2Assertion` decide.
 *
 * A passkey is a FIDO2 key row bound to a relying party. A credential the
 * legacy `generateKey` made has no row, or only the row a key sync writes
 * for it (FIDO2, no relying party), and stays the desktop's own key.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LegacySignPasskeySharingTest {

    private lateinit var keystore: KeystoreManager
    private lateinit var keyDao: KeyDao
    private lateinit var grants: KeySharingPolicyDao
    private lateinit var handler: RequestHandler
    private val rows = mutableMapOf<String, KeyEntity>()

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
        keyDao = mockk(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } answers { rows[firstArg()] }
        coEvery { keyDao.getAll() } answers { rows.values.toList() }
        grants = mockk(relaxed = true)
        coEvery { grants.isPeerGranted(any(), any()) } returns false
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keyDao
            every { keySharingPolicyDao() } returns grants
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
        every { keystore.listCredentials() } returns listOf(PRIVATE_ID, SELECTED_ID, SHARED_ID, LEGACY_ID, SYNCED_ID)

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = SessionAuthManager(clock = { 0L }),
        )
        handler.updateSettings(
            BiometricSettingsData(
                uvPolicy = UserVerificationPolicy.REQUIRED,
                authMode = BiometricAuthMode.TIME_WINDOW,
            )
        )

        rows[PRIVATE_ID] = passkey(PRIVATE_ID, SharingPolicyType.PRIVATE)
        rows[SELECTED_ID] = passkey(SELECTED_ID, SharingPolicyType.SELECTED_PEERS)
        rows[SHARED_ID] = passkey(SHARED_ID, SharingPolicyType.ALL_PEERS)
        // The row a key sync writes for a legacy credential: FIDO2, no relying party.
        rows[SYNCED_ID] = KeyEntity(
            keyId = SYNCED_ID, keyType = KeyTypes.FIDO2, algorithm = "ES256",
            label = "FIDO2 Credential", keySizeBits = 256, source = "local"
        )
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        unmockkAll()
    }

    @Test
    fun `a private passkey is refused to legacy sign before any signing`() = runTest {
        val response = sign(PRIVATE_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(PRIVATE_ID)
    }

    @Test
    fun `a selected-peers passkey with no grant for this peer is refused to legacy sign`() = runTest {
        val response = sign(SELECTED_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(SELECTED_ID)
    }

    @Test
    fun `legacy listKeys lists no passkey this peer may not use`() = runTest {
        val listed = listKeys()

        assertFalse("a private passkey is listed", PRIVATE_ID in listed)
        assertFalse("an ungranted selected-peers passkey is listed", SELECTED_ID in listed)
    }

    @Test
    fun `local listKeys lists no passkey this peer may not use`() = runTest {
        val listed = localListKeys()

        assertFalse("a private passkey is listed", PRIVATE_ID in listed)
        assertFalse("an ungranted selected-peers passkey is listed", SELECTED_ID in listed)
        assertTrue("an all-peers passkey is not listed", SHARED_ID in listed)
        assertTrue("a synced legacy credential is not listed", SYNCED_ID in listed)
    }

    @Test
    fun `a selected-peers passkey granted to this peer signs`() = runTest {
        coEvery { grants.isPeerGranted(SELECTED_ID, PEER) } returns true

        assertNull(sign(SELECTED_ID).error)
        assertTrue(SELECTED_ID in listKeys())
    }

    @Test
    fun `an all-peers passkey signs and is listed`() = runTest {
        assertNull(sign(SHARED_ID).error)
        assertTrue(SHARED_ID in listKeys())
    }

    @Test
    fun `a legacy credential with no row signs and is listed`() = runTest {
        assertNull(sign(LEGACY_ID).error)
        assertTrue(LEGACY_ID in listKeys())
    }

    @Test
    fun `a legacy credential with only a synced row signs and is listed`() = runTest {
        assertNull(sign(SYNCED_ID).error)
        assertTrue(SYNCED_ID in listKeys())
    }

    private fun assertNoSigning(id: String) {
        coVerify(exactly = 0) { keystore.signWithoutBiometric(id, any(), any()) }
        coVerify(exactly = 0) { keystore.signApproved(any(), any(), any(), any()) }
        coVerify(exactly = 0) { keystore.sign(id, any(), any(), any(), any(), any(), any()) }
    }

    private fun passkey(id: String, policy: SharingPolicyType) = KeyEntity(
        id = id.hashCode().toLong(),
        keyId = id,
        keyType = KeyTypes.FIDO2,
        algorithm = "ES256",
        label = "example.com",
        keySizeBits = 256,
        shareable = policy != SharingPolicyType.PRIVATE,
        sharingPolicy = policy,
        source = "local",
        rpId = "example.com",
        rpName = "Example",
        userName = "user@example.com"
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
        const val PRIVATE_ID = "passkey-private"
        const val SELECTED_ID = "passkey-selected"
        const val SHARED_ID = "passkey-shared"
        const val LEGACY_ID = "legacy-credential"
        const val SYNCED_ID = "legacy-synced"
    }
}
