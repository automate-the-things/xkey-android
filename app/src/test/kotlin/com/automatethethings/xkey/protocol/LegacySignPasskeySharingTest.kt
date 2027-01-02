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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.os.Looper
import android.util.Log
import androidx.biometric.BiometricManager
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
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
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
        keyDao = mockk(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } answers { rows[firstArg()] }
        coEvery { keyDao.getAll() } answers { rows.values.toList() }
        grants = mockk(relaxed = true)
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
        every { keystore.listCredentials() } returns listOf(PRIVATE_ID, SELECTED_ID, SHARED_ID, LEGACY_ID, SYNCED_ID)

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = SessionAuthManager(clock = { 0L }),
            // A paired desktop that needs no device attestation for key use.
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
        releaseMocks()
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

    // getInfo must not count, and so reveal, a passkey this peer may not use:
    // its count is the length of the list legacy listKeys names.
    @Test
    fun `getInfo counts the credentials legacy listKeys names and no other`() = runTest {
        val response = call(MethodNames.LIST_KEYS, JSONObject())
        assertNull(response.error)
        val listed = response.result!!.getJSONArray("credentials").length()

        assertEquals("listKeys count is not the length of its list", listed, response.result!!.getInt("count"))
        assertEquals("getInfo counts credentials listKeys does not name", listed, currentCredentials())
        assertEquals("getInfo counts a passkey this peer may not use", 3, currentCredentials())
    }

    @Test
    fun `getInfo counts a selected-peers passkey once it is granted to this peer`() = runTest {
        coEvery { grants.isPeerGranted(SELECTED_ID, PEER) } returns true

        assertEquals(listKeys().size, currentCredentials())
        assertEquals(4, currentCredentials())
    }

    @Test
    fun `local getCapabilities counts the keys local listKeys names and no other`() = runTest {
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns mockk(relaxed = true)
        val response = call(MethodNames.LOCAL_GET_CAPABILITIES, JSONObject())
        assertNull(response.error)

        assertEquals(
            "getCapabilities counts keys local listKeys does not name",
            localListKeys().size,
            response.result!!.getInt("currentKeyCount")
        )
        assertEquals("getCapabilities counts a passkey this peer may not use", 2, response.result!!.getInt("currentKeyCount"))
    }

    @Test
    fun `the capability answer says attestation and key agreement are supported`() = runTest {
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns mockk(relaxed = true)
        val response = call(MethodNames.LOCAL_GET_CAPABILITIES, JSONObject())
        assertNull(response.error)

        assertEquals(true, response.result!!.get("supportsAttestation"))
        assertEquals(true, response.result!!.get("supportsECDH"))
    }

    /** API 31 is the app's minimum, so the answer depends on no version. */
    @Test
    fun `ECDH is supported from API 31`() = runTest {
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns mockk(relaxed = true)
        val response = call(MethodNames.LOCAL_GET_CAPABILITIES, JSONObject())
        assertNull(response.error)

        assertEquals(true, response.result!!.get("supportsECDH"))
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

    // A key with no row is used only in a class that legitimately has none:
    // a credential the legacy generateKey made. A general key with no row is
    // an orphan (its row was never written, or is gone) and has no sharing
    // policy to read, so it is refused.
    @Test
    fun `a general key with no row is refused to legacy sign`() = runTest {
        every { keystore.soleKind(ORPHAN_ID) } returns UserKeyKind.GENERAL

        val response = sign(ORPHAN_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(ORPHAN_ID)
    }

    // A passkey the credential provider made whose key row was not written
    // (that write is not fatal there) is still a passkey bound to a relying
    // party: with no row there is no sharing policy that admits a peer.
    @Test
    fun `a passkey credential whose row is missing is refused to legacy sign and not listed`() = runTest {
        metadata[UNROWED_ID] = CredentialMetadataEntity(
            credentialId = UNROWED_ID, rpId = "example.com", rpName = "Example", userId = "u1",
            userName = "user@example.com", userDisplayName = "User", publicKeyCose = ByteArray(77) { 1 }
        )
        every { keystore.listCredentials() } returns listOf(LEGACY_ID, UNROWED_ID)

        val response = sign(UNROWED_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(UNROWED_ID)
        val listed = listKeys()
        assertFalse("a passkey with no row is listed", UNROWED_ID in listed)
        assertTrue("the legacy credential is not listed", LEGACY_ID in listed)
    }

    // local.sign signs with general keys only: a passkey is made through
    // local.generateKey as a general key with a FIDO2 row, and its
    // assertions go only through the FIDO2 assertion path, which checks the
    // relying party, the flags and the counter. local.sign would sign
    // whatever authenticatorData the desktop chose.

    @Test
    fun `local sign refuses a private passkey`() = runTest {
        generalKeys()
        val response = localSign(PRIVATE_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(PRIVATE_ID)
    }

    @Test
    fun `local sign refuses a selected-peers passkey with no grant for this peer`() = runTest {
        generalKeys()
        val response = localSign(SELECTED_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(SELECTED_ID)
    }

    @Test
    fun `local sign refuses a selected-peers passkey granted to this peer`() = runTest {
        generalKeys()
        coEvery { grants.isPeerGranted(SELECTED_ID, PEER) } returns true
        val response = localSign(SELECTED_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(SELECTED_ID)
    }

    @Test
    fun `local sign refuses an all-peers passkey`() = runTest {
        generalKeys()
        val response = localSign(SHARED_ID)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNoSigning(SHARED_ID)
    }

    @Test
    fun `local sign still signs with a general signing key`() = runTest {
        generalKeys()
        rows[SIGNING_ID] = KeyEntity(
            id = SIGNING_ID.hashCode().toLong(), keyId = SIGNING_ID, keyType = KeyTypes.SIGNING,
            algorithm = "ES256", label = "signing", keySizeBits = 256, source = "local"
        )

        val response = localSign(SIGNING_ID)

        assertNull("a general signing key is refused: ${response.error?.message}", response.error)
    }

    @Test
    fun `local getPublicKey hides a private passkey as it hides an unknown key`() = runTest {
        generalKeys()
        val unknown = getPublicKey("no-such-key")
        val response = getPublicKey(PRIVATE_ID)

        assertEquals(ErrorCodes.KEY_NOT_FOUND, unknown.error?.code)
        assertEquals(unknown.error?.code, response.error?.code)
        assertEquals(unknown.error?.message?.replace("no-such-key", PRIVATE_ID), response.error?.message)
        coVerify(exactly = 0) { keystore.getPublicKeyDER(PRIVATE_ID, any(), any()) }
    }

    @Test
    fun `local getPublicKey hides an ungranted selected-peers passkey`() = runTest {
        generalKeys()
        val response = getPublicKey(SELECTED_ID)

        assertEquals(ErrorCodes.KEY_NOT_FOUND, response.error?.code)
        coVerify(exactly = 0) { keystore.getPublicKeyDER(SELECTED_ID, any(), any()) }
    }

    @Test
    fun `local getPublicKey exports a passkey this peer may use`() = runTest {
        generalKeys()
        coEvery { grants.isPeerGranted(SELECTED_ID, PEER) } returns true

        assertNull(getPublicKey(SHARED_ID).error)
        assertNull(getPublicKey(SELECTED_ID).error)
    }

    /** Every id here names a general key, as local.generateKey makes a passkey. */
    private fun generalKeys() {
        every { keystore.generalKeyExists(any()) } returns true
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.getPublicKeyDER(any(), any(), any()) } returns ByteArray(91) { 2 }
        every { keystore.publicKeyDERAt(any(), any()) } returns ByteArray(91) { 2 }
        coEvery { keystore.signApproved(any(), any(), any(), any()) } returns ByteArray(64) { 7 }
        coEvery { keystore.signApproved(any(), any(), any(), any(), any()) } returns ByteArray(64) { 7 }
    }

    private suspend fun localSign(id: String): Response = call(
        MethodNames.LOCAL_SIGN,
        JSONObject()
            .put("keyId", id)
            .put("data", Base64.getEncoder().encodeToString(ByteArray(32) { 1 }))
            .put("algorithm", "ES256")
            .put("userVerificationRequired", false)
    )

    private suspend fun getPublicKey(id: String): Response = call(
        MethodNames.LOCAL_GET_PUBLIC_KEY,
        JSONObject().put("keyId", id).put("format", ExportFormats.DER)
    )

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

    private suspend fun currentCredentials(): Int {
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any()) } returns mockk(relaxed = true)
        // getInfo names the device model, which the JVM stub leaves null.
        val model = Build.MODEL
        setBuildModel("Test phone")
        val response = try {
            call(MethodNames.GET_INFO, null)
        } finally {
            setBuildModel(model)
        }
        assertNull(response.error)
        return response.result!!.getInt("currentCredentials")
    }

    /** Build.MODEL is a static final field: plain reflection cannot set it on this JVM. */
    private fun setBuildModel(value: String?) {
        val field = Build::class.java.getField("MODEL")
        val unsafeClass = Class.forName("sun.misc.Unsafe")
        val unsafe = unsafeClass.getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null)
        val base = unsafeClass.getMethod("staticFieldBase", java.lang.reflect.Field::class.java).invoke(unsafe, field)
        val offset = unsafeClass.getMethod("staticFieldOffset", java.lang.reflect.Field::class.java).invoke(unsafe, field)
        unsafeClass.getMethod("putObject", Any::class.java, Long::class.javaPrimitiveType, Any::class.java)
            .invoke(unsafe, base, offset, value)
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
        const val SIGNING_ID = "general-signing"
        const val ORPHAN_ID = "orphan-general"
        const val UNROWED_ID = "passkey-unrowed"
    }
}
