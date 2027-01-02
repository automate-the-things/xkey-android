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
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.PromptOwnership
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
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.ReleaseMocks
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * A signature reports the user as verified only on evidence: a prompt this
 * request completed, or a verification window or approved session the
 * session manager still holds. Where verification is required and there is
 * neither, the request prompts (or is refused), and a signature made without
 * a prompt never records an authentication.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LegacySignUserVerificationTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var sessions: SessionAuthManager
    private lateinit var handler: RequestHandler
    private var now = 1_000_000L

    /** The key pairs the Keystore holds, by the id a request names: each id has its own. */
    private val pairs: Map<String, KeyPair> = mapOf(CREDENTIAL to newPair(), GENERAL_KEY to newPair())

    /** The same pairs by the Keystore alias each is stored under. */
    private val pairsByAlias: Map<String, KeyPair> = mapOf(
        KeystoreManager.credentialAlias(CREDENTIAL) to pairs.getValue(CREDENTIAL),
        KeystoreManager.generalKeyAlias(GENERAL_KEY) to pairs.getValue(GENERAL_KEY)
    )

    /** Each use of the Keystore under a name it holds no key for, or of another key than the approved one. */
    private val wrongKeyUses = mutableListOf<String>()

    /** The pair under [alias]. The handler may turn the failure into an error response, so [tearDown] checks too. */
    private fun pairAt(alias: String): KeyPair =
        pairsByAlias[alias] ?: wrongKeyUse("no key is stored under the alias '$alias'")

    private fun wrongKeyUse(what: String): Nothing {
        wrongKeyUses += what
        throw AssertionError(what)
    }

    private fun newPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun ecSign(pair: KeyPair, jcaAlgorithm: String, data: ByteArray): ByteArray =
        Signature.getInstance(jcaAlgorithm).run {
            initSign(pair.private)
            update(data)
            sign()
        }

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
        val keys = mockk<KeyDao>(relaxed = true)
        coEvery { keys.getByKeyId(any()) } returns null
        coEvery { keys.getByKeyId(GENERAL_KEY) } returns KeyEntity(
            keyId = GENERAL_KEY, keyType = "signing", algorithm = "ES256",
            label = "", keySizeBits = 256, source = "local"
        )
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keys
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        // An unbound key: it signs without any prompt.
        keystore = mockk(relaxed = true)
        every { keystore.soleKind(CREDENTIAL) } returns UserKeyKind.CREDENTIAL
        every { keystore.soleKind(GENERAL_KEY) } returns UserKeyKind.GENERAL
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.generalKeyExists(GENERAL_KEY) } returns true
        every { keystore.hasSoftwareEd25519Key(any()) } returns false
        every { keystore.pqcSoftwareKeyRequiresUserAuth(any(), any()) } returns false
        every { keystore.isPerOperationKey(any()) } returns false
        every { keystore.publicKeyDERAt(any(), any()) } answers { pairAt(firstArg()).public.encoded }
        coEvery { keystore.signWithoutBiometric(any(), any(), any()) } answers {
            ecSign(pairAt(KeystoreManager.userKeyAlias(firstArg(), secondArg())), "SHA256withECDSA", thirdArg())
        }
        coEvery { keystore.signApproved(any(), any(), any(), any(), any()) } answers {
            val alias = firstArg<String>()
            val pair = pairAt(alias)
            if (!pair.public.encoded.contentEquals(secondArg<ByteArray>())) {
                wrongKeyUse("the key approved for the alias '$alias' is not the one stored there")
            }
            ecSign(pair, jcaAlgorithm = arg(3), data = thirdArg())
        }

        launcher = mockk(relaxed = true)
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } returns Unit

        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { deviceName } returns "Desktop"
                every { requireAttestationForKeyUse } returns false
            }
        )
        sessions = SessionAuthManager(clock = { now })
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = launcher,
            sessionAuthManager = sessions,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).also { it.setConnectedDevicePublicKeyHex(PEER) }
        settings(BiometricAuthMode.TIME_WINDOW)
    }

    @After
    fun tearDown() {
        PromptOwnership.process.forgetSettled()
        Dispatchers.resetMain()
        assertEquals("uses of a key no request named", emptyList<String>(), wrongKeyUses)
    }

    @Test
    fun `with no valid window an unbound key is signed only after a prompt`() = runTest {
        val result = okSign(sign(uvRequired = true))

        coVerify(exactly = 1) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { keystore.signWithoutBiometric(any(), any(), any()) }
        assertTrue(result.getBoolean("userVerified"))
    }

    @Test
    fun `with no valid window a refused prompt signs nothing`() = runTest {
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws
            IllegalStateException("prompt refused")

        val response = sign(uvRequired = true)

        assertNotNull("a refused prompt must not sign", response.error)
        coVerify(exactly = 0) { keystore.signWithoutBiometric(any(), any(), any()) }
        coVerify(exactly = 0) { keystore.signApproved(any(), any(), any(), any(), any()) }
        assertTrue("no authentication recorded", stillRequiresVerification())
    }

    @Test
    fun `a legacy signature with no prompt and no valid window is not reported verified`() = runTest {
        val result = okSign(sign(uvRequired = false))

        assertFalse("reported verified with no evidence", result.getBoolean("userVerified"))
        coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
        assertTrue("a silent signature recorded an authentication", stillRequiresVerification())
    }

    @Test
    fun `a local sign with no prompt and no valid window is not reported verified`() = runTest {
        val result = okLocalSign(localSign(uvRequired = false))

        assertFalse("reported verified with no evidence", result.getBoolean("userVerified"))
        coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
        assertTrue("a silent signature recorded an authentication", stillRequiresVerification())
    }

    @Test
    fun `within a valid window a legacy signature stands without a prompt and is verified`() = runTest {
        sessions.recordAuthentication(SESSION)

        val result = okSign(sign(uvRequired = true))

        assertTrue(result.getBoolean("userVerified"))
        coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `within a valid window a local sign is verified`() = runTest {
        sessions.recordAuthentication(SESSION)

        assertTrue(okLocalSign(localSign(uvRequired = false)).getBoolean("userVerified"))
    }

    @Test
    fun `a local sign that prompts is verified`() = runTest {
        val result = okLocalSign(localSign(uvRequired = true))

        coVerify(exactly = 1) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
        assertTrue(result.getBoolean("userVerified"))
    }

    @Test
    fun `an unapproved session prompts before it signs`() = runTest {
        settings(BiometricAuthMode.PER_SESSION)

        val result = okSign(sign(uvRequired = true))

        coVerify(exactly = 1) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
        assertTrue(result.getBoolean("userVerified"))
    }

    @Test
    fun `a local sign that needs verification with nothing to prompt is refused`() = runTest {
        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { requireAttestationForKeyUse } returns false
            }
        )
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = null,
            sessionAuthManager = sessions,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).also { it.setConnectedDevicePublicKeyHex(PEER) }
        settings(BiometricAuthMode.TIME_WINDOW)

        val response = localSign(uvRequired = true)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        coVerify(exactly = 0) { keystore.signApproved(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { keystore.signWithoutBiometric(any(), any(), any()) }
    }

    @Test
    fun `with verification disabled a signature is not reported verified`() = runTest {
        handler.updateSettings(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED, authMode = BiometricAuthMode.TIME_WINDOW)
        )

        assertFalse(okSign(sign(uvRequired = true)).getBoolean("userVerified"))
        coVerify(exactly = 0) { launcher.requestAuthentication(any(), any(), any(), any(), any()) }
    }

    private fun settings(mode: BiometricAuthMode) = handler.updateSettings(
        BiometricSettingsData(uvPolicy = UserVerificationPolicy.REQUIRED, authMode = mode)
    )

    private fun stillRequiresVerification(): Boolean = sessions.isBiometricRequired(
        BiometricSettingsData(uvPolicy = UserVerificationPolicy.REQUIRED, authMode = BiometricAuthMode.TIME_WINDOW),
        SESSION
    )

    /** The result of a [sign] response: signed by the credential's key over the hash. */
    private fun okSign(response: Response): JSONObject = ok(response, CREDENTIAL, DATA_HASH)

    /** The result of a [localSign] response: signed by the general key over the data. */
    private fun okLocalSign(response: Response): JSONObject = ok(response, GENERAL_KEY, TO_SIGN)

    /** The result of [response], whose signature over [signedData] is by the key of the id [named] in the request. */
    private fun ok(response: Response, named: String, signedData: ByteArray): JSONObject {
        assertNull("refused: ${response.error?.message}", response.error)
        val result = response.result!!
        val verifies = Signature.getInstance("SHA256withECDSA").run {
            initVerify(pairs.getValue(named).public)
            update(signedData)
            verify(Base64.getDecoder().decode(result.getString("signature")))
        }
        assertTrue("the signature is not by the key '$named' over the data to sign", verifies)
        return result
    }

    private suspend fun call(method: String, params: JSONObject): Response {
        val raw = withContext(
            RequestHandler.servedConnection(SessionBindingProvider { null }, PEER, SESSION)
        ) {
            handler.handleRawRequest(Request(id = 1, method = method, params = params).toJson())
        }
        return Response.fromJson(raw)
    }

    private suspend fun sign(uvRequired: Boolean): Response = call(
        MethodNames.SIGN,
        JSONObject()
            .put("credentialId", CREDENTIAL)
            .put("dataHash", Base64.getEncoder().encodeToString(DATA_HASH))
            .put("userVerificationRequired", uvRequired)
    )

    private suspend fun localSign(uvRequired: Boolean): Response = call(
        MethodNames.LOCAL_SIGN,
        JSONObject()
            .put("keyId", GENERAL_KEY)
            .put("data", Base64.getEncoder().encodeToString(TO_SIGN))
            .put("algorithm", "ES256")
            .put("userVerificationRequired", uvRequired)
    )

    private companion object {
        const val PEER = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        const val SESSION = "usb:one"
        const val CREDENTIAL = "legacy-credential"
        const val GENERAL_KEY = "general-signing-key"

        /** What [sign] and [localSign] ask to have signed. */
        val DATA_HASH = ByteArray(32) { 1 }
        val TO_SIGN = "to sign".toByteArray()
    }
}
