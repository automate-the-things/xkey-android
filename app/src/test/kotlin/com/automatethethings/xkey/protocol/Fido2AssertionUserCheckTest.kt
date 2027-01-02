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
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.credential.UserVerificationCompliance
import com.automatethethings.xkey.crypto.BiometricRequiredException
import com.automatethethings.xkey.crypto.BiometricUnavailableException
import com.automatethethings.xkey.crypto.CryptoObjectSigner
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.CredentialMetadataDao
import com.automatethethings.xkey.storage.dao.KeyDao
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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Every `local.signFido2Assertion` takes its own phone prompt before its
 * authenticator data claims user presence or verification.
 *
 * The real [RequestHandler] runs over faked DAOs and a mocked Keystore; the
 * biometric launcher's prompts are the user check. The flags each assertion
 * claims are read from the authenticator data it returned.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class Fido2AssertionUserCheckTest {

    @Volatile private var metadataCount = 0L
    @Volatile private var keyCount = 0L

    /** The passkey row's sharing policy as stored now; a test may narrow it while a prompt waits. */
    @Volatile private var sharing = SharingPolicyType.ALL_PEERS

    /** Every input the faked signers were asked to sign. */
    private val signed = mutableListOf<ByteArray>()

    /** The key counter each key-bound prompt saw before and after its signed data was made. */
    private val countersAtTurn = mutableListOf<Pair<Long, Long>>()

    private lateinit var context: Context
    private lateinit var keystoreManager: KeystoreManager
    private lateinit var biometricLauncher: BiometricActivityLauncher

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

        mockkStatic(android.util.Base64::class)
        every { android.util.Base64.encodeToString(any(), any()) } answers {
            Base64.getUrlEncoder().withoutPadding().encodeToString(firstArg<ByteArray>())
        }

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        Dispatchers.setMain(UnconfinedTestDispatcher())

        mockkObject(AuditLogger)
        every {
            AuditLogger.logFido2Authentication(any(), any(), any(), any(), any(), any(), any(), any())
        } returns Unit

        val credentialDao = fakeCredentialDao()
        val keyDao = fakeKeyDao()
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { credentialMetadataDao() } returns credentialDao
            every { keyDao() } returns keyDao
            every { keyPolicyDao() } returns mockk<com.automatethethings.xkey.storage.dao.KeyPolicyDao>(relaxed = true) {
                io.mockk.coEvery { deletion(any()) } returns null
                io.mockk.coEvery { policyRow(any()) } returns null
            }
        }

        context = mockk(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        keystoreManager = mockk(relaxed = true)
        every { keystoreManager.soleKind(ID) } returns UserKeyKind.CREDENTIAL
        every { keystoreManager.resolveKeystoreAlias(ID, any()) } returns ALIAS
        every { keystoreManager.publicKeyDERAt(ALIAS, any()) } returns APPROVED_DER
        every { keystoreManager.keystorePublicKeyDERAt(ALIAS) } returns APPROVED_DER
        every { keystoreManager.recordedPublicKeyDERAt(ALIAS) } returns APPROVED_DER
        every { keystoreManager.isPerOperationKey(ALIAS) } returns false
        coEvery { keystoreManager.signApproved(ALIAS, APPROVED_DER, any(), any()) } answers {
            signed += thirdArg<ByteArray>()
            SIGNATURE
        }
        biometricLauncher = mockk(relaxed = true)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    // -----------------------------------------------------------------
    // No assertion claims presence without its own prompt
    // -----------------------------------------------------------------

    @Test
    fun anAssertionThatDoesNotRequireVerificationStillPromptsBeforeClaimingPresence() = runTest {
        val response = assertion(handler(), userVerificationRequired = false)

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertGenericPrompts(1)
        val flags = flagsOf(response)
        assertTrue("UP must follow the prompt", flags and UserVerificationCompliance.FLAG_UP != 0)
        assertTrue("the prompt verified the user", flags and UserVerificationCompliance.FLAG_UV != 0)
    }

    @Test
    fun aCancelledPromptSignsNothingAndLeavesTheCounterAlone() = runTest {
        keyCount = 5
        metadataCount = 5
        coEvery { biometricLauncher.requestAuthentication(any(), any(), any(), any(), any()) } throws
            UserCancelledException()

        val response = assertion(handler(), userVerificationRequired = false)

        assertEquals(ErrorCodes.USER_CANCELLED, response.error?.code)
        assertTrue("a cancelled prompt was signed", signed.isEmpty())
        assertEquals(5L, keyCount)
        assertEquals(5L, metadataCount)
    }

    @Test
    fun withNoPromptLauncherNoAssertionIsSigned() = runTest {
        keyCount = 5
        val handler = RequestHandler(
            context = context,
            keystoreManager = keystoreManager,
            biometricLauncher = null,
            sessionAuthManager = null
        )

        val response = assertion(handler, userVerificationRequired = false)

        assertNotNull("an assertion with no prompt must be an error", response.error)
        assertTrue("an unprompted assertion was signed", signed.isEmpty())
        assertEquals(5L, keyCount)
    }

    // -----------------------------------------------------------------
    // A cached session approval is no prompt for this assertion
    // -----------------------------------------------------------------

    @Test
    fun twoStrictAssertionsInOneApprovedSessionEachPromptAndClaimVerification() = runTest {
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(
            BiometricSettingsData(
                uvPolicy = UserVerificationPolicy.REQUIRED,
                authMode = BiometricAuthMode.PER_SESSION,
                strictUserVerification = true
            )
        )

        assertBothPromptAndVerify(handler)
    }

    @Test
    fun twoStrictAssertionsInsideAnOpenTimeWindowEachPromptAndClaimVerification() = runTest {
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(
            BiometricSettingsData(
                uvPolicy = UserVerificationPolicy.REQUIRED,
                authMode = BiometricAuthMode.TIME_WINDOW,
                timeWindowSeconds = 300,
                strictUserVerification = true
            )
        )

        assertBothPromptAndVerify(handler)
    }

    @Test
    fun aDisabledVerificationPolicyAsksOnlyForPresenceOnAPhoneWithNoBiometric() = runTest {
        noBiometric()
        coEvery { biometricLauncher.requestAccountChoice(any(), any(), any(), any(), any()) } returns 0
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED))

        val response = withConnection { assertion(handler, userVerificationRequired = false) }

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertGenericPrompts(0)
        assertPresencePrompts(1)
        val flags = flagsOf(response)
        assertTrue("user presence is claimed", flags and UserVerificationCompliance.FLAG_UP != 0)
        assertTrue("user verification is not claimed", flags and UserVerificationCompliance.FLAG_UV == 0)
    }

    @Test
    fun aDisabledVerificationPolicyWhosePresenceCheckIsCancelledSignsNothing() = runTest {
        noBiometric()
        coEvery { biometricLauncher.requestAccountChoice(any(), any(), any(), any(), any()) } returns null
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED))

        val response = withConnection { assertion(handler, userVerificationRequired = false) }

        assertNotNull("a cancelled presence check is refused", response.error)
        assertPresencePrompts(1)
        assertGenericPrompts(0)
    }

    @Test
    fun aDisabledVerificationPolicyStillVerifiesWhenTheRelyingPartyRequiresIt() = runTest {
        noBiometric()
        coEvery { biometricLauncher.requestAccountChoice(any(), any(), any(), any(), any()) } returns 0
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED))

        val response = withConnection { assertion(handler, userVerificationRequired = true) }

        assertNotNull("required verification with no biometric is refused", response.error)
        assertGenericPrompts(1)
        assertPresencePrompts(0)
    }

    @Test
    fun aDisabledVerificationPolicyWithStrictVerificationOffAsksOnlyForPresenceEvenWhenVerificationIsRequested() = runTest {
        noBiometric()
        coEvery { biometricLauncher.requestAccountChoice(any(), any(), any(), any(), any()) } returns 0
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED, strictUserVerification = false)
        )

        val response = withConnection { assertion(handler, userVerificationRequired = true) }

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertGenericPrompts(0)
        assertPresencePrompts(1)
        val flags = flagsOf(response)
        assertTrue("user presence is claimed", flags and UserVerificationCompliance.FLAG_UP != 0)
        assertTrue("user verification is not claimed", flags and UserVerificationCompliance.FLAG_UV == 0)
    }

    @Test
    fun aDisabledVerificationPolicyWithStrictVerificationOnFailsClosedWhenVerificationIsRequested() = runTest {
        noBiometric()
        coEvery { biometricLauncher.requestAccountChoice(any(), any(), any(), any(), any()) } returns 0
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED, strictUserVerification = true)
        )

        val response = withConnection { assertion(handler, userVerificationRequired = true) }

        assertNotNull("required verification with no biometric is refused", response.error)
        assertGenericPrompts(1)
        assertPresencePrompts(0)
        assertTrue("an unverified assertion was signed", signed.isEmpty())
    }

    @Test
    fun aDisabledVerificationPolicyWithStrictVerificationOffSignsNothingWhenPresenceIsCancelled() = runTest {
        keyCount = 4
        metadataCount = 4
        noBiometric()
        coEvery { biometricLauncher.requestAccountChoice(any(), any(), any(), any(), any()) } returns null
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(
            BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED, strictUserVerification = false)
        )

        val response = withConnection { assertion(handler, userVerificationRequired = true) }

        assertNotNull("a cancelled presence check is refused", response.error)
        assertPresencePrompts(1)
        assertGenericPrompts(0)
        assertTrue("a cancelled presence check was signed", signed.isEmpty())
        assertEquals(4L, keyCount)
        assertEquals(4L, metadataCount)
    }

    @Test
    fun aDisabledVerificationPolicyLeavesAPerOperationPasskeyOnItsKeyBoundPrompt() = runTest {
        perOperationKey()
        coEvery {
            biometricLauncher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } coAnswers {
            val data = secondArg<suspend () -> ByteArray>()()
            signed += data
            SIGNATURE
        }
        val handler = handler(SessionAuthManager(clock = { NOW }))
        handler.updateSettings(BiometricSettingsData(uvPolicy = UserVerificationPolicy.DISABLED))

        val response = withConnection { assertion(handler, userVerificationRequired = false) }

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertPresencePrompts(0)
        assertGenericPrompts(0)
        assertKeyBoundPrompts(1)
        assertTrue(flagsOf(response) and UserVerificationCompliance.FLAG_UV != 0)
    }

    /** A launcher on a phone with no enrolled biometric: its biometric prompt never shows. */
    private fun noBiometric() {
        coEvery {
            biometricLauncher.requestAuthentication(any(), any(), any(), any(), any())
        } throws BiometricUnavailableException("no biometric enrolled")
    }

    private fun assertPresencePrompts(expected: Int) {
        coVerify(exactly = expected) {
            biometricLauncher.requestAccountChoice(any(), any(), any(), any(), any())
        }
    }

    // -----------------------------------------------------------------
    // A per-operation passkey signs through its key-bound prompt
    // -----------------------------------------------------------------

    @Test
    fun aPerOperationPasskeySignsThroughItsKeyBoundPromptOnce() = runTest {
        keyCount = 7
        metadataCount = 7
        perOperationKey()
        coEvery {
            biometricLauncher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } coAnswers {
            val signedData = secondArg<suspend () -> ByteArray>()
            val before = keyCount
            val data = signedData()
            countersAtTurn += before to keyCount
            signed += data
            SIGNATURE
        }

        val response = assertion(handler(), userVerificationRequired = true)

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertGenericPrompts(0)
        assertKeyBoundPrompts(1)
        val authData = authDataOf(response)
        assertArrayEquals("the key-bound prompt signed other data", authData + CLIENT_DATA_HASH, signed.single())
        assertEquals("the counter moves only on the prompt's turn", listOf(7L to 8L), countersAtTurn)
        assertEquals(8L, counterOf(authData))
        val flags = flagsOf(response)
        assertTrue(flags and UserVerificationCompliance.FLAG_UP != 0)
        assertTrue(flags and UserVerificationCompliance.FLAG_UV != 0)
    }

    @Test
    fun aCancelledKeyBoundPromptSignsNothingAndLeavesTheCounterAlone() = runTest {
        keyCount = 7
        metadataCount = 7
        perOperationKey()
        coEvery {
            biometricLauncher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } throws UserCancelledException()

        val response = assertion(handler(), userVerificationRequired = true)

        assertNotNull("a cancelled key-bound prompt must be an error", response.error)
        assertKeyBoundPrompts(1)
        assertTrue("a cancelled prompt was signed", signed.isEmpty())
        assertEquals(7L, keyCount)
        assertEquals(7L, metadataCount)
    }

    @Test
    fun anAssertionWhosePasskeyWasMadePrivateAfterItSignedIsRefusedAndItsBytesWiped() = runTest {
        perOperationKey()
        val signature = byteArrayOf(0x30, 0x02, 0x01, 0x7F)
        every { keystoreManager.verifiesUnder(APPROVED_DER, any(), null, any(), signature) } answers {
            signed.any { it.contentEquals(arg<ByteArray>(3)) }
        }
        // The key-bound prompt signs, and while it waited for the owner the
        // passkey's sharing was narrowed to private.
        coEvery {
            biometricLauncher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } coAnswers {
            signed += secondArg<suspend () -> ByteArray>()()
            sharing = SharingPolicyType.PRIVATE
            signature
        }
        // What the assertion passes to the check after its prompt.
        val released = mutableListOf<Any?>()
        mockkStatic(HANDLER_FILE)
        coEvery { releasedAfterPrompt<Any?>(any(), any(), any()) } coAnswers {
            released += secondArg<Any?>()
            callOriginal()
        }

        val response = assertion(handler(), userVerificationRequired = true)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertNull("a refused assertion returned a result", response.result)
        assertKeyBoundPrompts(1)
        val result = released.single() ?: throw AssertionError("the assertion released nothing through the check")
        val bytes = byteArraysOf(result)
        val authData = bytes.singleOrNull { it !== signature }
            ?: throw AssertionError("the refused result holds no one authenticator data: ${bytes.map { it.size }}")
        assertTrue("the refused result holds the signature the prompt made", bytes.any { it === signature })
        assertEquals("authenticator data is rpIdHash, flags and the counter", 37, authData.size)
        assertTrue("a refused assertion's signature is wiped", signature.all { it == 0.toByte() })
        assertTrue("a refused assertion's authenticator data is wiped", authData.all { it == 0.toByte() })
    }

    /** Every byte array [result] holds in its fields, whatever its class. */
    private fun byteArraysOf(result: Any): List<ByteArray> =
        generateSequence<Class<*>>(result.javaClass) { it.superclass }
            .flatMap { it.declaredFields.asSequence() }
            .filterNot { java.lang.reflect.Modifier.isStatic(it.modifiers) }
            .mapNotNull { field -> field.isAccessible = true; field.get(result) as? ByteArray }
            .toList()

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /**
     * Makes [ALIAS] a per-operation key: it signs only through a CryptoObject
     * signer, and only a signature over the data that signer was given verifies.
     */
    private fun perOperationKey() {
        every { keystoreManager.isPerOperationKey(ALIAS) } returns true
        coEvery { keystoreManager.signApproved(ALIAS, APPROVED_DER, any(), any(), any()) } coAnswers {
            val signer = arg<CryptoObjectSigner?>(4) ?: throw BiometricRequiredException()
            signer.sign(ALIAS, arg(3), thirdArg())
        }
        every { keystoreManager.verifiesUnder(APPROVED_DER, any(), null, any(), SIGNATURE) } answers {
            signed.any { it.contentEquals(arg<ByteArray>(3)) }
        }
    }

    private suspend fun assertBothPromptAndVerify(handler: RequestHandler) {
        val first = withConnection { assertion(handler, userVerificationRequired = true) }
        val second = withConnection { assertion(handler, userVerificationRequired = true) }

        assertNull("first assertion failed: ${first.error?.message}", first.error)
        assertNull("second assertion failed: ${second.error?.message}", second.error)
        assertGenericPrompts(2)
        for (response in listOf(first, second)) {
            assertTrue("UV must come from this assertion's prompt", flagsOf(response) and UserVerificationCompliance.FLAG_UV != 0)
        }
    }

    private suspend fun <T> withConnection(block: suspend () -> T): T = withContext(
        RequestHandler.servedConnection(SessionBindingProvider { null }, null, CONNECTION)
    ) { block() }

    private fun handler(sessionAuthManager: SessionAuthManager? = null) = RequestHandler(
        context = context,
        keystoreManager = keystoreManager,
        biometricLauncher = biometricLauncher,
        sessionAuthManager = sessionAuthManager
    )

    private suspend fun assertion(handler: RequestHandler, userVerificationRequired: Boolean): Response {
        val params = JSONObject()
            .put("credentialId", Fido2WireIds.encode(ID))
            .put("clientDataHash", Base64.getEncoder().encodeToString(CLIENT_DATA_HASH))
            .put("rpId", RP_ID)
            .put("userVerificationRequired", userVerificationRequired)
        val request = Request(id = 1, method = MethodNames.LOCAL_SIGN_FIDO2_ASSERTION, params = params)
        return Response.fromJson(handler.handleRawRequest(request.toJson()))
    }

    private fun assertGenericPrompts(expected: Int) {
        coVerify(exactly = expected) {
            biometricLauncher.requestAuthentication(any(), any(), any(), any(), any())
        }
    }

    private fun assertKeyBoundPrompts(expected: Int) {
        coVerify(exactly = expected) {
            biometricLauncher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        }
    }

    private fun authDataOf(response: Response): ByteArray =
        Base64.getDecoder().decode(response.result!!.getString("authenticatorData"))

    private fun flagsOf(response: Response): Int = authDataOf(response)[32].toInt() and 0xFF

    /** The signature counter: the four big-endian bytes after rpIdHash and flags. */
    private fun counterOf(authData: ByteArray): Long =
        (33..36).fold(0L) { acc, i -> (acc shl 8) or (authData[i].toLong() and 0xFF) }

    private fun fakeCredentialDao(): CredentialMetadataDao {
        val entity = mockk<CredentialMetadataEntity>(relaxed = true) {
            every { credentialId } returns ID
            every { rpId } returns RP_ID
            every { rpName } returns "Example"
            every { userId } returns "dXNlcg"
            every { userDisplayName } returns "user"
            every { signCount } answers { metadataCount }
        }
        return mockk(relaxed = true) {
            coEvery { getByCredentialId(ID) } returns entity
            coEvery { updateSignCount(ID, any(), any()) } answers { metadataCount = secondArg() }
        }
    }

    private fun fakeKeyDao(): KeyDao {
        val entity = mockk<KeyEntity>(relaxed = true) {
            every { keyId } returns ID
            every { keyType } returns "fido2"
            every { rpId } returns RP_ID
            every { rpName } returns "Example"
            every { userId } returns "dXNlcg"
            every { sharingPolicy } answers { sharing }
            every { biometricRequired } returns false
            every { signCount } answers { keyCount }
        }
        return mockk(relaxed = true) {
            coEvery { getByKeyId(ID) } returns entity
            coEvery { getFido2ByRpId(RP_ID) } returns listOf(entity)
            coEvery { updateSignCount(ID, any(), any()) } answers { keyCount = secondArg() }
        }
    }

    private companion object {
        const val ID = "credential-388"
        const val HANDLER_FILE = "com.automatethethings.xkey.protocol.HandlerKt"
        const val RP_ID = "example.com"
        const val CONNECTION = "usb:one"
        const val NOW = 1_000_000L
        val CLIENT_DATA_HASH = ByteArray(32) { 0x21 }
        val SIGNATURE = byteArrayOf(0x30, 0x00)
        const val ALIAS = "xkey_credential_credential-388"
        val APPROVED_DER = ByteArray(91) { 3 }
    }
}
