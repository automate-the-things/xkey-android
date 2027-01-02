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
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.SessionAuthManager
import androidx.biometric.BiometricManager
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.automatethethings.xkey.crypto.BiometricHelper
import com.automatethethings.xkey.crypto.BiometricRequiredException
import com.automatethethings.xkey.crypto.CryptoObjectSigner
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
import io.mockk.mockkConstructor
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

/**
 * A passkey's sharing is decided again once its key-bound prompt returns.
 *
 * The prompt makes the data it signs before it shows, so the checks made
 * then ran before the owner answered. A sharing edit (the policy narrowed
 * to private, or this peer's grant withdrawn) can commit while the prompt
 * waits; the signature made over it is never released to that peer. Each
 * fake prompt below makes its data, then applies the edit, then returns.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PostPromptSharingRecheckTest {

    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var handler: RequestHandler
    private lateinit var context: Context
    private lateinit var pairedDevices: PairedDeviceRepository
    private val rows = mutableMapOf<String, KeyEntity>()

    @Volatile private var granted = true

    /** The sharing edit the open prompt commits before it returns. */
    private var whilePromptOpen: () -> Unit = {}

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

        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } returns null
        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } answers { rows[firstArg()] }
        coEvery { keyDao.getFido2ByRpId(RP_ID) } answers { rows.values.toList() }
        val grants = mockk<KeySharingPolicyDao>(relaxed = true)
        coEvery { grants.isPeerGranted(ID, PEER) } answers { granted }
        val metadata = mockk<CredentialMetadataEntity>(relaxed = true) {
            every { credentialId } returns ID
            every { rpId } returns RP_ID
            every { rpName } returns "Example"
            every { userId } returns "dXNlcg"
            every { userDisplayName } returns "user"
            every { signCount } returns 0L
        }
        val credentials = mockk<CredentialMetadataDao>(relaxed = true)
        coEvery { credentials.getByCredentialId(ID) } returns metadata
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keyDao
            every { keySharingPolicyDao() } returns grants
            every { credentialMetadataDao() } returns credentials
        }

        context = mockk(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        // A per-operation credential: it signs only through its key-bound prompt.
        keystore = mockk(relaxed = true)
        every { keystore.soleKind(ID) } returns UserKeyKind.CREDENTIAL
        every { keystore.resolveKeystoreAlias(ID, any()) } returns ALIAS
        every { keystore.publicKeyDERAt(any(), any()) } returns APPROVED_DER
        every { keystore.keystorePublicKeyDERAt(any()) } returns APPROVED_DER
        every { keystore.recordedPublicKeyDERAt(any()) } returns APPROVED_DER
        every { keystore.isPerOperationKey(any()) } returns true
        coEvery { keystore.signApproved(ALIAS, APPROVED_DER, any(), any(), any()) } coAnswers {
            val signer = arg<CryptoObjectSigner?>(4) ?: throw BiometricRequiredException()
            signer.sign(ALIAS, arg(3), thirdArg())
        }
        every { keystore.verifiesUnder(any(), any(), any(), any(), any()) } returns true

        launcher = mockk(relaxed = true)
        coEvery {
            launcher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } coAnswers {
            secondArg<suspend () -> ByteArray>()()
            whilePromptOpen()
            SIGNATURE
        }

        pairedDevices = mockk<PairedDeviceRepository>(relaxed = true) {
            every { lookupDevice(any()) } returns DeviceLookup.Paired(
                mockk<PairedDeviceData>(relaxed = true) {
                    every { deviceName } returns "Desktop"
                    every { requireAttestationForKeyUse } returns false
                }
            )
        }
        handler = handler(launcher)
    }

    /** A per-operation handler that prompts through [launcher], or, with none, on the activity in front. */
    private fun handler(launcher: BiometricActivityLauncher?) = RequestHandler(
        context = context,
        keystoreManager = keystore,
        biometricLauncher = launcher,
        sessionAuthManager = SessionAuthManager(clock = { 0L }),
        pairedDeviceRepository = pairedDevices,
    ).apply {
        updateSettings(
            BiometricSettingsData(
                uvPolicy = UserVerificationPolicy.REQUIRED,
                authMode = BiometricAuthMode.PER_OPERATION,
            )
        )
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    // -----------------------------------------------------------------
    // local.signFido2Assertion, a per-operation passkey
    // -----------------------------------------------------------------

    @Test
    fun anAssertionSignsWhenSharingIsUnchangedWhileItsPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)

        val response = assertion()

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertKeyBoundPrompts(1)
    }

    @Test
    fun anAssertionIsRefusedWhenItsPasskeyTurnsPrivateWhileItsPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.ALL_PEERS)
        whilePromptOpen = { rows[ID] = passkey(SharingPolicyType.PRIVATE) }

        val response = assertion()

        assertKeyBoundPrompts(1)
        assertRefused(response)
    }

    @Test
    fun anAssertionIsRefusedWhenThisPeersGrantIsWithdrawnWhileItsPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)
        whilePromptOpen = { granted = false }

        val response = assertion()

        assertKeyBoundPrompts(1)
        assertRefused(response)
    }

    // -----------------------------------------------------------------
    // Legacy sign, per-operation mode
    // -----------------------------------------------------------------

    @Test
    fun aLegacySignatureIsReturnedWhenSharingIsUnchangedWhileItsPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)

        val response = legacySign()

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertKeyBoundPrompts(1)
        assertEquals(
            Base64.getEncoder().encodeToString(SIGNATURE),
            response.result!!.getString("signature")
        )
    }

    @Test
    fun aLegacySignatureIsRefusedWhenItsPasskeyTurnsPrivateWhileItsPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.ALL_PEERS)
        whilePromptOpen = { rows[ID] = passkey(SharingPolicyType.PRIVATE) }

        val response = legacySign()

        assertKeyBoundPrompts(1)
        assertRefused(response)
    }

    @Test
    fun aLegacySignatureIsRefusedWhenThisPeersGrantIsWithdrawnWhileItsPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)
        whilePromptOpen = { granted = false }

        val response = legacySign()

        assertKeyBoundPrompts(1)
        assertRefused(response)
    }

    // -----------------------------------------------------------------
    // Legacy sign with no launcher: the prompt on the activity in front.
    // The key's own prompt signs; when it signed with no prompt and
    // nothing to stand on, an explicit prompt shows and the key signs
    // again. Each signature is held to the sharing decided after it.
    // -----------------------------------------------------------------

    @Test
    fun aFallbackSignatureIsReturnedWhenSharingIsUnchangedWhileItsOwnPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)
        val fallback = fallbackHandler(ownPrompt = true)

        val response = legacySign(fallback)

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertFallbackSigns(1, explicitPrompts = 0)
        assertEquals(Base64.getEncoder().encodeToString(SIGNATURE), response.result!!.getString("signature"))
    }

    @Test
    fun aFallbackSignatureIsRefusedWhenItsPasskeyTurnsPrivateWhileItsOwnPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.ALL_PEERS)
        whilePromptOpen = { rows[ID] = passkey(SharingPolicyType.PRIVATE) }

        val response = legacySign(fallbackHandler(ownPrompt = true))

        assertFallbackSigns(1, explicitPrompts = 0)
        assertRefused(response)
    }

    @Test
    fun aFallbackSignatureIsRefusedWhenThisPeersGrantIsWithdrawnWhileItsOwnPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)
        whilePromptOpen = { granted = false }

        val response = legacySign(fallbackHandler(ownPrompt = true))

        assertFallbackSigns(1, explicitPrompts = 0)
        assertRefused(response)
    }

    @Test
    fun aFallbackSignatureIsRefusedWhenItsPasskeyIsDeletedWhileItsOwnPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.ALL_PEERS)
        whilePromptOpen = { rows.remove(ID) }

        val response = legacySign(fallbackHandler(ownPrompt = true))

        assertFallbackSigns(1, explicitPrompts = 0)
        assertNoSignature(response)
    }

    @Test
    fun aSecondSignatureIsReturnedWhenSharingIsUnchangedWhileTheExplicitPromptIsOpen() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)

        val response = legacySign(fallbackHandler(ownPrompt = false))

        assertNull("no error expected: ${response.error?.message}", response.error)
        assertFallbackSigns(2, explicitPrompts = 1)
        assertEquals(Base64.getEncoder().encodeToString(SIGNATURE), response.result!!.getString("signature"))
    }

    @Test
    fun aSecondSignatureIsRefusedWhenItsPasskeyTurnsPrivateAfterTheExplicitPrompt() = runTest {
        rows[ID] = passkey(SharingPolicyType.ALL_PEERS)
        whilePromptOpen = { rows[ID] = passkey(SharingPolicyType.PRIVATE) }

        val response = legacySign(fallbackHandler(ownPrompt = false))

        assertFallbackSigns(2, explicitPrompts = 1)
        assertRefused(response)
    }

    @Test
    fun aSecondSignatureIsRefusedWhenThisPeersGrantIsWithdrawnAfterTheExplicitPrompt() = runTest {
        rows[ID] = passkey(SharingPolicyType.SELECTED_PEERS)
        whilePromptOpen = { granted = false }

        val response = legacySign(fallbackHandler(ownPrompt = false))

        assertFallbackSigns(2, explicitPrompts = 1)
        assertRefused(response)
    }

    @Test
    fun aSecondSignatureIsRefusedWhenItsPasskeyIsDeletedAfterTheExplicitPrompt() = runTest {
        rows[ID] = passkey(SharingPolicyType.ALL_PEERS)
        whilePromptOpen = { rows.remove(ID) }

        val response = legacySign(fallbackHandler(ownPrompt = false))

        assertFallbackSigns(2, explicitPrompts = 1)
        assertNoSignature(response)
    }

    /**
     * A handler with no launcher and an activity in front. With [ownPrompt]
     * the key's sign shows its own prompt, during which the sharing edit
     * commits. Without it the key's first sign shows none (that signature
     * is dropped), the explicit prompt shows, and the edit commits during
     * the second sign.
     */
    private fun fallbackHandler(ownPrompt: Boolean): RequestHandler {
        mockkStatic(ContextCompat::class)
        every { ContextCompat.getMainExecutor(any()) } returns mockk(relaxed = true)
        mockkStatic(BiometricManager::class)
        every { BiometricManager.from(any<Context>()) } returns mockk(relaxed = true)
        mockkConstructor(BiometricHelper::class)
        coEvery {
            anyConstructed<BiometricHelper>().authenticateWithoutCrypto(any(), any(), any(), any())
        } coAnswers { arg<(String) -> Unit>(3)("explicit") }
        var signs = 0
        coEvery { keystore.sign(ID, any(), any(), any(), any(), any(), any()) } coAnswers {
            signs++
            if (ownPrompt) {
                arg<(String) -> Unit>(6)("own")
                whilePromptOpen()
                SIGNATURE
            } else if (signs == 1) {
                DROPPED
            } else {
                whilePromptOpen()
                SIGNATURE
            }
        }
        return handler(null).apply { setActivity(mockk<FragmentActivity>(relaxed = true)) }
    }

    private fun assertFallbackSigns(signs: Int, explicitPrompts: Int) {
        coVerify(exactly = signs) { keystore.sign(ID, any(), any(), any(), any(), any(), any()) }
        coVerify(exactly = explicitPrompts) {
            anyConstructed<BiometricHelper>().authenticateWithoutCrypto(any(), any(), any(), any())
        }
    }

    /** A refusal of any kind, and no signature. */
    private fun assertNoSignature(response: Response) {
        assertNotNull("a signature was released after its passkey was deleted: ${response.result}", response.error)
        assertNull(response.result)
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /** The refusal the check before the prompt gives, and no signature. */
    private fun assertRefused(response: Response) {
        assertEquals(
            "a signature was released after a sharing edit: ${response.result}",
            ErrorCodes.OPERATION_DENIED,
            response.error?.code
        )
        assertNull(response.result)
    }

    private fun assertKeyBoundPrompts(expected: Int) {
        coVerify(exactly = expected) {
            launcher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        }
    }

    private fun passkey(policy: SharingPolicyType) = KeyEntity(
        id = 1L,
        keyId = ID,
        keyType = KeyTypes.FIDO2,
        algorithm = "ES256",
        label = RP_ID,
        keySizeBits = 256,
        shareable = policy != SharingPolicyType.PRIVATE,
        sharingPolicy = policy,
        source = "local",
        rpId = RP_ID,
        rpName = "Example",
        userId = "dXNlcg",
        userName = "user@example.com"
    )

    private suspend fun assertion(): Response = call(
        MethodNames.LOCAL_SIGN_FIDO2_ASSERTION,
        JSONObject()
            .put("credentialId", Fido2WireIds.encode(ID))
            .put("clientDataHash", Base64.getEncoder().encodeToString(ByteArray(32) { 0x21 }))
            .put("rpId", RP_ID)
            .put("userVerificationRequired", true)
    )

    private suspend fun legacySign(on: RequestHandler = handler): Response = call(
        on,
        MethodNames.SIGN,
        JSONObject()
            .put("credentialId", ID)
            .put("dataHash", Base64.getEncoder().encodeToString(ByteArray(32) { 1 }))
            .put("userVerificationRequired", true)
    )

    private suspend fun call(method: String, params: JSONObject): Response = call(handler, method, params)

    private suspend fun call(on: RequestHandler, method: String, params: JSONObject): Response {
        val raw = withContext(
            RequestHandler.servedConnection(SessionBindingProvider { null }, PEER, "usb:one")
        ) {
            on.handleRawRequest(Request(id = 1, method = method, params = params).toJson())
        }
        return Response.fromJson(raw)
    }

    private companion object {
        const val PEER = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        const val ID = "passkey-shared"
        const val RP_ID = "example.com"
        const val ALIAS = "xkey_credential_passkey-shared"
        val APPROVED_DER = ByteArray(91) { 3 }
        val SIGNATURE = byteArrayOf(0x30, 0x00)
        val DROPPED = byteArrayOf(0x30, 0x01)
    }
}
