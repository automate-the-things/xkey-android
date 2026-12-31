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
package com.automatethethings.xkey.crypto

import android.content.Context
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Log
import androidx.biometric.BiometricPrompt
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * The prompt that signs accepts the screen lock when the caller asks for it
 * and the key allows it: Keystore authorizes a key only through the
 * authenticators it was made with, so any other key keeps the biometric-only
 * prompt.
 */
class KeystoreManagerScreenLockSignTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val keyStore = mockk<KeyStore>(relaxed = true)
    private val biometricHelper = mockk<BiometricHelper>()
    private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()
    private val publicKeyDer = pair.public.encoded
    private val data = ByteArray(32) { 7 }

    /** Each prompt shown, by its kind and whether it accepted the screen lock. */
    private val prompts = mutableListOf<Pair<String, Boolean>>()

    /** Taken before [Signature.getInstance] is replaced: checks what the manager returned. */
    private val checker = Signature.getInstance(JCA)

    /** The signature inside each CryptoObject a prompt was given, in order. */
    private val prompted = mutableListOf<Signature?>()

    /** What Keystore does at a handle's `initSign`, before the provider's own work. */
    private var atInitSign: () -> Unit = {}

    /** The same at `sign`: a per-use key signs only with the handle a prompt was given. */
    private var atSign: (KeystoreHandle) -> Unit = { handle ->
        check(handle.unlocked) { "signed with a handle no prompt has unlocked" }
    }

    /** A signature and the handle that made it. */
    private class Made(val by: Signature, val signature: ByteArray)

    /** Every signature a handle made, in order. */
    private val made = mutableListOf<Made>()

    /** The provider's own handle [real], behind the refusals Keystore adds to it. */
    private inner class KeystoreHandle(private val real: Signature) : Signature(JCA) {
        /** Whether a prompt was given this handle since its last `initSign`. */
        var unlocked = false

        override fun engineInitVerify(publicKey: PublicKey) = real.initVerify(publicKey)
        override fun engineInitSign(privateKey: PrivateKey) {
            unlocked = false
            atInitSign()
            real.initSign(privateKey)
        }
        override fun engineUpdate(b: Byte) = real.update(b)
        override fun engineUpdate(b: ByteArray, off: Int, len: Int) = real.update(b, off, len)
        override fun engineSign(): ByteArray {
            atSign(this)
            return real.sign().also { made += Made(this, it) }
        }
        override fun engineVerify(sigBytes: ByteArray): Boolean = real.verify(sigBytes)

        @Deprecated("Deprecated in Java")
        override fun engineSetParameter(param: String, value: Any) = throw UnsupportedOperationException()

        @Deprecated("Deprecated in Java")
        override fun engineGetParameter(param: String): Any = throw UnsupportedOperationException()
    }

    @Before
    fun setUp() {
        PqcSoftwareKeyStore.clearSharedForTest()
        mockkStatic(Log::class)
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        every { keyStore.containsAlias(ALIAS) } returns true
        every { keyStore.getKey(ALIAS, null) } returns pair.private
        every { keyStore.getCertificate(ALIAS) } returns mockk<Certificate> {
            every { publicKey } returns mockk<PublicKey> { every { encoded } returns publicKeyDer }
        }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        mockkStatic(Signature::class)
        every { Signature.getInstance(any<String>()) } answers { KeystoreHandle(callOriginal()) }

        coEvery { biometricHelper.authenticate(any(), any(), any(), any(), any(), any()) } answers {
            prompts += CRYPTO to arg(5)
            val bound = firstArg<BiometricPrompt.CryptoObject>().signature
            prompted += bound
            (bound as? KeystoreHandle)?.unlocked = true
        }
        coEvery { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) } answers {
            prompts += WINDOW to arg(4)
        }
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
    }

    @Test
    fun `a per-use key that allows the screen lock is signed after a prompt that accepts it`() {
        val manager = manager { keyInfo(validity = 0, types = BOTH) }

        assertSigned(sign(manager, allowDeviceCredential = true))

        assertEquals(listOf(CRYPTO to true), prompts)
    }

    @Test
    fun `a time-window key that allows the screen lock is signed after a prompt that accepts it`() {
        refuseUntilPrompted()
        val manager = manager { keyInfo(validity = 5, types = BOTH) }

        assertSigned(sign(manager, allowDeviceCredential = true))

        assertEquals(listOf(WINDOW to true), prompts)
    }

    @Test
    fun `the prompt after a refused initSign accepts the screen lock of a key that allows it`() {
        refuseUntilPrompted()
        val manager = manager { keyInfo(validity = 0, types = BOTH, authenticationRequired = false) }

        assertSigned(sign(manager, allowDeviceCredential = true))

        assertEquals(listOf(WINDOW to true), prompts)
    }

    @Test
    fun `a biometric-only key keeps the biometric-only prompt`() {
        assertSigned(sign(manager { keyInfo(validity = 0, types = BIOMETRIC) }, allowDeviceCredential = true))
        assertEquals(listOf(CRYPTO to false), prompts)

        for (required in listOf(true, false)) {
            forgetLastRun()
            refuseUntilPrompted()
            val validity = if (required) 5 else 0
            assertSigned(sign(manager { keyInfo(validity, BIOMETRIC, required) }, allowDeviceCredential = true))
            assertEquals("validity $validity", listOf(WINDOW to false), prompts)
        }
    }

    @Test
    fun `a key whose KeyInfo cannot be read keeps the biometric-only prompt`() {
        refuseUntilPrompted()
        assertSigned(sign(manager { throw IllegalStateException("no KeyInfo") }, allowDeviceCredential = true))

        assertEquals(listOf(WINDOW to false), prompts)
    }

    @Test
    fun `an API level below 30 keeps the biometric-only prompt`() {
        // The strict KeyInfo has no authentication types: reading them would fail the case.
        assertSigned(sign(manager(sdkInt = 29) { keyInfo(validity = 0, types = null) }, allowDeviceCredential = true))
        assertEquals(listOf(CRYPTO to false), prompts)

        forgetLastRun()
        refuseUntilPrompted()
        assertSigned(sign(manager(sdkInt = 29) { keyInfo(validity = 5, types = null) }, allowDeviceCredential = true))
        assertEquals(listOf(WINDOW to false), prompts)

        // Even types that name the screen lock do not count there.
        forgetLastRun()
        refuseUntilPrompted()
        assertSigned(sign(manager(sdkInt = 29) { keyInfo(validity = 5, types = BOTH) }, allowDeviceCredential = true))
        assertEquals(listOf(WINDOW to false), prompts)
    }

    @Test
    fun `sign with its defaults keeps the biometric-only prompt`() {
        val perUse = manager { keyInfo(validity = 0, types = BOTH) }
        assertSigned(runBlocking { perUse.sign(CREDENTIAL_ID, UserKeyKind.CREDENTIAL, data, biometricHelper) })
        assertEquals(listOf(CRYPTO to false), prompts)

        forgetLastRun()
        refuseUntilPrompted()
        val timeWindow = manager { keyInfo(validity = 5, types = BOTH) }
        assertSigned(runBlocking { timeWindow.sign(CREDENTIAL_ID, UserKeyKind.CREDENTIAL, data, biometricHelper) })
        assertEquals(listOf(WINDOW to false), prompts)
    }

    @Test
    fun `signApprovedWithPrompt keeps the biometric-only prompt`() {
        assertSigned(signApproved(manager { keyInfo(validity = 0, types = BOTH) }))
        assertEquals(listOf(CRYPTO to false), prompts)

        forgetLastRun()
        refuseUntilPrompted()
        assertSigned(signApproved(manager { keyInfo(validity = 5, types = BOTH) }))
        assertEquals(listOf(WINDOW to false), prompts)
    }

    private fun sign(manager: KeystoreManager, allowDeviceCredential: Boolean): ByteArray = runBlocking {
        manager.sign(
            CREDENTIAL_ID, UserKeyKind.CREDENTIAL, data, biometricHelper,
            allowDeviceCredential = allowDeviceCredential
        )
    }

    private fun signApproved(manager: KeystoreManager): ByteArray = runBlocking {
        manager.signApprovedWithPrompt(
            ALIAS, publicKeyDer, data, JCA, biometricHelper, "Sign File", "Verify"
        )
    }

    /** Before a case signs again: what it checks next comes from the next run alone. */
    private fun forgetLastRun() {
        prompts.clear()
        prompted.clear()
        made.clear()
    }

    /**
     * [result] is the signature the last handle made, and the key's own over
     * [data]. After a prompt with a CryptoObject, that handle is the one inside it.
     */
    private fun assertSigned(result: ByteArray) {
        assertArrayEquals(made.last().signature, result)
        if (prompts.last().first == CRYPTO) {
            assertSame("the prompt's own signature object signed", prompted.last(), made.last().by)
        }
        checker.initVerify(pair.public)
        checker.update(data)
        assertTrue("the signature is the key's own over the data", checker.verify(result))
    }

    /**
     * Keystore refuses `initSign` until a prompt without a CryptoObject has
     * run; inside the window that opens, any handle signs.
     */
    private fun refuseUntilPrompted() {
        atSign = {}
        atInitSign = {
            if (prompts.none { it.first == WINDOW }) {
                throw mockk<UserNotAuthenticatedException>(relaxed = true) { every { cause } returns null }
            }
        }
    }

    private fun manager(sdkInt: Int = 36, info: () -> KeyInfo): KeystoreManager =
        KeystoreManager(mockk<Context>(relaxed = true), sdkInt = sdkInt).apply { keyInfoReader = { _, _ -> info() } }

    /** A strict [KeyInfo]; with null [types] reading them throws. */
    private fun keyInfo(validity: Int, types: Int?, authenticationRequired: Boolean = true): KeyInfo = mockk {
        every { isUserAuthenticationRequired } returns authenticationRequired
        @Suppress("DEPRECATION")
        every { userAuthenticationValidityDurationSeconds } returns validity
        if (types != null) every { userAuthenticationType } returns types
    }

    private companion object {
        const val CREDENTIAL_ID = "c"
        const val ALIAS = "xkey_credential_c"
        const val JCA = "SHA256withECDSA"
        const val CRYPTO = "bound to the signature"
        const val WINDOW = "without a CryptoObject"
        const val BIOMETRIC = KeyProperties.AUTH_BIOMETRIC_STRONG
        const val BOTH = KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
    }
}
