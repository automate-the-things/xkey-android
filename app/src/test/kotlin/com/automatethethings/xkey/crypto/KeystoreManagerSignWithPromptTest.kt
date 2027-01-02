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
package com.automatethethings.xkey.crypto

import android.content.Context
import android.security.keystore.KeyInfo
import android.security.keystore.UserNotAuthenticatedException
import android.util.Log
import androidx.biometric.BiometricPrompt
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.ReleaseMocks
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * [KeystoreManager.signApprovedWithPrompt], the signer of a screen that can
 * show a prompt: a key that needs authentication gets one instead of the
 * silent signer's refusal, and only a signature the approved key made is
 * returned.
 */
class KeystoreManagerSignWithPromptTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val keyStore = mockk<KeyStore>(relaxed = true)
    private val biometricHelper = mockk<BiometricHelper>(relaxed = true)
    private val approvedPair = newPair()
    private val approved = approvedPair.public.encoded
    private val data = ByteArray(32) { 7 }
    private lateinit var manager: KeystoreManager

    /** Taken before [Signature.getInstance] is replaced: checks what the manager returned. */
    private val checker = Signature.getInstance(JCA)

    /** Whether a prompt without a CryptoObject has run: it opens the window of a time-window key. */
    private var windowOpen = false

    /** The signature inside each CryptoObject a prompt was given, in order. */
    private val prompted = mutableListOf<Signature?>()

    /** What Keystore does at each step of a handle, before the provider's own work. */
    private var atInitSign: () -> Unit = {}
    private var atSign: (KeystoreHandle) -> Unit = {}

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
        every { keyStore.getKey(ALIAS, null) } returns approvedPair.private
        every { keyStore.getCertificate(ALIAS) } returns certificateOf(approved)
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        mockkStatic(Signature::class)
        every { Signature.getInstance(any<String>()) } answers { KeystoreHandle(callOriginal()) }

        coEvery { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) } answers {
            windowOpen = true
        }
        coEvery { biometricHelper.authenticate(any(), any(), any(), any(), any()) } answers {
            val bound = firstArg<BiometricPrompt.CryptoObject>().signature
            prompted += bound
            (bound as? KeystoreHandle)?.unlocked = true
        }

        manager = KeystoreManager(mockk<Context>(relaxed = true), sdkInt = 34)
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
    }

    @Test
    fun `a time-window key whose window expired prompts once and signs`() = runBlocking {
        manager.keyInfoReader = { _, _ -> keyInfo(validity = 5) }
        atInitSign = {
            if (!windowOpen) throw mockk<UserNotAuthenticatedException>(relaxed = true) { every { cause } returns null }
        }

        val result = sign()

        assertArrayEquals(made.single().signature, result)
        assertSignedBy(approvedPair, result)
        coVerify(exactly = 1) { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { biometricHelper.authenticate(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `a per-operation key signs through a prompt bound to its signature`() = runBlocking {
        manager.keyInfoReader = { _, _ -> keyInfo(validity = 0) }
        atSign = { handle -> check(handle.unlocked) { "signed with a handle no prompt has unlocked" } }

        val result = sign()

        assertArrayEquals(made.single().signature, result)
        assertSame("the prompt's own signature object signed", prompted.single(), made.single().by)
        assertSignedBy(approvedPair, result)
        coVerify(exactly = 1) { biometricHelper.authenticate(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `a prompted signature the approved key did not make is refused`() {
        // An unreadable KeyInfo: the key signs behind a prompt bound to a
        // handle read before it, which may name a replaced key by then.
        manager.keyInfoReader = { _, _ -> throw IllegalStateException("no KeyInfo") }
        val replacement = newPair()
        every { keyStore.getKey(ALIAS, null) } returns replacement.private
        val refusal = SignatureException(
            "Key user not authenticated",
            mockk<android.security.KeyStoreException>(relaxed = true) {
                every { numericErrorCode } returns android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED
                every { cause } returns null
            }
        )
        atSign = { handle -> if (!handle.unlocked) throw refusal }

        assertThrows(ApprovedKeyChangedException::class.java) { runBlocking { sign() } }
        // The prompt did sign, with the key that took the approved one's place.
        assertSignedBy(replacement, made.single().signature)
        assertSame("the prompt's own signature object signed", prompted.single(), made.single().by)
        coVerify(exactly = 1) { biometricHelper.authenticate(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `a key that is not the approved one is refused before any prompt`() {
        manager.keyInfoReader = { _, _ -> keyInfo(validity = 5) }
        every { keyStore.getCertificate(ALIAS) } returns certificateOf(byteArrayOf(9, 9))

        assertThrows(ApprovedKeyChangedException::class.java) { runBlocking { sign() } }
        coVerify(exactly = 0) { biometricHelper.authenticate(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) }
    }

    private suspend fun sign(): ByteArray =
        manager.signApprovedWithPrompt(ALIAS, approved, data, JCA, biometricHelper, "Sign File", "Verify")

    /** [signature] over [data] verifies under the public key of [pair]. */
    private fun assertSignedBy(pair: KeyPair, signature: ByteArray) {
        checker.initVerify(pair.public)
        checker.update(data)
        assertTrue("the signature is the key's own over the data", checker.verify(signature))
    }

    private fun newPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun keyInfo(validity: Int): KeyInfo = mockk {
        every { isUserAuthenticationRequired } returns true
        @Suppress("DEPRECATION")
        every { userAuthenticationValidityDurationSeconds } returns validity
    }

    private fun certificateOf(der: ByteArray): Certificate = mockk {
        every { publicKey } returns mockk<PublicKey> { every { encoded } returns der }
    }

    private companion object {
        const val ALIAS = "xkey_key_k"
        const val JCA = "SHA256withECDSA"
    }
}
