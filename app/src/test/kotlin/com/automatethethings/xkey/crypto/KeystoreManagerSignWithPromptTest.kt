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
import android.security.keystore.UserNotAuthenticatedException
import android.util.Log
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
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
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test

/**
 * [KeystoreManager.signApprovedWithPrompt], the signer of a screen that can
 * show a prompt: a key that needs authentication gets one instead of the
 * silent signer's refusal, and only a signature the approved key made is
 * returned.
 */
class KeystoreManagerSignWithPromptTest {

    private val keyStore = mockk<KeyStore>(relaxed = true)
    private val biometricHelper = mockk<BiometricHelper>(relaxed = true)
    private val silent = mockk<Signature>(relaxed = true)
    private val prompted = mockk<Signature>(relaxed = true)
    private val verifier = mockk<Signature>(relaxed = true)
    private val promptSignature = byteArrayOf(1, 2, 3)
    private val approved = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair().public.encoded
    private val data = ByteArray(32) { 7 }
    private lateinit var manager: KeystoreManager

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
        every { keyStore.getKey(ALIAS, null) } returns mockk<PrivateKey>()
        every { keyStore.getCertificate(ALIAS) } returns certificateOf(approved)
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        mockkStatic(Signature::class)
        every { prompted.sign() } returns promptSignature
        every { verifier.verify(any<ByteArray>()) } returns true

        manager = KeystoreManager(mockk<Context>(relaxed = true), sdkInt = 34)
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    @Test
    fun `a time-window key whose window expired prompts once and signs`() = runBlocking {
        manager.keyInfoReader = { _, _ -> keyInfo(validity = 5) }
        var authenticated = false
        coEvery { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) } answers {
            authenticated = true
        }
        every { Signature.getInstance(any<String>()) } returnsMany listOf(silent, prompted, verifier)
        for (signature in listOf(silent, prompted)) {
            every { signature.initSign(any<PrivateKey>()) } answers {
                if (!authenticated) throw mockk<UserNotAuthenticatedException>(relaxed = true) { every { cause } returns null }
            }
        }

        val result = sign()

        assertArrayEquals(promptSignature, result)
        coVerify(exactly = 1) { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { biometricHelper.authenticate(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `a per-operation key signs through a prompt bound to its signature`() = runBlocking {
        manager.keyInfoReader = { _, _ -> keyInfo(validity = 0) }
        every { Signature.getInstance(any<String>()) } returnsMany listOf(prompted, verifier)

        val result = sign()

        assertArrayEquals(promptSignature, result)
        coVerify(exactly = 1) { biometricHelper.authenticate(any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { biometricHelper.authenticateWithoutCrypto(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `a prompted signature the approved key did not make is refused`() {
        // An unreadable KeyInfo: the key signs behind a prompt bound to a
        // handle read before it, which may name a replaced key by then.
        manager.keyInfoReader = { _, _ -> throw IllegalStateException("no KeyInfo") }
        every { Signature.getInstance(any<String>()) } returnsMany listOf(silent, prompted, verifier)
        every { silent.sign() } throws SignatureException(
            "Key user not authenticated",
            mockk<android.security.KeyStoreException>(relaxed = true) {
                every { numericErrorCode } returns android.security.KeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED
                every { cause } returns null
            }
        )
        every { verifier.verify(any<ByteArray>()) } returns false

        assertThrows(ApprovedKeyChangedException::class.java) { runBlocking { sign() } }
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
