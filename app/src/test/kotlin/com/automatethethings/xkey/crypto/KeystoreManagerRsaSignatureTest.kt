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

package com.automatethethings.xkey.crypto

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.media.SignatureVerifier
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * What [KeystoreManager.signWithAlgorithm] signs with an RSA key,
 * [SignatureVerifier.verify] accepts under the same algorithm name and under no
 * other, and not for changed data. A name that is not RSA's or not known is
 * refused for signing and for verifying. The key and the signatures are real;
 * only the key store is not.
 */
class KeystoreManagerRsaSignatureTest {

    private companion object {
        /** Each name with the JCA algorithm it stands for, written out here and not taken from the app. */
        val JCA_NAMES = mapOf(
            "RS256" to "SHA256withRSA",
            "RS384" to "SHA384withRSA",
            "RS512" to "SHA512withRSA",
        )

        /**
         * Names no RSA key signs under here: another key type's, a padding the
         * app does not offer, and an unknown one that starts like RSA's.
         */
        val REFUSED_NAMES = listOf("ES256", "PS256", "RS999")

        val DATA = "the signed data".toByteArray()

        val KEYS: KeyPair by lazy {
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        }
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val keyStore = mockk<KeyStore>(relaxed = true)
    private lateinit var keystoreManager: KeystoreManager

    @Before
    fun setUp() {
        PqcSoftwareKeyStore.clearSharedForTest()
        mockkStatic(Log::class)
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        every { keyStore.containsAlias(any()) } answers { firstArg<String>() == "xkey_key_k" }
        every { keyStore.getKey("xkey_key_k", null) } returns KEYS.private
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        keystoreManager = KeystoreManager(mockk<Context>(relaxed = true), sdkInt = 34)
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
    }

    @Test
    fun `an RS256 signature is accepted as RS256 only`() = assertAcceptedOnlyAs("RS256")

    @Test
    fun `an RS384 signature is accepted as RS384 only`() = assertAcceptedOnlyAs("RS384")

    @Test
    fun `an RS512 signature is accepted as RS512 only`() = assertAcceptedOnlyAs("RS512")

    @Test
    fun `a signature is refused for data with one byte changed`() {
        val changed = DATA.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        for (algorithm in JCA_NAMES.keys) {
            val signature = sign(algorithm)
            assertTrue(
                "$algorithm, the signed data",
                SignatureVerifier.verify(KEYS.public.encoded, DATA, signature, algorithm)
            )
            assertFalse(
                "$algorithm, one byte changed",
                SignatureVerifier.verify(KEYS.public.encoded, changed, signature, algorithm)
            )
        }
    }

    @Test
    fun `the RSA key does not sign under a name that is not RSA's or not known`() {
        for (algorithm in REFUSED_NAMES) {
            assertThrows("signing as $algorithm", SigningException::class.java) { sign(algorithm) }
        }
    }

    @Test
    fun `a genuine signature is refused under a name that is not RSA's or not known`() {
        val signature = sign("RS256")
        assertTrue("RS256", SignatureVerifier.verify(KEYS.public.encoded, DATA, signature, "RS256"))
        for (algorithm in REFUSED_NAMES) {
            assertFalse(
                "verified as $algorithm",
                SignatureVerifier.verify(KEYS.public.encoded, DATA, signature, algorithm)
            )
        }
    }

    private fun sign(algorithm: String): ByteArray =
        runBlocking { keystoreManager.signWithAlgorithm("k", DATA, algorithm) }

    private fun assertAcceptedOnlyAs(algorithm: String) {
        val signature = sign(algorithm)

        // Independent of the app: the signer and the verifier could share one wrong hash.
        val genuine = Signature.getInstance(JCA_NAMES.getValue(algorithm)).run {
            initVerify(KEYS.public)
            update(DATA)
            verify(signature)
        }
        assertTrue("$algorithm signs with ${JCA_NAMES[algorithm]}", genuine)

        val acceptedAs = JCA_NAMES.keys.filter {
            SignatureVerifier.verify(KEYS.public.encoded, DATA, signature, it)
        }
        assertEquals(listOf(algorithm), acceptedAs)
    }
}
