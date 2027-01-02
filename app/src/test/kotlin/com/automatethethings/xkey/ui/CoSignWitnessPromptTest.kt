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
package com.automatethethings.xkey.ui

import android.content.Context
import android.security.keystore.KeyInfo
import android.util.Log
import com.automatethethings.xkey.crypto.BiometricHelper
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.UserCancelledException
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Signing as a co-sign witness is the user's own act on a screen that can
 * show a prompt, so a key that needs authentication gets one: the witness
 * signs through the prompting signer ([signWitnessHash]), on one turn of the
 * prompt queue, never through the silent approved signer that only fails
 * such a key. A refused prompt signs nothing.
 */
class CoSignWitnessPromptTest {

    private val source = File("src/main/kotlin/com/automatethethings/xkey/ui/CoSignActivity.kt").readText()

    private val keyStore = mockk<KeyStore>(relaxed = true)
    private val biometricHelper = mockk<BiometricHelper>(relaxed = true)
    private val prompted = mockk<Signature>(relaxed = true)
    private val verifier = mockk<Signature>(relaxed = true)
    private val promptSignature = byteArrayOf(1, 2, 3)
    private val approved = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair().public.encoded
    private val hash = ByteArray(32) { 7 }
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
        every { keyStore.getCertificate(ALIAS) } returns mockk<Certificate> {
            every { publicKey } returns mockk<PublicKey> { every { encoded } returns approved }
        }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        mockkStatic(Signature::class)
        every { Signature.getInstance(any<String>()) } returnsMany listOf(prompted, verifier)
        every { prompted.sign() } returns promptSignature
        every { verifier.verify(any<ByteArray>()) } returns true

        manager = KeystoreManager(mockk<Context>(relaxed = true), sdkInt = 34)
        // A key bound to each use: every signature needs the user's authentication.
        manager.keyInfoReader = { _, _ ->
            mockk<KeyInfo> {
                every { isUserAuthenticationRequired } returns true
                @Suppress("DEPRECATION")
                every { userAuthenticationValidityDurationSeconds } returns 0
            }
        }
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    private suspend fun signAsWitness(): ByteArray = signWitnessHash(
        manager, KEY_ID, approved, hash, "ES256", biometricHelper, title = "Co-Sign", subtitle = "Verify"
    )

    @Test
    fun `a key that needs authentication prompts and then signs`() = runBlocking {
        val signature = signAsWitness()

        assertArrayEquals(promptSignature, signature)
        coVerify(exactly = 1) { biometricHelper.authenticate(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `a refused prompt signs nothing`() {
        coEvery { biometricHelper.authenticate(any(), any(), any(), any(), any()) } throws UserCancelledException()

        assertThrows(UserCancelledException::class.java) { runBlocking { signAsWitness() } }
        verify(exactly = 0) { prompted.sign() }
    }

    private fun body(signature: String, end: String): String {
        val start = source.indexOf(signature)
        assertTrue("$signature exists", start >= 0)
        val stop = source.indexOf(end, start)
        return if (stop < 0) source.substring(start) else source.substring(start, stop)
    }

    private fun signAsWitnessSource() = body("private fun signAsWitness(", "\n    }\n")

    private fun signWitnessHashSource() = body("internal suspend fun signWitnessHash(", "\n}\n")

    @Test
    fun `the witness never signs through the silent approved signer`() {
        val witness = signAsWitnessSource()
        assertFalse("signAsWitness calls no unprompted signApproved", Regex("""\bsignApproved\(""").containsMatchIn(witness))
        assertFalse("signAsWitness calls no silent signWithAlgorithm", witness.contains("signWithAlgorithm("))
    }

    @Test
    fun `the witness signs through the prompting signer on one prompt turn`() {
        val witness = signAsWitnessSource()
        assertTrue("signAsWitness signs with signWitnessHash", witness.contains("signWitnessHash("))
        assertTrue("the use and its prompt share one turn", witness.contains("withKeyUseInOneTurn("))
        assertTrue(
            "the prompted signing runs inside the turn",
            witness.indexOf("withKeyUseInOneTurn(") < witness.indexOf("signWitnessHash(")
        )
        val signer = signWitnessHashSource()
        assertTrue("signWitnessHash signs with signApprovedWithPrompt", signer.contains("signApprovedWithPrompt("))
        assertFalse("signWitnessHash calls no unprompted signApproved", Regex("""\bsignApproved\(""").containsMatchIn(signer))
    }

    @Test
    fun `the witness signature is audited once when it is made, shown or not`() {
        val witness = signAsWitnessSource()
        val audit = "AuditLogger.logCoSignReceived("
        val made = witness.indexOf("signWitnessHash(")
        val logged = witness.indexOf(audit)
        val qr = witness.indexOf("QrCodeGenerator.generate(")
        assertTrue("signAsWitness audits the witness signature", logged >= 0)
        assertEquals("signAsWitness audits the witness signature once", logged, witness.lastIndexOf(audit))
        assertTrue("the audit follows the signature", made in 0 until logged)
        assertTrue("the audit comes before the QR is made", qr > logged)
        val line = witness.substring(witness.lastIndexOf('\n', logged) + 1, witness.indexOf('\n', logged))
        assertEquals("the audit is its own statement, under no condition", audit, line.trim().substringBefore("request"))
        assertFalse("the audit is not guarded by the QR being shown", Regex("""\bshown\b""").containsMatchIn(witness))
    }

    private companion object {
        const val KEY_ID = "k"
        val ALIAS = KeystoreManager.generalKeyAlias(KEY_ID)
    }
}
