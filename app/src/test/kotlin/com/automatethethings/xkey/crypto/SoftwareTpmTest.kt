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

import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import java.security.MessageDigest
import java.security.Security
import java.security.interfaces.RSAPrivateKey

/**
 * The software TPM answers each enrollment request with something the real
 * verifiers accept, so a ceremony refusal against it means the ceremony, not
 * the fixture, found something wrong.
 */
class SoftwareTpmTest {

    private var addedProvider = false

    @Before
    fun setUp() {
        // TpmQuoteVerifier asks for SHA256withRSA/PSS by name, which only
        // Bouncy Castle provides on the JVM.
        addedProvider = Security.addProvider(BouncyCastleProvider()) != -1
    }

    @After
    fun tearDown() {
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    @Test
    fun `the enrollment package parses and its self-signature verifies`() {
        val tpm = SoftwareTpm()
        val pkg = tpm.enrollmentPackage()
        val csr = TcgCsrIDevID.parse(pkg.csr)

        csr.verifySelfSignature()
        assertArrayEquals(tpm.iakPublicArea, csr.attestPub)
        assertArrayEquals(tpm.idevidPublicArea, csr.signingPub)
        assertArrayEquals(csr.attestPub, pkg.iakPublicKey)
        assertArrayEquals(csr.signingPub, pkg.idevidPublicKey)
        assertArrayEquals(tpm.ekCertificate.encoded, csr.ekCert)
    }

    @Test
    fun `activation recovers the secret made for its own IAK`() {
        val tpm = SoftwareTpm()
        val challenge = TpmMakeCredential.make(tpm.ekCertificate.publicKey as java.security.interfaces.RSAPublicKey, tpm.iak.name())

        assertArrayEquals(
            challenge.secret,
            tpm.activateCredential(challenge.credentialBlob, challenge.encryptedSecret)
        )
    }

    @Test
    fun `activation refuses a credential bound to another name`() {
        val tpm = SoftwareTpm()
        val other = MessageDigest.getInstance("SHA-256").digest("other".toByteArray())
        val toOther = TpmMakeCredential.make(tpm.ekCertificate.publicKey as java.security.interfaces.RSAPublicKey, other)

        assertThrows(IllegalStateException::class.java) {
            tpm.activateCredential(toOther.credentialBlob, toOther.encryptedSecret)
        }
        val toIak = TpmMakeCredential.make(tpm.ekCertificate.publicKey as java.security.interfaces.RSAPublicKey, tpm.iak.name())
        assertThrows(IllegalStateException::class.java) {
            SoftwareTpm.activateCredential(
                tpm.ekKeys.private as RSAPrivateKey, other, toIak.credentialBlob, toIak.encryptedSecret
            )
        }
    }

    @Test
    fun `a software TPM with an RSA 4096 endorsement key activates the phone's challenge`() {
        val tpm = SoftwareTpm(ekRsaBits = 4096)
        val ek = tpm.ekCertificate.publicKey as java.security.interfaces.RSAPublicKey
        assertEquals(4096, ek.modulus.bitLength())
        val challenge = TpmMakeCredential.make(ek, tpm.iak.name())

        assertArrayEquals(
            challenge.secret,
            tpm.activateCredential(challenge.credentialBlob, challenge.encryptedSecret)
        )
    }

    @Test
    fun `an ECC endorsement key recovers the secret made for its own IAK`() {
        val tpm = SoftwareTpm(ecEndorsementKey = true)
        val challenge = TpmMakeCredential.make(
            tpm.ekCertificate.publicKey as java.security.interfaces.ECPublicKey, tpm.iak.name()
        )

        assertArrayEquals(
            challenge.secret,
            tpm.activateCredential(challenge.credentialBlob, challenge.encryptedSecret)
        )
    }

    @Test
    fun `an ECC P-521 endorsement key activates under its SHA-512 and AES-256 profile`() {
        val tpm = SoftwareTpm(ecEndorsementKey = true, ecCurve = "secp521r1")
        val challenge = TpmMakeCredential.make(
            tpm.ekCertificate.publicKey as java.security.interfaces.ECPublicKey, tpm.iak.name()
        )

        assertArrayEquals(
            challenge.secret,
            tpm.activateCredential(challenge.credentialBlob, challenge.encryptedSecret)
        )
    }

    @Test
    fun `an ECC endorsement key refuses a credential bound to another name`() {
        val tpm = SoftwareTpm(ecEndorsementKey = true)
        val other = MessageDigest.getInstance("SHA-256").digest("other".toByteArray())
        val toOther = TpmMakeCredential.make(
            tpm.ekCertificate.publicKey as java.security.interfaces.ECPublicKey, other
        )

        assertThrows(IllegalStateException::class.java) {
            tpm.activateCredential(toOther.credentialBlob, toOther.encryptedSecret)
        }
    }

    @Test
    fun `the quote verifies against the IAK`() {
        val tpm = SoftwareTpm()
        val nonce = ByteArray(32) { it.toByte() }
        val quote = tpm.quote(nonce, "sha256", (0..7).toList())

        TpmQuoteVerifier.verify(tpm.iak, quote.quoted, quote.signature, nonce, quote.pcrBank, quote.pcrValues)
        assertArrayEquals(nonce, quote.nonce)
    }

    @Test
    fun `a TPM whose IAK names itself with another hash quotes that hash's bank`() {
        val digestSizes = mapOf(TpmAlg.SHA1 to 20, TpmAlg.SHA384 to 48, TpmAlg.SHA512 to 64)
        digestSizes.forEach { (nameAlg, size) ->
            val tpm = SoftwareTpm(iakNameAlg = nameAlg)
            val bank = TpmAlg.bankName(nameAlg)!!
            val nonce = ByteArray(32) { it.toByte() }
            val quote = tpm.quote(nonce, bank, (0..7).toList())

            val attest =
                TpmQuoteVerifier.verify(tpm.iak, quote.quoted, quote.signature, nonce, bank, quote.pcrValues)
            assertEquals(bank, listOf(nameAlg), attest.pcrSelections.map { it.hashAlg })
            assertEquals(bank, setOf(size), quote.pcrValues.values.map { it.size }.toSet())
            assertEquals("$bank: the IAK signs with SHA-256", 32, attest.pcrDigest.size)
            assertThrows(bank, IllegalArgumentException::class.java) {
                tpm.quote(nonce, "sha256", (0..7).toList())
            }
        }
    }

    @Test
    fun `the IDevID certification verifies against the IAK`() {
        val tpm = SoftwareTpm()
        val (info, signature) = tpm.certify()

        TpmCertifyVerifier.verify(tpm.iak, tpm.idevid, info, signature)
    }
}
