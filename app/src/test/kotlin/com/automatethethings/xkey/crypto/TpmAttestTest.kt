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

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyPair
import java.security.Signature
import java.security.interfaces.ECPublicKey

/**
 * Covers the CA's reading of an attestation quote.
 *
 * The wire result echoes the nonce in a field of its own, which proves nothing:
 * a device that never quoted can copy it back. What proves freshness is the
 * nonce inside the signed TPMS_ATTEST, and what ties the quote to the key being
 * certified is the qualified signer inside it. Both are checked here, along with
 * the signature that makes either meaningful.
 */
class TpmAttestTest {

    private val nonce = ByteArray(32) { (it * 3 + 1).toByte() }

    private class Quote(val quoted: ByteArray, val signature: ByteArray, val iak: TpmPublicArea)

    private fun buildQuote(
        keys: KeyPair = TpmTestStructures.generateEcKeyPair(),
        extraData: ByteArray = nonce,
        signerName: (TpmPublicArea) -> ByteArray = { TpmTestStructures.qualifiedName(it) },
        signWith: KeyPair = keys,
        magic: Int = TpmAttest.TPM_GENERATED,
        type: Int = TpmAttest.ST_ATTEST_QUOTE
    ): Quote {
        val iak = TpmPublicArea.parse(
            TpmTestStructures.eccPublicArea(
                keys.public as ECPublicKey, TpmTestStructures.IAK_ATTRIBUTES
            )
        )
        val quoted = TpmTestStructures.quoteAttest(
            qualifiedSigner = signerName(iak),
            extraData = extraData,
            magic = magic,
            type = type
        )
        val signature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(signWith.private)
            update(quoted)
        }.sign()
        return Quote(quoted, signature, iak)
    }

    @Test
    fun `parses the fields a CA reads`() {
        val quote = buildQuote()
        val attest = TpmAttest.parse(quote.quoted)

        assertEquals(TpmAttest.TPM_GENERATED, attest.magic)
        assertEquals(TpmAttest.ST_ATTEST_QUOTE, attest.type)
        assertArrayEquals(nonce, attest.extraData)
        assertArrayEquals(TpmTestStructures.qualifiedName(quote.iak), attest.qualifiedSigner)
        assertEquals(32, attest.pcrDigest.size)
    }

    @Test
    fun `accepts a quote signed by the IAK and bound to the nonce`() {
        val quote = buildQuote()
        val attest = TpmQuoteVerifier.verify(quote.iak, quote.quoted, quote.signature, nonce)
        assertArrayEquals(nonce, attest.extraData)
    }

    @Test
    fun `refuses a quote that does not begin with TPM_GENERATED_VALUE`() {
        val quote = buildQuote(magic = 0x11223344)
        expectRefusal(quote, nonce, "TPM_GENERATED_VALUE")
    }

    @Test
    fun `refuses an attestation that is not a quote`() {
        // A certification is a well-formed TPMS_ATTEST; it just attests a key
        // rather than PCR state, so its trailing union is shaped differently.
        val quote = buildQuote(type = TpmAttest.ST_ATTEST_CERTIFY)
        expectRefusal(quote, nonce, "expected 0x8018")
    }

    @Test
    fun `refuses a quote bound to a different nonce`() {
        val quote = buildQuote(extraData = ByteArray(32))
        expectRefusal(quote, nonce, "not bound to the nonce")
    }

    @Test
    fun `refuses a quote whose signer is not the IAK`() {
        val quote = buildQuote(signerName = { ByteArray(34) { 0x5A } })
        expectRefusal(quote, nonce, "not the IAK")
    }

    @Test
    fun `accepts a quote whose signer is the IAK's qualified name under the endorsement hierarchy`() {
        val quote = buildQuote(
            signerName = { TpmTestStructures.qualifiedName(it, TpmTestStructures.RH_ENDORSEMENT) }
        )
        TpmQuoteVerifier.verify(quote.iak, quote.quoted, quote.signature, nonce)
    }

    @Test
    fun `refuses a quote that carries the IAK's plain name`() {
        // No TPM writes this: the field is the Qualified Name.
        expectRefusal(buildQuote(signerName = { it.name() }), nonce, "endorsement hierarchy")
    }

    @Test
    fun `refuses a quote whose IAK is under the owner or the null hierarchy`() {
        for (hierarchy in listOf(TpmTestStructures.RH_OWNER, TpmTestStructures.RH_NULL)) {
            val quote = buildQuote(signerName = { TpmTestStructures.qualifiedName(it, hierarchy) })
            expectRefusal(quote, nonce, "not the IAK")
        }
    }

    @Test
    fun `refuses a quote that carries another key's qualified name`() {
        val other = buildQuote().iak
        val quote = buildQuote(signerName = { TpmTestStructures.qualifiedName(other) })
        expectRefusal(quote, nonce, "not the IAK")
    }

    @Test
    fun `computes the known qualified names`() {
        // Worked out outside this project over the 64 bytes 00..3f, which stand
        // in for a public area.
        val area = ByteArray(64) { it.toByte() }
        val endorsement = 0x4000000B
        val known = listOf(
            Known(
                TpmAlg.SHA256, "SHA-256",
                "000bfdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
                mapOf(
                    endorsement to "000b20576ffae2ab14a101d4b7fa535a31be504be2340feb43e98ea67b4c1db8d2c8",
                    0x40000001 to "000b658349af34c5238cab0b5419eb6911890c5e1153dea975bc30babd9f0e076114",
                    0x40000007 to "000b917e51f1dc4b00b3afe84a2bf442a40dfd19421bb651660e6c7b91d54da0d79d"
                )
            ),
            Known(
                TpmAlg.SHA384, "SHA-384",
                "000c9f2c9eb7116b3d7a4ba84a74a4d4eff8a5efcf54b6d7b662693c38577914" +
                    "c73a214766f0a175339bb0895a863824fc0a",
                mapOf(
                    endorsement to "000c07c092a8fb549f511f09ca4e097d65217b3d5487f89055b50c92afe8e030" +
                        "45ac93c079c538c64b4802bb8445bb3787f9"
                )
            )
        )
        for (k in known) {
            val digest = java.security.MessageDigest.getInstance(k.digestName).digest(area)
            val name = byteArrayOf((k.alg ushr 8).toByte(), k.alg.toByte()) + digest
            assertEquals(k.name, hex(name))
            for ((parent, expected) in k.qualified) {
                val parentBytes = java.nio.ByteBuffer.allocate(4).putInt(parent).array()
                assertEquals(expected, hex(TpmPublicArea.qualifiedName(k.alg, parentBytes, name)))
                // The structures the other tests build use a function of their own.
                assertEquals(expected, hex(TpmTestStructures.qualifiedNameOf(name, parent)))
            }
        }
        assertArrayEquals(byteArrayOf(0x40, 0x00, 0x00, 0x0B), TpmPublicArea.ENDORSEMENT_HIERARCHY)
    }

    private class Known(val alg: Int, val digestName: String, val name: String, val qualified: Map<Int, String>)

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun `refuses a quote signed by another key`() {
        val keys = TpmTestStructures.generateEcKeyPair()
        val impostor = TpmTestStructures.generateEcKeyPair()
        val quote = buildQuote(keys = keys, signWith = impostor)
        expectRefusal(quote, nonce, "does not verify")
    }

    @Test
    fun `refuses an empty quote or signature`() {
        val quote = buildQuote()
        expectRefusal(quote.iak, ByteArray(0), quote.signature, "no attestation structure")
        expectRefusal(quote.iak, quote.quoted, ByteArray(0), "no signature")
    }

    @Test
    fun `refuses an IAK that declares no signing scheme`() {
        val keys = TpmTestStructures.generateEcKeyPair()
        val schemeless = TpmPublicArea.parse(
            TpmTestStructures.eccPublicArea(
                keys.public as ECPublicKey,
                TpmTestStructures.IAK_ATTRIBUTES,
                scheme = TpmAlg.NULL
            )
        )
        val quoted = TpmTestStructures.quoteAttest(TpmTestStructures.qualifiedName(schemeless), nonce)
        val signature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(keys.private)
            update(quoted)
        }.sign()
        expectRefusal(schemeless, quoted, signature, "no signing scheme")
    }

    @Test
    fun `refuses a truncated attestation structure`() {
        val quote = buildQuote()
        try {
            TpmAttest.parse(quote.quoted.copyOfRange(0, 12))
            fail("a truncated quote must not parse")
        } catch (e: TpmQuoteException) {
            assertTrue(e.message != null)
        }
    }

    private fun expectRefusal(quote: Quote, expectedNonce: ByteArray, reason: String) =
        expectRefusal(quote.iak, quote.quoted, quote.signature, reason, expectedNonce)

    private fun expectRefusal(
        iak: TpmPublicArea,
        quoted: ByteArray,
        signature: ByteArray,
        reason: String,
        expectedNonce: ByteArray = nonce
    ) {
        try {
            TpmQuoteVerifier.verify(iak, quoted, signature, expectedNonce)
            fail("expected refusal containing '$reason'")
        } catch (e: TpmQuoteException) {
            assertTrue(
                "expected '$reason' but got '${e.message}'",
                e.message!!.contains(reason)
            )
        }
    }
}
