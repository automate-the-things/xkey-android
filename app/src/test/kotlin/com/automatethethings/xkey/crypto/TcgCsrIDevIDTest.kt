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
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyPair
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * Covers the CA's reading of a TCG-CSR-IDEVID: what it accepts, and every way it
 * must refuse.
 *
 * A CA that mis-parses this structure signs the wrong key; one that skips the
 * signature or the TPMA_OBJECT attributes signs a key that may not be in a TPM
 * at all. Each refusal below is a real enrollment that must not complete.
 */
class TcgCsrIDevIDTest {

    private class Package(val packed: ByteArray, val iakPub: ByteArray, val idevidPub: ByteArray)

    private fun buildPackage(
        iakKeys: KeyPair = TpmTestStructures.generateEcKeyPair(),
        idevidKeys: KeyPair = TpmTestStructures.generateEcKeyPair(),
        iakAttributes: Int = TpmTestStructures.IAK_ATTRIBUTES,
        idevidAttributes: Int = TpmTestStructures.IDEVID_ATTRIBUTES,
        signWith: PrivateKey = idevidKeys.private,
        signatureAlgorithm: String = "SHA256withECDSA",
        hashAlgId: Int = TpmAlg.SHA256,
        ekCert: ByteArray = ByteArray(0),
        structVer: Int = 0x0100_0100,
        contentStructVer: Int = 0x0000_0100
    ): Package {
        val iakPub = TpmTestStructures.eccPublicArea(iakKeys.public as ECPublicKey, iakAttributes)
        val idevidPub =
            TpmTestStructures.eccPublicArea(idevidKeys.public as ECPublicKey, idevidAttributes)
        val contents = TpmTestStructures.csrContents(
            hashAlgId = hashAlgId,
            ekCert = ekCert,
            attestPub = iakPub,
            signingPub = idevidPub,
            structVer = contentStructVer
        )
        val signature = Signature.getInstance(signatureAlgorithm).apply {
            initSign(signWith)
            update(contents)
        }.sign()
        return Package(TpmTestStructures.packCsr(contents, signature, structVer), iakPub, idevidPub)
    }

    // ---------------------------------------------------------------
    // Parsing
    // ---------------------------------------------------------------

    @Test
    fun `parses the fields a CA reads`() {
        val pkg = buildPackage()
        val csr = TcgCsrIDevID.parse(pkg.packed)

        assertArrayEquals(pkg.iakPub, csr.attestPub)
        assertArrayEquals(pkg.idevidPub, csr.signingPub)
        assertEquals(TpmAlg.SHA256, csr.hashAlgId)
        assertEquals("TEST-MODEL", String(csr.prodModel))
        assertEquals("TEST-SERIAL", String(csr.prodSerial))
    }

    @Test
    fun `refuses a CSR too short to hold its own header`() {
        try {
            TcgCsrIDevID.parse(buildPackage().packed.copyOf(20))
            fail("a truncated CSR must not parse")
        } catch (e: TcgCsrException) {
            assertTrue(e.message!!.contains("too short"))
        }
    }

    @Test
    fun `refuses a field that runs past the end of the CSR`() {
        val pkg = buildPackage()
        val truncated = pkg.packed.copyOfRange(0, pkg.packed.size - 8)
        try {
            TcgCsrIDevID.parse(truncated)
            fail("a CSR whose fields overrun must not parse")
        } catch (e: TcgCsrException) {
            assertTrue(e.message!!.contains("remain"))
        }
    }

    @Test
    fun `refuses an implausible field size rather than allocating it`() {
        val pkg = buildPackage()
        val hostile = pkg.packed.copyOf()
        // The prodModel size is the fourth uint32 of the contents block, which
        // begins at offset 12.
        val offset = 12 + 3 * 4
        hostile[offset] = 0x7F
        hostile[offset + 1] = 0xFF.toByte()
        hostile[offset + 2] = 0xFF.toByte()
        hostile[offset + 3] = 0xFF.toByte()
        try {
            TcgCsrIDevID.parse(hostile)
            fail("an implausible size must be refused")
        } catch (e: TcgCsrException) {
            assertTrue(e.message!!.contains("implausible"))
        }
    }

    /** The text [packed] is refused with when it is parsed. */
    private fun parseRefusal(packed: ByteArray): String? =
        assertThrows(TcgCsrException::class.java) { TcgCsrIDevID.parse(packed) }.message

    /** [packed] with each byte from [offset] up to the end of its sizes set to 0xFF. */
    private fun sizesOutOfRange(packed: ByteArray, offset: Int): ByteArray =
        packed.copyOf().apply { fill(0xFF.toByte(), offset, 12 + 16 * 4) }

    @Test
    fun `the two versions of a request are read`() {
        val csr = TcgCsrIDevID.parse(buildPackage().packed)

        assertEquals(0x0100_0100, csr.structVer)
        assertEquals(0x0000_0100, csr.contentsVersion)
    }

    @Test
    fun `a request of another version is refused and the version is named`() {
        for (version in listOf(0x0100_0000, 0x0100_0101, 0x0100_0200, 0x0000_0100, 0, -1)) {
            val packed = buildPackage(structVer = version).packed
            val expected = "CSR structure version is 0x%08x, expected 0x01000100".format(version)

            assertEquals(expected, parseRefusal(packed))
            // Also when every later size is out of range: none of them is read.
            assertEquals(expected, parseRefusal(sizesOutOfRange(packed, offset = 4)))
        }
    }

    @Test
    fun `a content of another version is refused and the version is named`() {
        for (version in listOf(0x0100_0000, 0x0000_0101, 0x0000_0200, 0x0100_0100, 0, -1)) {
            val packed = buildPackage(contentStructVer = version).packed
            val expected = "CSR content structure version is 0x%08x, expected 0x00000100".format(version)

            assertEquals(expected, parseRefusal(packed))
            assertEquals(expected, parseRefusal(sizesOutOfRange(packed, offset = 16)))
        }
    }

    @Test
    fun `a request with the first byte 2 is refused before its other fields are read`() {
        val packed = sizesOutOfRange(buildPackage().packed, offset = 4)
        packed[0] = 2

        assertEquals("CSR structure version is 0x02000100, expected 0x01000100", parseRefusal(packed))
    }

    private fun tooShort(size: Int) = "CSR is $size bytes, too short to hold its own header"

    @Test
    fun `a short request of another version is refused by its version`() {
        for (version in listOf(0x0100_0000, 0x0200_0100, 0, -1)) {
            val packed = buildPackage(structVer = version).packed
            val expected = "CSR structure version is 0x%08x, expected 0x01000100".format(version)

            for (size in 0..3) assertEquals(tooShort(size), parseRefusal(packed.copyOf(size)))
            for (size in 4..75) assertEquals("$size bytes", expected, parseRefusal(packed.copyOf(size)))
        }
    }

    @Test
    fun `a short request with a content of another version is refused by that version`() {
        for (version in listOf(0x0100_0100, 0x0000_0200, 0, -1)) {
            val packed = buildPackage(contentStructVer = version).packed
            // The signature size ahead of the content is out of range: it is not read.
            packed.fill(0xFF.toByte(), 8, 12)
            val expected = "CSR content structure version is 0x%08x, expected 0x00000100".format(version)

            for (size in 4..15) assertEquals(tooShort(size), parseRefusal(packed.copyOf(size)))
            for (size in 16..75) assertEquals("$size bytes", expected, parseRefusal(packed.copyOf(size)))
        }
    }

    @Test
    fun `a request cut at any length is refused with a TcgCsrException`() {
        val packed = buildPackage().packed

        for (size in packed.indices) {
            val refusal = parseRefusal(packed.copyOf(size))
            if (size < 76) assertEquals(tooShort(size), refusal)
        }
    }

    // ---------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------

    @Test
    fun `accepts a well-formed ECDSA package`() {
        TcgCsrIDevID.parse(buildPackage().packed).verifySelfSignature()
    }

    @Test
    fun `accepts a well-formed RSA package`() {
        val iakKeys = TpmTestStructures.generateRsaKeyPair()
        val idevidKeys = TpmTestStructures.generateRsaKeyPair()
        val iakPub = TpmTestStructures.rsaPublicArea(
            iakKeys.public as RSAPublicKey, TpmTestStructures.IAK_ATTRIBUTES
        )
        val idevidPub = TpmTestStructures.rsaPublicArea(
            idevidKeys.public as RSAPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES
        )
        val contents = TpmTestStructures.csrContents(attestPub = iakPub, signingPub = idevidPub)
        val signature = Signature.getInstance("SHA256withRSA").apply {
            initSign(idevidKeys.private)
            update(contents)
        }.sign()

        TcgCsrIDevID.parse(TpmTestStructures.packCsr(contents, signature)).verifySelfSignature()
    }

    @Test
    fun `refuses a signature made by the wrong key`() {
        val idevidKeys = TpmTestStructures.generateEcKeyPair()
        val impostor = TpmTestStructures.generateEcKeyPair()
        val pkg = buildPackage(idevidKeys = idevidKeys, signWith = impostor.private)
        expectRefusal(pkg.packed, "does not verify")
    }

    @Test
    fun `refuses a tampered contents block`() {
        val pkg = buildPackage()
        val tampered = pkg.packed.copyOf()
        // Flip a byte of prodSerial, which is inside the signed contents.
        val serialOffset = 12 + 16 * 4 + "TEST-MODEL".length
        tampered[serialOffset] = (tampered[serialOffset] + 1).toByte()
        expectRefusal(tampered, "does not verify")
    }

    @Test
    fun `refuses a CSR with no signature`() {
        val pkg = buildPackage()
        val csr = TcgCsrIDevID.parse(pkg.packed)
        val unsigned = TpmTestStructures.packCsr(csr.contents, ByteArray(0))
        expectRefusal(unsigned, "no signature")
    }

    @Test
    fun `refuses an IAK that is not restricted`() {
        val pkg = buildPackage(
            iakAttributes = TpmTestStructures.IAK_ATTRIBUTES and TpmObjectAttributes.RESTRICTED.inv()
        )
        expectRefusal(pkg.packed, "IAK is not a restricted key")
    }

    @Test
    fun `refuses an IAK that is not fixedTPM`() {
        val pkg = buildPackage(
            iakAttributes = TpmTestStructures.IAK_ATTRIBUTES and TpmObjectAttributes.FIXED_TPM.inv()
        )
        expectRefusal(pkg.packed, "IAK is not fixedTPM")
    }

    @Test
    fun `refuses an IAK that cannot sign`() {
        val pkg = buildPackage(
            iakAttributes =
                TpmTestStructures.IAK_ATTRIBUTES and TpmObjectAttributes.SIGN_ENCRYPT.inv()
        )
        expectRefusal(pkg.packed, "IAK is not a signing key")
    }

    @Test
    fun `refuses an IDevID that is restricted`() {
        val pkg = buildPackage(
            idevidAttributes = TpmTestStructures.IDEVID_ATTRIBUTES or TpmObjectAttributes.RESTRICTED
        )
        expectRefusal(pkg.packed, "IDevID is a restricted key")
    }

    @Test
    fun `refuses an IDevID that is not fixedParent`() {
        val pkg = buildPackage(
            idevidAttributes =
                TpmTestStructures.IDEVID_ATTRIBUTES and TpmObjectAttributes.FIXED_PARENT.inv()
        )
        expectRefusal(pkg.packed, "IDevID is not fixedParent")
    }

    @Test
    fun `refuses a hash algorithm it cannot compute`() {
        val pkg = buildPackage(hashAlgId = 0x0027)
        expectRefusal(pkg.packed, "unsupported hash algorithm")
    }

    // ---------------------------------------------------------------
    // EK certificate handling
    // ---------------------------------------------------------------

    @Test
    fun `refuses a CSR with no EK certificate`() {
        val csr = TcgCsrIDevID.parse(buildPackage().packed)
        try {
            csr.ekCertificate()
            fail("a CSR with no EK certificate must not yield one")
        } catch (e: TcgCsrException) {
            assertTrue(e.message!!.contains("no EK certificate"))
        }
    }

    @Test
    fun `refuses bytes that are not a certificate`() {
        try {
            TcgCsrIDevID.parseCertificate("not a certificate".toByteArray())
            fail("arbitrary bytes must not parse as a certificate")
        } catch (e: TcgCsrException) {
            assertTrue(e.message!!.contains("X.509"))
        }
    }

    private fun expectRefusal(packed: ByteArray, expectedReason: String) {
        try {
            TcgCsrIDevID.parse(packed).verifySelfSignature()
            fail("expected refusal containing '$expectedReason'")
        } catch (e: TcgCsrException) {
            assertTrue(
                "expected '$expectedReason' but got '${e.message}'",
                e.message!!.contains(expectedReason)
            )
        }
    }
}
