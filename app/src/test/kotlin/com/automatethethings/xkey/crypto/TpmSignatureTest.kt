/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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

import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.security.KeyPair
import java.security.PrivateKey
import java.security.Security
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * A desktop may send each signature of the enrollment ceremony as the
 * TPMT_SIGNATURE its TPM returned (TPM2_Quote, TPM2_Certify, TPM2_Sign) or as
 * the bare signature. Both must verify; a TPMT_SIGNATURE must declare the
 * scheme and hash the key signs with; and bytes that are neither form are a
 * refusal, not an exception that escapes the verifier.
 */
class TpmSignatureTest {

    private val nonce = ByteArray(32) { (it * 5 + 1).toByte() }
    private var addedProvider = false

    @Before
    fun setUp() {
        // The verifiers ask for SHA256withRSA/PSS by name, which only Bouncy
        // Castle provides on the JVM.
        addedProvider = Security.addProvider(BouncyCastleProvider()) != -1
    }

    @After
    fun tearDown() {
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    private fun sign(algorithm: String, key: PrivateKey, data: ByteArray): ByteArray =
        Signature.getInstance(algorithm).apply {
            initSign(key)
            update(data)
        }.sign()

    private fun quoteBy(iak: TpmPublicArea): ByteArray =
        TpmTestStructures.quoteAttest(qualifiedSigner = iak.name(), extraData = nonce)

    private fun eccArea(keys: KeyPair, attributes: Int = TpmTestStructures.IAK_ATTRIBUTES): TpmPublicArea =
        TpmPublicArea.parse(TpmTestStructures.eccPublicArea(keys.public as ECPublicKey, attributes))

    private fun rsaArea(keys: KeyPair, scheme: Int, attributes: Int = TpmTestStructures.IAK_ATTRIBUTES): TpmPublicArea =
        TpmPublicArea.parse(TpmTestStructures.rsaPublicArea(keys.public as RSAPublicKey, attributes, scheme = scheme))

    // ---------------------------------------------------------------
    // Quote and certification
    // ---------------------------------------------------------------

    @Test
    fun `an RSA-PSS quote sent as a TPMT_SIGNATURE verifies`() {
        val keys = TpmTestStructures.generateRsaKeyPair()
        val iak = TpmTestStructures.rsaPssIak(keys)
        val quoted = quoteBy(iak)
        val signature = TpmTestStructures.tpmtRsaSignature(
            TpmAlg.RSAPSS, TpmAlg.SHA256, TpmTestStructures.signRsaPss(keys.private, quoted)
        )

        val attest = TpmQuoteVerifier.verify(iak, quoted, signature, nonce)

        assertArrayEquals(nonce, attest.extraData)
    }

    @Test
    fun `an RSASSA certification sent as a TPMT_SIGNATURE verifies`() {
        val attesterKeys = TpmTestStructures.generateRsaKeyPair()
        val attester = rsaArea(attesterKeys, TpmAlg.RSASSA)
        val subject = eccArea(TpmTestStructures.generateEcKeyPair())
        val info = TpmTestStructures.certifyAttest(attester.name(), subject.name())
        val signature = TpmTestStructures.tpmtRsaSignature(
            TpmAlg.RSASSA, TpmAlg.SHA256, sign("SHA256withRSA", attesterKeys.private, info)
        )

        val attest = TpmCertifyVerifier.verify(attester, subject, info, signature)

        assertArrayEquals(subject.name(), attest.certifiedName)
    }

    @Test
    fun `a P-256 certification sent as a TPMT_SIGNATURE verifies`() {
        val attesterKeys = TpmTestStructures.generateEcKeyPair()
        val attester = eccArea(attesterKeys)
        val subject = eccArea(TpmTestStructures.generateEcKeyPair())
        val info = TpmTestStructures.certifyAttest(attester.name(), subject.name())
        val signature = TpmTestStructures.tpmtEcdsaSignature(
            TpmAlg.SHA256, sign("SHA256withECDSA", attesterKeys.private, info), coordinateSize = 32
        )

        val attest = TpmCertifyVerifier.verify(attester, subject, info, signature)

        assertArrayEquals(subject.name(), attest.certifiedName)
    }

    @Test
    fun `a P-384 quote sent as a TPMT_SIGNATURE verifies`() {
        val keys = TpmTestStructures.generateEcKeyPair("secp384r1")
        val iak = TpmTestStructures.p384Iak(keys)
        val quoted = quoteBy(iak)
        val signature = TpmTestStructures.tpmtEcdsaSignature(
            TpmAlg.SHA384, sign("SHA384withECDSA", keys.private, quoted), coordinateSize = 48
        )

        val attest = TpmQuoteVerifier.verify(iak, quoted, signature, nonce)

        assertArrayEquals(nonce, attest.extraData)
    }

    @Test
    fun `the bare RSA and DER ECDSA forms still verify`() {
        val rsaKeys = TpmTestStructures.generateRsaKeyPair()
        val rsaIak = TpmTestStructures.rsaPssIak(rsaKeys)
        val rsaQuote = quoteBy(rsaIak)
        TpmQuoteVerifier.verify(rsaIak, rsaQuote, TpmTestStructures.signRsaPss(rsaKeys.private, rsaQuote), nonce)

        val ecKeys = TpmTestStructures.generateEcKeyPair()
        val ecIak = eccArea(ecKeys)
        val ecQuote = quoteBy(ecIak)
        TpmQuoteVerifier.verify(ecIak, ecQuote, sign("SHA256withECDSA", ecKeys.private, ecQuote), nonce)
    }

    @Test
    fun `a TPMT_SIGNATURE declaring another scheme than the key's is refused`() {
        // The key signs with RSA-PSS; a structure naming PKCS#1 v1.5 must not
        // pick that weaker check for itself.
        val keys = TpmTestStructures.generateRsaKeyPair()
        val iak = TpmTestStructures.rsaPssIak(keys)
        val quoted = quoteBy(iak)
        val signature = TpmTestStructures.tpmtRsaSignature(
            TpmAlg.RSASSA, TpmAlg.SHA256, sign("SHA256withRSA", keys.private, quoted)
        )

        val error = assertThrows(TpmQuoteException::class.java) {
            TpmQuoteVerifier.verify(iak, quoted, signature, nonce)
        }
        assertTrue(error.message!!, error.message!!.contains("declared as RSASSA SHA-256"))
        assertTrue(error.message!!, error.message!!.contains("signs with RSAPSS SHA-256"))
    }

    @Test
    fun `a TPMT_SIGNATURE declaring another hash than the key's is refused`() {
        val keys = TpmTestStructures.generateEcKeyPair()
        val iak = eccArea(keys)
        val quoted = quoteBy(iak)
        val signature = TpmTestStructures.tpmtEcdsaSignature(
            TpmAlg.SHA384, sign("SHA256withECDSA", keys.private, quoted), coordinateSize = 32
        )

        val error = assertThrows(TpmQuoteException::class.java) {
            TpmQuoteVerifier.verify(iak, quoted, signature, nonce)
        }
        assertTrue(error.message!!, error.message!!.contains("declared as ECDSA SHA-384"))
    }

    @Test
    fun `a TPMT_SIGNATURE whose signature was spoiled does not verify`() {
        val keys = TpmTestStructures.generateEcKeyPair()
        val iak = eccArea(keys)
        val quoted = quoteBy(iak)
        val signature = TpmTestStructures.tpmtEcdsaSignature(
            TpmAlg.SHA256, sign("SHA256withECDSA", keys.private, quoted), coordinateSize = 32
        )
        signature[signature.size - 1] = (signature[signature.size - 1].toInt() xor 0x01).toByte()

        val error = assertThrows(TpmQuoteException::class.java) {
            TpmQuoteVerifier.verify(iak, quoted, signature, nonce)
        }
        assertTrue(error.message!!, error.message!!.contains("does not verify"))
    }

    @Test
    fun `a signature in neither form is refused, not thrown past the verifier`() {
        val rsaKeys = TpmTestStructures.generateRsaKeyPair()
        val rsaIak = rsaArea(rsaKeys, TpmAlg.RSASSA)
        val rsaQuote = quoteBy(rsaIak)
        val rsaError = assertThrows(TpmQuoteException::class.java) {
            TpmQuoteVerifier.verify(rsaIak, rsaQuote, ByteArray(100) { 7 }, nonce)
        }
        assertTrue(rsaError.message!!, rsaError.message!!.contains("does not verify"))

        val ecKeys = TpmTestStructures.generateEcKeyPair()
        val ecIak = eccArea(ecKeys)
        val ecQuote = quoteBy(ecIak)
        val ecError = assertThrows(TpmQuoteException::class.java) {
            TpmQuoteVerifier.verify(ecIak, ecQuote, ByteArray(70) { 0x30 }, nonce)
        }
        assertTrue(ecError.message!!, ecError.message!!.contains("does not verify"))
    }

    // ---------------------------------------------------------------
    // CSR self-signature
    // ---------------------------------------------------------------

    private fun csr(idevid: ByteArray, signature: (ByteArray) -> ByteArray): TcgCsrIDevID {
        val iak = TpmTestStructures.eccPublicArea(
            TpmTestStructures.generateEcKeyPair().public as ECPublicKey, TpmTestStructures.IAK_ATTRIBUTES
        )
        val contents = TpmTestStructures.csrContents(attestPub = iak, signingPub = idevid)
        return TcgCsrIDevID.parse(TpmTestStructures.packCsr(contents, signature(contents)))
    }

    @Test
    fun `a CSR self-signed as an RSASSA TPMT_SIGNATURE verifies`() {
        val keys = TpmTestStructures.generateRsaKeyPair()
        val idevid = TpmTestStructures.rsaPublicArea(
            keys.public as RSAPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES, scheme = TpmAlg.RSASSA
        )

        csr(idevid) {
            TpmTestStructures.tpmtRsaSignature(TpmAlg.RSASSA, TpmAlg.SHA256, sign("SHA256withRSA", keys.private, it))
        }.verifySelfSignature()
    }

    @Test
    fun `a CSR self-signed as an ECDSA TPMT_SIGNATURE verifies`() {
        val keys = TpmTestStructures.generateEcKeyPair()
        val idevid = TpmTestStructures.eccPublicArea(keys.public as ECPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES)

        csr(idevid) {
            TpmTestStructures.tpmtEcdsaSignature(TpmAlg.SHA256, sign("SHA256withECDSA", keys.private, it), 32)
        }.verifySelfSignature()
    }

    @Test
    fun `an IDevID with no scheme of its own is checked under the RSA scheme its TPMT_SIGNATURE declares`() {
        val keys = TpmTestStructures.generateRsaKeyPair()
        val idevid = TpmTestStructures.rsaPublicArea(
            keys.public as RSAPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES, scheme = TpmAlg.NULL
        )

        csr(idevid) {
            TpmTestStructures.tpmtRsaSignature(
                TpmAlg.RSAPSS, TpmAlg.SHA256, TpmTestStructures.signRsaPss(keys.private, it)
            )
        }.verifySelfSignature()
    }

    @Test
    fun `a CSR TPMT_SIGNATURE declaring another hash than the CSR's is refused`() {
        val keys = TpmTestStructures.generateRsaKeyPair()
        val idevid = TpmTestStructures.rsaPublicArea(
            keys.public as RSAPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES, scheme = TpmAlg.RSASSA
        )
        val signed = csr(idevid) {
            TpmTestStructures.tpmtRsaSignature(TpmAlg.RSASSA, TpmAlg.SHA384, sign("SHA256withRSA", keys.private, it))
        }

        val error = assertThrows(TcgCsrException::class.java) { signed.verifySelfSignature() }
        assertTrue(error.message!!, error.message!!.contains("declared as RSASSA SHA-384"))
    }

    @Test
    fun `a CSR TPMT_SIGNATURE declaring another scheme than the IDevID's is refused`() {
        val keys = TpmTestStructures.generateRsaKeyPair()
        val idevid = TpmTestStructures.rsaPublicArea(
            keys.public as RSAPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES, scheme = TpmAlg.RSAPSS
        )
        val signed = csr(idevid) {
            TpmTestStructures.tpmtRsaSignature(TpmAlg.RSASSA, TpmAlg.SHA256, sign("SHA256withRSA", keys.private, it))
        }

        val error = assertThrows(TcgCsrException::class.java) { signed.verifySelfSignature() }
        assertTrue(error.message!!, error.message!!.contains("signs this CSR with RSAPSS SHA-256"))
    }
}
