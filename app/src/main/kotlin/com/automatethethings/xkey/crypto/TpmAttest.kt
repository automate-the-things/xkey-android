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

import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequence
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.InvalidAlgorithmParameterException
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/** Raised when an attestation quote is malformed or does not verify. */
class TpmQuoteException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * One TPMS_PCR_SELECTION of a quote: the bank and the PCR indices selected in
 * it, PCR n being bit n % 8 of bitmap byte n / 8 (Part 2, Table 85).
 */
class TpmPcrSelection(val hashAlg: Int, val indices: Set<Int>)

/**
 * The fields of a TPMS_ATTEST that a Certificate Authority checks.
 *
 * Layout is TPM 2.0 Library Specification Part 2, Table 129:
 * `magic || type || qualifiedSigner || extraData || clockInfo || firmwareVersion
 * || attested`. Only a quote is understood here; the other attestation types
 * carry a differently shaped `attested` union.
 *
 * @property qualifiedSigner The Qualified Name of the key that signed: a digest
 *   over its parent's Qualified Name and its own Name. Comparing this to the
 *   IAK's is what stops a quote signed by some other key in the same TPM from
 *   passing. The IAK is taken as a primary key of the endorsement hierarchy
 *   ([TpmPublicArea.endorsementQualifiedName]), where the TCG's device identity
 *   template puts it. No other parent is accepted: the Qualified Name of a
 *   child key needs its parent's, which this phone does not have, and nothing
 *   the desktop sends proves another hierarchy.
 * @property extraData The caller's nonce, as the TPM signed it. The echoed
 *   `nonce` field on the wire is unauthenticated; this one is not.
 */
class TpmAttest private constructor(
    val magic: Int,
    val type: Int,
    val qualifiedSigner: ByteArray,
    val extraData: ByteArray,
    val pcrDigest: ByteArray,
    /**
     * The Name of the certified object, for a TPM_ST_ATTEST_CERTIFY.
     *
     * Empty for a quote, which attests PCR state rather than an object.
     */
    val certifiedName: ByteArray = ByteArray(0),
    /**
     * The PCR selections a quote covers, in the order the TPM digested them.
     *
     * Empty for a certification.
     */
    val pcrSelections: List<TpmPcrSelection> = emptyList()
) {
    companion object {
        /** TPM_GENERATED_VALUE; present so a quote can never be a forged hash of chosen data. */
        const val TPM_GENERATED = 0xFF544347.toInt()

        /** TPM_ST_ATTEST_QUOTE. */
        const val ST_ATTEST_QUOTE = 0x8018

        /** TPM_ST_ATTEST_CERTIFY, produced by TPM2_Certify. */
        const val ST_ATTEST_CERTIFY = 0x8017

        private const val CLOCK_INFO_SIZE = 8 + 4 + 4 + 1
        private const val FIRMWARE_VERSION_SIZE = 8

        /**
         * Parses the TPMS_ATTEST carried in a quote result.
         *
         * @param quoted The TPM2B_ATTEST contents, with no size prefix.
         * @throws TpmQuoteException if the structure is not a well-formed quote.
         */
        fun parse(quoted: ByteArray): TpmAttest = parse(quoted, ST_ATTEST_QUOTE)

        /**
         * Parses a TPMS_ATTEST and insists it is of [expectedType].
         *
         * The type is demanded rather than discovered because the `attested`
         * union is shaped differently per type: reading a certified Name out of
         * a quote would be reading whichever bytes happen to sit at that offset.
         * A caller always knows which kind it asked the device for.
         *
         * @param quoted The TPM2B_ATTEST contents, with no size prefix.
         * @throws TpmQuoteException if the structure is malformed or the wrong type.
         */
        fun parse(quoted: ByteArray, expectedType: Int): TpmAttest {
            if (quoted.size < 6) throw TpmQuoteException("attestation is ${quoted.size} bytes, too short")
            val buf = ByteBuffer.wrap(quoted).order(ByteOrder.BIG_ENDIAN)
            try {
                val magic = buf.int
                if (magic != TPM_GENERATED) {
                    // The single field a TPM will not sign over caller-chosen
                    // data. Without it, anything with a signing key could
                    // compose bytes that decode as an attestation.
                    throw TpmQuoteException("attestation does not begin with TPM_GENERATED_VALUE")
                }
                val type = buf.short.toInt() and 0xFFFF
                if (type != expectedType) {
                    throw TpmQuoteException(
                        "attestation is type 0x%04x, expected 0x%04x".format(type, expectedType)
                    )
                }
                val qualifiedSigner = read2B(buf)
                val extraData = read2B(buf)
                buf.position(buf.position() + CLOCK_INFO_SIZE + FIRMWARE_VERSION_SIZE)

                return when (expectedType) {
                    ST_ATTEST_QUOTE -> {
                        // TPMS_QUOTE_INFO: TPML_PCR_SELECTION then the PCR digest.
                        val selectionCount = buf.int
                        if (selectionCount < 0 || selectionCount > 16) {
                            throw TpmQuoteException("quote declares $selectionCount PCR selections")
                        }
                        val selections = List(selectionCount) {
                            val hashAlg = buf.short.toInt() and 0xFFFF
                            val sizeOfSelect = buf.get().toInt() and 0xFF
                            if (sizeOfSelect > buf.remaining()) {
                                throw TpmQuoteException(
                                    "PCR selection bitmap runs past the end of the quote"
                                )
                            }
                            val bitmap = ByteArray(sizeOfSelect)
                            buf.get(bitmap)
                            val indices = (0 until sizeOfSelect * 8)
                                .filter { (bitmap[it / 8].toInt() shr (it % 8)) and 1 == 1 }
                                .toSet()
                            TpmPcrSelection(hashAlg, indices)
                        }
                        TpmAttest(
                            magic, type, qualifiedSigner, extraData, read2B(buf),
                            pcrSelections = selections
                        )
                    }

                    ST_ATTEST_CERTIFY -> {
                        // TPMS_CERTIFY_INFO: name then qualifiedName.
                        val certifiedName = read2B(buf)
                        TpmAttest(
                            magic, type, qualifiedSigner, extraData,
                            pcrDigest = ByteArray(0),
                            certifiedName = certifiedName
                        )
                    }

                    else -> throw TpmQuoteException(
                        "unsupported attestation type 0x%04x".format(expectedType)
                    )
                }
            } catch (e: TpmQuoteException) {
                throw e
            } catch (e: Exception) {
                throw TpmQuoteException("malformed TPMS_ATTEST: ${e.message}", e)
            }
        }

        private fun read2B(buf: ByteBuffer): ByteArray {
            val size = buf.short.toInt() and 0xFFFF
            if (size > buf.remaining()) {
                throw TpmQuoteException("TPM2B declares $size bytes but only ${buf.remaining()} remain")
            }
            val out = ByteArray(size)
            buf.get(out)
            return out
        }
    }
}

/**
 * A signature carried beside a TPM structure, read in either encoding a
 * desktop may send it in.
 *
 * TPM2_Quote, TPM2_Certify and TPM2_Sign return a TPMT_SIGNATURE (Part 2,
 * Table 217): `sigAlg || hash || sig` for RSASSA and RSAPSS, `sig` a
 * TPM2B_PUBLIC_KEY_RSA, and `sigAlg || hash || signatureR || signatureS` for
 * ECDSA, each a TPM2B_ECC_PARAMETER. A desktop that forwards what its TPM
 * returned sends that structure; one that signs through a crypto library
 * sends the bare form, the RSA signature alone or a DER ECDSA-Sig-Value. The
 * two cannot be confused: a bare RSA signature is exactly as long as the
 * modulus, which a TPMT_SIGNATURE never is, and a DER signature starts with
 * the SEQUENCE tag 0x30, which no TPM_ALG_ID does.
 *
 * What a TPMT_SIGNATURE declares is not trusted: its caller checks the scheme
 * and hash against what the key signs with before anything is verified, so
 * the structure cannot choose the check it is put to.
 */
internal object TpmSignature {

    /**
     * What a TPMT_SIGNATURE declared, and its signature in the form a JCA
     * verifier takes.
     */
    class Declared(val sigAlg: Int, val hashAlg: Int, val jcaSignature: ByteArray)

    /**
     * Reads [signature] as a TPMT_SIGNATURE by [key], or returns null when it
     * is not one: the bare form, or bytes that are neither, which then fail
     * verification as they are.
     */
    fun readTpmt(key: PublicKey, signature: ByteArray): Declared? {
        val buf = ByteBuffer.wrap(signature).order(ByteOrder.BIG_ENDIAN)
        return when (key) {
            is RSAPublicKey -> {
                if (signature.size == (key.modulus.bitLength() + 7) / 8) return null
                if (buf.remaining() < 6) return null
                val sigAlg = buf.short.toInt() and 0xFFFF
                if (sigAlg != TpmAlg.RSASSA && sigAlg != TpmAlg.RSAPSS) return null
                val hashAlg = buf.short.toInt() and 0xFFFF
                val sig = read2BExactly(buf, last = true) ?: return null
                Declared(sigAlg, hashAlg, sig)
            }

            is ECPublicKey -> {
                if (signature.isNotEmpty() && signature[0] == DER_SEQUENCE) return null
                if (buf.remaining() < 8) return null
                val sigAlg = buf.short.toInt() and 0xFFFF
                if (sigAlg != TpmAlg.ECDSA) return null
                val hashAlg = buf.short.toInt() and 0xFFFF
                val r = read2BExactly(buf, last = false) ?: return null
                val s = read2BExactly(buf, last = true) ?: return null
                val der = try {
                    DERSequence(
                        arrayOf(ASN1Integer(BigInteger(1, r)), ASN1Integer(BigInteger(1, s)))
                    ).getEncoded(ASN1Encoding.DER)
                } catch (e: IOException) {
                    return null
                }
                Declared(sigAlg, hashAlg, der)
            }

            else -> null
        }
    }

    /** "RSASSA SHA-256" and the like, for a refusal a person reads. */
    fun describe(sigAlg: Int, hashAlg: Int): String {
        val scheme = when (sigAlg) {
            TpmAlg.RSASSA -> "RSASSA"
            TpmAlg.RSAPSS -> "RSAPSS"
            TpmAlg.ECDSA -> "ECDSA"
            else -> "scheme 0x%04x".format(sigAlg)
        }
        return "$scheme ${TpmAlg.digestName(hashAlg) ?: "hash 0x%04x".format(hashAlg)}"
    }

    /**
     * Whether [signature] is an RSASSA-PSS signature by [key] over [signed],
     * with [digestName] as both the message digest and the MGF1 digest.
     *
     * TPMs sign RSA-PSS with one of two salt lengths: the digest length, which
     * the TPM 2.0 library specification asks for, or the largest salt the
     * modulus allows (RFC 8017 section 9.1.1: emLen - hLen - 2), which some
     * TPMs use. Both are accepted and no other: each check fixes its salt
     * length, and the PSS decoding refuses an encoding whose padding does not
     * place the salt at exactly that length. A malformed signature is false,
     * not an exception.
     */
    fun verifiesRsaPss(key: PublicKey, digestName: String, signed: ByteArray, signature: ByteArray): Boolean {
        val rsa = key as? RSAPublicKey ?: return false
        val digestLength = MessageDigest.getInstance(digestName).digestLength
        val encodedLength = (rsa.modulus.bitLength() - 1 + 7) / 8
        val saltLengths = listOf(digestLength, encodedLength - digestLength - 2).filter { it >= 0 }.distinct()
        val algorithm = "${digestName.replace("-", "")}withRSA/PSS"
        return saltLengths.any { saltLength ->
            try {
                Signature.getInstance(algorithm).run {
                    setParameter(
                        PSSParameterSpec(digestName, "MGF1", MGF1ParameterSpec(digestName), saltLength, 1)
                    )
                    initVerify(rsa)
                    update(signed)
                    verify(signature)
                }
            } catch (e: SignatureException) {
                false
            } catch (e: InvalidAlgorithmParameterException) {
                false
            }
        }
    }

    /**
     * A TPM2B of at least one byte; with [last], it must also end the
     * structure. Null when it does not fit.
     */
    private fun read2BExactly(buf: ByteBuffer, last: Boolean): ByteArray? {
        if (buf.remaining() < 2) return null
        val size = buf.short.toInt() and 0xFFFF
        if (size == 0 || size > buf.remaining()) return null
        if (last && size != buf.remaining()) return null
        return ByteArray(size).also { buf.get(it) }
    }

    private const val DER_SEQUENCE: Byte = 0x30
}

/**
 * Verification of a TPM2 attestation quote against the attestation key that
 * claims to have produced it.
 */
object TpmQuoteVerifier {

    /**
     * Checks that [signature] is [iak]'s signature over [quoted], that the quote
     * names [iak] as its signer, and that it is bound to [expectedNonce].
     *
     * This does not bind any PCR values to the quote; a caller that keeps PCR
     * values reported beside it uses the overload that takes them.
     *
     * @throws TpmQuoteException naming the first thing that did not hold.
     */
    fun verify(
        iak: TpmPublicArea,
        quoted: ByteArray,
        signature: ByteArray,
        expectedNonce: ByteArray
    ): TpmAttest {
        if (quoted.isEmpty()) throw TpmQuoteException("quote carries no attestation structure")
        if (signature.isEmpty()) throw TpmQuoteException("quote carries no signature")

        val attest = TpmAttest.parse(quoted)

        if (!MessageDigest.isEqual(attest.qualifiedSigner, iak.endorsementQualifiedName())) {
            throw TpmQuoteException("quote names a signer that is not the IAK in the endorsement hierarchy")
        }
        if (!MessageDigest.isEqual(attest.extraData, expectedNonce)) {
            throw TpmQuoteException("quote is not bound to the nonce this CA sent")
        }

        verifySignature(iak, quoted, signature, "quote")
        return attest
    }

    /**
     * Verifies the quote as the overload above does and binds [pcrValues], the
     * PCR values reported beside it, to the digest the TPM signed. Each value
     * must be exactly one digest of the selected bank long; a value of any
     * other length is refused before anything is hashed.
     *
     * @param expectedBank The PCR bank this CA asked for, as [TpmAlg.bankName] names it.
     * @throws TpmQuoteException naming the first thing that did not hold.
     */
    fun verify(
        iak: TpmPublicArea,
        quoted: ByteArray,
        signature: ByteArray,
        expectedNonce: ByteArray,
        expectedBank: String,
        pcrValues: Map<Int, ByteArray>
    ): TpmAttest {
        val attest = verify(iak, quoted, signature, expectedNonce)

        // The values beside the quote are unsigned; only the selection and the
        // digest inside it are. Without this check a device could pair a
        // genuine quote with any PCR values it liked, and those values become
        // the enrolled device's baseline.
        val bankAlg = PCR_BANKS.firstOrNull { TpmAlg.bankName(it) == expectedBank }
            ?: throw TpmQuoteException("no PCR bank is named '$expectedBank'")
        val selected = attest.pcrSelections.filter { it.indices.isNotEmpty() }
        if (selected.size != 1) {
            throw TpmQuoteException("quote selects PCRs in ${selected.size} banks, expected one")
        }
        val selection = selected.single()
        if (selection.hashAlg != bankAlg) {
            throw TpmQuoteException(
                "quote covers the 0x%04x bank, not the $expectedBank bank this CA asked for"
                    .format(selection.hashAlg)
            )
        }
        if (selection.indices != pcrValues.keys) {
            throw TpmQuoteException(
                "quote covers PCRs ${selection.indices.sorted()} but values were reported " +
                    "for PCRs ${pcrValues.keys.sorted()}"
            )
        }

        // Only the concatenation is signed, so a device could move bytes from
        // one value to the next and keep the digest. Every value must be one
        // digest of the selected bank long before it is hashed.
        val bankLength = MessageDigest.getInstance(
            TpmAlg.digestName(selection.hashAlg)
                ?: throw TpmQuoteException("quote covers unsupported bank 0x%04x".format(selection.hashAlg))
        ).digestLength
        selection.indices.sorted().forEach { i ->
            val length = pcrValues.getValue(i).size
            if (length != bankLength) {
                throw TpmQuoteException(
                    "PCR $i value is $length bytes, but the $expectedBank bank holds $bankLength-byte values"
                )
            }
        }

        // TPM2_Quote digests the selected PCRs, in ascending index order within
        // the bank, with the signing scheme's hash (Part 3, Section 18.4).
        val digestName = TpmAlg.digestName(iak.schemeHashAlg)
            ?: throw TpmQuoteException(
                "attestation key signs with unsupported hash 0x%04x".format(iak.schemeHashAlg)
            )
        val digest = MessageDigest.getInstance(digestName)
        selection.indices.sorted().forEach { digest.update(pcrValues.getValue(it)) }
        if (!MessageDigest.isEqual(digest.digest(), attest.pcrDigest)) {
            throw TpmQuoteException("reported PCR values do not match the digest the quote signed")
        }
        return attest
    }

    private val PCR_BANKS = listOf(TpmAlg.SHA1, TpmAlg.SHA256, TpmAlg.SHA384, TpmAlg.SHA512)

    /**
     * Checks [signature] is [key]'s signature over [signed], using the scheme
     * the key's own public area declares.
     *
     * Shared by quote and certify verification: both are a signature by a
     * restricted attestation key over a TPMS_ATTEST, and the scheme selection
     * is the fiddly part. [signature] may be the TPMT_SIGNATURE the TPM
     * returned or the bare signature ([TpmSignature]); a TPMT_SIGNATURE must
     * declare the key's own scheme and hash. [what] names the structure in any
     * failure.
     */
    internal fun verifySignature(
        key: TpmPublicArea,
        signed: ByteArray,
        signature: ByteArray,
        what: String
    ) {
        if (key.schemeHashAlg == TpmAlg.NULL) {
            // A restricted signing key must carry a signing scheme; without one
            // there is no defined digest to verify against.
            throw TpmQuoteException("attestation key declares no signing scheme")
        }
        val digestName = TpmAlg.digestName(key.schemeHashAlg)
            ?: throw TpmQuoteException(
                "attestation key signs with unsupported hash 0x%04x".format(key.schemeHashAlg)
            )
        val jcaHash = digestName.replace("-", "")

        if (key.type != TpmAlg.ECC && key.type != TpmAlg.RSA) {
            throw TpmQuoteException("attestation key type 0x%04x cannot sign".format(key.type))
        }

        val declared = TpmSignature.readTpmt(key.publicKey, signature)
        if (declared != null) {
            val keySigAlg = when {
                key.type == TpmAlg.ECC -> TpmAlg.ECDSA
                key.scheme == TpmAlg.RSAPSS -> TpmAlg.RSAPSS
                else -> TpmAlg.RSASSA
            }
            if (declared.sigAlg != keySigAlg || declared.hashAlg != key.schemeHashAlg) {
                throw TpmQuoteException(
                    "$what signature is declared as " +
                        "${TpmSignature.describe(declared.sigAlg, declared.hashAlg)}, but the attestation " +
                        "key signs with ${TpmSignature.describe(keySigAlg, key.schemeHashAlg)}"
                )
            }
        }

        // A signature of the wrong length or encoding is a refusal like any
        // other, not a fault for the caller to catch separately.
        val jcaSignature = declared?.jcaSignature ?: signature
        val verified = if (key.type == TpmAlg.RSA && key.scheme == TpmAlg.RSAPSS) {
            TpmSignature.verifiesRsaPss(key.publicKey, digestName, signed, jcaSignature)
        } else {
            val verifier = Signature.getInstance(
                if (key.type == TpmAlg.ECC) "${jcaHash}withECDSA" else "${jcaHash}withRSA"
            )
            verifier.initVerify(key.publicKey)
            verifier.update(signed)
            try {
                verifier.verify(jcaSignature)
            } catch (e: SignatureException) {
                false
            }
        }
        if (!verified) {
            throw TpmQuoteException("$what signature does not verify under the attestation key")
        }
    }
}

/**
 * Verification that an attestation key certified another key in the same TPM.
 *
 * This is what closes the gap between "the IAK is in a genuine TPM" and "the
 * IDevID is in that same TPM". Credential activation proves the former; the
 * CSR's own self-signature proves only that the requester holds the IDevID
 * private key, which is equally true of a key generated in software.
 *
 * Without this check a device can present a genuine endorsement key and a
 * genuine IAK, pass credential activation, and still be issued an IDevID
 * certificate over a software key -- a certificate asserting a hardware device
 * identity that does not exist.
 */
object TpmCertifyVerifier {

    /**
     * Checks that [attester] certified [subject], bound to [expectedNonce].
     *
     * @param certifyInfo The TPMS_ATTEST produced by TPM2_Certify.
     * @param signature The attester's signature over [certifyInfo].
     * @param expectedNonce The qualifying data this CA supplied, or null when
     *   freshness is established elsewhere in the ceremony.
     * @throws TpmQuoteException naming the first thing that did not hold.
     */
    fun verify(
        attester: TpmPublicArea,
        subject: TpmPublicArea,
        certifyInfo: ByteArray,
        signature: ByteArray,
        expectedNonce: ByteArray? = null
    ): TpmAttest {
        if (certifyInfo.isEmpty()) {
            throw TpmQuoteException("the CSR carries no certification for the signing key")
        }
        if (signature.isEmpty()) {
            throw TpmQuoteException("the CSR carries no signature over the certification")
        }

        val attest = TpmAttest.parse(certifyInfo, TpmAttest.ST_ATTEST_CERTIFY)

        // Signed by the key we think signed it, before anything inside is read.
        TpmQuoteVerifier.verifySignature(attester, certifyInfo, signature, "certification")

        if (!MessageDigest.isEqual(attest.qualifiedSigner, attester.endorsementQualifiedName())) {
            throw TpmQuoteException(
                "the certification names a signer that is not the attestation key in the endorsement hierarchy"
            )
        }

        // The binding. The Name is a digest over the whole public area, so a
        // substituted key cannot keep the same Name.
        if (!MessageDigest.isEqual(attest.certifiedName, subject.name())) {
            throw TpmQuoteException(
                "the certification covers a different key than the one being certified"
            )
        }

        if (expectedNonce != null && !MessageDigest.isEqual(attest.extraData, expectedNonce)) {
            throw TpmQuoteException("the certification is not bound to the nonce this CA sent")
        }

        return attest
    }
}
