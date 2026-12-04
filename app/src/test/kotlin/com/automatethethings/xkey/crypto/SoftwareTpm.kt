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

import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteResult
import com.automatethethings.xkey.protocol.RemoteGetTCGCSRIDevIDResult
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/**
 * A desktop TPM in software: an endorsement key with a certificate, an IAK and
 * an IDevID it has certified, and PCRs it can quote. It answers the three
 * requests the enrollment ceremony puts to a desktop the way a real TPM would,
 * so the ceremony can run end to end in a unit test.
 *
 * Each knob makes the device misbehave in one way the ceremony must refuse:
 * - [ecEndorsementKey]: the EK is a P-256 key, which no credential can be wrapped to.
 * - [wrongActivationSecret]: activation answers with a secret it never recovered.
 * - [quoteNonceOverride]: the quote echoes this nonce instead of the one it was sent.
 * - [quoteDropIndex]: the quote leaves this PCR out of its values.
 * - [quoteNoPcrs]: the quote carries no PCR values at all.
 * - [certifiedByStranger]: the IDevID certification is signed by a key other than the IAK.
 * - [iakAreaDiffers] / [idevidAreaDiffers]: the package's unsigned copy of
 *   that public area disagrees with the one inside the CSR.
 */
class SoftwareTpm(
    val ecEndorsementKey: Boolean = false,
    val wrongActivationSecret: Boolean = false,
    val quoteNonceOverride: ByteArray? = null,
    val quoteDropIndex: Int? = null,
    val quoteNoPcrs: Boolean = false,
    val certifiedByStranger: Boolean = false,
    val iakAreaDiffers: Boolean = false,
    val idevidAreaDiffers: Boolean = false
) {
    /** The vendor root the EK certificate chains to. */
    val rootKeys: KeyPair = TpmTestStructures.generateRsaKeyPair()
    val rootCertificate: X509Certificate =
        certificate("CN=Software TPM Vendor Root", "CN=Software TPM Vendor Root", rootKeys.public, rootKeys.private)

    val ekKeys: KeyPair =
        if (ecEndorsementKey) TpmTestStructures.generateEcKeyPair() else TpmTestStructures.generateRsaKeyPair()
    val ekCertificate: X509Certificate =
        certificate("CN=Software TPM Vendor Root", "CN=Software TPM EK", ekKeys.public, rootKeys.private)

    val iakKeys: KeyPair = TpmTestStructures.generateRsaKeyPair()
    val iakPublicArea: ByteArray = TpmTestStructures.rsaPublicArea(
        iakKeys.public as RSAPublicKey, TpmTestStructures.IAK_ATTRIBUTES, scheme = TpmAlg.RSAPSS
    )
    val iak: TpmPublicArea = TpmPublicArea.parse(iakPublicArea)

    val idevidKeys: KeyPair = TpmTestStructures.generateRsaKeyPair()
    val idevidPublicArea: ByteArray = TpmTestStructures.rsaPublicArea(
        idevidKeys.public as RSAPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES, scheme = TpmAlg.RSASSA
    )
    val idevid: TpmPublicArea = TpmPublicArea.parse(idevidPublicArea)

    /** PCRs 0 to 23 of the SHA-256 bank. */
    val pcrs: Map<Int, ByteArray> = (0..23).associateWith {
        MessageDigest.getInstance("SHA-256").digest("pcr-$it".toByteArray())
    }

    /** The methods asked of this TPM, in order. */
    val calls = mutableListOf<String>()

    /** The TPM2_Certify of the IDevID by the IAK, as it sits in the CSR. */
    fun certify(): Pair<ByteArray, ByteArray> {
        val info = TpmTestStructures.certifyAttest(iak.name(), idevid.name())
        val signer = if (certifiedByStranger) {
            TpmTestStructures.generateRsaKeyPair().private
        } else {
            iakKeys.private
        }
        return info to TpmTestStructures.signRsaPss(signer, info)
    }

    /** What remote.getTCGCSRIDevID answers: a CSR self-signed by the IDevID. */
    fun enrollmentPackage(): RemoteGetTCGCSRIDevIDResult {
        calls += "getTCGCSRIDevID"
        val (certifyInfo, certifySig) = certify()
        val contents = TpmTestStructures.csrContents(
            ekCert = ekCertificate.encoded,
            attestPub = iakPublicArea,
            signingPub = idevidPublicArea,
            sgnCertifyInfo = certifyInfo,
            sgnCertifyInfoSig = certifySig
        )
        val selfSignature = Signature.getInstance("SHA256withRSA").apply {
            initSign(idevidKeys.private)
            update(contents)
        }.sign()
        return RemoteGetTCGCSRIDevIDResult(
            csr = TpmTestStructures.packCsr(contents, selfSignature),
            ekCert = ekCertificate.encoded,
            iakPublicKey = if (iakAreaDiffers) idevidPublicArea else iakPublicArea,
            idevidPublicKey = if (idevidAreaDiffers) iakPublicArea else idevidPublicArea,
            platformManufacturer = "SWTPM",
            platformModel = "TEST-MODEL",
            platformSerial = "TEST-SERIAL"
        )
    }

    /** TPM2_ActivateCredential with this TPM's EK, for its own IAK. */
    fun activateCredential(credentialBlob: ByteArray, encryptedSecret: ByteArray): ByteArray {
        calls += "activateCredential"
        if (wrongActivationSecret) return ByteArray(32).also { SecureRandom().nextBytes(it) }
        return activateCredential(ekKeys.private as RSAPrivateKey, iak.name(), credentialBlob, encryptedSecret)
    }

    /** TPM2_Quote over [indices] of [bank], signed by the IAK. */
    fun quote(nonce: ByteArray, bank: String, indices: List<Int>): RemoteGetAttestationQuoteResult {
        calls += "getAttestationQuote"
        require(bank == "sha256") { "the software TPM has only the sha256 bank, not $bank" }
        val quoted = indices.associateWith { pcrs.getValue(it) }
        val attest = TpmTestStructures.quoteAttest(
            qualifiedSigner = iak.name(),
            extraData = nonce,
            bank = TpmAlg.SHA256,
            pcrIndices = indices.toSet(),
            pcrDigest = TpmTestStructures.pcrDigest(TpmAlg.SHA256, quoted)
        )
        val reported = when {
            quoteNoPcrs -> emptyMap()
            quoteDropIndex != null -> quoted - quoteDropIndex
            else -> quoted
        }
        return RemoteGetAttestationQuoteResult(
            quoted = attest,
            signature = TpmTestStructures.signRsaPss(iakKeys.private, attest),
            pcrValues = reported,
            pcrBank = bank,
            nonce = quoteNonceOverride ?: nonce
        )
    }

    companion object {
        /** RSA-OAEP decryption of a TPM seed under [label], as the EK does it. */
        fun unwrapSeed(ek: RSAPrivateKey, ciphertext: ByteArray, label: String): ByteArray {
            val spec = OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256,
                PSource.PSpecified(label.toByteArray(Charsets.US_ASCII))
            )
            val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
            cipher.init(Cipher.DECRYPT_MODE, ek, spec)
            return cipher.doFinal(ciphertext)
        }

        /**
         * What the desktop's TPM does with the challenge: unwrap the seed, re-derive
         * the integrity and storage keys from it and the object's own Name, check the
         * outer HMAC, then decrypt the credential. Every failure (OAEP unwrap,
         * integrity check, credential decode) surfaces as IllegalStateException.
         */
        fun activateCredential(
            ek: RSAPrivateKey,
            name: ByteArray,
            credentialBlob: ByteArray,
            encryptedSecret: ByteArray
        ): ByteArray = try {
            activateOrThrow(ek, name, credentialBlob, encryptedSecret)
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: java.security.GeneralSecurityException) {
            // The OAEP unwrap under a wrong key fails with a provider-specific type.
            throw IllegalStateException("credential activation failed", e)
        } catch (e: RuntimeException) {
            // A garbled seed or blob can fail with an argument or index error.
            throw IllegalStateException("credential activation failed", e)
        }

        private fun activateOrThrow(
            ek: RSAPrivateKey,
            name: ByteArray,
            credentialBlob: ByteArray,
            encryptedSecret: ByteArray
        ): ByteArray {
            val seed = unwrapSeed(ek, encryptedSecret, "IDENTITY\u0000")

            val hmacSize = ((credentialBlob[0].toInt() and 0xFF) shl 8) or (credentialBlob[1].toInt() and 0xFF)
            val outerHmac = credentialBlob.copyOfRange(2, 2 + hmacSize)
            val encIdentity = credentialBlob.copyOfRange(2 + hmacSize, credentialBlob.size)

            val hmacKey = TpmMakeCredential.kdfa(TpmAlg.SHA256, seed, "INTEGRITY", null, null, 256)
            val mac = Mac.getInstance("HmacSHA256").apply {
                init(SecretKeySpec(hmacKey, "HmacSHA256"))
            }
            mac.update(encIdentity)
            mac.update(name)
            check(MessageDigest.isEqual(mac.doFinal(), outerHmac)) { "credential integrity check failed" }

            val symKey = TpmMakeCredential.kdfa(TpmAlg.SHA256, seed, "STORAGE", name, null, 128)
            val cipher = Cipher.getInstance("AES/CFB/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(symKey, "AES"),
                IvParameterSpec(ByteArray(16))
            )
            val credential2B = cipher.doFinal(encIdentity)
            val size = ((credential2B[0].toInt() and 0xFF) shl 8) or (credential2B[1].toInt() and 0xFF)
            return credential2B.copyOfRange(2, 2 + size)
        }

        private fun certificate(
            issuer: String,
            subject: String,
            publicKey: PublicKey,
            signer: PrivateKey
        ): X509Certificate {
            val now = System.currentTimeMillis()
            val builder = JcaX509v3CertificateBuilder(
                X500Name(issuer),
                BigInteger.valueOf(now),
                Date(now - 60_000),
                Date(now + 86_400_000),
                X500Name(subject),
                publicKey
            )
            val contentSigner = JcaContentSignerBuilder("SHA256withRSA").build(signer)
            return JcaX509CertificateConverter().getCertificate(builder.build(contentSigner))
        }
    }
}
