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

import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteResult
import com.automatethethings.xkey.protocol.RemoteGetTCGCSRIDevIDResult
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.MGF1ParameterSpec
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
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
 * The endorsement key is RSA [ekRsaBits] bits by default, or an ECC key on
 * [ecCurve] when [ecEndorsementKey] is set. Activation uses the name algorithm
 * and symmetric key size of the key's TCG template
 * ([TpmMakeCredential.ekProfile]), as the phone does when it makes the
 * challenge. A size or curve outside those templates is refused by the
 * ceremony before any challenge is put to the device.
 *
 * With [tpmtSignatures] set, every signature it sends (the IDevID
 * certification, the CSR self-signature and the quote) is the TPMT_SIGNATURE
 * a TPM returns rather than the bare signature, as a desktop that forwards
 * its TPM's output sends it. That is a valid answer, not a misbehaviour.
 * With [pssMaxSalt] set, its RSA-PSS signatures (the IDevID certification and
 * the quote) use the largest salt the IAK's modulus allows instead of the
 * digest length, as some TPMs do; that is valid too.
 *
 * The EK certificate names the vendor [ekVendor] in its subjectAltName, as
 * TPM vendors do, and the key that signed it in an authority key identifier.
 * With [ekVendor] null or [ekKeyIdentifier] false it lacks the one or the
 * other, and [ekSerial] gives it a serial number of the test's choice.
 *
 * The IAK names itself with the hash [iakNameAlg], and the quotes cover that
 * hash's PCR bank. The IAK signs with SHA-256 whatever that hash is, so the
 * digest over the PCR values inside a quote is always SHA-256.
 *
 * Each other knob makes the device misbehave in one way the ceremony must refuse:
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
    val ecCurve: String = "secp256r1",
    val ekRsaBits: Int = 2048,
    val wrongActivationSecret: Boolean = false,
    val quoteNonceOverride: ByteArray? = null,
    val quoteDropIndex: Int? = null,
    val quoteNoPcrs: Boolean = false,
    val certifiedByStranger: Boolean = false,
    val iakAreaDiffers: Boolean = false,
    val idevidAreaDiffers: Boolean = false,
    val tpmtSignatures: Boolean = false,
    val pssMaxSalt: Boolean = false,
    val ekVendor: String? = "id:49465800",
    val ekKeyIdentifier: Boolean = true,
    val ekSerial: BigInteger? = null,
    val iakNameAlg: Int = TpmAlg.SHA256
) {
    /** An RSA-PSS signature by [signer] over [data], with the salt [pssMaxSalt] picks. */
    private fun pss(signer: PrivateKey, data: ByteArray): ByteArray =
        if (pssMaxSalt) {
            TpmTestStructures.signRsaPss(
                signer, data, saltLength = TpmTestStructures.maxPssSalt(iakKeys.public as RSAPublicKey)
            )
        } else {
            TpmTestStructures.signRsaPss(signer, data)
        }

    /** [signature] as this TPM sends it: bare, or wrapped as [tpmtSignatures] asks. */
    private fun sent(sigAlg: Int, signature: ByteArray): ByteArray =
        if (tpmtSignatures) {
            TpmTestStructures.tpmtRsaSignature(sigAlg, TpmAlg.SHA256, signature)
        } else {
            signature
        }

    /** The vendor root the EK certificate chains to. */
    val rootKeys: KeyPair = TpmTestStructures.generateRsaKeyPair()
    val rootCertificate: X509Certificate =
        certificate("CN=Software TPM Vendor Root", "CN=Software TPM Vendor Root", rootKeys.public, rootKeys.private)

    val ekKeys: KeyPair =
        if (ecEndorsementKey) {
            TpmTestStructures.generateEcKeyPair(ecCurve)
        } else {
            TpmTestStructures.generateRsaKeyPair(ekRsaBits)
        }
    val ekCertificate: X509Certificate =
        certificate(
            "CN=Software TPM Vendor Root", "CN=Software TPM EK", ekKeys.public, rootKeys.private, ekSerial
        ) {
            if (ekVendor != null) {
                val vendor = X500NameBuilder(BCStyle.INSTANCE).addRDN(TPM_MANUFACTURER, ekVendor).build()
                addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(vendor)))
            }
            if (ekKeyIdentifier) {
                addExtension(
                    Extension.authorityKeyIdentifier, false,
                    JcaX509ExtensionUtils().createAuthorityKeyIdentifier(rootKeys.public)
                )
            }
        }

    val iakKeys: KeyPair = TpmTestStructures.generateRsaKeyPair()
    val iakPublicArea: ByteArray = TpmTestStructures.rsaPublicArea(
        iakKeys.public as RSAPublicKey, TpmTestStructures.IAK_ATTRIBUTES, nameAlg = iakNameAlg, scheme = TpmAlg.RSAPSS
    )
    val iak: TpmPublicArea = TpmPublicArea.parse(iakPublicArea)

    /** A certificate for the IAK, as a phone issues at the end of a ceremony. */
    val iakCertificate: X509Certificate by lazy {
        certificate("CN=Software Phone CA", "CN=Software TPM IAK", iakKeys.public, rootKeys.private)
    }

    /** Another certificate for the same IAK, as a second ceremony issues. */
    val renewedIakCertificate: X509Certificate by lazy {
        certificate("CN=Software Phone CA", "CN=Software TPM IAK 2", iakKeys.public, rootKeys.private)
    }

    val idevidKeys: KeyPair = TpmTestStructures.generateRsaKeyPair()
    val idevidPublicArea: ByteArray = TpmTestStructures.rsaPublicArea(
        idevidKeys.public as RSAPublicKey, TpmTestStructures.IDEVID_ATTRIBUTES, scheme = TpmAlg.RSASSA
    )
    val idevid: TpmPublicArea = TpmPublicArea.parse(idevidPublicArea)

    /** A certificate for the IDevID, as a phone issues at the end of a ceremony. */
    val idevidCertificate: X509Certificate by lazy {
        certificate("CN=Software Phone CA", "CN=Software TPM IDevID", idevidKeys.public, rootKeys.private)
    }

    /** PCRs 0 to 23 of the bank of [iakNameAlg], the only bank this TPM has. */
    val pcrs: Map<Int, ByteArray> = (0..23).associateWith {
        MessageDigest.getInstance(TpmAlg.digestName(iakNameAlg)!!).digest("pcr-$it".toByteArray())
    }

    /** The methods asked of this TPM, in order. */
    val calls = mutableListOf<String>()

    /** The TPM2_Certify of the IDevID by the IAK, as it sits in the CSR. */
    fun certify(): Pair<ByteArray, ByteArray> {
        val info = TpmTestStructures.certifyAttest(TpmTestStructures.qualifiedName(iak), idevid.name())
        val signer = if (certifiedByStranger) {
            TpmTestStructures.generateRsaKeyPair().private
        } else {
            iakKeys.private
        }
        return info to sent(TpmAlg.RSAPSS, pss(signer, info))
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
            csr = TpmTestStructures.packCsr(contents, sent(TpmAlg.RSASSA, selfSignature)),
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
        val profile = TpmMakeCredential.ekProfile(ekKeys.public)
        if (ecEndorsementKey) {
            return activateEccCredential(
                ekKeys, iak.name(), credentialBlob, encryptedSecret, profile.nameAlg, profile.symmetricKeyBits
            )
        }
        return activateCredential(
            ekKeys.private as RSAPrivateKey, iak.name(), credentialBlob, encryptedSecret,
            profile.nameAlg, profile.symmetricKeyBits
        )
    }

    /** TPM2_Quote over [indices] of [bank], signed by the IAK. */
    fun quote(nonce: ByteArray, bank: String, indices: List<Int>): RemoteGetAttestationQuoteResult {
        calls += "getAttestationQuote"
        val ownBank = TpmAlg.bankName(iakNameAlg)
        require(bank == ownBank) { "this software TPM has only the $ownBank bank, not $bank" }
        val quoted = indices.associateWith { pcrs.getValue(it) }
        val attest = TpmTestStructures.quoteAttest(
            qualifiedSigner = TpmTestStructures.qualifiedName(iak),
            extraData = nonce,
            bank = iakNameAlg,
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
            signature = sent(TpmAlg.RSAPSS, pss(iakKeys.private, attest)),
            pcrValues = reported,
            pcrBank = bank,
            nonce = quoteNonceOverride ?: nonce
        )
    }

    companion object {
        /** tcg-at-tpmManufacturer. */
        private val TPM_MANUFACTURER = ASN1ObjectIdentifier("2.23.133.2.1")

        /**
         * RSA-OAEP decryption of a TPM seed under [label], as the EK does it,
         * with [nameAlg] as the OAEP and MGF1 hash.
         */
        fun unwrapSeed(
            ek: RSAPrivateKey,
            ciphertext: ByteArray,
            label: String,
            nameAlg: Int = TpmAlg.SHA256
        ): ByteArray {
            val digestName = TpmAlg.digestName(nameAlg)!!
            val spec = OAEPParameterSpec(
                digestName, "MGF1", MGF1ParameterSpec(digestName),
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
         * [nameAlg] and [symmetricKeyBits] are the EK's; the defaults are the
         * RSA 2048 template's.
         */
        fun activateCredential(
            ek: RSAPrivateKey,
            name: ByteArray,
            credentialBlob: ByteArray,
            encryptedSecret: ByteArray,
            nameAlg: Int = TpmAlg.SHA256,
            symmetricKeyBits: Int = 128
        ): ByteArray = try {
            val seed = unwrapSeed(ek, encryptedSecret, "IDENTITY\u0000", nameAlg)
            openIdObject(seed, name, credentialBlob, nameAlg, symmetricKeyBits)
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: java.security.GeneralSecurityException) {
            // The OAEP unwrap under a wrong key fails with a provider-specific type.
            throw IllegalStateException("credential activation failed", e)
        } catch (e: RuntimeException) {
            // A garbled seed or blob can fail with an argument or index error.
            throw IllegalStateException("credential activation failed", e)
        }

        /**
         * TPM2_ActivateCredential with an ECC endorsement key: read the
         * ephemeral TPMS_ECC_POINT from [encryptedSecret], multiply it by the EK
         * private key, derive the seed with KDFe(nameAlg, Z, "IDENTITY",
         * ephemeral x, EK x, digestBits) (Part 1, Annex C.6.4), then check and
         * decrypt the credential exactly as the RSA path does. Every failure
         * surfaces as IllegalStateException.
         */
        fun activateEccCredential(
            ek: KeyPair,
            name: ByteArray,
            credentialBlob: ByteArray,
            encryptedSecret: ByteArray,
            nameAlg: Int = TpmMakeCredential.ekProfile(ek.public).nameAlg,
            symmetricKeyBits: Int = TpmMakeCredential.ekProfile(ek.public).symmetricKeyBits
        ): ByteArray = try {
            val seed = eccSeed(ek, encryptedSecret, nameAlg)
            openIdObject(seed, name, credentialBlob, nameAlg, symmetricKeyBits)
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: java.security.GeneralSecurityException) {
            throw IllegalStateException("credential activation failed", e)
        } catch (e: RuntimeException) {
            throw IllegalStateException("credential activation failed", e)
        }

        /** The seed an ECC EK recovers from the ephemeral point in [encryptedSecret]. */
        fun eccSeed(ek: KeyPair, encryptedSecret: ByteArray, nameAlg: Int): ByteArray {
            val ekPublic = ek.public as ECPublicKey
            val size = (ekPublic.params.curve.field.fieldSize + 7) / 8
            val buf = ByteBuffer.wrap(encryptedSecret)
            val x = ByteArray(buf.short.toInt() and 0xFFFF).also { buf.get(it) }
            val y = ByteArray(buf.short.toInt() and 0xFFFF).also { buf.get(it) }
            check(!buf.hasRemaining()) { "trailing bytes after the ephemeral point" }
            val ephemeral = KeyFactory.getInstance("EC").generatePublic(
                ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), ekPublic.params)
            )
            val z = KeyAgreement.getInstance("ECDH").run {
                init(ek.private)
                doPhase(ephemeral, true)
                generateSecret()
            }
            val digestBits = MessageDigest.getInstance(TpmAlg.digestName(nameAlg)!!).digestLength * 8
            return TpmMakeCredential.kdfe(
                nameAlg, padTo(z, size), "IDENTITY", x, padTo(ekPublic.w.affineX.toByteArray(), size), digestBits
            )
        }

        /** An unsigned big-endian value left-padded or stripped to [size] bytes. */
        private fun padTo(bytes: ByteArray, size: Int): ByteArray {
            val trimmed = bytes.dropWhile { it == 0.toByte() }.toByteArray()
            return ByteArray(size - trimmed.size) + trimmed
        }

        /**
         * The common half of activation: re-derive the integrity and storage keys
         * from [seed] and the object's own Name, check the outer HMAC, then
         * decrypt the credential.
         */
        private fun openIdObject(
            seed: ByteArray,
            name: ByteArray,
            credentialBlob: ByteArray,
            nameAlg: Int,
            symmetricKeyBits: Int
        ): ByteArray {
            val digestName = TpmAlg.digestName(nameAlg)!!
            val digestBits = MessageDigest.getInstance(digestName).digestLength * 8
            val hmacName = "Hmac" + digestName.replace("-", "")

            val hmacSize = ((credentialBlob[0].toInt() and 0xFF) shl 8) or (credentialBlob[1].toInt() and 0xFF)
            val outerHmac = credentialBlob.copyOfRange(2, 2 + hmacSize)
            val encIdentity = credentialBlob.copyOfRange(2 + hmacSize, credentialBlob.size)

            val hmacKey = TpmMakeCredential.kdfa(nameAlg, seed, "INTEGRITY", null, null, digestBits)
            val mac = Mac.getInstance(hmacName).apply {
                init(SecretKeySpec(hmacKey, hmacName))
            }
            mac.update(encIdentity)
            mac.update(name)
            check(MessageDigest.isEqual(mac.doFinal(), outerHmac)) { "credential integrity check failed" }

            val symKey = TpmMakeCredential.kdfa(nameAlg, seed, "STORAGE", name, null, symmetricKeyBits)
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
            signer: PrivateKey,
            serial: BigInteger? = null,
            extensions: JcaX509v3CertificateBuilder.() -> Unit = {}
        ): X509Certificate {
            val now = System.currentTimeMillis()
            val builder = JcaX509v3CertificateBuilder(
                X500Name(issuer),
                serial ?: BigInteger.valueOf(now),
                Date(now - 60_000),
                Date(now + 86_400_000),
                X500Name(subject),
                publicKey
            ).apply(extensions)
            val contentSigner = JcaContentSignerBuilder("SHA256withRSA").build(signer)
            return JcaX509CertificateConverter().getCertificate(builder.build(contentSigner))
        }
    }
}
