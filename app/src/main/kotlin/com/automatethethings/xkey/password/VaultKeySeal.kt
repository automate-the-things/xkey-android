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
package com.automatethethings.xkey.password

import java.io.IOException
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import org.bouncycastle.util.encoders.Hex

/**
 * Seals a key factor's secret (`piv`, `certificate`, `tpm`) to the factor's
 * public key, by the construction of go-xkms's password vault. The phone keeps
 * the [Sealed.challenge] and [Sealed.check]; only the private key, which stays
 * on the desktop, turns the challenge back into the secret.
 *
 * - EC keys ([ALGORITHM_ECDH]): an ephemeral key on the key's curve, the ECDH
 *   shared secret, and HKDF-SHA256 with no salt and an info naming the
 *   algorithm and the key's [fingerprint]. The challenge is the ephemeral
 *   public key's SPKI.
 * - RSA keys ([ALGORITHM_RSA]): 32 random bytes under RSA-OAEP with SHA-256,
 *   MGF1-SHA-256 and no label. The challenge is the ciphertext.
 */
object VaultKeySeal {

    const val ALGORITHM_ECDH = "ECDH-ES+HKDF-SHA256"
    const val ALGORITHM_RSA = "RSA-OAEP-256"

    /** Smallest RSA modulus a factor may have. */
    const val MIN_RSA_BITS = 2048

    private const val SECRET_INFO_PREFIX = "xkms/staticpw/vault/v1/key-secret|"
    private const val CHECK_MESSAGE = "xkms/staticpw/vault/v1/key-check"
    private const val HMAC_SHA256 = "HmacSHA256"
    private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

    private val FINGERPRINT = Regex("[0-9a-f]{64}")

    // Explicit: the transformation's name alone means MGF1 over SHA-1.
    private val OAEP =
        OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)

    // An exponent of 1 encrypts nothing; Go's crypto/rsa holds one in 31 bits.
    private val RSA_EXPONENTS = BigInteger.valueOf(3)..BigInteger.valueOf(Int.MAX_VALUE.toLong())

    internal enum class Curve(val oid: ASN1ObjectIdentifier, val jcaName: String, val fieldBytes: Int) {
        P256(X9ObjectIdentifiers.prime256v1, "secp256r1", 32),
        P384(SECObjectIdentifiers.secp384r1, "secp384r1", 48),
        P521(SECObjectIdentifiers.secp521r1, "secp521r1", 66)
    }

    /** A public key [parsePublicKey] accepted. [curve] is null for RSA. */
    class FactorKey internal constructor(
        internal val key: PublicKey,
        internal val curve: Curve?,
        private val spki: ByteArray
    ) {
        /** The seal's algorithm name, the factor's `key_algorithm`. */
        val algorithm: String get() = if (curve == null) ALGORITHM_RSA else ALGORITHM_ECDH

        /** The key's SubjectPublicKeyInfo, DER. */
        val encoded: ByteArray get() = spki.clone()
    }

    /**
     * A sealed secret. [secret] wraps the vault key at enrollment and is never
     * stored: call [zero] once it is used. Not a data class, so the secret
     * never reaches a log through `toString`.
     */
    class Sealed(val algorithm: String, val secret: ByteArray, val challenge: ByteArray, val check: ByteArray) {
        /** Overwrites [secret] with zeros. */
        fun zero() = secret.fill(0)
    }

    /**
     * Reads the public key of an enroll body: exactly one of [publicKey]
     * (SubjectPublicKeyInfo, DER) and [certificate] (X.509, DER). A
     * certificate only carries the key: its dates, names and signature are not
     * checked, since holding the private key is what opens the factor.
     *
     * Only the one DER encoding of a key is taken (named curve, uncompressed
     * point), so a key has one [fingerprint]; a certificate must be DER too.
     *
     * @throws VaultCredentialInvalidException if the key is malformed or is
     *   not RSA of [MIN_RSA_BITS] or more, P-256, P-384 or P-521.
     */
    fun parsePublicKey(publicKey: ByteArray? = null, certificate: ByteArray? = null): FactorKey {
        if ((publicKey == null) == (certificate == null)) {
            throw VaultCredentialInvalidException("send one of public_key and certificate, not both")
        }
        val field = if (publicKey != null) "public_key" else "certificate"
        return try {
            if (publicKey != null) {
                val info = SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(publicKey))
                factorKey(info, publicKey, field)
            } else {
                val parsed = Certificate.getInstance(ASN1Primitive.fromByteArray(certificate))
                if (!parsed.getEncoded(ASN1Encoding.DER).contentEquals(certificate)) throw malformed(field)
                val info = parsed.subjectPublicKeyInfo
                factorKey(info, info.encoded, field)
            }
        } catch (e: IOException) {
            throw malformed(field)
        } catch (e: GeneralSecurityException) {
            throw malformed(field)
        } catch (e: RuntimeException) {
            // Bouncy Castle reports malformed input by many unchecked types, a null or an index error among them.
            throw malformed(field)
        }
    }

    /** The key's fingerprint: the hex SHA-256 of its SubjectPublicKeyInfo. */
    fun fingerprint(publicKey: FactorKey): String =
        Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(publicKey.encoded))

    /** Whether [text] has the form [fingerprint] returns: 64 lower-case hex digits. */
    internal fun isFingerprint(text: String): Boolean = FINGERPRINT.matches(text)

    /**
     * Makes a new secret and its challenge for [publicKey]. [ephemeral], an EC
     * key pair on the key's curve, is for known-answer tests only: when it is
     * null, every seal makes its own.
     *
     * @throws GeneralSecurityException if a platform primitive fails.
     */
    fun seal(publicKey: FactorKey, ephemeral: KeyPair? = null): Sealed {
        val curve = publicKey.curve
        if (curve != null) return sealEc(publicKey, curve, ephemeral ?: newKeyPair(curve))
        require(ephemeral == null) { "an RSA seal has no ephemeral key" }
        return sealRsa(publicKey)
    }

    /**
     * The value stored beside a challenge, by which the desktop tells that it
     * recovered [secret] and not something else.
     */
    fun check(secret: ByteArray): ByteArray = Mac.getInstance(HMAC_SHA256).run {
        init(SecretKeySpec(secret, HMAC_SHA256))
        doFinal(CHECK_MESSAGE.toByteArray(Charsets.UTF_8))
    }

    private fun sealEc(publicKey: FactorKey, curve: Curve, ephemeral: KeyPair): Sealed {
        val ephemeralPublic = parsePublicKey(publicKey = ephemeral.public.encoded)
        require(ephemeralPublic.curve == curve) { "the ephemeral key is on another curve" }
        val z = KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(publicKey.key, true)
            generateSecret()
        }
        try {
            // The desktop's Z keeps its leading zeros: it is always curve-sized.
            if (z.size != curve.fieldBytes) throw GeneralSecurityException("unexpected ECDH secret size")
            val info = SECRET_INFO_PREFIX + ALGORITHM_ECDH + "|" + fingerprint(publicKey)
            return sealed(publicKey) { secret ->
                HKDFBytesGenerator(SHA256Digest()).run {
                    init(HKDFParameters(z, null, info.toByteArray(Charsets.UTF_8)))
                    generateBytes(secret, 0, secret.size)
                }
                ephemeralPublic.encoded
            }
        } finally {
            z.fill(0)
        }
    }

    private fun sealRsa(publicKey: FactorKey): Sealed = sealed(publicKey) { secret ->
        SecureRandom().nextBytes(secret)
        Cipher.getInstance(RSA_TRANSFORMATION).run {
            init(Cipher.ENCRYPT_MODE, publicKey.key, OAEP)
            doFinal(secret)
        }
    }

    /** Runs [fill], which writes the secret and returns its challenge; a failure leaves no secret behind. */
    private inline fun sealed(publicKey: FactorKey, fill: (ByteArray) -> ByteArray): Sealed {
        val secret = ByteArray(PasswordVaultCredential.KEY_SECRET_SIZE)
        var done = false
        try {
            val challenge = fill(secret)
            val sealed = Sealed(publicKey.algorithm, secret, challenge, check(secret))
            done = true
            return sealed
        } finally {
            if (!done) secret.fill(0)
        }
    }

    private fun newKeyPair(curve: Curve): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec(curve.jcaName), SecureRandom())
        generateKeyPair()
    }

    private fun factorKey(info: SubjectPublicKeyInfo, der: ByteArray, field: String): FactorKey {
        val curve = when (info.algorithm.algorithm) {
            PKCSObjectIdentifiers.rsaEncryption -> null
            X9ObjectIdentifiers.id_ecPublicKey ->
                Curve.entries.find { it.oid == info.algorithm.parameters } ?: throw unsupported(field)
            else -> throw unsupported(field)
        }
        // Bouncy Castle refuses a point off its curve and an RSA modulus with small factors.
        val parameters = PublicKeyFactory.createKey(info)
        if (parameters is RSAKeyParameters &&
            (parameters.modulus.bitLength() < MIN_RSA_BITS || parameters.exponent !in RSA_EXPONENTS)
        ) {
            throw unsupported(field)
        }
        val spki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(parameters).getEncoded(ASN1Encoding.DER)
        if (!spki.contentEquals(der)) throw malformed(field)
        val key = KeyFactory.getInstance(if (curve == null) "RSA" else "EC")
            .generatePublic(X509EncodedKeySpec(spki))
        return FactorKey(key, curve, spki)
    }

    private fun malformed(field: String) = VaultCredentialInvalidException("$field does not hold a valid DER key")

    private fun unsupported(field: String) = VaultCredentialInvalidException(
        "$field must hold an RSA key of $MIN_RSA_BITS bits or more, or a P-256, P-384 or P-521 key"
    )
}
