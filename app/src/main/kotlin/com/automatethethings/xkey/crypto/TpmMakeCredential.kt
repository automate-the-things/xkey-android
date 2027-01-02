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

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.AlgorithmParameters
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.spec.MGF1ParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * The output of a software TPM2_MakeCredential.
 *
 * @property credentialBlob The TPMS_ID_OBJECT contents, which the desktop hands
 *   to TPM2_ActivateCredential as the `credentialBlob` argument. Carries no
 *   TPM2B size prefix: the wire and go-tpm both use the bare buffer.
 * @property encryptedSecret The seed encrypted to the endorsement key.
 * @property secret The plaintext credential. The CA keeps this and requires the
 *   device to return exactly these bytes.
 */
class TpmCredential(
    val credentialBlob: ByteArray,
    val encryptedSecret: ByteArray,
    val secret: ByteArray
)

/**
 * The result of ECC secret sharing to an endorsement key (Part 1, Annex C.6.4).
 *
 * @property seed The shared seed, the size of a digest under the EK's name
 *   algorithm.
 * @property encryptedSecret The ephemeral public key as a marshalled
 *   TPMS_ECC_POINT: TPM2B x then TPM2B y, each the curve's byte size.
 */
class TpmEccSeed(
    val seed: ByteArray,
    val encryptedSecret: ByteArray
)

/**
 * TPM2_MakeCredential performed entirely in software.
 *
 * A Certificate Authority has to be able to issue a credential challenge without
 * owning a TPM, and the TPM 2.0 Library Specification is written so that it can:
 * Part 3, Section 12.6.3 ("TPM2_MakeCredential Detailed Actions") together with
 * Part 1, Section 24 ("Credential Protection") define the whole construction in
 * terms of a public-key encryption, the KDFa key derivation, a symmetric cipher
 * and an HMAC. Nothing in it needs a private key or a TPM.
 *
 * The construction, given the endorsement key and the Name of the object being
 * credentialed. A CA sees only the EK certificate, never the EK's public area,
 * so `nameAlg` and the AES key size are those of the TCG EK Credential Profile
 * template for the certificate's key ([ekProfile]):
 *
 *  1. `seed`            — random, the size of a digest under the EK's name algorithm
 *  2. `encryptedSecret` — RSA-OAEP(seed) to the EK, with the label `"IDENTITY\0"`
 *  3. `symKey`          — KDFa(nameAlg, seed, "STORAGE", name, null, keyBits)
 *  4. `encIdentity`     — AES-CFB under symKey, zero IV, over the credential
 *                         marshalled as a TPM2B_DIGEST
 *  5. `HMACkey`         — KDFa(nameAlg, seed, "INTEGRITY", null, null, digestBits)
 *  6. `outerHMAC`       — HMAC(HMACkey, encIdentity || name)
 *  7. `credentialBlob`  — TPM2B_DIGEST(outerHMAC) || encIdentity
 *
 * For an ECC endorsement key, steps 1 and 2 are ECC secret sharing (Part 1,
 * Annex C.6.4) instead: an ephemeral key pair on the EK's curve, `Z` = the x
 * coordinate of the ECDH point, `seed` = KDFe(nameAlg, Z, "IDENTITY",
 * ephemeral x, EK x, digestBits), and `encryptedSecret` = the ephemeral public
 * key as a TPMS_ECC_POINT. Steps 3 to 7 are the same.
 *
 * Only a TPM that holds the private endorsement key can recover the seed, and
 * only one that also holds the named object will hand the credential back, so a
 * matching `decryptedSecret` proves both keys live in the same TPM. Without this
 * step a stolen EK certificate is enough to enrol.
 */
object TpmMakeCredential {

    /** Labels are C strings: the terminating NUL is part of the input. */
    private const val LABEL_IDENTITY = "IDENTITY"
    private const val LABEL_STORAGE = "STORAGE"
    private const val LABEL_INTEGRITY = "INTEGRITY"

    /**
     * The name algorithm and symmetric key size of an endorsement key's
     * public area, which select the KDF hash and the credential cipher.
     */
    class EkProfile(val nameAlg: Int, val symmetricKeyBits: Int)

    /**
     * The profile of the TCG EK Credential Profile template [ekPublicKey] was
     * created under. An EK certificate carries only the public key, not the
     * EK's TPMT_PUBLIC, so the name algorithm and symmetric definition are
     * those of the template for the key's type and size:
     *
     *  - RSA 2048 and ECC P-256: SHA-256, AES-128
     *  - RSA 3072, RSA 4096 and ECC P-384: SHA-384, AES-256
     *  - ECC P-521:              SHA-512, AES-256
     *
     * Any other algorithm, key size or curve, or an ECC point that is not on
     * its curve, is a [TpmStructureException].
     */
    fun ekProfile(ekPublicKey: PublicKey): EkProfile = when (ekPublicKey) {
        is RSAPublicKey -> when (val bits = ekPublicKey.modulus.bitLength()) {
            2048 -> EkProfile(TpmAlg.SHA256, 128)
            3072, 4096 -> EkProfile(TpmAlg.SHA384, 256)
            else -> throw TpmStructureException(
                "unsupported RSA endorsement key size $bits: only 2048, 3072 and 4096 bits are accepted"
            )
        }
        is ECPublicKey -> when (eccCurve(ekPublicKey).jcaName) {
            "secp256r1" -> EkProfile(TpmAlg.SHA256, 128)
            "secp384r1" -> EkProfile(TpmAlg.SHA384, 256)
            "secp521r1" -> EkProfile(TpmAlg.SHA512, 256)
            else -> throw TpmStructureException("unsupported ECC curve for an endorsement key")
        }
        else -> throw TpmStructureException(
            "unsupported endorsement key algorithm ${ekPublicKey.algorithm}: only RSA and ECC are accepted"
        )
    }

    /**
     * Creates a credential challenge for [objectName] encrypted to [ekPublicKey].
     *
     * @param ekPublicKey The endorsement key, taken from the EK certificate.
     * @param objectName The TPM Name of the credentialed object — for device
     *   enrollment, the Name of the IAK.
     * @param secretSize Size of the credential to generate, in bytes.
     * @param nameAlg The EK's name algorithm; also the OAEP and KDFa hash.
     * @param symmetricKeyBits The EK's symmetric key size. Both default to
     *   [ekProfile] of the key.
     */
    fun make(
        ekPublicKey: RSAPublicKey,
        objectName: ByteArray,
        secretSize: Int = 32,
        nameAlg: Int = ekProfile(ekPublicKey).nameAlg,
        symmetricKeyBits: Int = ekProfile(ekPublicKey).symmetricKeyBits,
        random: SecureRandom = SecureRandom()
    ): TpmCredential {
        require(objectName.isNotEmpty()) { "object name is required" }
        require(secretSize > 0) { "secret size must be positive" }

        val digestName = TpmAlg.digestName(nameAlg)
            ?: throw TpmStructureException("unsupported name algorithm 0x%04x".format(nameAlg))
        val seed = ByteArray(MessageDigest.getInstance(digestName).digestLength)
        random.nextBytes(seed)
        val secret = ByteArray(secretSize)
        random.nextBytes(secret)

        return makeWithSeed(ekPublicKey, objectName, secret, seed, nameAlg, symmetricKeyBits)
    }

    /**
     * The derandomized half of [make], separated so tests can drive it with
     * known values and compare against reference vectors.
     */
    fun makeWithSeed(
        ekPublicKey: RSAPublicKey,
        objectName: ByteArray,
        secret: ByteArray,
        seed: ByteArray,
        nameAlg: Int = ekProfile(ekPublicKey).nameAlg,
        symmetricKeyBits: Int = ekProfile(ekPublicKey).symmetricKeyBits
    ): TpmCredential {
        val encryptedSecret = encryptSeed(ekPublicKey, seed, nameAlg)
        val credentialBlob = idObject(objectName, secret, seed, nameAlg, symmetricKeyBits)
        return TpmCredential(credentialBlob, encryptedSecret, secret.copyOf())
    }

    /**
     * RSA-OAEP encrypts [seed] to the endorsement key under the label
     * `"IDENTITY\0"`, which is what makes the result usable only by a TPM in an
     * activation and not, say, as a general decryption oracle.
     */
    fun encryptSeed(ekPublicKey: RSAPublicKey, seed: ByteArray, nameAlg: Int = ekProfile(ekPublicKey).nameAlg): ByteArray {
        val digestName = TpmAlg.digestName(nameAlg)
            ?: throw TpmStructureException("unsupported name algorithm 0x%04x".format(nameAlg))
        val label = (LABEL_IDENTITY + "\u0000").toByteArray(Charsets.US_ASCII)
        val spec = OAEPParameterSpec(
            digestName,
            "MGF1",
            MGF1ParameterSpec(digestName),
            PSource.PSpecified(label)
        )
        val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
        cipher.init(Cipher.ENCRYPT_MODE, ekPublicKey, spec)
        return cipher.doFinal(seed)
    }

    /**
     * Creates a credential challenge for [objectName] to an ECC endorsement
     * key on P-256, P-384 or P-521. A key on any other curve, or whose point
     * is not on its curve, is a [TpmStructureException].
     *
     * @param ekPublicKey The endorsement key, taken from the EK certificate.
     * @param objectName The TPM Name of the credentialed object.
     * @param secretSize Size of the credential to generate, in bytes.
     * @param nameAlg The EK's name algorithm; also the KDFe and KDFa hash.
     * @param symmetricKeyBits The EK's symmetric key size. Both default to
     *   [ekProfile] of the key.
     */
    fun make(
        ekPublicKey: ECPublicKey,
        objectName: ByteArray,
        secretSize: Int = 32,
        nameAlg: Int = ekProfile(ekPublicKey).nameAlg,
        symmetricKeyBits: Int = ekProfile(ekPublicKey).symmetricKeyBits,
        random: SecureRandom = SecureRandom()
    ): TpmCredential {
        require(objectName.isNotEmpty()) { "object name is required" }
        require(secretSize > 0) { "secret size must be positive" }

        val curve = eccCurve(ekPublicKey)
        val ephemeral = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec(curve.jcaName), random)
        }.generateKeyPair()
        val secret = ByteArray(secretSize)
        random.nextBytes(secret)

        return makeWithEphemeral(ekPublicKey, objectName, secret, ephemeral, nameAlg, symmetricKeyBits)
    }

    /**
     * The derandomized half of the ECC [make]: [ephemeral] is the key pair the
     * seed is shared with, so tests can drive it with known values.
     */
    fun makeWithEphemeral(
        ekPublicKey: ECPublicKey,
        objectName: ByteArray,
        secret: ByteArray,
        ephemeral: KeyPair,
        nameAlg: Int = ekProfile(ekPublicKey).nameAlg,
        symmetricKeyBits: Int = ekProfile(ekPublicKey).symmetricKeyBits
    ): TpmCredential {
        require(objectName.isNotEmpty()) { "object name is required" }
        val shared = encryptSeed(ekPublicKey, ephemeral, nameAlg)
        val credentialBlob = idObject(objectName, secret, shared.seed, nameAlg, symmetricKeyBits)
        return TpmCredential(credentialBlob, shared.encryptedSecret, secret.copyOf())
    }

    /**
     * ECC secret sharing to the endorsement key under the label `"IDENTITY\0"`
     * (Part 1, Annex C.6.4): Z is the x coordinate of [ephemeral]'s private key
     * times the EK point, and the seed is
     * KDFe(nameAlg, Z, "IDENTITY", ephemeral x, EK x, digestBits), every
     * coordinate at the curve's byte size.
     */
    fun encryptSeed(ekPublicKey: ECPublicKey, ephemeral: KeyPair, nameAlg: Int = ekProfile(ekPublicKey).nameAlg): TpmEccSeed {
        val digestName = TpmAlg.digestName(nameAlg)
            ?: throw TpmStructureException("unsupported name algorithm 0x%04x".format(nameAlg))
        val digestBits = MessageDigest.getInstance(digestName).digestLength * 8

        val curve = eccCurve(ekPublicKey)
        val ephemeralPublic = ephemeral.public as? ECPublicKey
            ?: throw TpmStructureException("the ephemeral key is not an ECC key")
        val ephemeralPrivate = ephemeral.private as? ECPrivateKey
            ?: throw TpmStructureException("the ephemeral key is not an ECC key")
        if (eccCurve(ephemeralPublic) !== curve) {
            throw TpmStructureException("the ephemeral key is not on the endorsement key's curve")
        }

        val z = KeyAgreement.getInstance("ECDH").run {
            init(ephemeralPrivate)
            doPhase(ekPublicKey, true)
            generateSecret()
        }
        val ekX = fixedSize(ekPublicKey.w.affineX, curve.byteSize)
        val ephemeralX = fixedSize(ephemeralPublic.w.affineX, curve.byteSize)
        val ephemeralY = fixedSize(ephemeralPublic.w.affineY, curve.byteSize)

        val seed = kdfe(
            nameAlg,
            fixedSize(BigInteger(1, z), curve.byteSize),
            LABEL_IDENTITY,
            ephemeralX,
            ekX,
            digestBits
        )
        return TpmEccSeed(seed, marshal2B(ephemeralX) + marshal2B(ephemeralY))
    }

    /** A curve an ECC endorsement key may be on (TCG EK Credential Profile). */
    private class EccCurve(val jcaName: String, val spec: ECParameterSpec) {
        val byteSize = (spec.curve.field.fieldSize + 7) / 8
    }

    private val eccCurves: List<EccCurve> by lazy {
        listOf("secp256r1", "secp384r1", "secp521r1").map { name ->
            val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec(name)) }
            EccCurve(name, params.getParameterSpec(ECParameterSpec::class.java))
        }
    }

    /**
     * The curve of [key], which must be P-256, P-384 or P-521 and carry a point
     * on that curve; anything else is a [TpmStructureException].
     */
    private fun eccCurve(key: ECPublicKey): EccCurve {
        val params = key.params
        val curve = eccCurves.firstOrNull {
            it.spec.curve == params.curve &&
                it.spec.generator == params.generator &&
                it.spec.order == params.order &&
                it.spec.cofactor == params.cofactor
        } ?: throw TpmStructureException("unsupported ECC curve: only P-256, P-384 and P-521 are accepted")
        requireOnCurve(key.w, curve.spec)
        return curve
    }

    /**
     * Refuses a point at infinity, a coordinate outside the field, or a point
     * that does not satisfy y² = x³ + ax + b. The accepted curves have
     * cofactor 1, so a point on the curve is in the prime-order group.
     */
    private fun requireOnCurve(point: ECPoint, spec: ECParameterSpec) {
        if (point == ECPoint.POINT_INFINITY) {
            throw TpmStructureException("the ECC point is the point at infinity")
        }
        val p = (spec.curve.field as ECFieldFp).p
        val x = point.affineX
        val y = point.affineY
        if (x.signum() < 0 || x >= p || y.signum() < 0 || y >= p) {
            throw TpmStructureException("the ECC point is outside the curve's field")
        }
        val lhs = y.multiply(y).mod(p)
        val rhs = x.pow(3).add(spec.curve.a.multiply(x)).add(spec.curve.b).mod(p)
        if (lhs != rhs) {
            throw TpmStructureException("the ECC point is not on its curve")
        }
    }

    /** [value] as an unsigned big-endian integer of exactly [size] bytes. */
    private fun fixedSize(value: BigInteger, size: Int): ByteArray {
        val bytes = value.toByteArray()
        val start = bytes.indexOfFirst { it != 0.toByte() }.let { if (it < 0) bytes.size else it }
        val significant = bytes.size - start
        if (significant > size) throw TpmStructureException("ECC value longer than the curve size")
        val out = ByteArray(size)
        bytes.copyInto(out, size - significant, start, bytes.size)
        return out
    }

    /**
     * Builds the TPMS_ID_OBJECT that carries [secret] to the object named
     * [objectName], protected by [seed].
     */
    fun idObject(
        objectName: ByteArray,
        secret: ByteArray,
        seed: ByteArray,
        nameAlg: Int,
        symmetricKeyBits: Int
    ): ByteArray {
        val digestName = TpmAlg.digestName(nameAlg)
            ?: throw TpmStructureException("unsupported name algorithm 0x%04x".format(nameAlg))
        val digestBits = MessageDigest.getInstance(digestName).digestLength * 8

        val credential2B = marshal2B(secret)
        val symKey = kdfa(nameAlg, seed, LABEL_STORAGE, objectName, null, symmetricKeyBits)
        val encIdentity = aesCfbEncrypt(symKey, credential2B)

        val hmacKey = kdfa(nameAlg, seed, LABEL_INTEGRITY, null, null, digestBits)
        val outerHmac = hmac(nameAlg, hmacKey, encIdentity, objectName)

        val out = ByteArrayOutputStream(2 + outerHmac.size + encIdentity.size)
        out.write(marshal2B(outerHmac))
        out.write(encIdentity)
        return out.toByteArray()
    }

    /**
     * KDFa, the SP800-108 counter-mode KDF in the TPM's own encoding
     * (Part 1, Section 11.4.10.2).
     *
     * Each iteration HMACs `counter || label || 0x00 || contextU || contextV ||
     * bits`, all integers big-endian, and the concatenated output is truncated
     * to [bits]. When [bits] is not a whole number of bytes the leftmost bits of
     * the first byte are masked off, as the specification requires.
     */
    fun kdfa(
        hashAlg: Int,
        key: ByteArray,
        label: String,
        contextU: ByteArray?,
        contextV: ByteArray?,
        bits: Int
    ): ByteArray {
        require(bits > 0) { "bits must be positive" }
        val mac = macFor(hashAlg, key)
        val byteCount = (bits + 7) / 8
        val out = ByteArrayOutputStream(byteCount)
        var counter = 1
        while (out.size() < byteCount) {
            mac.reset()
            mac.update(int32(counter))
            mac.update(label.toByteArray(Charsets.US_ASCII))
            mac.update(byteArrayOf(0))
            contextU?.let { mac.update(it) }
            contextV?.let { mac.update(it) }
            mac.update(int32(bits))
            out.write(mac.doFinal())
            counter++
        }
        val result = out.toByteArray().copyOf(byteCount)
        val maskBits = bits % 8
        if (maskBits != 0) {
            result[0] = (result[0].toInt() and ((1 shl maskBits) - 1)).toByte()
        }
        return result
    }

    /**
     * KDFe, the SP800-56A concatenation KDF in the TPM's own encoding
     * (Part 1, Section 11.4.10.3).
     *
     * Each iteration hashes `counter || Z || label || 0x00 || partyUInfo ||
     * partyVInfo` with [hashAlg], the counter a big-endian uint32 from 1. Unlike
     * KDFa, the output size is not part of the input. The concatenated output
     * is truncated to [bits], and when [bits] is not a whole number of bytes
     * the leftmost bits of the first byte are masked off.
     */
    fun kdfe(
        hashAlg: Int,
        z: ByteArray,
        label: String,
        partyUInfo: ByteArray?,
        partyVInfo: ByteArray?,
        bits: Int
    ): ByteArray {
        require(bits > 0) { "bits must be positive" }
        val digestName = TpmAlg.digestName(hashAlg)
            ?: throw TpmStructureException("unsupported hash algorithm 0x%04x".format(hashAlg))
        val digest = MessageDigest.getInstance(digestName)
        val byteCount = (bits + 7) / 8
        val out = ByteArrayOutputStream(byteCount)
        var counter = 1
        while (out.size() < byteCount) {
            digest.reset()
            digest.update(int32(counter))
            digest.update(z)
            digest.update(label.toByteArray(Charsets.US_ASCII))
            digest.update(0.toByte())
            partyUInfo?.let { digest.update(it) }
            partyVInfo?.let { digest.update(it) }
            out.write(digest.digest())
            counter++
        }
        val result = out.toByteArray().copyOf(byteCount)
        val maskBits = bits % 8
        if (maskBits != 0) {
            result[0] = (result[0].toInt() and ((1 shl maskBits) - 1)).toByte()
        }
        return result
    }

    /**
     * AES-CFB with a zero IV and full-block feedback, which is what the TPM's
     * symmetric protection uses. The key size follows the derived key.
     */
    private fun aesCfbEncrypt(key: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CFB/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"),
            IvParameterSpec(ByteArray(16))
        )
        return cipher.doFinal(plaintext)
    }

    private fun hmac(hashAlg: Int, key: ByteArray, vararg data: ByteArray): ByteArray {
        val mac = macFor(hashAlg, key)
        data.forEach { mac.update(it) }
        return mac.doFinal()
    }

    private fun macFor(hashAlg: Int, key: ByteArray): Mac {
        val name = when (hashAlg) {
            TpmAlg.SHA1 -> "HmacSHA1"
            TpmAlg.SHA256 -> "HmacSHA256"
            TpmAlg.SHA384 -> "HmacSHA384"
            TpmAlg.SHA512 -> "HmacSHA512"
            else -> throw TpmStructureException("unsupported hash algorithm 0x%04x".format(hashAlg))
        }
        if (key.isEmpty()) {
            // Padding an empty key would silently derive different bytes than
            // the specification does, so refuse it rather than guess.
            throw TpmStructureException("HMAC key must not be empty")
        }
        return Mac.getInstance(name).apply { init(SecretKeySpec(key, name)) }
    }

    /** Marshals [value] as a TPM2B: a big-endian uint16 size then the bytes. */
    private fun marshal2B(value: ByteArray): ByteArray {
        val out = ByteArray(2 + value.size)
        out[0] = ((value.size ushr 8) and 0xFF).toByte()
        out[1] = (value.size and 0xFF).toByte()
        value.copyInto(out, 2)
        return out
    }

    private fun int32(value: Int): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(value).array()
}
