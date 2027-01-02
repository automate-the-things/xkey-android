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
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Test
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec

/**
 * Proves the software TPM2_MakeCredential against reference vectors and against
 * the only thing that ultimately matters: that a holder of the endorsement key
 * can recover the secret from what this produces.
 *
 * The KDFa cases come from the TCG-validated vector set published at
 * github.com/chrisfenner/tpm-test-vectors, which go-tpm embeds and tests
 * against. The credential case was computed with go-tpm's own KDFa and the same
 * composition its `CreateCredential` uses, so the two implementations are
 * checked against each other and not merely against themselves.
 */
/** Wrong-key activations the sweep runs, each over a fresh pair of EKs. */
private const val WRONG_KEY_PAIRS = 50

class TpmMakeCredentialTest {

    // ---------------------------------------------------------------
    // KDFa, against the TCG reference vectors
    // ---------------------------------------------------------------

    private class KdfaVector(
        val name: String,
        val hashAlg: Int,
        val key: String,
        val label: String,
        val contextU: String,
        val contextV: String,
        val bits: Int,
        val expected: String
    )

    private val kdfaVectors = listOf(
        KdfaVector(
            "27_SHA256_116", TpmAlg.SHA256,
            "aff14e568afc0ea51eea748c8915df067c7700", "IDENTITY",
            "ce4edfb881540700e300",
            "68ddb4a0e59d74cd34dfe631d91e1ea3fbc95865440adedff7e9d011890fba",
            116, "019ed5e0956338ddda4413ecee5cf2"
        ),
        KdfaVector(
            "28_SHA256_17", TpmAlg.SHA256,
            "ff5625623188b99180b53e96108e3e01d19c18db598631d56c", "STORAGE",
            "ef12916d91f3ed8355f100ef7d3553ff69eb63edd59a0048eeda77",
            "800bce408c34f800",
            17, "0051bb"
        ),
        KdfaVector(
            "29_SHA256_175", TpmAlg.SHA256,
            "ff29ff21930d6a35ae4a", "STORAGE",
            "00f0fe886c43cb9c67a79b2d8a70585c2a7fbf8d3fc4e101f1c7",
            "2d",
            175, "438e1b194c52951d00d003410a51a95a936e036eb28f"
        ),
        KdfaVector(
            "31_SHA256_261", TpmAlg.SHA256,
            "2eff", "CFB",
            "ff2427af98c60f2bbc5480e24c64459dbe66a754f3",
            "69b182c92e3f79304513027c388100",
            261, "18bef37aae51edc4c229e179e7b401b98fc88eabd608262b41730d2d7c54927549"
        ),
        KdfaVector(
            "00_SHA1_140", TpmAlg.SHA1,
            "ff", "CFB",
            "86ed23c15d086e70a8eae700680e75d20cff",
            "51122c5879b277ff",
            140, "0d0be71c885d10eb61f2219000885c2d7658"
        ),
        KdfaVector(
            "02_SHA1_297", TpmAlg.SHA1,
            "4599ec1b3c30340e8b4f2b5869", "STORAGE",
            "ff",
            "5a2b980322a96c6db49b15ff16ff",
            297, "00f47f8fdd0bdaf9f22ec614a8ccc370fb822fa3dd80758fddc0140a45443e4be4cbc41fe74d"
        ),
        KdfaVector(
            "54_SHA384_107", TpmAlg.SHA384,
            "407c690e26a916d42b396e0650d0d1fa32b26182fbe8696af8795f7046febb0f10070a5c", "CFB",
            "a6ea7f4af368d953580a0c2a00",
            "fbbd51b1e120ea187847",
            107, "0435309894c071e659e1351e6ece"
        ),
        KdfaVector(
            "55_SHA384_168", TpmAlg.SHA384,
            "ff873218c658337b133d95677b350db6fad5f0fcee50ed948dbfa7bcf1eb7cf3da7b65e30d1004be0a29db0b94cb",
            "INTEGRITY",
            "f4ba2ca34d644c764621b3fa4ec217018d38d18b759bbae330484a8ac2d5e8fb626b063555b85fa100",
            "005a66eb842dc34064ac55b3cfd1234692de",
            168, "41dcda37d9eb927530e3802cc23a2b2346ffddaeea"
        )
    )

    @Test
    fun `kdfa matches the TCG reference vectors`() {
        kdfaVectors.forEach { vector ->
            val actual = TpmMakeCredential.kdfa(
                hashAlg = vector.hashAlg,
                key = hexToBytes(vector.key),
                label = vector.label,
                contextU = hexToBytes(vector.contextU),
                contextV = hexToBytes(vector.contextV),
                bits = vector.bits
            )
            assertEquals(
                "KDFa vector ${vector.name}",
                vector.expected,
                bytesToHex(actual)
            )
        }
    }

    @Test
    fun `kdfa refuses an empty key rather than padding it`() {
        try {
            TpmMakeCredential.kdfa(TpmAlg.SHA256, ByteArray(0), "STORAGE", null, null, 128)
            fail("expected an empty key to be refused")
        } catch (e: TpmStructureException) {
            assertTrue(e.message!!.contains("empty"))
        }
    }

    // ---------------------------------------------------------------
    // The credential blob, against a go-tpm computed vector
    // ---------------------------------------------------------------

    private val katSeed = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    private val katName = hexToBytes(
        "000bb9f4a1c5d0e2f30415263748596a7b8c9daebfc0d1e2f30415263748596a7b8c"
    )
    private val katCredential = hexToBytes(
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    )
    private val katIdObject =
        "0020ae319bf95801ca416090fbbc5e14f28c793b0fed40df130383bdaf995e0a418a" +
            "a8432d9767ec47e085ab0c8f1c2e38c78f500ccb38751550da358dd6321c7ae1ef7b"

    @Test
    fun `id object matches the go-tpm reference composition`() {
        val actual = TpmMakeCredential.idObject(katName, katCredential, katSeed, TpmAlg.SHA256, 128)
        assertEquals(katIdObject, bytesToHex(actual))
    }

    // ---------------------------------------------------------------
    // The whole challenge, verified the way a TPM would
    // ---------------------------------------------------------------

    @Test
    fun `a holder of the endorsement key recovers the secret`() {
        val ek = TpmTestStructures.generateRsaKeyPair()
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())
        val credential = TpmMakeCredential.make(ek.public as RSAPublicKey, name)

        val recovered = SoftwareTpm.activateCredential(
            ek.private as RSAPrivateKey,
            name,
            credential.credentialBlob,
            credential.encryptedSecret
        )
        assertArrayEquals(credential.secret, recovered)
    }

    @Test
    fun `activation fails when the credential is bound to another name`() {
        val ek = TpmTestStructures.generateRsaKeyPair()
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())
        val impostor = MessageDigest.getInstance("SHA-256").digest("other".toByteArray())
        val credential = TpmMakeCredential.make(ek.public as RSAPublicKey, name)

        try {
            SoftwareTpm.activateCredential(
                ek.private as RSAPrivateKey,
                impostor,
                credential.credentialBlob,
                credential.encryptedSecret
            )
            fail("a credential bound to another name must not activate")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!.contains("integrity"))
        }
    }

    @Test
    fun `a different endorsement key cannot recover the seed`() {
        assertWrongKeyRefused(TpmTestStructures.generateRsaKeyPair(), TpmTestStructures.generateRsaKeyPair())
    }

    @Test
    fun `a different endorsement key is refused for every generated key pair`() {
        repeat(WRONG_KEY_PAIRS) {
            assertWrongKeyRefused(TpmTestStructures.generateRsaKeyPair(), TpmTestStructures.generateRsaKeyPair())
        }
    }

    private fun assertWrongKeyRefused(ek: java.security.KeyPair, other: java.security.KeyPair) {
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())
        val credential = TpmMakeCredential.make(ek.public as RSAPublicKey, name)

        // Either the OAEP unwrap fails or the integrity HMAC does; the helper
        // reports both as IllegalStateException.
        assertThrows(IllegalStateException::class.java) {
            SoftwareTpm.activateCredential(
                other.private as RSAPrivateKey,
                name,
                credential.credentialBlob,
                credential.encryptedSecret
            )
        }
    }

    @Test
    fun `each challenge carries a fresh secret`() {
        val ek = TpmTestStructures.generateRsaKeyPair()
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())
        val first = TpmMakeCredential.make(ek.public as RSAPublicKey, name)
        val second = TpmMakeCredential.make(ek.public as RSAPublicKey, name)
        assertNotEquals(bytesToHex(first.secret), bytesToHex(second.secret))
        assertNotEquals(bytesToHex(first.credentialBlob), bytesToHex(second.credentialBlob))
        assertEquals(32, first.secret.size)
    }

    @Test
    fun `the encrypted seed unwraps to the seed under the identity label`() {
        val ek = TpmTestStructures.generateRsaKeyPair()
        val seed = ByteArray(32) { (it * 7).toByte() }
        val encrypted = TpmMakeCredential.encryptSeed(ek.public as RSAPublicKey, seed)

        assertArrayEquals(seed, SoftwareTpm.unwrapSeed(ek.private as RSAPrivateKey, encrypted, "IDENTITY\u0000"))
    }

    @Test
    fun `an empty object name is refused`() {
        val ek = TpmTestStructures.generateRsaKeyPair()
        try {
            TpmMakeCredential.make(ek.public as RSAPublicKey, ByteArray(0))
            fail("a credential must be bound to a name")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("name"))
        }
    }

    // ---------------------------------------------------------------
    // KDFe and ECC secret sharing, against the published vectors
    //
    // From the same vector set as the KDFa cases,
    // github.com/chrisfenner/tpm-test-vectors: vectors/kdfe.json for KDFe and
    // vectors/ecc_labeled_encaps.json for ECC secret sharing (the latter
    // validated there with TPM2_ActivateCredential).
    // ---------------------------------------------------------------

    private class KdfeVector(
        val name: String,
        val hashAlg: Int,
        val z: String,
        val label: String,
        val partyU: String,
        val partyV: String,
        val bits: Int,
        val expected: String
    )

    private val kdfeVectors = listOf(
        KdfeVector(
            "00_SHA1_103", TpmAlg.SHA1,
            "4f60ef1e20d3a266e4ed45ff", "STORAGE",
            "d309dcef2fb76c", "81e625e75002c0596146a68669443ecbf699ff",
            103, "78e19b34a31ad8723f5eb1ea1a"
        ),
        KdfeVector(
            "25_SHA256_241", TpmAlg.SHA256,
            "abfeed98891b58d2f881537fba2c215653f8b91b8a131b61f0b72de7ccd07a", "IDENTITY",
            "71a10284e793bd38f61e6aef1cbfa131c3ad546e72421fe4a3ff",
            "64cc0fac59f45b9b2ace75856f409ac830ccc64f2fff",
            241, "00f17279fc5b8f842d30fbe5a7afc109468671e6da33fec996d6a7c170e37f"
        ),
        KdfeVector(
            "28_SHA256_3", TpmAlg.SHA256,
            "ace0b616d2536451ca1fe0d9744107b88e5500", "IDENTITY",
            "e5aeb5370365c400", "2e3345f6e9cca8341eb82e4098fe",
            3, "07"
        ),
        KdfeVector(
            "42_SHA256_953", TpmAlg.SHA256,
            "00f6c4776ac43e", "IDENTITY",
            "a4c0309f00dcbced4e2a2e4cfc97ae5b01b925785b81d0bfbefca0ff",
            "eb1aad24d55ee702c6c405e5eabaa3ba02f49ff1ff",
            953,
            "00702a8f95ab6178935864f2fce7b4863e09956888687eb3e4b1ba6793e4772e0cc5f91854a8ac3b035acf6b6a3f8d8c" +
                "a7bab3ffc340ea19603ce5e484467dda51c62963791961309337cf1e67be8e1ef330d559b60171b4b89e6386acac03" +
                "24db3341a8649b52bc7f7fb4f67095c16e88ef1ea4b442a9da"
        ),
        KdfeVector(
            "59_SHA384_529", TpmAlg.SHA384,
            "b4ee7b04a541974bded530d1668d6ce3da94d420b1eea45610ff", "IDENTITY",
            "95a348b48fbff15b0f14bae31f16a754c280ccfc63a98bd12d7d5d986f9efc315fdd48166bf4557bdaa52b5bbed74500",
            "00a7fac84a3bf34fa065bb39",
            529,
            "01fff0c8e0cafc7cb7c6490d19b3db78e574198eb0014a35bee7eacea6519e18c1c02b33ff7d86dfd71e67684b53aa7a" +
                "70750955740d10d7028aaf3d6ae074dbb28707"
        ),
        KdfeVector(
            "64_SHA384_74", TpmAlg.SHA384,
            "002e35474db2012f76cc8d512e72ff63bd1e9514e9bcbdf81e63", "IDENTITY",
            "2ac00e8489693d00537b153fae5d483fe8b94cb155979639d7183eafa1c59ca92eac1e5e74f7525e90ead427db3ddaff",
            "000e60",
            74, "013b6b8f379c88bb736d"
        )
    )

    @Test
    fun `kdfe matches the TCG reference vectors`() {
        kdfeVectors.forEach { vector ->
            val actual = TpmMakeCredential.kdfe(
                hashAlg = vector.hashAlg,
                z = hexToBytes(vector.z),
                label = vector.label,
                partyUInfo = hexToBytes(vector.partyU),
                partyVInfo = hexToBytes(vector.partyV),
                bits = vector.bits
            )
            assertEquals("KDFe vector ${vector.name}", vector.expected, bytesToHex(actual))
        }
    }

    private class EccEncapsVector(
        val name: String,
        val curve: String,
        val ephemeralPrivate: String,
        val ekPublicArea: String,
        val ekSensitive: String,
        val seed: String,
        val encryptedSecret: String
    )

    private val eccEncapsVectors = listOf(
        EccEncapsVector(
            "05_R_P256_SHA256_128", "secp256r1",
            "85e55f8e90f1ca33eb4fc4b2e347e6062127d4975bc48c520afdbcdd49b1c6d7",
            "0023000b000304600020bef56b8c1cc84e11edd717528d2cd99356bd2bbf8f015209c3f84aeeaba8e8a2000600800043" +
                "0010000300100020f126562cedff2fa344c6234085de4250112ecf72d0714336970de012ba977da9002017436ee1" +
                "160921fdd2ed033e11ba04ed0cedf2ca462246118a359f8eb469b531",
            "0023002000000000000000000000000000000000000000000000000000000000000000000020815aef7ffcf30fd7" +
                "459424e0b1b6a831e78416f26ac2101ddba7bf72f98c97890020b93b64cb3b88ab2992073cda3590095d4351d3c7e8" +
                "c940dbbe83ba71f47e3749",
            "88d8f97b4b8fd8bd1751ca32b5a3aa14c91163ad984b5c732e400572a8525edc",
            "00200173de00ffb1981886c1fd3039b2de4e6dd1eb34634be4d9ce27a46455633606002083ba87eb7c9a032cc36ab6" +
                "74fc48266c4255aeb312d069893b6ea74fbcb21c3f"
        ),
        EccEncapsVector(
            "36_R_P521_SHA256_256", "secp521r1",
            "0104940a316f568eed27af400efa5323121b313da098c1efb2f8f4715eaa5a0ff6cc665737e99f7d58a8fc6de4768b8c" +
                "58d46160522f8b197993e6cb4332d177d6e3",
            "0023000b000304600020bef56b8c1cc84e11edd717528d2cd99356bd2bbf8f015209c3f84aeeaba8e8a2000601000043" +
                "001000050010004200d9de6915b0fcbf6bf091ca9a4130706e8acfd30053dc9afe6e39276e0a4b3253df7a7a68d9" +
                "767fab0fdafe1e1885e4a89f3088f5180f345df1ecb9dcb05218f1a2004201e11b3d83fff7fe22b15f798ad6dea5" +
                "33380eb13b099b2a872f91ec67398eec1535cbf1d3ed9d3e2ca123b2765391e93348ed07871be7aa37b6dd85dd7ff8" +
                "2e51ac",
            "0023002000000000000000000000000000000000000000000000000000000000000000000020aae8895a8bc0c60b" +
                "39e2a8b1ce48fed39a9d008f46bfeccafc0f37aaa1ea49a30042008b96101a8f42785394f4c43d274b3837872a998a" +
                "25dd35dcb26188993c033de6e2ad2ca034aeec6ca37dc3d20025bffdf431374d7f4ef84975ac733fa7bcca8574",
            "c227232466717515f8bda704ccb22e1650e3ac7d07ded6de21ece2eb0f93e3ef",
            "004201c8a3bcc36579d63d67800289ea251205e51278dc226e53fe45a854cca4372ebf7b32fd4f6061acca6429706a2f" +
                "6e1b0b64f218483cf0e8ee78a5c4bffccd2381090042007979f6c0e7d8ac41ff1b5d36ad3488155ce4fd9c147fe3d5" +
                "3e345700a5c3f31c7114618e301b2fd68bb8f376c269671bb150992cf8a2cc46e6257d171a3ad97de2"
        )
    )

    @Test
    fun `ecc secret sharing matches the TCG reference vectors`() {
        eccEncapsVectors.forEach { vector ->
            val ekPublic = TpmPublicArea.parse(hexToBytes(vector.ekPublicArea)).publicKey as ECPublicKey
            val ephemeral = ecKeyPair(vector.curve, BigInteger(vector.ephemeralPrivate, 16))

            val shared = TpmMakeCredential.encryptSeed(ekPublic, ephemeral, TpmAlg.SHA256)
            assertEquals("seed ${vector.name}", vector.seed, bytesToHex(shared.seed))
            assertEquals("encrypted secret ${vector.name}", vector.encryptedSecret, bytesToHex(shared.encryptedSecret))
        }
    }

    @Test
    fun `the software TPM recovers the reference vectors' seed`() {
        eccEncapsVectors.forEach { vector ->
            val ekPublic = TpmPublicArea.parse(hexToBytes(vector.ekPublicArea)).publicKey as ECPublicKey
            val ek = ecKeyPair(vector.curve, sensitiveScalar(hexToBytes(vector.ekSensitive)))
            assertEquals(ekPublic.w, (ek.public as ECPublicKey).w)

            val seed = SoftwareTpm.eccSeed(ek, hexToBytes(vector.encryptedSecret), TpmAlg.SHA256)
            assertEquals("seed ${vector.name}", vector.seed, bytesToHex(seed))
        }
    }

    // ---------------------------------------------------------------
    // The whole ECC challenge, activated the way a TPM would
    // ---------------------------------------------------------------

    @Test
    fun `a P-256 endorsement key recovers the secret under SHA-256 and AES-128`() {
        assertEccRoundTrip("secp256r1", TpmAlg.SHA256, 128)
    }

    @Test
    fun `a P-384 endorsement key recovers the secret under SHA-384 and AES-256`() {
        assertEccRoundTrip("secp384r1", TpmAlg.SHA384, 256)
    }

    @Test
    fun `a P-521 endorsement key recovers the secret under SHA-256 and AES-256`() {
        assertEccRoundTrip("secp521r1", TpmAlg.SHA256, 256)
    }

    private fun assertEccRoundTrip(curve: String, nameAlg: Int, symmetricKeyBits: Int) {
        val ek = TpmTestStructures.generateEcKeyPair(curve)
        val ekPublic = ek.public as ECPublicKey
        val digestName = TpmAlg.digestName(nameAlg)!!
        val name = MessageDigest.getInstance(digestName).digest("iak".toByteArray())
        val secret = MessageDigest.getInstance(digestName).digest("secret".toByteArray())
        val ephemeral = fixedEphemeral(curve)

        val credential = TpmMakeCredential.makeWithEphemeral(
            ekPublic, name, secret, ephemeral, nameAlg, symmetricKeyBits
        )
        val again = TpmMakeCredential.makeWithEphemeral(
            ekPublic, name, secret, ephemeral, nameAlg, symmetricKeyBits
        )
        assertArrayEquals(credential.credentialBlob, again.credentialBlob)
        assertArrayEquals(credential.encryptedSecret, again.encryptedSecret)

        val size = (ekPublic.params.curve.field.fieldSize + 7) / 8
        assertEquals(2 * (2 + size), credential.encryptedSecret.size)
        assertEquals(size, ((credential.encryptedSecret[0].toInt() and 0xFF) shl 8) or (credential.encryptedSecret[1].toInt() and 0xFF))

        val recovered = SoftwareTpm.activateEccCredential(
            ek, name, credential.credentialBlob, credential.encryptedSecret, nameAlg, symmetricKeyBits
        )
        assertArrayEquals(secret, recovered)

        val random = TpmMakeCredential.make(ekPublic, name, nameAlg = nameAlg, symmetricKeyBits = symmetricKeyBits)
        assertArrayEquals(
            random.secret,
            SoftwareTpm.activateEccCredential(
                ek, name, random.credentialBlob, random.encryptedSecret, nameAlg, symmetricKeyBits
            )
        )
    }

    @Test
    fun `an ECC credential bound to another name does not activate`() {
        val ek = TpmTestStructures.generateEcKeyPair()
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())
        val impostor = MessageDigest.getInstance("SHA-256").digest("other".toByteArray())
        val credential = TpmMakeCredential.make(ek.public as ECPublicKey, name)

        val e = assertThrows(IllegalStateException::class.java) {
            SoftwareTpm.activateEccCredential(ek, impostor, credential.credentialBlob, credential.encryptedSecret)
        }
        assertTrue(e.message!!.contains("integrity"))
    }

    @Test
    fun `a different ECC endorsement key cannot recover the seed`() {
        val ek = TpmTestStructures.generateEcKeyPair()
        val other = TpmTestStructures.generateEcKeyPair()
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())
        val credential = TpmMakeCredential.make(ek.public as ECPublicKey, name)

        assertThrows(IllegalStateException::class.java) {
            SoftwareTpm.activateEccCredential(other, name, credential.credentialBlob, credential.encryptedSecret)
        }
    }

    @Test
    fun `an endorsement key on another curve is refused`() {
        val k1 = KeyPairGenerator.getInstance("EC", BouncyCastleProvider()).apply {
            initialize(ECGenParameterSpec("secp256k1"))
        }.generateKeyPair()
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())

        val e = assertThrows(TpmStructureException::class.java) {
            TpmMakeCredential.make(k1.public as ECPublicKey, name)
        }
        assertTrue(e.message!!.contains("curve"))
    }

    @Test
    fun `an endorsement key point not on its curve is refused`() {
        val valid = TpmTestStructures.generateEcKeyPair().public as ECPublicKey
        val offCurve = object : ECPublicKey {
            override fun getW() = ECPoint(valid.w.affineX, valid.w.affineY.add(BigInteger.ONE))
            override fun getParams() = valid.params
            override fun getAlgorithm() = "EC"
            override fun getFormat() = valid.format
            override fun getEncoded() = valid.encoded
        }
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())

        val e = assertThrows(TpmStructureException::class.java) {
            TpmMakeCredential.makeWithEphemeral(offCurve, name, ByteArray(32), fixedEphemeral("secp256r1"))
        }
        assertTrue(e.message!!.contains("not on its curve"))
    }

    @Test
    fun `an ephemeral key on another curve than the endorsement key is refused`() {
        val ek = TpmTestStructures.generateEcKeyPair("secp384r1")
        val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())

        assertThrows(TpmStructureException::class.java) {
            TpmMakeCredential.makeWithEphemeral(
                ek.public as ECPublicKey, name, ByteArray(32), fixedEphemeral("secp256r1")
            )
        }
    }

    // ---------------------------------------------------------------
    // EK profile: the TCG EK Credential Profile template of the key
    // ---------------------------------------------------------------

    @Test
    fun `the EK profile follows the TCG template of each accepted key`() {
        val cases = listOf(
            TpmTestStructures.generateRsaKeyPair(2048) to (TpmAlg.SHA256 to 128),
            TpmTestStructures.generateRsaKeyPair(3072) to (TpmAlg.SHA384 to 256),
            rsa4096 to (TpmAlg.SHA384 to 256),
            TpmTestStructures.generateEcKeyPair("secp256r1") to (TpmAlg.SHA256 to 128),
            TpmTestStructures.generateEcKeyPair("secp384r1") to (TpmAlg.SHA384 to 256),
            TpmTestStructures.generateEcKeyPair("secp521r1") to (TpmAlg.SHA512 to 256)
        )
        for ((keys, expected) in cases) {
            val profile = TpmMakeCredential.ekProfile(keys.public)
            assertEquals(keys.public.toString(), expected.first, profile.nameAlg)
            assertEquals(keys.public.toString(), expected.second, profile.symmetricKeyBits)
        }
    }

    @Test
    fun `an RSA endorsement key outside the EK templates has no profile`() {
        // The last two lie between accepted sizes.
        for (bits in listOf(1024, 2560, 3584)) {
            val e = assertThrows(TpmStructureException::class.java) {
                TpmMakeCredential.ekProfile(TpmTestStructures.generateRsaKeyPair(bits).public)
            }
            assertEquals(
                "unsupported RSA endorsement key size $bits: only 2048, 3072 and 4096 bits are accepted",
                e.message
            )
        }
    }

    @Test
    fun `an ECC endorsement key on another curve has no profile`() {
        val k1 = KeyPairGenerator.getInstance("EC", BouncyCastleProvider()).apply {
            initialize(ECGenParameterSpec("secp256k1"))
        }.generateKeyPair()
        val e = assertThrows(TpmStructureException::class.java) { TpmMakeCredential.ekProfile(k1.public) }
        assertTrue(e.message!!.contains("curve"))
    }

    @Test
    fun `an endorsement key that is neither RSA nor ECC has no profile`() {
        val ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val e = assertThrows(TpmStructureException::class.java) { TpmMakeCredential.ekProfile(ed.public) }
        assertTrue(e.message!!.contains("algorithm"))
    }

    @Test
    fun `an RSA 3072 challenge uses SHA-384 and AES-256 by default`() {
        val ek = TpmTestStructures.generateRsaKeyPair(3072)
        val name = MessageDigest.getInstance("SHA-384").digest("iak".toByteArray())
        val credential = TpmMakeCredential.make(ek.public as RSAPublicKey, name)

        val recovered = SoftwareTpm.activateCredential(
            ek.private as RSAPrivateKey, name, credential.credentialBlob, credential.encryptedSecret,
            TpmAlg.SHA384, 256
        )
        assertArrayEquals(credential.secret, recovered)
        // The outer HMAC is a SHA-384 digest.
        assertEquals(48, ((credential.credentialBlob[0].toInt() and 0xFF) shl 8) or (credential.credentialBlob[1].toInt() and 0xFF))
    }

    @Test
    fun `an RSA 4096 challenge uses SHA-384 and AES-256 by default`() {
        val name = MessageDigest.getInstance("SHA-384").digest("iak".toByteArray())
        val credential = TpmMakeCredential.make(rsa4096.public as RSAPublicKey, name)

        val recovered = SoftwareTpm.activateCredential(
            rsa4096.private as RSAPrivateKey, name, credential.credentialBlob, credential.encryptedSecret,
            TpmAlg.SHA384, 256
        )
        assertArrayEquals(credential.secret, recovered)
        // The seed is encrypted to a 4096-bit modulus.
        assertEquals(512, credential.encryptedSecret.size)
        // The outer HMAC is a SHA-384 digest.
        assertEquals(48, ((credential.credentialBlob[0].toInt() and 0xFF) shl 8) or (credential.credentialBlob[1].toInt() and 0xFF))
    }

    @Test
    fun `an ECC challenge takes the curve's name algorithm and key size by default`() {
        for ((curve, nameAlg) in listOf("secp384r1" to TpmAlg.SHA384, "secp521r1" to TpmAlg.SHA512)) {
            val ek = TpmTestStructures.generateEcKeyPair(curve)
            val name = MessageDigest.getInstance("SHA-256").digest("iak".toByteArray())
            val credential = TpmMakeCredential.make(ek.public as ECPublicKey, name)

            val recovered = SoftwareTpm.activateEccCredential(
                ek, name, credential.credentialBlob, credential.encryptedSecret, nameAlg, 256
            )
            assertArrayEquals(curve, credential.secret, recovered)
        }
    }

    /** A fixed ephemeral key per curve, so the challenge is reproducible. */
    private fun fixedEphemeral(curve: String): KeyPair {
        val order = ECNamedCurveTable.getParameterSpec(curve).n
        val scalar = BigInteger(1, MessageDigest.getInstance("SHA-512").digest("ephemeral $curve".toByteArray()))
        return ecKeyPair(curve, scalar.mod(order.subtract(BigInteger.ONE)).add(BigInteger.ONE))
    }

    /** The JCA key pair for the private scalar [d] on [curve]. */
    private fun ecKeyPair(curve: String, d: BigInteger): KeyPair {
        val q = ECNamedCurveTable.getParameterSpec(curve).g.multiply(d).normalize()
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec(curve)) }
            .getParameterSpec(ECParameterSpec::class.java)
        val factory = KeyFactory.getInstance("EC")
        val public = factory.generatePublic(
            ECPublicKeySpec(ECPoint(q.affineXCoord.toBigInteger(), q.affineYCoord.toBigInteger()), params)
        )
        return KeyPair(public, factory.generatePrivate(ECPrivateKeySpec(d, params)))
    }

    /**
     * The ECC private scalar from a marshalled TPMT_SENSITIVE: sensitiveType,
     * TPM2B authValue, TPM2B seedValue, then the TPM2B sensitive scalar.
     */
    private fun sensitiveScalar(sensitive: ByteArray): BigInteger {
        val buf = java.nio.ByteBuffer.wrap(sensitive)
        buf.short
        repeat(2) {
            val skip = buf.short.toInt() and 0xFFFF
            buf.position(buf.position() + skip)
        }
        check(buf.remaining() >= 2) { "TPMT_SENSITIVE ends before its scalar" }
        val scalar = ByteArray(buf.short.toInt() and 0xFFFF).also { buf.get(it) }
        return BigInteger(1, scalar)
    }

    companion object {
        /** An RSA 4096 endorsement key, made once because it takes seconds. */
        private val rsa4096: KeyPair by lazy { TpmTestStructures.generateRsaKeyPair(4096) }
    }
}
