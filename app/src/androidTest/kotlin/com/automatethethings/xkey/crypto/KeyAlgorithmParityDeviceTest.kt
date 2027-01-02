/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.piv.PivAlgorithm
import com.automatethethings.xkey.piv.PivKeyManager
import com.automatethethings.xkey.piv.PivSlot
import com.automatethethings.xkey.piv.RunPivSlot
import com.automatethethings.xkey.storage.XKeyDatabase
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * The key-algorithm-parity algorithms in the device's real Android Keystore,
 * made and used through the app's own key code: PIV RSA 3072 and RSA 4096
 * slot keys ([PivKeyManager]), and P-521, AES-192 and HMAC-SHA384 general
 * keys ([KeystoreManager]). Signatures are verified with the public key the
 * app returns, outside the Keystore.
 *
 * The capabilities test generates every Keystore algorithm the app reports
 * ([KeystoreCapabilities.supportedAlgorithms]), so the list names nothing
 * this device cannot make.
 *
 * The app asks StrongBox only for P-256 and RSA 2048 general keys, and never
 * for symmetric keys: every other key is a TEE key. Each such key generated
 * here with StrongBox preferred is checked to be outside StrongBox.
 *
 * Every alias this test uses is checked to be empty before the test, so it
 * never touches a key it did not create; it deletes each one afterwards.
 * PIV keys go in retired slots 16 and 17 (0x91, 0x92), over an in-memory
 * `piv_slots` database. A slot that holds a key, or that the app has a row for,
 * fails the test before it changes anything ([RunPivSlot]). Keys need no user
 * authentication.
 */
@RunWith(AndroidJUnit4::class)
class KeyAlgorithmParityDeviceTest {

    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private lateinit var database: XKeyDatabase
    private lateinit var piv: PivKeyManager
    private lateinit var keys: KeystoreManager

    /** Every Keystore alias a test here may create. */
    private val ownedAliases: List<String> =
        PIV_SLOTS.map { it.keystoreAlias } +
            GENERAL_KEY_IDS.map { KeystoreManager.generalKeyAlias(it) }

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        // Both slots, before the first change: a slot in use stops the test with its name.
        runBlocking { PIV_SLOTS.forEach { RunPivSlot(it).claim(context) } }
        for (alias in GENERAL_KEY_IDS.map { KeystoreManager.generalKeyAlias(it) }) {
            assumeTrue("alias $alias already holds a key this test did not create", !keyStore.containsAlias(alias))
        }
        database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).build()
        piv = PivKeyManager(database.pivSlotDao())
        keys = KeystoreManager(context)
    }

    @After
    fun tearDown() {
        // Assigned after the setUp checks passed: each alias holds a key this test made, or nothing.
        if (::database.isInitialized) {
            for (alias in ownedAliases) {
                runCatching { keyStore.deleteEntry(alias) }
            }
            database.close()
        }
    }

    @Test
    fun pivRsa3072SignsAndVerifiesWithItsPublicKey() = runBlocking {
        pivRsaSignsAndVerifies(PivAlgorithm.RS3072, PIV_SLOT_RSA3072, 3072)
    }

    @Test
    fun pivRsa4096SignsAndVerifiesWithItsPublicKey() = runBlocking {
        pivRsaSignsAndVerifies(PivAlgorithm.RS4096, PIV_SLOT_RSA4096, 4096)
    }

    @Test
    fun p521SignsAndVerifiesWithItsPublicKey() = runBlocking {
        val keyId = KEY_ES512
        val spki = generateGeneralOrSkip(keyId, "ES512", keySizeBits = null)
        val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey
        assertEquals(521, publicKey.params.order.bitLength())
        assertArrayEquals(spki, keyStore.getCertificate(KeystoreManager.generalKeyAlias(keyId)).publicKey.encoded)
        assertOutsideStrongBox(keyId, "ES512")

        val message = "xkey P-521 parity".toByteArray()
        val signature = keys.signWithAlgorithm(keyId, message, "ES512")

        assertTrue("SHA512withECDSA verifies", verify("SHA512withECDSA", publicKey, message, signature))
        assertFalse("a changed message does not verify", verify("SHA512withECDSA", publicKey, message + byteArrayOf(0), signature))
    }

    @Test
    fun aes192EncryptsAndDecryptsARoundTrip() = runBlocking {
        val keyId = KEY_AES192
        try {
            keys.generateSymmetricKey(keyId, keySizeBits = 192)
        } catch (e: KeyGenerationException) {
            assumeTrue("this device's Keystore cannot make an AES-192 key: ${e.cause ?: e}", false)
        }
        val secretKey = keyStore.getKey(KeystoreManager.generalKeyAlias(keyId), null) as SecretKey
        val info = SecretKeyFactory.getInstance(secretKey.algorithm, "AndroidKeyStore")
            .getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
        assertEquals(192, info.keySize)
        assertOutsideStrongBox(keyId, "AES192")

        val plaintext = "xkey AES-192 parity round trip".toByteArray()
        val aad = "parity aad".toByteArray()
        val sealed = keys.symmetricEncrypt(keyId, plaintext, aad)

        assertEquals(GCM_IV_BYTES + plaintext.size + GCM_TAG_BYTES, sealed.size)
        assertFalse(sealed.copyOfRange(GCM_IV_BYTES, GCM_IV_BYTES + plaintext.size).contentEquals(plaintext))
        assertArrayEquals(plaintext, keys.symmetricDecrypt(keyId, sealed, aad))
        val wrongAad = runCatching { keys.symmetricDecrypt(keyId, sealed, "other aad".toByteArray()) }.exceptionOrNull()
        assertTrue("other AAD is refused, got $wrongAad", wrongAad is DecryptionException)
    }

    @Test
    fun hmacSha384MacsAndVerifies() = runBlocking {
        val keyId = KEY_HMAC384
        try {
            keys.generateHMACKey(keyId, "HMAC-SHA384")
        } catch (e: KeyGenerationException) {
            assumeTrue("this device's Keystore cannot make an HMAC-SHA384 key: ${e.cause ?: e}", false)
        }
        val secretKey = keyStore.getKey(KeystoreManager.generalKeyAlias(keyId), null) as SecretKey
        assertEquals(KeyProperties.KEY_ALGORITHM_HMAC_SHA384, secretKey.algorithm)
        assertOutsideStrongBox(keyId, "HMAC-SHA384")

        val message = "xkey HMAC-SHA384 parity".toByteArray()
        val result = keys.computeHMACWithAlgorithm(keyId, message)

        assertEquals("HMAC-SHA384", result.algorithm)
        assertEquals(48, result.mac.size)
        // The key never leaves the Keystore: a MAC verifies by computing it again.
        assertTrue("the MAC verifies", MessageDigest.isEqual(result.mac, keys.computeHMAC(keyId, message)))
        assertFalse(
            "a changed message gets another MAC",
            MessageDigest.isEqual(result.mac, keys.computeHMAC(keyId, message + byteArrayOf(0)))
        )
    }

    @Test
    fun capabilitiesListTheParityAlgorithmsAndOnlyWhatTheDeviceMakes() = runBlocking {
        val sdk = Build.VERSION.SDK_INT
        val listed = KeystoreCapabilities.supportedAlgorithms(sdk)
        for (name in listOf("ES512", "RS256", "RS384", "RS512", "AES192", "HMAC-SHA384")) {
            assertTrue("local.getCapabilities lists $name", name in listed)
        }
        val pivListed = piv.availableAlgorithms()
        assertTrue("PIV offers RSA 3072", PivAlgorithm.RS3072 in pivListed)
        assertTrue("PIV offers RSA 4096", PivAlgorithm.RS4096 in pivListed)

        // Every listed Keystore algorithm is made here, as local.generateKey
        // makes it. ML-DSA names are software keys on every release; the
        // hardware sets are the Keystore PQC backend's device test.
        val keystoreListed = listed.filterNot { it.startsWith("ML-DSA") }
        val unmade = mutableListOf<String>()
        for (name in keystoreListed) {
            val keyId = KEY_CAPABILITY
            val made = runCatching {
                when {
                    name.startsWith("AES") -> keys.generateSymmetricKey(keyId, name.removePrefix("AES").toInt())
                    name.startsWith("HMAC-") -> keys.generateHMACKey(keyId, name)
                    else -> keys.generateKeyForAlgorithm(
                        keyId,
                        name,
                        authDurationSeconds = -1,
                        preferStrongBox = true,
                        keySizeBits = RSA_SIZES[name]
                    )
                }
            }
            if (made.isFailure) {
                unmade += "$name (${made.exceptionOrNull()?.cause ?: made.exceptionOrNull()})"
            } else {
                assertTrue(name, keyStore.containsAlias(KeystoreManager.generalKeyAlias(keyId)))
                assertOutsideStrongBox(keyId, name)
            }
            keyStore.deleteEntry(KeystoreManager.generalKeyAlias(keyId))
        }
        assertTrue("listed but not made on API $sdk: $unmade", unmade.isEmpty())
    }

    private suspend fun pivRsaSignsAndVerifies(algorithm: PivAlgorithm, slot: PivSlot, bits: Int) {
        assertTrue("PIV offers ${algorithm.displayName}", algorithm in piv.availableAlgorithms())
        val info = try {
            piv.generateKey(slot, algorithm)
        } catch (e: GeneralSecurityException) {
            skipUnmade(algorithm.displayName, e)
        } catch (e: ProviderException) {
            skipUnmade(algorithm.displayName, e)
        }
        assertEquals(algorithm, info.algorithm)
        assertTrue(info.hasKey)
        assertNotNull(info.publicKeyDer)

        val publicKey = keyStore.getCertificate(slot.keystoreAlias).publicKey as RSAPublicKey
        assertEquals(bits, publicKey.modulus.bitLength())
        assertArrayEquals(publicKey.encoded, info.publicKeyDer)
        val privateKey = keyStore.getKey(slot.keystoreAlias, null) as PrivateKey
        val keyInfo = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
            .getKeySpec(privateKey, KeyInfo::class.java)
        assertEquals(bits, keyInfo.keySize)

        val message = "xkey PIV ${algorithm.displayName} parity".toByteArray()
        val signature = piv.sign(slot, message)

        assertEquals(bits / 8, signature.size)
        assertTrue("SHA256withRSA verifies", verify("SHA256withRSA", publicKey, message, signature))
        assertFalse("a changed message does not verify", verify("SHA256withRSA", publicKey, message + byteArrayOf(0), signature))
    }

    private fun skipUnmade(what: String, e: Exception): Nothing {
        assumeTrue("this device's Keystore cannot make a $what key: $e", false)
        throw IllegalStateException("unreachable")
    }

    private suspend fun generateGeneralOrSkip(keyId: String, algorithm: String, keySizeBits: Int?): ByteArray = try {
        keys.generateKeyForAlgorithm(
            keyId,
            algorithm,
            authDurationSeconds = -1,
            preferStrongBox = true,
            keySizeBits = keySizeBits
        )
    } catch (e: KeyGenerationException) {
        skipUnmade(algorithm, e.cause as? Exception ?: e)
    }

    /**
     * The app's StrongBox rule: only a P-256 or RSA 2048 general key is asked
     * of StrongBox, so a key of any other algorithm or size is not in it.
     */
    private fun assertOutsideStrongBox(keyId: String, algorithm: String) {
        val strongBoxAllowed = algorithm == "ES256" || (algorithm.startsWith("RS") && (RSA_SIZES[algorithm] ?: 2048) == 2048)
        if (strongBoxAllowed) return
        val alias = KeystoreManager.generalKeyAlias(keyId)
        val level = when (val key = keyStore.getKey(alias, null)) {
            is SecretKey -> (SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo).securityLevel
            // The app's reader: an Ed25519 key's own algorithm name has no AndroidKeyStore KeyFactory.
            is PrivateKey -> keys.keyInfoReader(alias, key).securityLevel
            else -> throw AssertionError("$alias holds no key")
        }
        assertNotEquals("$algorithm is a TEE key", KeyProperties.SECURITY_LEVEL_STRONGBOX, level)
    }

    private fun verify(jca: String, publicKey: PublicKey, message: ByteArray, signature: ByteArray): Boolean =
        Signature.getInstance(jca).run {
            initVerify(publicKey)
            update(message)
            verify(signature)
        }

    private companion object {
        val PIV_SLOT_RSA3072 = PivSlot.RETIRED_16
        val PIV_SLOT_RSA4096 = PivSlot.RETIRED_17
        val PIV_SLOTS = listOf(PIV_SLOT_RSA3072, PIV_SLOT_RSA4096)

        const val KEY_ES512 = "parity_device_test_es512"
        const val KEY_AES192 = "parity_device_test_aes192"
        const val KEY_HMAC384 = "parity_device_test_hmac384"
        const val KEY_CAPABILITY = "parity_device_test_capability"
        val GENERAL_KEY_IDS = listOf(KEY_ES512, KEY_AES192, KEY_HMAC384, KEY_CAPABILITY)

        /**
         * The RSA modulus each RS name is made with in the capabilities test,
         * so the three sizes local.generateKey takes are all made.
         */
        val RSA_SIZES = mapOf("RS256" to 2048, "RS384" to 3072, "RS512" to 4096)

        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BYTES = 16
    }
}
