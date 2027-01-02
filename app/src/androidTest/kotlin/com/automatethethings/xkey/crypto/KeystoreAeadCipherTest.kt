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

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.XKeyApplication
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Instrumented tests for [KeystoreAeadCipher], the shared AES-256-GCM at-rest
 * primitive behind the OATH secret store and the password manager.
 *
 * These exercise the real Android Keystore, so the tests own two per-run aliases
 * and delete both in `@After`. Beyond the round trip they prove the properties
 * the callers depend on: the IV is fresh per message, the 128-bit GCM tag is
 * actually enforced (any mutation of IV, ciphertext or tag must fail closed),
 * and keys are isolated per alias so one store cannot read another's data.
 */
@RunWith(AndroidJUnit4::class)
class KeystoreAeadCipherTest {

    private val alias = "xkey_test_aead_${System.nanoTime()}"
    private val otherAlias = "${alias}_other"

    private lateinit var cipher: KeystoreAeadCipher

    /**
     * Layout with a keyring installed, as in the running app: the Keystore layer
     * `[IV: 12][encrypted inner record][GCM tag: 16]` around the inner record
     * `[magic 'XKS2': 4][IV: 12][ciphertext][GCM tag: 16]`.
     */
    private val ivSize = 12
    private val tagSize = 16
    private val innerMagicSize = 4
    private val innerIvSize = 12
    private val innerTagSize = 16

    @Before
    fun setUp() {
        cipher = KeystoreAeadCipher(alias)
    }

    @After
    fun tearDown() {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        listOf(alias, otherAlias).forEach {
            if (keyStore.containsAlias(it)) keyStore.deleteEntry(it)
        }
    }

    private fun randomBytes(size: Int) = ByteArray(size).also { SecureRandom().nextBytes(it) }

    /** Without a keyring the cipher writes the older format, which has no inner record. */
    private fun assertKeyringInstalled() =
        assertNotNull("a keyring must be installed", AppSealKeyring.installed())

    /**
     * Runs [block] with a keyring installed that holds its data key.
     *
     * The app makes its keyring only on a device with a screen lock. Where it
     * has one, [block] uses it as it is: a sealed one fails the test, which
     * never opens, replaces or deletes the app's keyring. Where it has none, a
     * keyring of this test's own, with its files in the cache directory, is
     * installed for the length of [block] and then taken away again. What the
     * app itself encrypted in that time could not be read later, so [block]
     * is to hold nothing but the encryption under test.
     */
    private fun withKeyring(block: () -> Unit) {
        val held = AppSealKeyring.installed()
        if (held != null) {
            assertNotNull("the app's keyring is sealed, and this test does not open it", held.dataKey)
            block()
            return
        }

        val context = ApplicationProvider.getApplicationContext<Context>()
        val appDir = File(context.noBackupFilesDir, XKeyApplication.APP_SEAL_DIR)
        assertFalse(
            "the app has a keyring it did not load, and this test does not replace it",
            File(appDir, AppSealKeyring.CREDENTIAL_FILE).exists()
        )
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val hadResumeKey = keyStore.containsAlias(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)
        val dir = File(context.cacheDir, alias)
        try {
            val own = ownKeyring(dir)
            assertSame("another keyring was installed meanwhile", own, AppSealKeyring.install(own))
            try {
                block()
            } finally {
                AppSealKeyring.uninstallForTest()
            }
        } finally {
            dir.deleteRecursively()
            // Made by the keyring for its resume copy, under the app's one alias.
            if (!hadResumeKey && keyStore.containsAlias(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)) {
                keyStore.deleteEntry(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)
            }
        }
    }

    /**
     * An unsealed keyring with its files in [dir]. Its stored data key is
     * wrapped under a key in memory: the credential key of the app needs a
     * screen lock and a user who unlocks it.
     */
    private fun ownKeyring(dir: File): AppSealKeyring {
        assertTrue("cannot make $dir", dir.mkdirs())
        val wrappingKey = SecretKeySpec(randomBytes(AppDataKey.SIZE_BYTES), "AES")
        val wrap = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, wrappingKey) }
        val formatVersion = byteArrayOf(1)
        File(dir, AppSealKeyring.CREDENTIAL_FILE)
            .writeBytes(formatVersion + wrap.doFinal(randomBytes(AppDataKey.SIZE_BYTES)))
        val unwrap = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(tagSize * 8, wrap.iv))
        }
        return AppSealKeyring(dir, bootCount = { 0 }, sealOnReboot = { false }).also { it.unsealWith(unwrap) }
    }

    @Test
    fun encryptDecryptRoundTripsArbitraryBytes() {
        val plaintext = randomBytes(1024)

        val decrypted = cipher.decrypt(cipher.encrypt(plaintext))

        assertArrayEquals(plaintext, decrypted)
    }

    @Test
    fun emptyPlaintextRoundTripsToTheTwoLayersOverheadOnly() = withKeyring {
        assertKeyringInstalled()

        val encrypted = cipher.encrypt(ByteArray(0))

        assertEquals(ivSize + innerMagicSize + innerIvSize + innerTagSize + tagSize, encrypted.size)
        assertEquals(0, cipher.decrypt(encrypted).size)
    }

    @Test
    fun ciphertextLayoutIsTheInnerRecordInsideTheKeystoreLayer() = withKeyring {
        assertKeyringInstalled()
        val plaintext = randomBytes(37)

        val encrypted = cipher.encrypt(plaintext)

        assertEquals(
            ivSize + innerMagicSize + innerIvSize + plaintext.size + innerTagSize + tagSize,
            encrypted.size
        )
        assertFalse(
            "plaintext must not appear verbatim in the output",
            encrypted.toList().windowed(plaintext.size).contains(plaintext.toList())
        )
    }

    @Test
    fun everyEncryptionUsesAFreshIvSoCiphertextsDiffer() {
        val plaintext = "same message every time".toByteArray()

        val first = cipher.encrypt(plaintext)
        val second = cipher.encrypt(plaintext)

        assertFalse(
            "IVs must not repeat",
            first.copyOfRange(0, ivSize).contentEquals(second.copyOfRange(0, ivSize))
        )
        assertFalse("ciphertexts must differ", first.contentEquals(second))
        assertArrayEquals(plaintext, cipher.decrypt(first))
        assertArrayEquals(plaintext, cipher.decrypt(second))
    }

    @Test
    fun aTamperedCiphertextByteFailsTheGcmTag() {
        val encrypted = cipher.encrypt(randomBytes(64))
        encrypted[ivSize + 3] = (encrypted[ivSize + 3].toInt() xor 0x01).toByte()

        assertThrows(AEADBadTagException::class.java) { cipher.decrypt(encrypted) }
    }

    @Test
    fun inputShorterThanTheIvIsRejectedBeforeAnyCryptography() {
        assertThrows(IllegalArgumentException::class.java) { cipher.decrypt(ByteArray(ivSize)) }
        assertThrows(IllegalArgumentException::class.java) { cipher.decrypt(ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { cipher.decrypt(ByteArray(ivSize - 1)) }
    }

    @Test
    fun aDifferentAliasCannotDecryptAnotherStoresCiphertext() {
        val plaintext = randomBytes(48)
        val encrypted = cipher.encrypt(plaintext)

        val foreign = KeystoreAeadCipher(otherAlias)

        assertThrows(AEADBadTagException::class.java) { foreign.decrypt(encrypted) }
        // ...and the foreign store still works with its own key.
        assertArrayEquals(plaintext, foreign.decrypt(foreign.encrypt(plaintext)))
    }

    @Test
    fun theKeyPersistsSoANewInstanceOnTheSameAliasCanDecrypt() {
        val plaintext = "persisted across instances".toByteArray()
        val encrypted = cipher.encrypt(plaintext)

        val reopened = KeystoreAeadCipher(alias)

        assertArrayEquals(plaintext, reopened.decrypt(encrypted))
    }

    @Test
    fun theKeyIsCreatedInTheAndroidKeystoreOnFirstUse() {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertFalse("alias must not pre-exist", keyStore.containsAlias(alias))

        cipher.encrypt("first use".toByteArray())

        val reloaded = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertTrue("first encrypt must create the key", reloaded.containsAlias(alias))
    }
}
