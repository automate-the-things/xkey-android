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

package com.automatethethings.xkey.oath

import android.security.keystore.KeyGenParameterSpec
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The OATH secret key is made once even when two [OathSecretManager]
 * instances seal their first secrets at the same time, so neither secret is
 * stranded under a key the other replaced; and a secret sealed in the stored
 * format (IV, then ciphertext and GCM tag) still opens.
 */
class OathSecretManagerFirstCreationTest {

    private val alias = KeystoreAeadCipher.OATH_SECRET_ALIAS

    /** The fake Keystore's entries. */
    private val keys = ConcurrentHashMap<String, SecretKey>()
    /** Every key generation that ran. */
    private val generations = AtomicInteger()
    /** Counted down by each lookup of the OATH alias that finds no key. */
    private val misses = CountDownLatch(2)

    @Before
    fun setUp() {
        val keyStore = mockk<KeyStore>(relaxed = true)
        every { keyStore.getKey(any(), any()) } answers {
            val key = keys[firstArg<String>()]
            if (key == null && firstArg<String>() == alias) misses.countDown()
            key
        }
        every { keyStore.containsAlias(any()) } answers { keys.containsKey(firstArg<String>()) }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        mockkConstructor(KeyGenParameterSpec.Builder::class)
        val builder = { b: Any? -> b as KeyGenParameterSpec.Builder }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setKeySize(any()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setBlockModes(*anyVararg()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setEncryptionPaddings(*anyVararg()) } answers {
            builder(self)
        }
        every { anyConstructed<KeyGenParameterSpec.Builder>().build() } returns mockk()

        // A generation stores its key only once two lookups have missed: two
        // uncoordinated first uses both miss and both generate. The bounded
        // wait is a hang guard only.
        val generator = mockk<KeyGenerator>(relaxed = true)
        every { generator.init(any<AlgorithmParameterSpec>()) } returns Unit
        every { generator.generateKey() } answers {
            generations.incrementAndGet()
            misses.await(10, TimeUnit.SECONDS)
            val key = SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "AES")
            keys[alias] = key
            key
        }
        mockkStatic(KeyGenerator::class)
        every { KeyGenerator.getInstance(any<String>(), "AndroidKeyStore") } returns generator
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    @Test
    fun `two first imports at once make one key and both secrets open`() {
        val secrets = listOf("first secret".toByteArray(), "second secret".toByteArray())
        val sealed = ConcurrentHashMap<Int, ByteArray>()
        val failures = Collections.synchronizedList(mutableListOf<Throwable>())
        val threads = secrets.indices.map { i ->
            Thread {
                try {
                    sealed[i] = OathSecretManager().encryptSecret(secrets[i])
                } catch (e: Throwable) {
                    failures += e
                }
            }
        }
        threads.forEach { it.start() }
        threads.forEach { it.join(TimeUnit.SECONDS.toMillis(30)) }

        assertTrue("no import failed: $failures", failures.isEmpty())
        val reader = OathSecretManager()
        val opened = secrets.indices.map { i -> runCatching { reader.decryptSecret(sealed.getValue(i)) } }
        for (i in secrets.indices) {
            assertTrue("secret $i does not open: ${opened[i].exceptionOrNull()}", opened[i].isSuccess)
            assertArrayEquals("secret $i", secrets[i], opened[i].getOrThrow())
        }
        assertEquals("one OATH key is generated", 1, generations.get())
    }

    @Test
    fun `a secret sealed in the stored format opens and a new one is in that format`() {
        val key = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
        keys[alias] = key
        val secret = "JBSWY3DPEHPK3PXP".toByteArray()

        // IV (12 bytes) || ciphertext || 128-bit GCM tag under the alias key.
        val seal = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        val stored = seal.iv + seal.doFinal(secret)
        assertEquals(12 + secret.size + 16, stored.size)
        assertArrayEquals(secret, OathSecretManager().decryptSecret(stored))

        val made = OathSecretManager().encryptSecret(secret)
        val open = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, made.copyOfRange(0, 12)))
        }
        assertArrayEquals(secret, open.doFinal(made.copyOfRange(12, made.size)))
        assertEquals("no key is generated while one is stored", 0, generations.get())
    }

    /**
     * Every other file goes through the shared cipher, whose lock keeps two
     * callers from making one key twice. The phone vault makes its own key
     * because that one needs an unlocked device, which the shared cipher's
     * keys do not. It does so only under a lock of its own for the whole
     * process: PhoneVaultKeyringTest has two instances create at once.
     */
    @Test
    fun `only the shared locked cipher, user key generation and the locked phone vault make secret keys`() {
        val root = File("src/main/kotlin/com/automatethethings/xkey")
        val makers = root.walk()
            .filter { it.extension == "kt" && it.readText().contains("KeyGenerator.getInstance") }
            .map { it.relativeTo(root).path }.sorted().toList()
        assertEquals(
            listOf("crypto/KeystoreAeadCipher.kt", "crypto/KeystoreManager.kt", "password/PhoneVaultKeyring.kt"),
            makers
        )
    }
}
