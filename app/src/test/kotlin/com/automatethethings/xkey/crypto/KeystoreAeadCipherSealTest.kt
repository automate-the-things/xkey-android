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
package com.automatethethings.xkey.crypto

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.oath.OathSecretManager
import com.automatethethings.xkey.password.PasswordDao
import com.automatethethings.xkey.password.PasswordEntity
import com.automatethethings.xkey.password.PasswordRecord
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.storage.SealStore
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.coEvery
import io.mockk.mockk
import io.mockk.slot
import com.automatethethings.xkey.testing.releaseMocks
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The app data key layer inside [KeystoreAeadCipher]: every record written
 * while a keyring is installed needs the data key as well as the Keystore key,
 * and while the app is sealed nothing is encrypted or decrypted at all, by the
 * cipher or by any store built on it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class KeystoreAeadCipherSealTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var dir: File
    private lateinit var keyring: AppSealKeyring

    private val alias = KeystoreAeadCipher.SEAL_STORE_ALIAS
    private val plaintext = "a stored secret".toByteArray()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        dir = File(context.noBackupFilesDir, "app_seal_cipher_test").apply { deleteRecursively() }
        keyring = AppSealKeyring(File(dir, "keyring"), bootCount = { 1 })
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        dir.deleteRecursively()
        FakeAndroidKeyStore.clear()
        releaseMocks()
    }

    private fun unsealed(): AppSealKeyring {
        AppSealKeyring.install(keyring)
        keyring.create()
        return keyring
    }

    /** Opens only the Keystore layer of [record], as anyone holding the Keystore key could. */
    private fun openKeystoreLayer(record: ByteArray): ByteArray {
        val key = FakeAndroidKeyStore.keys[alias] as SecretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, record.copyOfRange(0, 12)))
        return cipher.doFinal(record.copyOfRange(12, record.size))
    }

    private fun sealKeystoreLayer(inner: ByteArray): ByteArray {
        val key = FakeAndroidKeyStore.keys[alias] as SecretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher.iv + cipher.doFinal(inner)
    }

    private fun ByteArray.contains(part: ByteArray): Boolean =
        (0..size - part.size).any { start -> part.indices.all { this[start + it] == part[it] } }

    @Test
    fun `a record round trips while unsealed`() {
        unsealed()
        val cipher = KeystoreAeadCipher(alias)

        assertArrayEquals(plaintext, cipher.decrypt(cipher.encrypt(plaintext)))
    }

    @Test
    fun `encrypt throws while sealed`() {
        unsealed().seal()

        assertThrows(AppSealedException::class.java) { KeystoreAeadCipher(alias).encrypt(plaintext) }
    }

    @Test
    fun `decrypt throws while sealed`() {
        unsealed()
        val record = KeystoreAeadCipher(alias).encrypt(plaintext)
        keyring.seal()

        assertThrows(AppSealedException::class.java) { KeystoreAeadCipher(alias).decrypt(record) }
    }

    @Test
    fun `an installed keyring that never held a key is sealed`() {
        AppSealKeyring.install(keyring)

        assertThrows(AppSealedException::class.java) { KeystoreAeadCipher(alias).encrypt(plaintext) }
    }

    @Test
    fun `a v2 record cannot be opened with the Keystore key alone`() {
        unsealed()
        val record = KeystoreAeadCipher(alias).encrypt(plaintext)

        val inner = openKeystoreLayer(record)

        assertArrayEquals("XKS2".toByteArray(Charsets.US_ASCII), inner.copyOfRange(0, 4))
        assertEquals(4 + 12 + plaintext.size + 16, inner.size)
        assertFalse(inner.contains(plaintext))
    }

    @Test
    fun `a v2 record whose inner layer was changed does not open`() {
        unsealed()
        val inner = openKeystoreLayer(KeystoreAeadCipher(alias).encrypt(plaintext))
        inner[inner.size - 1] = (inner[inner.size - 1].toInt() xor 1).toByte()

        assertThrows(GeneralSecurityException::class.java) {
            KeystoreAeadCipher(alias).decrypt(sealKeystoreLayer(inner))
        }
    }

    @Test
    fun `a v1 record written before the keyring was installed still reads while unsealed`() {
        val record = KeystoreAeadCipher(alias).encrypt(plaintext)
        assertArrayEquals(plaintext, openKeystoreLayer(record))

        unsealed()

        assertArrayEquals(plaintext, KeystoreAeadCipher(alias).decrypt(record))
    }

    @Test
    fun `with no keyring installed the cipher writes and reads v1 records as before`() {
        val cipher = KeystoreAeadCipher(alias)
        val record = cipher.encrypt(plaintext)

        assertArrayEquals(plaintext, openKeystoreLayer(record))
        assertArrayEquals(plaintext, cipher.decrypt(record))
    }

    @Test
    fun `a v2 record read with no keyring installed yields only its inner record`() {
        unsealed()
        val record = KeystoreAeadCipher(alias).encrypt(plaintext)
        AppSealKeyring.uninstallForTest()

        val read = KeystoreAeadCipher(alias).decrypt(record)

        assertArrayEquals("XKS2".toByteArray(Charsets.US_ASCII), read.copyOfRange(0, 4))
        assertFalse(read.contains(plaintext))
    }

    @Test
    fun `a v1 record is refused while sealed`() {
        val record = KeystoreAeadCipher(alias).encrypt(plaintext)
        unsealed().seal()

        assertThrows(AppSealedException::class.java) { KeystoreAeadCipher(alias).decrypt(record) }
    }

    @Test
    fun `a second install keeps the first keyring`() {
        AppSealKeyring.install(keyring)
        AppSealKeyring.install(AppSealKeyring(File(dir, "other"), bootCount = { 1 }))

        assertSame(keyring, AppSealKeyring.installed())
    }

    // The bypass test: every class that builds a KeystoreAeadCipher refuses to
    // read a record while the app is sealed.

    @Test
    fun `OathSecretManager refuses to read while sealed`() {
        unsealed()
        val manager = OathSecretManager()
        val record = manager.encryptSecret(plaintext)
        assertArrayEquals(plaintext, manager.decryptSecret(record))
        keyring.seal()

        assertThrows(AppSealedException::class.java) { manager.decryptSecret(record) }
    }

    @Test
    fun `SealStore refuses to read while sealed`() = runBlocking {
        unsealed()
        val store = SealStore(File(dir, "seal_store"))
        store.put("name", plaintext)
        assertArrayEquals(plaintext, store.get("name"))
        keyring.seal()

        assertThrows(AppSealedException::class.java) { runBlocking { store.get("name") } }
        Unit
    }

    @Test
    fun `SoftwareKeyStore refuses to read while sealed`() {
        unsealed()
        val store = SoftwareKeyStore(context)
        store.put(SoftwareKey("sealed-key", "AES", "symmetric", 256, false, false, plaintext))
        assertArrayEquals(plaintext, store.get("sealed-key")!!.material)
        keyring.seal()

        assertThrows(AppSealedException::class.java) { store.get("sealed-key") }
    }

    @Test
    fun `PqcSoftwareKeyStore's wrap keyring refuses to read while sealed`() {
        unsealed()
        val wraps = KeystoreWrapKeyring()
        val id = wraps.newId()
        val record = wraps.seal(id, plaintext)
        assertArrayEquals(plaintext, wraps.open(id, record))
        keyring.seal()

        assertThrows(AppSealedException::class.java) { wraps.open(id, record) }
    }

    @Test
    fun `PasswordRepository refuses to read while sealed`() = runBlocking {
        unsealed()
        val dao = mockk<PasswordDao>(relaxed = true)
        val stored = slot<PasswordEntity>()
        coEvery { dao.getByPasswordId("pw-1") } answers { if (stored.isCaptured) stored.captured else null }
        coEvery { dao.insert(capture(stored)) } returns 1L
        val repository = PasswordRepository(dao)
        repository.upsert(
            PasswordRecord(
                passwordId = "pw-1", name = "Example", title = "Example Login", username = "user@example.com",
                password = "a stored value", url = "https://example.com", notes = "", folderPath = "/",
                source = "local", createdAt = 0L, updatedAt = 0L
            )
        )
        assertEquals("a stored value", repository.get("pw-1")!!.password)
        keyring.seal()

        assertThrows(AppSealedException::class.java) { runBlocking { repository.get("pw-1") } }
        Unit
    }
}
