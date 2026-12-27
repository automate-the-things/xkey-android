/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.password

import android.app.Application
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.every
import io.mockk.mockk
import java.io.File
import java.io.IOException
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.security.Key
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.MessageDigest
import java.security.Provider
import java.security.ProviderException
import java.security.Security
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Unit tests for [PhoneVaultKeyring] over real files and a software Keystore. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PhoneVaultKeyringTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val folder = TemporaryFolder()

    private val outermost: File get() = File(folder.root, "password_vault")
    private val directory: File get() = File(outermost, "phone")
    private val dekFile: File get() = File(directory, "dek")
    private val confirmedFile: File get() = File(directory, "confirmed.json")
    private val recoveryDirectory: File get() = File(directory, "recovery/$SUBJECT")

    private var lockSet = true
    private var locked = false

    /** Runs before each answer to whether the device is locked. */
    private var onLockQuestion: () -> Unit = {}

    /** Runs before each sync of a directory. */
    private var onSync: () -> Unit = {}

    private fun sync(directory: Path) {
        onSync()
        VaultFiles.syncDirectory(directory)
    }

    private fun vault() = PhoneVaultKeyring(
        directory = directory,
        outermost = outermost,
        screenLockSet = { lockSet },
        deviceLocked = {
            onLockQuestion()
            locked
        },
        syncDirectory = ::sync
    )

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
    }

    @After
    fun tearDown() = FakeAndroidKeyStore.clear()

    /** Starts over: no vault, no key, a device that is unlocked and has a screen lock. */
    private fun startOver() {
        outermost.deleteRecursively()
        FakeAndroidKeyStore.clear()
        onSync = {}
        onLockQuestion = {}
        lockSet = true
        locked = false
    }

    private fun loseKey() = assertNotNull(FakeAndroidKeyStore.keys.remove(ALIAS))

    /** A key the platform's cipher refuses: its bytes are no AES key's. */
    private fun refuseKey(encoded: () -> ByteArray = { ByteArray(5) }) {
        FakeAndroidKeyStore.keys[ALIAS] = object : SecretKey {
            override fun getAlgorithm(): String = "AES"
            override fun getFormat(): String? = null
            override fun getEncoded(): ByteArray = encoded()
        }
    }

    private fun recoveryRecords(): List<String> = recoveryDirectory.list().orEmpty().sorted()

    private fun heldBy(vault: PhoneVaultKeyring): AppDataKey? =
        PhoneVaultKeyring::class.java.getDeclaredField("held").apply { isAccessible = true }.get(vault) as AppDataKey?

    private fun dekOf(vault: PhoneVaultKeyring): ByteArray = vault.dataKey().encoded

    private inline fun <reified T : Throwable> refused(what: String = "", crossinline block: suspend () -> Unit): T =
        assertThrows(what, T::class.java) { runBlocking { block() } }

    /** The process dies: nothing after it runs, unlike after an [IOException]. */
    private class Crash : Error()

    /** Makes a vault and closes it. Returns its data key. */
    private suspend fun made(): ByteArray {
        val vault = vault()
        vault.create()
        return dekOf(vault).also { vault.close() }
    }

    private fun cipher(mode: Int, iv: ByteArray, associated: String = ASSOCIATED_DATA): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, FakeAndroidKeyStore.keys.getValue(ALIAS), GCMParameterSpec(128, iv))
            updateAAD(associated.toByteArray())
        }

    // The key and its file

    @Test
    fun `a new vault is open and opens again in a new instance with the same data key`() = runBlocking<Unit> {
        val vault = vault()
        assertFalse(vault.isOpen())

        vault.create()

        assertTrue(vault.isOpen())
        val again = vault()
        assertFalse(again.isOpen())
        refused<PasswordStoreLockedException> { again.dataKey() }
        again.open()
        assertTrue(again.isOpen())
        assertArrayEquals(dekOf(vault), dekOf(again))
        assertEquals(32, dekOf(again).size)
    }

    @Test
    fun `the Keystore key is AES-256-GCM and needs an unlocked device`() = runBlocking<Unit> {
        vault().create()
        assertSpec()
    }

    private fun assertSpec() {
        val spec = FakeAndroidKeyStore.specs.getValue(ALIAS)
        assertTrue(spec.isUnlockedDeviceRequired)
        assertFalse(spec.isUserAuthenticationRequired)
        assertEquals(256, spec.keySize)
        assertArrayEquals(arrayOf(KeyProperties.BLOCK_MODE_GCM), spec.blockModes)
        assertArrayEquals(arrayOf(KeyProperties.ENCRYPTION_PADDING_NONE), spec.encryptionPaddings)
        assertEquals(KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT, spec.purposes)
    }

    @Test
    fun `the file is a version, an IV and the sealed data key`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()

        val content = dekFile.readBytes()

        assertEquals(1 + 12 + 32 + 16, content.size)
        assertEquals(1, content[0].toInt())
        val opened = cipher(Cipher.DECRYPT_MODE, content.copyOfRange(1, 13)).doFinal(content, 13, 48)
        assertArrayEquals(dekOf(vault), opened)
        assertEquals(setOf("dek", "recovery"), directory.list().orEmpty().toSet())
    }

    @Test
    fun `closing zeroes the data key and may be repeated`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()
        val held = checkNotNull(heldBy(vault))

        vault.close()
        vault.close()

        assertFalse(vault.isOpen())
        assertTrue(held.isWiped())
        assertArrayEquals(ByteArray(32), held.copyBytes())
        refused<PasswordStoreLockedException> { vault.dataKey() }
        vault.open()
        assertTrue(vault.isOpen())
    }

    @Test
    fun `opening an open vault changes nothing`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()
        val held = heldBy(vault)

        vault.open()

        assertTrue(held === heldBy(vault))
        assertFalse(checkNotNull(held).isWiped())
    }

    @Test
    fun `a close while the vault opens leaves it closed`() = runBlocking<Unit> {
        made()
        val vault = vault()
        onLockQuestion = {
            onLockQuestion = {}
            vault.close()
        }

        refused<PasswordStoreLockedException> { vault.open() }

        assertFalse(vault.isOpen())
    }

    @Test
    fun `a close while the vault is made leaves it closed`() = runBlocking<Unit> {
        val vault = vault()
        onSync = { vault.close() }

        vault.create()

        assertFalse(vault.isOpen())
        vault.open()
        assertTrue(vault.isOpen())
    }

    // The screen lock and the locked device

    @Test
    fun `without a screen lock no vault is made or opened`() = runBlocking<Unit> {
        lockSet = false
        refused<PhoneVaultNoScreenLockException> { vault().create() }
        assertFalse(outermost.exists())
        assertTrue(FakeAndroidKeyStore.keys.isEmpty())

        startOver()
        made()
        lockSet = false
        val vault = vault()
        refused<PhoneVaultNoScreenLockException> { vault.open() }
        assertFalse(vault.isOpen())
    }

    @Test
    fun `on a locked device no vault is made or opened`() = runBlocking<Unit> {
        locked = true
        refused<PhoneVaultDeviceLockedException> { vault().create() }
        assertFalse(outermost.exists())
        assertTrue(FakeAndroidKeyStore.keys.isEmpty())

        startOver()
        made()
        locked = true
        val vault = vault()
        refused<PhoneVaultDeviceLockedException> { vault.open() }
        assertFalse(vault.isOpen())
    }

    @Test
    fun `a device that locks while the vault opens closes it`() = runBlocking<Unit> {
        made()
        val vault = vault()
        // The first answer is still that it is unlocked.
        onLockQuestion = { onLockQuestion = { locked = true } }

        refused<PhoneVaultDeviceLockedException> { vault.open() }

        assertFalse(vault.isOpen())
    }

    @Test
    fun `taking the data key on a locked device closes the vault and gives nothing`() = runBlocking<Unit> {
        val vault = vault()
        vault.create()
        val held = checkNotNull(heldBy(vault))
        locked = true

        refused<PhoneVaultDeviceLockedException> { vault.dataKey() }

        assertFalse(vault.isOpen())
        assertTrue(held.isWiped())
        locked = false
        refused<PasswordStoreLockedException> { vault.dataKey() }
    }

    // What does not open

    @Test
    fun `no vault, a gone key and a refused key are told apart and change nothing`() = runBlocking<Unit> {
        refused<VaultNotInitializedException> { vault().open() }
        assertFalse(outermost.exists())

        made()
        val content = dekFile.readBytes()
        loseKey()
        refused<PhoneVaultKeyGoneException> { vault().open() }
        assertFalse("no key is made", ALIAS in FakeAndroidKeyStore.keys)
        assertArrayEquals(content, dekFile.readBytes())

        refuseKey()
        val refusal = refused<PhoneVaultKeyRefusedException> { vault().open() }
        assertTrue("$refusal", generateSequence<Throwable>(refusal) { it.cause }.any { it is GeneralSecurityException })
        assertArrayEquals(content, dekFile.readBytes())
    }

    @Test
    fun `a key the cipher calls permanently invalidated is gone`() = runBlocking<Unit> {
        made()
        refuseKey { throw ProviderException(KeyPermanentlyInvalidatedException("example")) }
        refused<PhoneVaultKeyGoneException> { vault().open() }

        refuseKey { throw ProviderException("example") }
        refused<PhoneVaultKeyRefusedException> { vault().open() }
    }

    /** A provider whose Keystore is [store]. */
    private class KeystoreOf(private val store: KeyStoreSpi) : Provider(KEYSTORE, 1.0, "example") {
        init {
            putService(object : Service(this, "KeyStore", KEYSTORE, KeyStoreSpi::class.java.name, null, null) {
                override fun newInstance(constructorParameter: Any?): Any = store
            })
        }
    }

    @Test
    fun `a lookup that fails is a gone key only without a cause of the Keystore's`() = runBlocking<Unit> {
        made()
        var failure = UnrecoverableKeyException("example")
        val failing = mockk<KeyStoreSpi>(relaxed = true) {
            every { engineGetKey(any(), any()) } answers { throw failure }
        }
        Security.removeProvider(KEYSTORE)
        Security.addProvider(KeystoreOf(failing))
        try {
            refused<PhoneVaultKeyGoneException> { vault().open() }

            failure = UnrecoverableKeyException("example").apply { initCause(KeyStoreException("example")) }
            refused<PhoneVaultKeyRefusedException> { vault().open() }
        } finally {
            Security.removeProvider(KEYSTORE)
            FakeAndroidKeyStore.install()
        }
        vault().open()
    }

    @Test
    fun `a file that is not this vault's opens nothing and stays`() = runBlocking<Unit> {
        made()
        val good = dekFile.readBytes()
        val iv = ByteArray(12) { 7 }
        val elsewhere = byteArrayOf(1) + iv + cipher(Cipher.ENCRYPT_MODE, iv, "example").doFinal(ByteArray(32))
        val short = byteArrayOf(1) + iv + cipher(Cipher.ENCRYPT_MODE, iv).doFinal(ByteArray(31))
        val bad = mapOf(
            "other associated data" to elsewhere,
            "a short data key" to short,
            "another version" to good.copyOf().also { it[0] = 2 },
            "empty" to ByteArray(0),
            "a byte missing" to good.copyOf(good.size - 1),
            "a byte too many" to good + 0,
            "a changed IV" to good.copyOf().also { it[1] = (it[1] + 1).toByte() },
            "a changed ciphertext" to good.copyOf().also { it[13] = (it[13] + 1).toByte() },
            "a changed tag" to good.copyOf().also { it[60] = (it[60] + 1).toByte() }
        )
        for ((what, content) in bad) {
            dekFile.writeBytes(content)
            val vault = vault()
            refused<PhoneVaultUnreadableException>(what) { vault.open() }
            assertFalse(what, vault.isOpen())
            assertArrayEquals(what, content, dekFile.readBytes())
        }
        dekFile.writeBytes(good)
        vault().open()
    }

    // Making a vault

    @Test
    fun `a vault is never replaced`() = runBlocking<Unit> {
        val dek = made()
        val content = dekFile.readBytes()
        val key = FakeAndroidKeyStore.keys.getValue(ALIAS)
        refused<PhoneVaultExistsException> { vault().create() }

        loseKey()
        refused<PhoneVaultExistsException> { vault().create() }

        dekFile.writeBytes(ByteArray(3))
        refused<PhoneVaultExistsException> { vault().create() }

        dekFile.delete()
        confirmedFile.writeText("{}")
        refused<PhoneVaultExistsException> { vault().create() }
        refused<PhoneVaultUnreadableException> { vault().open() }

        assertFalse("no key is made", ALIAS in FakeAndroidKeyStore.keys)
        assertEquals("the recovery record stays", 1, recoveryRecords().size)
        dekFile.writeBytes(content)
        FakeAndroidKeyStore.keys[ALIAS] = key
        val vault = vault()
        vault.open()
        assertArrayEquals(dek, dekOf(vault))
    }

    @Test
    fun `a write that fails while the vault is made leaves it closed`() = runBlocking<Unit> {
        for (kind in listOf<() -> Throwable>({ IOException("example") }, { Crash() })) {
            var failures = 0
            while (true) {
                startOver()
                var left = failures + 1
                onSync = { if (--left == 0) throw kind() }
                val vault = vault()
                val made = try {
                    vault.create()
                    true
                } catch (e: IOException) {
                    false
                } catch (e: Crash) {
                    false
                }
                if (made) break
                failures++
                val what = "write $failures"
                onSync = {}
                assertFalse(what, vault.isOpen())
                val again = vault()
                if (dekFile.exists()) {
                    again.open()
                    refused<PhoneVaultExistsException>(what) { again.create() }
                } else {
                    refused<VaultNotInitializedException>(what) { again.open() }
                    again.create()
                    assertEquals("$what: what was left is removed", 1, recoveryRecords().size)
                }
            }
            assertTrue("only $failures writes", failures >= 4)
        }
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = KeystoreAeadCipher.PASSWORD_VAULT_PHONE_ALIAS
        const val ASSOCIATED_DATA = "xkey/password-vault/phone/v1"

        /** SHA-256 of [ASSOCIATED_DATA]. */
        val SUBJECT: String = MessageDigest.getInstance("SHA-256")
            .digest(ASSOCIATED_DATA.toByteArray()).joinToString("") { "%02x".format(it) }
    }
}
