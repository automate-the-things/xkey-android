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
import android.content.SharedPreferences
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.oath.OathCredentialEntity
import com.automatethethings.xkey.oath.OathSecretManager
import com.automatethethings.xkey.password.PasswordRecord
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.storage.SealStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The move of every store from v1 records (the Keystore layer only) to v2
 * (the app data key inside it): each store reads the same plaintexts after
 * the move and holds only v2 records; a move cut short resumes; and once a
 * store is moved, a v1 record under its key is refused.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppSealMigrationTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var dir: File
    private lateinit var keyring: AppSealKeyring
    private lateinit var prefs: SharedPreferences
    private lateinit var database: XKeyDatabase

    private val secret = "a stored secret".toByteArray()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        KeystoreAeadCipher.clearMigratedForTest()
        dir = File(context.noBackupFilesDir, "app_seal_migration_test").apply { deleteRecursively() }
        File(context.filesDir, "software_keys").deleteRecursively()
        File(context.filesDir, "pqc_keys").deleteRecursively()
        keyring = AppSealKeyring(File(dir, "keyring"), bootCount = { 1 })
        prefs = context.getSharedPreferences("app_seal_migration_test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).allowMainThreadQueries().build()
    }

    @After
    fun tearDown() {
        database.close()
        AppSealKeyring.uninstallForTest()
        KeystoreAeadCipher.clearMigratedForTest()
        prefs.edit().clear().commit()
        dir.deleteRecursively()
        File(context.filesDir, "software_keys").deleteRecursively()
        File(context.filesDir, "pqc_keys").deleteRecursively()
        FakeAndroidKeyStore.clear()
    }

    private fun unseal() {
        AppSealKeyring.install(keyring)
        keyring.create()
    }

    /** Whether [record] under the Keystore key [alias] holds a v2 inner record. */
    private fun isV2(alias: String, record: ByteArray): Boolean {
        val key = FakeAndroidKeyStore.keys[alias] as SecretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, record.copyOfRange(0, 12)))
        val opened = cipher.doFinal(record.copyOfRange(12, record.size))
        return opened.copyOfRange(0, 4).contentEquals("XKS2".toByteArray(Charsets.US_ASCII))
    }

    private fun migration(
        stores: List<AppSealMigration.Store>,
        transform: AppSealRecordTransform = AppSealRecordTransform.REENCRYPT
    ) = AppSealMigration(prefs, stores, transform)

    private fun password(id: String, value: String) = PasswordRecord(
        passwordId = id, name = "Example $id", username = "user@example.com", password = value,
        url = "https://example.com", createdAt = 1L, updatedAt = 1L
    )

    private fun oath(id: String, sealed: ByteArray, counter: Long = 0) = OathCredentialEntity(
        oathId = id, oathType = "hotp", algorithm = "SHA1", counter = counter, issuer = "Example",
        accountName = "user@example.com", secretEncrypted = sealed, createdAt = 1L
    )

    @Test
    fun `the seal store reads the same secrets after the move and holds only v2 records`() = runBlocking {
        val storeDir = File(dir, "seal_store")
        val store = SealStore(storeDir)
        store.put("first", secret)
        store.put("second", "another secret".toByteArray())
        unseal()

        migration(listOf(AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) })).run()

        assertArrayEquals(secret, store.get("first"))
        assertArrayEquals("another secret".toByteArray(), store.get("second"))
        val sealed = storeDir.listFiles()!!.filter { it.name.endsWith(".sealed") }
        assertEquals(2, sealed.size)
        assertTrue(sealed.all { isV2(KeystoreAeadCipher.SEAL_STORE_ALIAS, it.readBytes()) })
        assertTrue(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
    }

    @Test
    fun `the software key store reads the same material after the move and holds only v2 records`() = runBlocking {
        val store = SoftwareKeyStore(context)
        store.put(SoftwareKey("key-1", "AES", "symmetric", 256, false, false, secret))
        store.put(SoftwareKey("key-2", "HMAC", "symmetric", 256, true, false, "other material".toByteArray()))
        unseal()

        migration(listOf(AppSealMigration.Store(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS) { store.reencryptAll(it) }))
            .run()

        assertArrayEquals(secret, store.get("key-1")!!.material)
        assertArrayEquals("other material".toByteArray(), SoftwareKeyStore(context).get("key-2")!!.material)
        val material = File(context.filesDir, "software_keys").listFiles()!!.filter { it.name.endsWith(".key") }
        assertEquals(2, material.size)
        assertTrue(material.all { isV2(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS, it.readBytes()) })
        assertFalse("no temporary file is left", File(context.filesDir, "software_keys").list()!!.any { it.endsWith(".tmp") })
    }

    @Test
    fun `the ML-DSA store opens the same keys after the move and holds only v2 records`() = runBlocking {
        val store = PqcSoftwareKeyStore(context)
        val set = MlDsaParameterSet.entries.first()
        val spki = store.generate("xkey_pqc_a", set)
        val other = store.generate("xkey_pqc_b", set)
        unseal()

        migration(listOf(AppSealMigration.Store(KeystoreAeadCipher.PQC_WRAP_ALIAS_PREFIX) { store.reencryptAll(it) })).run()

        assertArrayEquals(spki, store.publicKeyDer("xkey_pqc_a", KeyUsePermit(setOf("xkey_pqc_a"))))
        assertArrayEquals(other, store.publicKeyDer("xkey_pqc_b", KeyUsePermit(setOf("xkey_pqc_b"))))
        for (alias in listOf("xkey_pqc_a", "xkey_pqc_b")) {
            val record = PqcSoftwareKeyStore.Record.decode(store.fileFor(alias).readBytes())
            assertTrue(alias, isV2(KeystoreAeadCipher.PQC_WRAP_ALIAS_PREFIX + record.wrapId, record.sealed))
        }
        assertTrue(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.PQC_WRAP_ALIAS_PREFIX + "any"))
    }

    @Test
    fun `the password store reads the same passwords after the move and holds only v2 records`() = runBlocking {
        val repository = PasswordRepository(database.passwordDao())
        repository.upsert(password("pw-1", "first value"))
        repository.upsert(password("pw-2", "second value"))
        unseal()

        migration(listOf(AppSealMigration.Store(KeystoreAeadCipher.PASSWORD_ALIAS) { repository.reencryptAll(it) })).run()

        assertEquals("first value", repository.get("pw-1")!!.password)
        assertEquals("second value", repository.get("pw-2")!!.password)
        val rows = database.passwordDao().getAll()
        assertEquals(2, rows.size)
        assertTrue(rows.all { isV2(KeystoreAeadCipher.PASSWORD_ALIAS, it.passwordEncrypted) })
        assertEquals("the move changes no other field", listOf("Example pw-1", "Example pw-2"), rows.map { it.name }.sorted())
    }

    @Test
    fun `the OATH store reads the same secrets after the move and keeps every counter`() = runBlocking {
        val secrets = OathSecretManager()
        val dao = database.oathCredentialDao()
        dao.insert(oath("oath-1", secrets.encryptSecret(secret), counter = 7))
        dao.insert(oath("oath-2", secrets.encryptSecret("JBSWY3DPEHPK3PXP".toByteArray())))
        unseal()

        migration(listOf(AppSealMigration.Store(KeystoreAeadCipher.OATH_SECRET_ALIAS) { secrets.reencryptAll(database, it) }))
            .run()

        assertArrayEquals(secret, secrets.decryptSecret(dao.getByOathId("oath-1")!!.secretEncrypted))
        assertArrayEquals("JBSWY3DPEHPK3PXP".toByteArray(), secrets.decryptSecret(dao.getByOathId("oath-2")!!.secretEncrypted))
        assertEquals(7L, dao.getByOathId("oath-1")!!.counter)
        assertTrue(dao.getAll().all { isV2(KeystoreAeadCipher.OATH_SECRET_ALIAS, it.secretEncrypted) })
    }

    @Test
    fun `a move cut short after the first record leaves the store unmarked and the next run finishes it`() = runBlocking {
        val storeDir = File(dir, "seal_store")
        val store = SealStore(storeDir)
        for (name in listOf("a", "b", "c")) store.put(name, "secret $name".toByteArray())
        unseal()
        var calls = 0
        val failing = AppSealRecordTransform { record, decrypt, encrypt ->
            if (++calls == 2) throw IOException("interrupted")
            AppSealRecordTransform.REENCRYPT.apply(record, decrypt, encrypt)
        }
        val stores = listOf(AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) })

        assertThrows(IOException::class.java) { runBlocking { migration(stores, failing).run() } }
        assertFalse(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
        assertFalse(prefs.all.values.any { it is Set<*> && KeystoreAeadCipher.SEAL_STORE_ALIAS in it })
        // Half moved: v1 and v2 records both still read.
        for (name in listOf("a", "b", "c")) assertArrayEquals("secret $name".toByteArray(), store.get(name))

        migration(stores).run()

        assertTrue(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
        for (name in listOf("a", "b", "c")) assertArrayEquals("secret $name".toByteArray(), store.get(name))
        assertTrue(storeDir.listFiles()!!.filter { it.name.endsWith(".sealed") }
            .all { isV2(KeystoreAeadCipher.SEAL_STORE_ALIAS, it.readBytes()) })
    }

    @Test
    fun `after the move a v1 record under the moved key is refused`() = runBlocking {
        val cipher = KeystoreAeadCipher(KeystoreAeadCipher.SEAL_STORE_ALIAS)
        val v1 = cipher.encrypt(secret)
        val store = SealStore(File(dir, "seal_store"))
        unseal()
        assertArrayEquals("a v1 record reads before the move", secret, cipher.decrypt(v1))

        migration(listOf(AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) })).run()

        assertThrows(GeneralSecurityException::class.java) { cipher.decrypt(v1) }
        val unmoved = KeystoreAeadCipher(KeystoreAeadCipher.PASSWORD_ALIAS)
        assertArrayEquals("another key's v1 record still reads", secret, unmoved.decrypt(sealV1(KeystoreAeadCipher.PASSWORD_ALIAS)))
    }

    @Test
    fun `the moved flags are read back from the preferences in a new process`() = runBlocking {
        val store = SealStore(File(dir, "seal_store"))
        unseal()
        val stores = listOf(AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) })
        migration(stores).run()
        KeystoreAeadCipher.clearMigratedForTest()
        assertFalse(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))

        migration(stores).loadFlags()

        assertTrue(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
    }

    @Test
    fun `a moved store is not moved again`() = runBlocking {
        val store = SealStore(File(dir, "seal_store"))
        store.put("a", secret)
        unseal()
        var calls = 0
        val counting = AppSealRecordTransform { record, decrypt, encrypt ->
            calls++
            AppSealRecordTransform.REENCRYPT.apply(record, decrypt, encrypt)
        }
        val stores = listOf(AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) })

        migration(stores, counting).run()
        migration(stores, counting).run()

        assertEquals(1, calls)
    }

    @Test
    fun `no move runs while the app is sealed or before a keyring is installed`() = runBlocking {
        val store = SealStore(File(dir, "seal_store"))
        store.put("a", secret)
        val stores = listOf(AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) })

        assertThrows(AppSealedException::class.java) { runBlocking { migration(stores).run() } }
        AppSealKeyring.install(keyring)
        assertThrows(AppSealedException::class.java) { runBlocking { migration(stores).run() } }

        assertFalse(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
    }

    /** Flips the last byte (the GCM tag) of [file], so its record no longer opens; returns the damaged bytes. */
    private fun damage(file: File): ByteArray {
        val bytes = file.readBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0x01).toByte()
        file.writeBytes(bytes)
        return bytes
    }

    @Test
    fun `a damaged seal store record is skipped and counted while the rest and later stores move`() = runBlocking {
        val storeDir = File(dir, "seal_store")
        val store = SealStore(storeDir)
        store.put("damaged", "lost secret".toByteArray())
        val damagedFile = storeDir.listFiles()!!.single { it.name.endsWith(".sealed") }
        store.put("first", secret)
        store.put("second", "another secret".toByteArray())
        val damagedBytes = damage(damagedFile)
        val keys = SoftwareKeyStore(context)
        keys.put(SoftwareKey("key-1", "AES", "symmetric", 256, false, false, secret))
        unseal()
        val reports = mutableListOf<AppSealMigration.Incomplete>()

        val rewritten = AppSealMigration(
            prefs,
            listOf(
                AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) },
                AppSealMigration.Store(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS) { keys.reencryptAll(it) },
            ),
            onIncomplete = { reports += it }
        ).run()

        assertEquals(3, rewritten)
        assertArrayEquals(secret, store.get("first"))
        assertArrayEquals("another secret".toByteArray(), store.get("second"))
        val sealed = storeDir.listFiles()!!.filter { it.name.endsWith(".sealed") && it.name != damagedFile.name }
        assertTrue(sealed.all { isV2(KeystoreAeadCipher.SEAL_STORE_ALIAS, it.readBytes()) })
        assertArrayEquals("the damaged record is neither rewritten nor deleted", damagedBytes, damagedFile.readBytes())
        assertFalse("a store with a skipped record stays unmarked", KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
        assertTrue("the later store moves", KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS))
        assertArrayEquals(secret, keys.get("key-1")!!.material)
        assertEquals(listOf(AppSealMigration.Incomplete(mapOf(KeystoreAeadCipher.SEAL_STORE_ALIAS to 1), emptyList())), reports)
    }

    @Test
    fun `a damaged software key record is skipped and counted while the rest and later stores move`() = runBlocking {
        val keys = SoftwareKeyStore(context)
        keys.put(SoftwareKey("key-1", "AES", "symmetric", 256, false, false, secret))
        val keyDir = File(context.filesDir, "software_keys")
        val damagedFile = keyDir.listFiles()!!.single { it.name.endsWith(".key") }
        keys.put(SoftwareKey("key-2", "HMAC", "symmetric", 256, true, false, "other material".toByteArray()))
        val damagedBytes = damage(damagedFile)
        val damagedMeta = File(keyDir, damagedFile.name.removeSuffix(".key") + ".meta").readBytes()
        val storeDir = File(dir, "seal_store")
        val store = SealStore(storeDir)
        store.put("first", secret)
        unseal()
        val reports = mutableListOf<AppSealMigration.Incomplete>()

        val rewritten = AppSealMigration(
            prefs,
            listOf(
                AppSealMigration.Store(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS) { keys.reencryptAll(it) },
                AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) },
            ),
            onIncomplete = { reports += it }
        ).run()

        assertEquals(2, rewritten)
        assertArrayEquals("other material".toByteArray(), SoftwareKeyStore(context).get("key-2")!!.material)
        val other = keyDir.listFiles()!!.single { it.name.endsWith(".key") && it.name != damagedFile.name }
        assertTrue(isV2(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS, other.readBytes()))
        assertArrayEquals("the damaged record is neither rewritten nor deleted", damagedBytes, damagedFile.readBytes())
        assertArrayEquals("its metadata is left alone", damagedMeta, File(keyDir, damagedFile.name.removeSuffix(".key") + ".meta").readBytes())
        assertFalse(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS))
        assertTrue("the later store moves", KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
        assertTrue(isV2(KeystoreAeadCipher.SEAL_STORE_ALIAS, storeDir.listFiles()!!.single { it.name.endsWith(".sealed") }.readBytes()))
        assertEquals(listOf(AppSealMigration.Incomplete(mapOf(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS to 1), emptyList())), reports)
    }

    @Test
    fun `a store whose pass fails does not stop the later stores and the move is reported incomplete`() = runBlocking {
        val storeDir = File(dir, "seal_store")
        val store = SealStore(storeDir)
        store.put("first", secret)
        unseal()
        val reports = mutableListOf<AppSealMigration.Incomplete>()
        val migration = AppSealMigration(
            prefs,
            listOf(
                AppSealMigration.Store(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS) { throw IOException("disk full") },
                AppSealMigration.Store(KeystoreAeadCipher.SEAL_STORE_ALIAS) { store.reencryptAll(it) },
            ),
            onIncomplete = { reports += it }
        )

        assertThrows(IOException::class.java) { runBlocking { migration.run() } }

        assertFalse(KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS))
        assertTrue("the later store moves", KeystoreAeadCipher.isMigrated(KeystoreAeadCipher.SEAL_STORE_ALIAS))
        assertTrue(isV2(KeystoreAeadCipher.SEAL_STORE_ALIAS, storeDir.listFiles()!!.single { it.name.endsWith(".sealed") }.readBytes()))
        assertEquals(listOf(AppSealMigration.Incomplete(emptyMap(), listOf(KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS))), reports)
    }

    /** A v1 record of [secret] under the Keystore key [alias], made with no keyring in the way. */
    private fun sealV1(alias: String): ByteArray {
        KeystoreAeadCipher(alias).encrypt(byteArrayOf(0)) // makes the key while unsealed
        val key = FakeAndroidKeyStore.keys[alias] as SecretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher.iv + cipher.doFinal(secret)
    }
}
