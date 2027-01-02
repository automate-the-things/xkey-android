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
package com.automatethethings.xkey.storage

import android.security.keystore.KeyInfo
import android.util.Log
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.MlDsaParameterSet
import com.automatethethings.xkey.piv.PivSlot
import com.automatethethings.xkey.piv.PivTestCertificates
import com.automatethethings.xkey.storage.dao.CredentialMetadataDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import java.security.Key
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.UnrecoverableKeyException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.InvalidKeySpecException
import java.util.Collections
import javax.crypto.SecretKey

/**
 * A PIV slot key (`xkey_piv_*`) belongs to [com.automatethethings.xkey.piv.PivKeyManager]
 * and its `piv_slots` row. If the sync listed it as a general key, the key
 * management screen could delete it behind `piv_slots`, leaving a row that
 * claims a key the Keystore no longer holds (#173).
 */
class KeyStoreSyncManagerTest {

    private lateinit var keyStore: KeyStore
    private lateinit var keystoreManager: KeystoreManager
    private lateinit var credentialDao: CredentialMetadataDao
    private lateinit var keyDao: KeyDao

    /** The key, policy and tombstone tables the store reads. */
    private val tables = FakeKeyPolicyTables()

    private val pivAlias = PivSlot.AUTHENTICATION.keystoreAlias
    private val generalAlias = "xkey_key_general-1"

    @Before
    fun setUp() {
        // Main's shared ML-DSA store is per process: each test starts with none.
        com.automatethethings.xkey.crypto.PqcSoftwareKeyStore.clearSharedForTest()
        mockkStatic(Log::class)
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0

        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(
            PivTestCertificates.selfSigned(PivTestCertificates.ecKeyPair()).inputStream()
        )
        keyStore = mockk(relaxed = true)
        every { keyStore.aliases() } answers { Collections.enumeration(listOf(pivAlias, generalAlias)) }
        every { keyStore.getCertificate(any()) } returns certificate
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        keystoreManager = mockk(relaxed = true)
        every { keystoreManager.holdsAnyKey(any()) } returns true
        // The ids' owners, from the platform Keystore this test fakes.
        every { keystoreManager.userKeyOwners(any()) } answers {
            val id = firstArg<String>()
            com.automatethethings.xkey.crypto.UserKeyKind.entries.filterTo(LinkedHashSet()) {
                keyStore.containsAlias(KeystoreManager.userKeyAlias(id, it))
            }
        }
        credentialDao = mockk(relaxed = true)
        coEvery { credentialDao.getAll() } returns emptyList()
        keyDao = mockk(relaxed = true)
        coEvery { keyDao.exists(any()) } returns false
    }

    @After
    fun tearDown() {
        com.automatethethings.xkey.crypto.PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    @Test
    fun `a PIV slot alias is not discovered as a general key`() = runTest {
        coEvery { keyDao.getAll() } returns emptyList()

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).syncAll()

        coVerify(exactly = 0) { keyDao.insert(match { it.keyId.startsWith("xkey_piv_") }) }
        coVerify { keyDao.insert(match { it.keyId == "general-1" }) }
    }

    @Test
    fun `a PIV slot alias listed by an earlier sync is removed from the keys table`() = runTest {
        val listed = mockk<KeyEntity>(relaxed = true)
        every { listed.keyId } returns pivAlias
        every { listed.source } returns "local"
        coEvery { keyDao.getAll() } returns listOf(listed)
        // KeystoreManager never resolves a raw PIV slot alias.
        every { keystoreManager.holdsAnyKey(pivAlias) } returns false

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).syncAll()

        coVerify { keyDao.deleteByKeyId(pivAlias) }
    }

    @Test
    fun `a row whose key store cannot be read is kept and the sweep goes on`() = runTest {
        every { Log.e(any(), any<String>(), any()) } returns 0
        val unreadable = mockk<KeyEntity>(relaxed = true)
        every { unreadable.keyId } returns "unreadable-1"
        every { unreadable.source } returns "local"
        val gone = mockk<KeyEntity>(relaxed = true)
        every { gone.keyId } returns "gone-1"
        every { gone.source } returns "local"
        coEvery { keyDao.getAll() } returns listOf(unreadable, gone)
        every { keystoreManager.holdsAnyKey("unreadable-1") } throws
            com.automatethethings.xkey.crypto.KeyPresenceUnreadableException("xkey_key_unreadable-1", null)
        every { keystoreManager.holdsAnyKey("gone-1") } returns false

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).syncAll()

        coVerify(exactly = 0) { keyDao.deleteByKeyId("unreadable-1") }
        coVerify { keyDao.deleteByKeyId("gone-1") }
    }

    @Test
    fun `a general key whose logical id starts with the PIV prefix is kept`() = runTest {
        val generalId = "xkey_piv_example"
        val listed = mockk<KeyEntity>(relaxed = true)
        every { listed.keyId } returns generalId
        every { listed.source } returns "local"
        coEvery { keyDao.getAll() } returns listOf(listed)
        // local.generateKey stores it at the general alias xkey_key_<keyId>.
        every { keystoreManager.holdsAnyKey(generalId) } returns true

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).syncAll()

        coVerify(exactly = 0) { keyDao.deleteByKeyId(generalId) }
    }

    @Test
    fun `no internal wrap key is discovered as a key`() = runBlocking<Unit> {
        val internal = listOf(
            "xkey_pqc_wrap", "xkey_software_key_store", "xkey_password_encryption_key",
            "xkey_seal_store_key", "xkey_oath_secret_encryption_key", "xkey_pqc_probe_ml_dsa_65"
        )
        every { keyStore.aliases() } answers { Collections.enumeration(internal + generalAlias) }

        val discovered = KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).discoverKeystoreEntries()

        assertEquals(1, discovered)
        coVerify(exactly = 0) { keyDao.insert(match { it.keyId in internal }) }
    }

    @Test
    fun `the signing key of the SSH certificates is not taken into the key store`() = runBlocking<Unit> {
        every { keyStore.aliases() } answers { Collections.enumeration(listOf("xkey_ssh_ca", generalAlias)) }

        val discovered = KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).discoverKeystoreEntries()

        assertEquals(1, discovered)
        coVerify(exactly = 0) { keyDao.insert(match { it.keyId == "xkey_ssh_ca" }) }
        coVerify { keyDao.insert(match { it.keyId == "general-1" }) }
    }

    /**
     * Round 9 (2): material whose key row is deleted and whose material
     * delete is still owed (a deletion tombstone) is never listed again as a
     * key with default metadata; the replay deletes it.
     */
    @Test
    fun `a key with a pending deletion is not rediscovered`() = runTest {
        coEvery { keyDao.getAll() } returns emptyList()

        val store = tables.store()
        assertEquals(KeyPolicyStore.MaterialDelete.DELETED, store.deleteMaterial("general-1", materialDelete { false }))

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, store).syncAll()

        coVerify(exactly = 0) { keyDao.insert(match { it.keyId == "general-1" }) }
    }

    /**
     * Round 10 (5): a FIDO2 credential whose key row was deleted while its
     * material delete is still owed is not copied back from
     * credential_metadata either.
     */
    @Test
    fun `a credential with a pending deletion is not synced back`() = runTest {
        val credential = mockk<com.automatethethings.xkey.storage.entity.CredentialMetadataEntity>(relaxed = true)
        every { credential.credentialId } returns "cred-1"
        every { credential.rpId } returns "example.com"
        coEvery { credentialDao.getAll() } returns listOf(credential)
        coEvery { keyDao.getAll() } returns emptyList()

        val store = tables.store()
        assertEquals(KeyPolicyStore.MaterialDelete.DELETED, store.deleteMaterial("cred-1", materialDelete { false }))

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, store).syncAll()

        coVerify(exactly = 0) { keyDao.insert(match { it.keyId == "cred-1" }) }
    }

    /**
     * Round 11 (3): a deletion that runs while the sync is between its
     * tombstone check and its insert never ends with the key row listed
     * again under a tombstone still owed: the check and the insert are one
     * step under the key's material lock, so the delete runs after the
     * insert and finds the row.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun `a deletion racing the sync never leaves a row under a tombstone`() = runTest {
        coEvery { keyDao.getAll() } returns emptyList()
        val store = tables.store()
        var deletion: kotlinx.coroutines.Deferred<KeyPolicyStore.MaterialDelete>? = null
        coEvery { keyDao.insert(match { it.keyId == "general-1" }) } coAnswers {
            // A delete of the id starts while the sync's insert is landing.
            deletion = async(UnconfinedTestDispatcher(testScheduler)) { store.deleteMaterial("general-1", materialDelete { false }) }
            tables.addKey("general-1", com.automatethethings.xkey.storage.entity.SharingPolicyType.PRIVATE)
        }

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, store).syncAll()
        deletion!!.await()

        val listed = tables.keyInstance("general-1") != null
        assertFalse("the sync listed a key under a tombstone still owed", listed && store.isDeletionPending("general-1"))
    }

    /** Round 10 (5) bypass guard: the sync inserts a key row in one place, its tombstone check. */
    @Test
    fun `the sync inserts key rows only through its tombstone check`() {
        val source = listOf(
            java.io.File("src/main/kotlin/com/automatethethings/xkey/storage/KeyStoreSyncManager.kt"),
            java.io.File("app/src/main/kotlin/com/automatethethings/xkey/storage/KeyStoreSyncManager.kt")
        ).first { it.isFile }.readText()
        assertEquals(1, Regex("""keyDao\.(insert|insertAll|upsert)\(""").findAll(source).count())
        assertTrue("keyPolicyStore.insertDiscovered(entity.keyId) { keyDao.insert(entity) }" in source)
    }

    /**
     * The rows the sync inserts for the one entry [generalAlias], whose
     * certificate holds [publicKey] (null: it has no certificate) and whose
     * `getKey` runs [getKey].
     */
    private suspend fun discoveredRows(publicKey: PublicKey?, getKey: () -> Key?): List<KeyEntity> {
        val certificate = publicKey?.let { held -> mockk<X509Certificate> { every { this@mockk.publicKey } returns held } }
        every { keyStore.aliases() } answers { Collections.enumeration(listOf(generalAlias)) }
        every { keyStore.getCertificate(generalAlias) } returns certificate
        every { keyStore.getKey(generalAlias, null) } answers { getKey() }
        val rows = mutableListOf<KeyEntity>()
        coEvery { keyDao.insert(capture(rows)) } returns 1L
        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).discoverKeystoreEntries()
        return rows
    }

    /** A Keystore public key that says nothing of its kind by class or name, only by its encoding [spki]. */
    private fun publicKeyEncoded(spki: ByteArray): PublicKey = mockk {
        every { encoded } returns spki
        every { algorithm } returns "unnamed"
    }

    /** Each public key only its encoding names: its SPKI, and the algorithm and size its row must have. */
    private fun encodedKeys(): List<Triple<ByteArray, String, Int>> =
        MlDsaParameterSet.entries.map { set ->
            val spki = SubjectPublicKeyInfo(
                AlgorithmIdentifier(ASN1ObjectIdentifier(set.oid)), ByteArray(set.publicKeyBytes) { it.toByte() }
            ).encoded
            Triple(spki, set.wireName, set.publicKeyBytes * 8)
        } + Triple(KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public.encoded, "EdDSA", 256)

    private suspend fun assertEncodedKeysAreListed(getKey: () -> Key?) {
        for ((spki, algorithm, bits) in encodedKeys()) {
            val rows = discoveredRows(publicKeyEncoded(spki), getKey)
            assertEquals(listOf(algorithm to bits), rows.map { it.algorithm to it.keySizeBits })
            assertEquals("signing", rows.single().keyType)
            assertArrayEquals(spki, rows.single().publicKeyDer)
        }
    }

    @Test
    fun `an Ed25519 or ML-DSA key is listed as what its public key says`() = runTest {
        val privateKey = mockk<PrivateKey>()
        assertEncodedKeysAreListed { privateKey }
    }

    @Test
    fun `an Ed25519 or ML-DSA key the Keystore gives no private key of is listed as what it is`() = runTest {
        assertEncodedKeysAreListed { null }
    }

    @Test
    fun `an Ed25519 or ML-DSA key the Keystore fails to read is listed as what it is`() = runTest {
        assertEncodedKeysAreListed { throw UnrecoverableKeyException("not readable") }
    }

    @Test
    fun `a private key with a public key of no known kind gets no row`() = runTest {
        val unknown = SubjectPublicKeyInfo(AlgorithmIdentifier(ASN1ObjectIdentifier("1.3.101.110")), ByteArray(32)).encoded
        val privateKey = mockk<PrivateKey>()
        for (encoding in listOf(unknown, byteArrayOf(1, 2, 3))) {
            assertEquals(emptyList<KeyEntity>(), discoveredRows(publicKeyEncoded(encoding)) { privateKey })
        }
    }

    @Test
    fun `EC and RSA keys keep their algorithm and size`() = runTest {
        val privateKey = mockk<PrivateKey>()
        val ec = PivTestCertificates.ecKeyPair().public
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public
        for ((publicKey, facts) in listOf(ec to ("ES256" to 256), rsa to ("RS256" to 2048))) {
            assertEquals(listOf(facts), discoveredRows(publicKey) { privateKey }.map { it.algorithm to it.keySizeBits })
        }
    }

    /** The one row of a secret key named [algorithm], whose KeyInfo gives [bits] (null: it cannot be read). */
    private suspend fun secretKeyRow(algorithm: String, bits: Int?): KeyEntity {
        val key = mockk<SecretKey> { every { this@mockk.algorithm } returns algorithm }
        every { keystoreManager.keyInfoReader } returns { alias, read ->
            assertEquals(generalAlias, alias)
            assertEquals(key, read)
            if (bits == null) throw InvalidKeySpecException("not readable")
            mockk<KeyInfo> { every { keySize } returns bits }
        }
        return discoveredRows(null) { key }.single()
    }

    private fun factsOf(row: KeyEntity) = Triple(row.keyType, row.algorithm, row.keySizeBits)

    @Test
    fun `an HMAC key is listed with its digest and its real size`() = runTest {
        for (digest in listOf(256, 384, 512)) {
            assertEquals(Triple("hmac", "HMAC-SHA$digest", 200), factsOf(secretKeyRow("HmacSHA$digest", 200)))
        }
    }

    @Test
    fun `an HMAC key whose size cannot be read is listed with its digest length`() = runTest {
        for (digest in listOf(256, 384, 512)) {
            for (unreadable in listOf(null, 0, -1)) {
                val row = secretKeyRow("HmacSHA$digest", unreadable)
                assertEquals(Triple("hmac", "HMAC-SHA$digest", digest), factsOf(row))
            }
        }
    }

    @Test
    fun `an AES key is listed with its real size`() = runTest {
        for (bits in listOf(128, 192, 256)) {
            assertEquals(Triple("secret", "AES$bits", bits), factsOf(secretKeyRow("AES", bits)))
        }
    }

    @Test
    fun `an AES key whose size cannot be read is still listed`() = runTest {
        for (unreadable in listOf(null, 0, -1)) {
            assertEquals(Triple("secret", "AES256", 256), factsOf(secretKeyRow("AES", unreadable)))
        }
    }

    @Test
    fun `an entry nothing can be read of is listed as unknown`() = runTest {
        val failing = { throw UnrecoverableKeyException("not readable") }
        for (getKey in listOf<() -> Key?>({ null }, failing)) {
            assertEquals(listOf("Unknown" to 0), discoveredRows(null, getKey).map { it.algorithm to it.keySizeBits })
        }
    }

    /**
     * FileEncryptor's ephemeral agreement key (`xkey_key_ephemeral_<UUID>`)
     * exists only during one encryption; discovery meanwhile gives it no row,
     * so it never has sharing controls.
     */
    @Test
    fun discoveryGivesAnEphemeralFileEncryptionKeyNoRow() = runBlocking<Unit> {
        val keyStore = mockk<KeyStore>(relaxed = true)
        every { keyStore.aliases() } returns Collections.enumeration(listOf("xkey_key_ephemeral_1234"))
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore
        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.exists(any()) } returns false

        val discovered = KeyStoreSyncManager(mockk<KeystoreManager>(), mockk(relaxed = true), keyDao, tables.store())
            .discoverKeystoreEntries()

        assertEquals(0, discovered)
        coVerify(exactly = 0) { keyDao.insert(any()) }
    }

    /**
     * A row's key ID maps to the aliases discovery gives that ID, never to
     * another key's: `xkey_key_a` is hardware key `a`'s alias, not one of
     * software key `xkey_key_a`'s.
     */
    @Test
    fun aKeyIdMapsOnlyToTheAliasesDiscoveredUnderIt() {
        assertEquals(
            listOf("xkey_credential_xkey_key_a", "xkey_key_xkey_key_a"),
            KeyStoreSyncManager.keystoreAliasesOf("xkey_key_a")
        )
        assertEquals(
            listOf("xkey_credential_a", "xkey_key_a", "a"),
            KeyStoreSyncManager.keystoreAliasesOf("a")
        )
        assertEquals(
            listOf("xkey_credential_xkey_root_ca", "xkey_key_xkey_root_ca", "xkey_root_ca"),
            KeyStoreSyncManager.keystoreAliasesOf("xkey_root_ca")
        )
    }

    /**
     * Codex round 3 (#270): a user key whose ID equals an internal alias
     * (`xkey_key_xkey_seal_store_key`, key `xkey_seal_store_key`) is the
     * key the row names, so the internal alias of the same name never marks
     * that row protected, whichever alias the Keystore lists first.
     */
    @Test
    fun aUserKeyNamedLikeAnInternalAliasStaysAUserKey() = runBlocking<Unit> {
        val internal = "xkey_seal_store_key"
        val user = "xkey_key_$internal"
        every { keyStore.containsAlias(any()) } answers { firstArg<String>() in setOf(internal, user) }
        val userRow = KeyEntity(keyId = internal, keyType = "signing", algorithm = "ES256", label = internal, keySizeBits = 256, source = "local")
        coEvery { keyDao.getByKeyId(internal) } returns userRow
        val inserted = mutableListOf<KeyEntity>()
        coEvery { keyDao.insert(capture(inserted)) } returns 1L

        for (order in listOf(listOf(internal, user), listOf(user, internal))) {
            every { keyStore.aliases() } answers { Collections.enumeration(order) }
            // The row is new: discovery inserts it from whichever alias it meets.
            coEvery { keyDao.exists(internal) } returns false
            KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).discoverKeystoreEntries()
            // The row exists: the internal alias must not flip it to a system key.
            coEvery { keyDao.exists(internal) } returns true
            KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).discoverKeystoreEntries()
        }

        assertTrue("the user key was never discovered", inserted.any { it.keyId == internal })
        assertFalse("the user key was listed as a system key", inserted.any { it.keyId == internal && it.isSystemKey })
        coVerify(exactly = 0) { keyDao.update(match { it.keyId == internal && it.isSystemKey }) }
        // The internal alias itself stays protected from a user delete.
        assertTrue(KeyStoreSyncManager.isProtectedAlias(internal))
        assertFalse(KeyStoreSyncManager.isProtectedAlias(user))
    }

    /** The internal key alone keeps the protection an earlier sync failed to give its row. */
    @Test
    fun anInternalKeyRowIsStillMarkedProtected() = runBlocking<Unit> {
        val internal = "xkey_seal_store_key"
        every { keyStore.aliases() } answers { Collections.enumeration(listOf(internal)) }
        every { keyStore.containsAlias(any()) } answers { firstArg<String>() == internal }
        coEvery { keyDao.exists(internal) } returns true
        coEvery { keyDao.getByKeyId(internal) } returns
            KeyEntity(keyId = internal, keyType = "signing", algorithm = "ES256", label = internal, keySizeBits = 256, source = "local")

        KeyStoreSyncManager(keystoreManager, credentialDao, keyDao, tables.store()).discoverKeystoreEntries()

        coVerify(exactly = 1) { keyDao.update(match { it.keyId == internal && it.isSystemKey }) }
    }

    /**
     * #270 verify (3): a user key named like an internal alias whose
     * material is not in the Keystore (a software store key, an Ed25519
     * key) still owns its row. Discovery reads the id's owners from every
     * backend ([KeystoreManager.userKeyOwners]), so the internal alias of
     * the same name neither inserts the row as a system key nor flips it.
     */
    @Test
    fun aSoftwareOrEd25519UserKeyNamedLikeAnInternalAliasStaysAUserKey() = runBlocking<Unit> {
        val internal = "xkey_seal_store_key"
        val files = java.nio.file.Files.createTempDirectory("software-keys").toFile()
        try {
            io.mockk.mockkConstructor(com.automatethethings.xkey.crypto.KeystoreAeadCipher::class)
            every { anyConstructed<com.automatethethings.xkey.crypto.KeystoreAeadCipher>().encrypt(any()) } answers { ByteArray(12) + firstArg<ByteArray>() }
            every { anyConstructed<com.automatethethings.xkey.crypto.KeystoreAeadCipher>().decrypt(any()) } answers { firstArg<ByteArray>().copyOfRange(12, firstArg<ByteArray>().size) }
            val context = mockk<android.content.Context>(relaxed = true)
            every { context.filesDir } returns files
            every { keyStore.aliases() } answers { Collections.enumeration(listOf(internal)) }
            every { keyStore.containsAlias(any()) } answers { firstArg<String>() == internal }
            val ed25519 = HashMap<String, String>()
            val prefs = mockk<android.content.SharedPreferences>()
            every { prefs.getString(any(), any()) } answers { ed25519[firstArg()] ?: secondArg() }
            every { prefs.contains(any()) } answers { firstArg<String>() in ed25519 }

            for (backend in listOf("software", "ed25519")) {
                files.listFiles()?.forEach { it.deleteRecursively() }
                ed25519.clear()
                val real = io.mockk.spyk(KeystoreManager(context))
                every { real.ed25519Prefs() } returns prefs
                if (backend == "software") {
                    com.automatethethings.xkey.crypto.SoftwareKeyStore(context).put(
                        com.automatethethings.xkey.crypto.SoftwareKey(internal, "AES256-GCM", "symmetric", 256, true, true, ByteArray(32))
                    )
                } else {
                    ed25519["xkey_key_$internal"] = "c2VjcmV0"
                }
                val userRow = KeyEntity(keyId = internal, keyType = "signing", algorithm = "Ed25519", label = internal, keySizeBits = 256, source = "local")
                val dao = mockk<KeyDao>(relaxed = true)
                coEvery { dao.getByKeyId(internal) } returns userRow
                coEvery { dao.exists(internal) } returns false
                KeyStoreSyncManager(real, credentialDao, dao, tables.store()).discoverKeystoreEntries()
                coVerify(exactly = 0) { dao.insert(match { it.keyId == internal && it.isSystemKey }) }
                coEvery { dao.exists(internal) } returns true
                KeyStoreSyncManager(real, credentialDao, dao, tables.store()).discoverKeystoreEntries()
                coVerify(exactly = 0) { dao.update(match { it.keyId == internal && it.isSystemKey }) }
            }
        } finally {
            files.deleteRecursively()
        }
    }
}
