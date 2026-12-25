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

import com.automatethethings.xkey.pin.Argon2KatVectors
import com.automatethethings.xkey.pin.LockoutClock
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.settings.VaultUnlockAttempts
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.Base64
import java.util.Collections
import java.util.concurrent.Executors

/**
 * Unit tests for [PasswordVault].
 *
 * Argon2id at 64 MiB is slow, so most tests build the vault with a SHA-256
 * stand-in hasher; what is under test is the gate, not the KDF. One test
 * unlocks with the real [Argon2PassphraseHasher] against a known-answer vector.
 */
class PasswordVaultTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val sha256Hasher = PassphraseHasher { passphrase, salt ->
        MessageDigest.getInstance("SHA-256").run {
            update(salt)
            digest(passphrase.toByteArray(Charsets.UTF_8))
        }
    }

    private class InMemoryFactorStore : PasswordVaultFactorStore {
        val records = mutableListOf<PasswordVaultFactorRecord>()
        override suspend fun list(): List<PasswordVaultFactorRecord> = records.toList()
        override suspend fun add(record: PasswordVaultFactorRecord) {
            records += record
        }
    }

    /** Stands in for the PIN settings DataStore; it outlives any one vault. */
    private class InMemoryAttemptStore(
        var thresholds: VaultUnlockLimits = PinSettingsData().let {
            VaultUnlockLimits(it.maxPinAttempts, it.lockoutDurationSeconds)
        }
    ) : VaultUnlockAttemptStore {
        var counter = VaultUnlockAttempts()
        override suspend fun limits(): VaultUnlockLimits = thresholds
        override suspend fun read(): VaultUnlockAttempts = counter
        override suspend fun write(attempts: VaultUnlockAttempts) {
            counter = attempts
        }
    }

    /** The fake clock, in epoch milliseconds. */
    private var now = 1_700_000_000_000L

    private var hashes = 0

    private val countingHasher = PassphraseHasher { passphrase, salt ->
        hashes++
        sha256Hasher.hash(passphrase, salt)
    }

    private fun vault(
        store: PasswordVaultFactorStore = InMemoryFactorStore(),
        attempts: VaultUnlockAttemptStore = InMemoryAttemptStore()
    ) = PasswordVault(store, attempts, countingHasher, clock = nowClock)

    /** [now] as both the monotonic and the wall clock, on one boot. */
    private val nowClock = object : LockoutClock {
        override fun elapsedRealtime(): Long = now
        override fun bootId(): String = "boot"
        override fun currentTimeMillis(): Long = now
    }

    private val wrong = PasswordVaultCredential.Passphrase(fixtureSecret(2))
    private val right = PasswordVaultCredential.Passphrase(fixtureSecret(1))

    private suspend fun failTimes(vault: PasswordVault, times: Int) = repeat(times) {
        assertTrue(rejection(vault, wrong) is VaultCredentialRejectedException)
    }

    private suspend fun rejection(vault: PasswordVault, credential: PasswordVaultCredential): Exception =
        try {
            vault.unlock(credential)
            throw AssertionError("expected the unlock to fail")
        } catch (e: PasswordVaultException) {
            e
        }

    @Test
    fun `the enrolled passphrase unlocks the vault`() = runTest {
        val vault = vault()
        vault.enrollPassphrase(fixtureSecret(1))
        assertTrue(vault.isLocked())

        vault.unlock(PasswordVaultCredential.Passphrase(fixtureSecret(1)))

        assertTrue(vault.isUnlocked())
        assertFalse(vault.isLocked())
    }

    @Test
    fun `enrol and unlock derive the verifier on the hash dispatcher, not the caller's thread`() {
        val hashPool = Executors.newSingleThreadExecutor { Thread(it, "vault-hash") }
        val threads = Collections.synchronizedList(mutableListOf<String>())
        val recordingHasher = PassphraseHasher { passphrase, salt ->
            // The coroutine debug agent appends " @coroutine#n" to the name.
            threads += Thread.currentThread().name.substringBefore(" @")
            sha256Hasher.hash(passphrase, salt)
        }
        try {
            val vault = PasswordVault(
                InMemoryFactorStore(),
                InMemoryAttemptStore(),
                recordingHasher,
                clock = nowClock,
                hashDispatcher = hashPool.asCoroutineDispatcher()
            )
            val caller = runBlocking {
                vault.enrollPassphrase(fixtureSecret(1))
                assertEquals("enrol derived off the hash dispatcher", listOf("vault-hash"), threads.toList())

                vault.unlock(PasswordVaultCredential.Passphrase(fixtureSecret(1)))
                Thread.currentThread().name.substringBefore(" @")
            }

            assertTrue(vault.isUnlocked())
            assertEquals("unlock derived off the hash dispatcher", listOf("vault-hash", "vault-hash"), threads.toList())
            assertFalse("the caller is not the hash thread", caller == "vault-hash")
        } finally {
            hashPool.shutdownNow()
        }
    }

    @Test
    fun `a wrong passphrase is rejected without detail and leaves the vault locked`() = runTest {
        val vault = vault()
        vault.enrollPassphrase(fixtureSecret(1))

        val e = rejection(vault, PasswordVaultCredential.Passphrase(fixtureSecret(2)))

        assertTrue(e is VaultCredentialRejectedException)
        assertEquals("password vault credential rejected", e.message)
        assertTrue(vault.isLocked())
    }

    @Test
    fun `an unlock before any enrollment is not initialized`() = runTest {
        val vault = vault()

        val e = rejection(vault, PasswordVaultCredential.Passphrase(fixtureSecret(3)))

        assertTrue(e is VaultNotInitializedException)
        assertFalse("an uninitialized vault does not gate the store", vault.isLocked())
    }

    @Test
    fun `a passkey credential is rejected because no passkey factor can be enrolled`() = runTest {
        val vault = vault()
        vault.enrollPassphrase(fixtureSecret(1))

        val e = rejection(vault, PasswordVaultCredential.Passkey(byteArrayOf(1), ByteArray(32), null))

        assertTrue(e is VaultCredentialRejectedException)
    }

    @Test
    fun `a key credential is rejected because no key factor can be enrolled`() = runTest {
        val vault = vault()
        vault.enrollPassphrase(fixtureSecret(1))

        val e = rejection(vault, PasswordVaultCredential.Key("tpm", "fp", byteArrayOf(1)))

        assertTrue(e is VaultCredentialRejectedException)
    }

    @Test
    fun `lock relocks an unlocked vault`() = runTest {
        val vault = vault()
        vault.enrollPassphrase(fixtureSecret(4))
        vault.unlock(PasswordVaultCredential.Passphrase(fixtureSecret(4)))

        vault.lock()

        assertTrue(vault.isLocked())
    }

    @Test(expected = VaultNotInitializedException::class)
    fun `lock before any enrollment is not initialized`() = runTest {
        vault().lock()
    }

    @Test
    fun `the verifier is not the passphrase`() = runTest {
        val record = vault().enrollPassphrase(fixtureSecret(4))

        assertFalse(record.verifier.contentEquals(fixtureSecret(4).toByteArray()))
        assertEquals(16, record.salt.size)
    }

    @Test
    fun `a passphrase under the minimum is not enrolled, and is not hashed`() = runTest {
        val store = InMemoryFactorStore()
        val vault = vault(store)

        val refusals = listOf("", fixtureSecret(1).take(7)).map { short ->
            runCatching { vault.enrollPassphrase(short) }.exceptionOrNull()
        }

        assertEquals(
            listOf("passphrase is required", "passphrase must be at least 8 UTF-8 bytes"),
            refusals.map { (it as? VaultCredentialInvalidException)?.message }
        )
        assertEquals(0, hashes)
        assertTrue(store.list().isEmpty())

        // Bytes count, not characters.
        for (text in listOf(fixtureSecret(1).take(8), "é".repeat(4))) vault.enrollPassphrase(text)
        assertEquals(2, store.list().size)
    }

    @Test
    fun `a stored Argon2id verifier from the known-answer vector unlocks with the real hasher`() = runTest {
        val v = Argon2KatVectors.ofKind("passphrase").single()
        val store = InMemoryFactorStore().apply {
            records += PasswordVaultFactorRecord(
                id = "kat",
                factor = PasswordVaultCredential.FACTOR_PASSPHRASE,
                label = null,
                createdAt = 0L,
                salt = v.salt,
                verifier = v.tag
            )
        }
        val vault = PasswordVault(store, InMemoryAttemptStore(), Argon2PassphraseHasher, clock = nowClock)

        vault.unlock(PasswordVaultCredential.Passphrase(checkNotNull(v.input)))

        assertTrue(vault.isUnlocked())
    }

    @Test
    fun `the file store round-trips enrolled factors`() = runTest {
        val dir = tmp.newFolder("vault")
        val written = vault(FilePasswordVaultFactorStore(dir)).enrollPassphrase(fixtureSecret(4), label = "laptop")

        val reloaded = FilePasswordVaultFactorStore(dir).list().single()

        assertEquals(written.id, reloaded.id)
        assertEquals("passphrase", reloaded.factor)
        assertEquals("laptop", reloaded.label)
        assertArrayEquals(written.salt, reloaded.salt)
        assertArrayEquals(written.verifier, reloaded.verifier)
    }

    @Test
    fun `a fresh vault over a persisted factor starts locked and unlocks`() = runTest {
        val dir = tmp.newFolder("vault")
        vault(FilePasswordVaultFactorStore(dir)).enrollPassphrase(fixtureSecret(4))

        val session = vault(FilePasswordVaultFactorStore(dir))
        assertTrue(session.isLocked())
        session.unlock(PasswordVaultCredential.Passphrase(fixtureSecret(4)))

        assertFalse(session.isLocked())
    }

    private suspend fun thrown(block: suspend () -> Unit): Throwable =
        try {
            block()
            throw AssertionError("expected a failure")
        } catch (e: PasswordVaultFactorsUnreadableException) {
            e
        }

    @Test
    fun `a factor file that cannot be read fails closed, never as uninitialized`() = runTest {
        val dir = tmp.newFolder("vault")
        // A directory where factors.json belongs: the read fails with an I/O
        // error even for root, which ignores permission bits.
        val factors = File(dir, "factors.json").apply { assertTrue(mkdir()) }
        val store = FilePasswordVaultFactorStore(dir)
        val vault = vault(store)

        thrown { store.list() }
        thrown { vault.isInitialized() }
        thrown { vault.isLocked() }
        thrown { requirePasswordStoreUnlocked(store) }
        thrown { vault.lock() }
        thrown { vault.unlock(right) }
        assertFalse(vault.isUnlocked())

        // An enrollment must not replace factors it could not read.
        thrown { vault.enrollPassphrase(fixtureSecret(4)) }
        assertTrue(factors.isDirectory)
    }

    private fun storedFactor(edit: JSONObject.() -> Unit = {}): JSONObject = JSONObject()
        .put("id", "factor-1")
        .put("factor", "passphrase")
        .put("label", "laptop")
        .put("created_at", 1_700_000_000_000L)
        .put("salt", "AAECAwQFBgcICQoLDA0ODw==")
        .put("verifier", ascending(32))
        .apply(edit)

    /** The base64 of the bytes 0, 1, 2 and so on, [size] of them. */
    private fun ascending(size: Int): String = Base64.getEncoder().encodeToString(ByteArray(size) { it.toByte() })

    private fun record(id: String) = PasswordVaultFactorRecord(id, "passphrase", null, 5, ByteArray(16), ByteArray(32))

    @Test
    fun `a factor file of the shipped format loads`() = runTest {
        val dir = tmp.newFolder("vault")
        File(dir, "factors.json").writeText(
            """[{"id":"factor-1","factor":"passphrase","label":"laptop","created_at":1700000000000,""" +
                """"salt":"AAECAwQFBgcICQoLDA0ODw==","verifier":"${ascending(32)}"},""" +
                """{"id":"factor-2","factor":"passphrase","created_at":5,""" +
                """"salt":"${ascending(16)}","verifier":"${ascending(32)}"}]"""
        )

        val (first, second) = FilePasswordVaultFactorStore(dir).list()

        assertEquals("factor-1", first.id)
        assertEquals("passphrase", first.factor)
        assertEquals("laptop", first.label)
        assertEquals(1_700_000_000_000L, first.createdAt)
        assertArrayEquals(ByteArray(16) { it.toByte() }, first.salt)
        assertArrayEquals(ByteArray(32) { it.toByte() }, first.verifier)
        assertEquals("factor-2", second.id)
        assertEquals(null, second.label)
        assertEquals(5L, second.createdAt)
    }

    @Test
    fun `a malformed factor file is unreadable, and an enrollment leaves it as it is`() = runTest {
        val dir = tmp.newFolder("vault")
        val file = File(dir, "factors.json")
        val whole = JSONArray().put(storedFactor()).toString()
        val required = listOf("id", "factor", "created_at", "salt", "verifier")
        val badFields = required.flatMap { listOf(it to null, it to "", it to JSONObject.NULL, it to true) } +
            listOf("id" to 7, "label" to 7, "created_at" to "5", "created_at" to 1.5, "salt" to "?", "verifier" to "?")
        val texts = badFields.map { (name, value) ->
            JSONArray().put(storedFactor { if (value == null) remove(name) else put(name, value) }).toString()
        } + listOf(
            "", " ", "[]", "{}", "null", "[null]", "[7]", "[[]]", storedFactor().toString(), whole.dropLast(1),
            "${whole}x", "$whole[]", "$whole{}", "$whole\u0000", "$whole\n\u0000",
            whole.replaceFirst("{", "{\"label\":\"laptop\",")
        )
        val contents = texts.map { it.toByteArray() } +
            whole.toByteArray().also { it[whole.indexOf("laptop")] = 0xff.toByte() }
        val store = FilePasswordVaultFactorStore(dir)

        for (content in contents) {
            val what = String(content, Charsets.UTF_8)
            file.writeBytes(content)
            for (call in listOf<suspend () -> Unit>({ store.list() }, { store.add(record("factor-2")) })) {
                val error = runCatching { call() }.exceptionOrNull()
                assertTrue("$what: $error", error is PasswordVaultFactorsUnreadableException)
                val messages = generateSequence(error) { it.cause }.joinToString { it.message.orEmpty() }
                assertFalse(messages, messages.contains("laptop"))
            }
            assertArrayEquals(what, content, file.readBytes())
            assertEquals(what, listOf("factors.json"), dir.list()?.toList())
        }

        file.writeText("$whole \t\r\n")
        store.add(record("factor-2"))
        assertEquals(listOf("factor-1", "factor-2"), store.list().map { it.id })
    }

    @Test
    fun `a damaged factor is unreadable, and an unlock against it counts no attempt`() = runTest {
        val dir = tmp.newFolder("vault")
        val file = File(dir, "factors.json")
        val store = FilePasswordVaultFactorStore(dir)
        val attempts = InMemoryAttemptStore()
        val vault = vault(store, attempts)
        vault.enrollPassphrase(right.passphrase)
        failTimes(vault, 1)
        val counter = attempts.counter
        val whole = JSONArray(file.readText()).getJSONObject(0)
        val verifier = Base64.getDecoder().decode(whole.getString("verifier"))
        val salt = Base64.getDecoder().decode(whole.getString("salt"))
        fun base64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

        for ((name, value) in listOf(
            "verifier" to base64(verifier.copyOf(31)),
            "verifier" to base64(verifier.copyOf(33)),
            "salt" to base64(salt.copyOf(15)),
            "salt" to base64(salt.copyOf(17)),
            "factor" to "passkey"
        )) {
            file.writeText(JSONArray().put(JSONObject(whole.toString()).put(name, value)).toString())
            hashes = 0
            for (call in listOf<suspend () -> Unit>({ store.list() }, { vault.unlock(right) })) {
                val error = runCatching { call() }.exceptionOrNull()
                assertTrue("$name: $error", error is PasswordVaultFactorsUnreadableException)
            }
            assertEquals(name, 0, hashes)
            assertEquals(name, counter, attempts.counter)
        }

        file.writeText(JSONArray().put(whole).toString())
        vault.unlock(right)
        assertTrue(vault.isUnlocked())
    }

    @Test
    fun `a factor added again after a failed sync is stored once and synced`() = runTest {
        val dir = File(tmp.root, "vault")
        val syncs = mutableListOf<File>()
        var failing: File? = dir
        val store = FilePasswordVaultFactorStore(dir) { path ->
            if (path.toFile() == failing) {
                failing = null
                throw IOException("no sync")
            }
            syncs += path.toFile()
        }
        fun inode() = Files.readAttributes(File(dir, "factors.json").toPath(), BasicFileAttributes::class.java).fileKey()

        val error = runCatching { store.add(record("factor-1")) }.exceptionOrNull()
        assertEquals("no sync", (error as? IOException)?.message)
        val stored = inode()

        syncs.clear()
        store.add(record("factor-1"))
        assertEquals(listOf("factor-1"), store.list().map { it.id })
        assertEquals(listOf(tmp.root, dir), syncs)
        assertEquals("nothing is written", stored, inode())

        store.add(record("factor-2"))
        assertEquals(listOf("factor-1", "factor-2"), store.list().map { it.id })
    }

    @Test
    fun `another factor under a stored id is refused and changes nothing`() = runTest {
        val dir = tmp.newFolder("vault")
        val store = FilePasswordVaultFactorStore(dir)
        fun factor(
            label: String? = "laptop",
            createdAt: Long = 5,
            salt: ByteArray = ByteArray(16),
            verifier: ByteArray = ByteArray(32)
        ) = PasswordVaultFactorRecord("factor-1", "passphrase", label, createdAt, salt, verifier)
        store.add(factor())
        val before = File(dir, "factors.json").readBytes()

        for ((what, other) in listOf(
            "verifier" to factor(verifier = ByteArray(32) { 1 }),
            "salt" to factor(salt = ByteArray(16) { 1 }),
            "label" to factor(label = "phone"),
            "no label" to factor(label = null),
            "created_at" to factor(createdAt = 6)
        )) {
            val error = runCatching { store.add(other) }.exceptionOrNull()
            assertTrue("$what: $error", error is IOException)
            assertFalse(what, listOf("factor-1", "laptop", "phone").any { it in error?.message.orEmpty() })
            assertArrayEquals(what, before, File(dir, "factors.json").readBytes())
        }
        store.add(factor())
        assertArrayEquals(before, File(dir, "factors.json").readBytes())
    }

    @Test
    fun `a file that holds a factor twice still loads, and the factor is not added again`() = runTest {
        val dir = tmp.newFolder("vault")
        val file = File(dir, "factors.json")
        val store = FilePasswordVaultFactorStore(dir)
        store.add(record("factor-1"))
        val stored = JSONArray(file.readText()).getJSONObject(0)
        file.writeText(JSONArray().put(stored).put(stored).toString())

        assertEquals(listOf("factor-1", "factor-1"), store.list().map { it.id })
        store.add(record("factor-1"))
        assertEquals(2, store.list().size)
    }

    @Test
    fun `an added factor syncs the vault's parent, then the vault after the rename`() = runTest {
        val dir = File(tmp.root, "vault")
        val syncs = mutableListOf<Pair<File, List<String>>>()
        val store = FilePasswordVaultFactorStore(dir) { path ->
            syncs += path.toFile() to path.toFile().list().orEmpty().toList()
        }

        repeat(2) { n ->
            syncs.clear()
            store.add(record("factor-$n"))
            assertEquals(listOf(tmp.root to listOf("vault"), dir to listOf("factors.json")), syncs)
            assertEquals(n + 1, store.list().size)
        }
    }

    @Test
    fun `a failed sync of an added factor reaches the caller`() = runTest {
        val dir = File(tmp.root, "vault")
        for (failing in listOf(tmp.root, dir)) {
            val store = FilePasswordVaultFactorStore(dir) { path ->
                if (path.toFile() == failing) throw IOException("sync of $failing")
            }

            val error = runCatching { store.add(record("factor-1")) }.exceptionOrNull()

            assertEquals("sync of $failing", (error as? IOException)?.message)
        }
        assertEquals(listOf("factors.json"), dir.list()?.toList())
    }

    @Test
    fun `a lock that cannot read the factors still locks an unlocked vault`() = runTest {
        val dir = tmp.newFolder("vault")
        val store = FilePasswordVaultFactorStore(dir)
        val vault = vault(store)
        vault.enrollPassphrase(fixtureSecret(4))
        vault.unlock(PasswordVaultCredential.Passphrase(fixtureSecret(4)))
        // A directory where factors.json was: the read fails even for root.
        val factors = File(dir, "factors.json")
        assertTrue(factors.delete())
        assertTrue(factors.mkdir())

        thrown { vault.lock() }

        assertFalse("a failed lock must not leave the vault unlocked", vault.isUnlocked())
        thrown { vault.isLocked() }
        withContext(SessionPasswordVault(vault)) {
            thrown { requirePasswordStoreUnlocked(store) }
        }
    }

    @Test
    fun `a factor file the process may not read fails closed`() = runTest {
        val dir = tmp.newFolder("vault")
        vault(FilePasswordVaultFactorStore(dir)).enrollPassphrase(fixtureSecret(4))
        val factors = File(dir, "factors.json")
        assertTrue(factors.setReadable(false, false))
        try {
            // Root reads it regardless; the directory case above covers root.
            assumeFalse("running as root: permission bits are not enforced", factors.canRead())
            val store = FilePasswordVaultFactorStore(dir)

            thrown { store.list() }
            thrown { vault(store).isLocked() }
            thrown { requirePasswordStoreUnlocked(store) }
        } finally {
            factors.setReadable(true, false)
        }
    }

    // -------------------------------------------------------------------------
    // Attempt limit: the PIN lockout rule, with the PIN's thresholds
    // -------------------------------------------------------------------------

    @Test
    fun `the PIN attempt limit is the threshold, the failure that reaches it locks`() = runTest {
        val attempts = InMemoryAttemptStore()
        val vault = vault(attempts = attempts)
        vault.enrollPassphrase(right.passphrase)
        val max = PinSettingsData().maxPinAttempts

        failTimes(vault, max - 1)
        assertEquals(VaultUnlockAttempts(max - 1, 0), attempts.counter)

        failTimes(vault, 1)
        assertTrue(rejection(vault, wrong) is VaultUnlockLockedOutException)
        assertEquals(max, attempts.counter.failedAttempts)
    }

    @Test
    fun `a locked-out unlock refuses even the right passphrase without hashing or detail`() = runTest {
        val attempts = InMemoryAttemptStore()
        val vault = vault(attempts = attempts)
        vault.enrollPassphrase(right.passphrase)
        failTimes(vault, attempts.thresholds.maxAttempts)
        val hashesBefore = hashes
        val counterBefore = attempts.counter

        val e = rejection(vault, right)

        assertTrue(e is VaultUnlockLockedOutException)
        assertEquals("password vault unlock is locked out", e.message)
        assertEquals("no Argon2id while locked out", hashesBefore, hashes)
        assertEquals("a refusal is not counted", counterBefore, attempts.counter)
        assertTrue(vault.isLocked())
    }

    @Test
    fun `the lockout lasts the PIN lockout duration and each later failure relocks for it again`() = runTest {
        val attempts = InMemoryAttemptStore(VaultUnlockLimits(maxAttempts = 3, lockoutDurationSeconds = 60))
        val vault = vault(attempts = attempts)
        vault.enrollPassphrase(right.passphrase)
        failTimes(vault, 3)
        assertEquals(now + 60_000L, attempts.counter.lockedUntil)

        now += 59_999L
        assertTrue(rejection(vault, wrong) is VaultUnlockLockedOutException)

        // Without the PIN's backoff the rule is a fixed duration: no doubling.
        now += 1L
        failTimes(vault, 1)
        assertEquals(
            VaultUnlockAttempts(
                failedAttempts = 4,
                lockedUntil = now + 60_000L,
                remainingMs = 60_000L,
                anchorElapsedMs = now,
                anchorBootId = "boot"
            ),
            attempts.counter
        )
        assertTrue(rejection(vault, right) is VaultUnlockLockedOutException)
    }

    @Test
    fun `a successful unlock resets the counter`() = runTest {
        val attempts = InMemoryAttemptStore()
        val vault = vault(attempts = attempts)
        vault.enrollPassphrase(right.passphrase)
        val max = attempts.thresholds.maxAttempts
        failTimes(vault, max - 1)

        vault.unlock(right)

        assertEquals(VaultUnlockAttempts(), attempts.counter)
        vault.lock()
        failTimes(vault, max - 1)
        vault.unlock(right)
        assertTrue(vault.isUnlocked())
    }
}
