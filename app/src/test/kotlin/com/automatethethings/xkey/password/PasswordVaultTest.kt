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
package com.automatethethings.xkey.password

import com.automatethethings.xkey.pin.ApprovedDerivationException
import com.automatethethings.xkey.pin.ApprovedPbkdf2
import com.automatethethings.xkey.pin.LockoutClock
import com.automatethethings.xkey.pin.PinHasher
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.mockk
import java.io.File
import java.io.IOException
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.util.BigIntegers
import org.bouncycastle.util.encoders.Hex
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Unit tests for [PasswordVault] over a real [VaultKeyring] and [VaultAttempts]
 * on disk. Argon2id at 64 MiB is slow, so a stand-in derives the passphrase
 * factors; [VaultKeyringTest] runs the real one.
 */
class PasswordVaultTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val folder = TemporaryFolder()

    private val filesDir: File get() = folder.root
    private val root: File get() = File(filesDir, "password_vault")

    /** How many passphrase keys were derived. */
    private val derivations = AtomicInteger()

    /** Runs inside every passphrase derivation. */
    @Volatile
    private var duringDerivation: () -> Unit = {}

    private val realGenerator = PinHasher.generator

    @Before
    fun deriveFast() {
        PinHasher.generator = { _, input, out ->
            derivations.incrementAndGet()
            duringDerivation()
            input.copyInto(out)
        }
    }

    @After
    fun deriveForReal() {
        PinHasher.generator = realGenerator
    }

    /** The lockout's fake clock, in epoch milliseconds: the monotonic and the wall clock, on one boot. */
    private var now = 1_700_000_000_000L

    private val lockoutClock = object : LockoutClock {
        override fun elapsedRealtime(): Long = now
        override fun bootId(): String = "example-boot"
        override fun currentTimeMillis(): Long = now
    }

    /** Dates each record a second after the one before, so that their order is known. */
    private val recordClock = object : Clock() {
        private val seconds = AtomicLong(1_700_000_000)
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId): Clock = this
        override fun instant(): Instant = Instant.ofEpochSecond(seconds.incrementAndGet())
    }

    private var limits = PinSettingsData().let { VaultUnlockLimits(it.maxPinAttempts, it.lockoutDurationSeconds) }

    private val attempts: VaultAttempts by lazy { VaultAttempts(File(filesDir, "password_vault_attempts")) }

    /** Runs before each sync of a vault's own directory, with the number of records in it. */
    private var onSync: (records: Int) -> Unit = {}

    private fun sync(directory: Path) {
        if (directory.toFile().parentFile == root) onSync(directory.toFile().list().orEmpty().count { it.endsWith(".json") })
        VaultFiles.syncDirectory(directory)
    }

    /** Whether the organization's policy asks for approved algorithms. */
    private var approvedRequired = false

    private fun unboundVault() = PasswordVault(attempts, { limits }, lockoutClock, { approvedRequired }) { subject ->
        VaultKeyring(root, PasswordVault.TENANT, subject, Dispatchers.Default, recordClock, ::sync)
    }

    private fun vault(desktop: ByteArray = DESKTOP) = unboundVault().apply { bind(desktop) }

    /** An open vault whose factor is [passphrase] 1, and its recovery code. */
    private suspend fun enrolled(desktop: ByteArray = DESKTOP): Pair<PasswordVault, CharArray> =
        vault(desktop).let { it to checkNotNull(it.enroll(passphrase(1)).recoveryCode) }

    private fun passphrase(n: Int, label: String? = null) =
        PasswordVaultCredential.Passphrase(fixtureSecret(n, 12).toByteArray(), label)

    private fun ecKey(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun keyEnrollment(pair: KeyPair, factor: String = "piv") =
        PasswordVaultCredential.Key(factor, null, null, pair.public.encoded, null, KEY_REF, "example key")

    /** The desktop's side of a key factor: [pair] opens the challenge of [key], which is all it is told. */
    private fun keyUnlock(pair: KeyPair, key: VaultFactorInfo = infoOf(pair)): PasswordVaultCredential.Key {
        val challenge = Base64.getDecoder().decode(checkNotNull(key.keyChallenge))
        val z = ECDHBasicAgreement().run {
            init(PrivateKeyFactory.createKey(pair.private.encoded) as ECPrivateKeyParameters)
            BigIntegers.asUnsignedByteArray(fieldSize, calculateAgreement(PublicKeyFactory.createKey(challenge)))
        }
        val info = "xkms/staticpw/vault/v1/key-secret|${key.keyAlgorithm}|${key.keyFingerprint}"
        val secret = HKDFBytesGenerator(SHA256Digest()).run {
            init(HKDFParameters(z, null, info.toByteArray()))
            ByteArray(32).also { generateBytes(it, 0, it.size) }
        }
        return PasswordVaultCredential.Key(key.type, key.keyFingerprint, secret)
    }

    private fun infoOf(pair: KeyPair) =
        VaultFactorInfo(records().single { it.key?.fingerprint == fingerprintOf(pair) })

    private fun fingerprintOf(pair: KeyPair) = sha256Hex(pair.public.encoded)

    private fun sha256Hex(bytes: ByteArray) = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun directoryOf(desktop: ByteArray = DESKTOP) = File(root, sha256Hex(desktop))

    /** The records on disk, read past the vault under test. */
    private fun records(desktop: ByteArray = DESKTOP): List<VaultFactorRecord> =
        runBlocking { VaultKeyring(root, PasswordVault.TENANT, sha256Hex(desktop)).list() }

    private fun isStored(id: String) = File(directoryOf(), "$id.json").exists()

    private fun types() = records().map { it.type }

    private suspend fun counter(desktop: ByteArray = DESKTOP) = attempts.read(sha256Hex(desktop))

    /** Makes the counter readable and not writable: a directory stands where its temporary file goes. */
    private fun blockCounterWrites() {
        assertTrue(File(counterTmp, "example").mkdirs())
    }

    private fun unblockCounterWrites() {
        assertTrue(counterTmp.deleteRecursively())
    }

    private val counterFile: File
        get() = File(filesDir, "password_vault_attempts/${sha256Hex(DESKTOP)}.json")

    private val counterTmp: File
        get() = File(filesDir, "password_vault_attempts/${sha256Hex(DESKTOP)}.json.tmp")

    private fun dekOf(vault: PasswordVault): ByteArray? =
        PasswordVault::class.java.getDeclaredField("dek").apply { isAccessible = true }.get(vault) as ByteArray?

    private inline fun <reified T : Throwable> refused(what: String = "", crossinline block: suspend () -> Unit): T =
        assertThrows(what, T::class.java) { runBlocking { block() } }

    private fun failTimes(vault: PasswordVault, times: Int) =
        repeat(times) { refused<VaultCredentialRejectedException> { vault.unlock(passphrase(9)) } }

    /** Fails the sync that finds [records] records, once. */
    private fun failOnceAt(records: Int, failure: () -> Throwable) {
        onSync = { if (it == records) { onSync = {}; throw failure() } }
    }

    /** The process dies: nothing after it runs, unlike after an [IOException]. */
    private class Crash : Error()

    // --- The vault's owner ---

    @Test
    fun `a vault that is not bound is locked, refuses every call and touches no file`() = runBlocking {
        val vault = unboundVault()

        assertTrue(vault.isLocked())
        assertFalse(vault.isUnlocked())
        refused<PasswordStoreLockedException>("status") { vault.status() }
        refused<PasswordStoreLockedException>("enroll") { vault.enroll(passphrase(1)) }
        refused<PasswordStoreLockedException>("rotate") { vault.rotate(FACTOR_ID, passphrase(1)) }
        refused<PasswordStoreLockedException>("remove") { vault.removeFactor(FACTOR_ID) }
        refused<PasswordStoreLockedException>("recover") { vault.recover(WRONG_CODE.toCharArray(), passphrase(1)) }
        refused<PasswordStoreLockedException>("unlock") { vault.unlock(passphrase(1)) }
        refused<PasswordStoreLockedException>("lock") { vault.lock() }
        assertEquals(emptyList<String>(), filesDir.list()?.toList())
        assertEquals(0, derivations.get())
    }

    @Test
    fun `the vault is kept under the SHA-256 of the desktop's key bytes`() = runBlocking {
        vault().enroll(passphrase(1))

        assertEquals(listOf(sha256Hex(DESKTOP)), root.list()?.toList())
        assertEquals("630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd", sha256Hex(DESKTOP))
    }

    @Test
    fun `binding again to the same desktop changes nothing, to another one is refused`() = runBlocking {
        val (vault, _) = enrolled()

        vault.bind(DESKTOP.copyOf())
        refused<IllegalStateException> { vault.bind(OTHER_DESKTOP) }

        assertTrue(vault.isUnlocked())
        assertEquals(records().map { it.id }, vault.status().factors.map { it.id })
        refused<IllegalArgumentException> { unboundVault().bind(ByteArray(31)) }
        Unit
    }

    @Test
    fun `binding touches no file`() {
        vault()

        assertEquals(emptyList<String>(), filesDir.list()?.toList())
    }

    @Test
    fun `one desktop's credential and code open nothing of another's`() = runBlocking {
        val (_, code) = enrolled()
        vault(OTHER_DESKTOP).enroll(passphrase(2))
        val other = vault(OTHER_DESKTOP)

        refused<VaultCredentialRejectedException> { other.unlock(passphrase(1)) }
        refused<VaultCredentialRejectedException> { other.recover(code, passphrase(3)) }

        assertTrue(other.isLocked())
        // Not even its record, put in the other's place.
        val record = directoryOf().listFiles().orEmpty().single { "passphrase" in it.readText() }
        record.copyTo(File(directoryOf(OTHER_DESKTOP), record.name))
        refused<VaultCredentialRejectedException> { other.unlock(passphrase(1)) }
        Unit
    }

    // --- Enrollment ---

    @Test
    fun `the first enrollment makes the data key, opens the vault and returns a code once`() = runBlocking {
        val vault = vault()
        assertFalse(vault.isLocked())
        assertEquals(VaultStatus(initialized = false, unlocked = false, factors = emptyList()), vault.status())

        val first = vault.enroll(passphrase(1, "example label"))

        assertTrue(vault.isUnlocked())
        assertFalse(vault.isLocked())
        assertEquals("passphrase", first.factor.type)
        assertEquals("example label", first.factor.label)
        assertEquals(listOf("recovery", "passphrase"), types())
        assertNotEquals(ByteArray(32).toList(), dekOf(vault)?.toList())
        val code = checkNotNull(first.recoveryCode)
        assertArrayEquals(dekOf(vault), vault().run { recover(code, passphrase(2)); dekOf(this) })
        assertNull(vault.enroll(passphrase(3)).recoveryCode)
    }

    @Test
    fun `the recovery record is stored before the first factor`() = runBlocking {
        val seen = mutableListOf<List<String>>()
        onSync = { if (it > 0) seen += types() }

        vault().enroll(passphrase(1))

        assertEquals(listOf(listOf("recovery"), listOf("recovery", "passphrase")), seen)
    }

    @Test
    fun `two vaults have two data keys`() = runBlocking {
        val (vault, _) = enrolled()
        val (other, _) = enrolled(OTHER_DESKTOP)

        assertFalse(checkNotNull(dekOf(vault)).contentEquals(dekOf(other)))
    }

    @Test
    fun `a later enrollment needs the vault open`() = runBlocking {
        enrolled()
        val vault = vault()

        refused<PasswordStoreLockedException> { vault.enroll(passphrase(2)) }
        assertEquals(2, records().size)

        vault.unlock(passphrase(1))
        vault.enroll(passphrase(2))
        assertEquals(listOf("recovery", "passphrase", "passphrase"), types())
    }

    @Test
    fun `every factor opens the same data key in a new session`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()
        val key = vault.enroll(keyEnrollment(pair)).factor
        val dek = dekOf(vault)

        assertEquals(fingerprintOf(pair), key.keyFingerprint)
        assertEquals(KEY_REF, key.keyRef)
        for (credential in listOf(passphrase(1), keyUnlock(pair))) {
            val session = vault()
            assertTrue(session.isLocked())
            session.unlock(credential)
            assertArrayEquals(credential.factor, dek, dekOf(session))
        }
    }

    @Test
    fun `what a key factor's enrollment and the status tell is enough to unlock with it`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()

        val enrolled = vault.enroll(keyEnrollment(pair)).factor

        val stored = checkNotNull(records().last().key)
        assertArrayEquals(stored.challenge, Base64.getDecoder().decode(enrolled.keyChallenge))
        assertArrayEquals(stored.check, Base64.getDecoder().decode(enrolled.keyCheck))
        for (told in listOf(enrolled, vault().status().factors.last())) {
            assertEquals(enrolled, told)
            val credential = keyUnlock(pair, told)
            // How the desktop knows its secret is the right one before it sends it.
            assertEquals(told.keyCheck, Base64.getEncoder().encodeToString(VaultKeySeal.check(checkNotNull(credential.secret))))
            val session = vault()
            session.unlock(credential)
            assertArrayEquals(dekOf(vault), dekOf(session))
        }
        for (other in vault.status().factors.dropLast(1)) {
            assertNull(other.type, other.keyChallenge)
            assertNull(other.type, other.keyCheck)
        }
    }

    @Test
    fun `a key is enrolled once`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()
        vault.enroll(keyEnrollment(pair))

        // The type does not matter: it is the same key.
        for (type in listOf("piv", "tpm")) refused<VaultKeyExistsException>(type) { vault.enroll(keyEnrollment(pair, type)) }

        assertEquals(3, records().size)
    }

    @Test
    fun `a credential that cannot be enrolled is refused before anything is derived or stored`() = runBlocking {
        val passkey = PasswordVaultCredential.Passkey(ByteArray(16), ByteArray(32), ByteArray(32), "example.com")
        val bad = mapOf(
            "too short" to PasswordVaultCredential.Passphrase(fixtureSecret(1).take(7)),
            "empty" to PasswordVaultCredential.Passphrase(ByteArray(0)),
            "passkey" to passkey,
            "no key" to PasswordVaultCredential.Key("piv", null, null),
            "unlock body" to PasswordVaultCredential.Key("piv", "ab".repeat(32), ByteArray(32)),
            "no certificate" to keyEnrollment(ecKey(), "certificate"),
            "unknown type" to keyEnrollment(ecKey(), "example")
        )
        val fresh = vault()
        for ((what, credential) in bad) refused<VaultCredentialInvalidException>(what) { fresh.enroll(credential) }
        refused<VaultRecoveryFactorException> { fresh.enroll(keyEnrollment(ecKey(), "recovery")) }
        assertEquals(emptyList<String>(), filesDir.list()?.toList())

        val (vault, code) = enrolled()
        val factor = vault.status().factors.last().id
        val before = derivations.get()
        for ((what, credential) in bad) {
            refused<VaultCredentialInvalidException>(what) { vault.enroll(credential) }
            refused<VaultCredentialInvalidException>(what) { vault.rotate(factor, credential) }
            refused<VaultCredentialInvalidException>(what) { vault.recover(code, credential) }
        }
        refused<VaultRecoveryFactorException> { vault.enroll(keyEnrollment(ecKey(), "recovery")) }
        refused<VaultRecoveryFactorException> { vault.rotate(factor, keyEnrollment(ecKey(), "recovery")) }
        refused<VaultRecoveryFactorException> { vault.recover(code, keyEnrollment(ecKey(), "recovery")) }
        assertEquals(2, records().size)
        assertEquals(before, derivations.get())
        assertEquals(VaultUnlockAttempts(), counter())
    }

    @Test
    fun `the passphrase minimum counts UTF-8 bytes, not characters`() = runBlocking {
        val fourCharacters = "é".repeat(4)

        vault().enroll(PasswordVaultCredential.Passphrase(fourCharacters))

        vault().unlock(PasswordVaultCredential.Passphrase(fourCharacters))
    }

    @Test
    fun `an interrupted first enrollment is no vault, and the next one replaces what it left`() = runBlocking {
        failOnceAt(1, ::Crash)
        refused<Crash> { vault().enroll(passphrase(1)) }
        val abandoned = records().single()
        assertEquals("recovery", abandoned.type)

        val vault = vault()
        assertFalse(vault.isLocked())
        assertEquals(VaultStatus(initialized = false, unlocked = false, factors = emptyList()), vault.status())
        refused<VaultNotInitializedException>("unlock") { vault.unlock(passphrase(1)) }
        refused<VaultNotInitializedException>("recover") { vault.recover(WRONG_CODE.toCharArray(), passphrase(1)) }
        val kept = mutableListOf<Boolean>()
        onSync = { count -> kept += abandoned.id in records().map { it.id } || count == 2 }

        vault.enroll(passphrase(1))

        assertEquals("the old record goes last", listOf(true, true, true), kept)
        assertEquals(listOf("recovery", "passphrase"), types())
        assertFalse(abandoned.id in records().map { it.id })
        vault().unlock(passphrase(1))
    }

    @Test
    fun `a first enrollment that cannot be stored leaves nothing and can be repeated`() = runBlocking {
        for (records in 1..2) {
            val vault = vault()
            failOnceAt(records) { IOException("no sync") }

            assertEquals("no sync", refused<IOException> { vault.enroll(passphrase(1)) }.message)

            assertEquals(emptyList<String>(), types())
            assertNull(dekOf(vault))
        }
        val (vault, _) = enrolled()
        assertTrue(vault.isUnlocked())
        assertEquals(listOf("recovery", "passphrase"), types())
    }

    @Test
    fun `a later enrollment that cannot be stored leaves the vault as it was and can be repeated`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()
        failOnceAt(3) { IOException("no sync") }

        refused<IOException> { vault.enroll(keyEnrollment(pair)) }
        assertEquals(listOf("recovery", "passphrase"), types())

        vault.enroll(keyEnrollment(pair))
        assertEquals(listOf("recovery", "passphrase", "piv"), types())
    }

    // --- Status ---

    @Test
    fun `the status names the factors and shows no salt, wrap or nonce`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()
        vault.enroll(keyEnrollment(pair))

        val status = vault().status()

        assertTrue(status.initialized)
        assertFalse(status.unlocked)
        assertEquals(records().map { it.id }, status.factors.map { it.id })
        assertEquals(listOf("recovery", "passphrase", "piv"), status.factors.map { it.type })
        assertEquals(listOf(null, null, fingerprintOf(pair)), status.factors.map { it.keyFingerprint })
        val shown = VaultFactorInfo::class.java.declaredFields.map { it.type }
        assertFalse("raw bytes in $shown", ByteArray::class.java in shown)
        for (record in records()) {
            // The wrap starts with its nonce.
            for (withheld in listOf(record.salt, record.wrappedDek, record.wrappedDek.copyOf(12))) {
                assertFalse(record.type, Base64.getEncoder().encodeToString(withheld) in status.toString())
            }
        }
        assertTrue(vault.status().unlocked)
    }

    // --- Rotation and removal ---

    @Test
    fun `rotate replaces a factor, and only the new one unlocks`() = runBlocking {
        val (vault, code) = enrolled()
        val old = vault.status().factors.last()
        val dek = dekOf(vault)

        val new = vault.rotate(old.id, passphrase(2, "example label"))

        assertNotEquals(old.id, new.id)
        assertEquals("example label", new.label)
        assertEquals(listOf("recovery", new.type), types())
        val session = vault()
        refused<VaultCredentialRejectedException> { session.unlock(passphrase(1)) }
        session.unlock(passphrase(2))
        assertArrayEquals(dek, dekOf(session))
        assertNotNull(vault().recover(code, passphrase(3)).recoveryCode)
    }

    @Test
    fun `rotate refuses another type, an unknown factor, the recovery factor and a locked vault`() = runBlocking {
        val (vault, _) = enrolled()
        val (recovery, factor) = vault.status().factors.map { it.id }

        refused<VaultCredentialInvalidException> { vault.rotate(factor, keyEnrollment(ecKey())) }
        for (id in listOf(FACTOR_ID, "", "../$factor", factor.uppercase() + "X")) {
            refused<VaultFactorNotFoundException>(id) { vault.rotate(id, passphrase(2)) }
        }
        refused<VaultRecoveryFactorException> { vault.rotate(recovery, passphrase(2)) }
        refused<PasswordStoreLockedException> { vault().rotate(factor, passphrase(2)) }
        refused<VaultNotInitializedException> { vault(OTHER_DESKTOP).rotate(factor, passphrase(2)) }

        assertEquals(listOf(recovery, factor), records().map { it.id })
    }

    @Test
    fun `rotate takes the factor's own key again, but not another factor's`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()
        val other = ecKey()
        val factor = vault.enroll(keyEnrollment(pair)).factor
        vault.enroll(keyEnrollment(other))

        refused<VaultKeyExistsException> { vault.rotate(factor.id, keyEnrollment(other)) }
        val rotated = vault.rotate(factor.id, keyEnrollment(pair))

        assertEquals(factor.keyFingerprint, rotated.keyFingerprint)
        assertEquals(4, records().size)
        vault().unlock(keyUnlock(pair))
    }

    @Test
    fun `a rotation cut short leaves a factor too many, and can be repeated`() = runBlocking {
        val (_, _) = enrolled()
        val vault = vault().apply { unlock(passphrase(1)) }
        val old = vault.status().factors.last()
        failOnceAt(3, ::Crash)

        refused<Crash> { vault.rotate(old.id, passphrase(2)) }

        for (n in 1..2) vault().unlock(passphrase(n))
        val session = vault().apply { unlock(passphrase(1)) }
        session.rotate(old.id, passphrase(2))
        assertFalse(old.id in records().map { it.id })
        refused<VaultCredentialRejectedException> { vault().unlock(passphrase(1)) }
        vault().unlock(passphrase(2))
    }

    @Test
    fun `a rotation that cannot be stored keeps the old factor and can be repeated`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()
        val old = vault.enroll(keyEnrollment(pair)).factor
        val new = ecKey()
        failOnceAt(4) { IOException("no sync") }

        refused<IOException> { vault.rotate(old.id, keyEnrollment(new)) }
        assertEquals(old.id, records().last().id)
        assertEquals(3, records().size)

        vault.rotate(old.id, keyEnrollment(new))
        assertEquals(fingerprintOf(new), records().last().key?.fingerprint)
        assertEquals(3, records().size)
    }

    @Test
    fun `a rotation whose removal is synced at the second try stands`() = runBlocking {
        val (vault, _) = enrolled()
        val old = vault.status().factors.last()
        var syncs = 0
        // The first sync with two records present is the one after the removal.
        onSync = { if (it == 2 && syncs++ == 0) throw IOException("no sync") }

        val new = vault.rotate(old.id, passphrase(2))

        assertEquals(listOf("recovery", "passphrase"), types())
        assertEquals(new.id, records().last().id)
        assertEquals("the removal is synced again", 2, syncs)
        vault().unlock(passphrase(2))
    }

    @Test
    fun `a recovery whose removal is synced at the third try stands`() = runBlocking {
        val (_, code) = enrolled()
        val used = records().first()
        var failures = 0
        onSync = { if (!isStored(used.id) && failures < 2) throw IOException("no sync ${++failures}") }

        assertNotNull(vault().recover(code, passphrase(2)).recoveryCode)

        assertEquals(2, failures)
        assertFalse(isStored(used.id))
        refused<VaultCredentialRejectedException> { vault().recover(code, passphrase(3)) }
        Unit
    }

    @Test
    fun `a removal that cannot be synced fails the call, and the old credential stays the only one`() = runBlocking {
        val (vault, code) = enrolled()
        val (recovery, factor) = records().map { it.id }
        val session = vault()
        val calls = mapOf<String, suspend () -> Unit>(
            factor to { vault.rotate(factor, passphrase(2)) },
            recovery to { session.recover(code, passphrase(2)) }
        )

        for ((old, call) in calls) {
            onSync = { if (!isStored(old)) throw IOException("no sync") }
            refused<IOException> { call() }
            onSync = {}

            assertEquals(listOf(recovery, factor), records().map { it.id })
            refused<VaultCredentialRejectedException> { vault().unlock(passphrase(2)) }
            vault().unlock(passphrase(1))
        }
        assertTrue(session.isLocked())
        assertNotNull(vault().recover(code, passphrase(3)).recoveryCode)
    }

    @Test
    fun `a factor whose removal cannot be synced is not removed`() = runBlocking {
        val (vault, _) = enrolled()
        val second = vault.enroll(passphrase(2)).factor.id
        onSync = { if (!isStored(second)) throw IOException("no sync") }

        refused<IOException> { vault.removeFactor(second) }

        vault().unlock(passphrase(2))
        onSync = {}
        vault.removeFactor(second)
        refused<VaultCredentialRejectedException> { vault().unlock(passphrase(2)) }
        Unit
    }

    @Test
    fun `an old factor that cannot be put back leaves the new one, and both failures are told`() = runBlocking {
        val (vault, _) = enrolled()
        val old = records().last().id
        var broken = false
        onSync = {
            broken = broken || !isStored(old)
            if (broken) throw IOException("no sync")
        }

        val error = refused<IOException> { vault.rotate(old, passphrase(2)) }

        val told = generateSequence<Throwable>(error) { it.cause }.first { it.suppressed.isNotEmpty() }
        assertEquals("no sync", told.cause?.message)
        assertEquals("no sync", told.suppressed.single().message)
        vault().unlock(passphrase(2))
    }

    @Test
    fun `an old factor that cannot be removed fails the rotation, and the call can be repeated`() = runBlocking {
        val (vault, _) = enrolled()
        val old = vault.status().factors.last()
        val directory = directoryOf()
        onSync = { if (it == 3) directory.setWritable(false) }
        try {
            assumeFalse("root ignores permission bits", directory.run { setWritable(false); canWrite() })
            directory.setWritable(true)

            refused<IOException> { vault.rotate(old.id, passphrase(2)) }
            assertTrue(old.id in records().map { it.id })
        } finally {
            onSync = {}
            directory.setWritable(true)
        }
        vault.rotate(old.id, passphrase(2))
        assertFalse(old.id in records().map { it.id })
    }

    @Test
    fun `a removed factor unlocks nothing`() = runBlocking {
        val (vault, _) = enrolled()
        val second = vault.enroll(passphrase(2)).factor

        vault.removeFactor(second.id)

        assertTrue(vault.isUnlocked())
        assertEquals(listOf("recovery", "passphrase"), types())
        refused<VaultCredentialRejectedException> { vault().unlock(passphrase(2)) }
        vault().unlock(passphrase(1))
    }

    @Test
    fun `the last factor, the recovery factor and an unknown one are not removed`() = runBlocking {
        val (vault, _) = enrolled()
        val (recovery, factor) = vault.status().factors.map { it.id }

        refused<VaultLastFactorException> { vault.removeFactor(factor) }
        refused<VaultRecoveryFactorException> { vault.removeFactor(recovery) }
        for (id in listOf(FACTOR_ID, "", "../$factor")) {
            refused<VaultFactorNotFoundException>(id) { vault.removeFactor(id) }
        }
        refused<PasswordStoreLockedException> { vault().removeFactor(factor) }
        refused<VaultNotInitializedException> { vault(OTHER_DESKTOP).removeFactor(factor) }

        assertEquals(listOf(recovery, factor), records().map { it.id })
    }

    // --- Recovery ---

    @Test
    fun `recover opens the vault, enrolls a factor and replaces the code`() = runBlocking {
        val (enrolled, code) = enrolled()
        val vault = vault()

        val recovered = vault.recover(code, passphrase(2))

        assertTrue(vault.isUnlocked())
        assertArrayEquals(dekOf(enrolled), dekOf(vault))
        assertEquals("passphrase", recovered.factor.type)
        assertEquals(listOf("passphrase", "passphrase", "recovery"), types().sorted())
        for (n in 1..2) vault().unlock(passphrase(n))
        refused<VaultCredentialRejectedException> { vault().recover(code, passphrase(3)) }
        // Typed another way, the new code is still the same.
        val typed = String(checkNotNull(recovered.recoveryCode)).lowercase().toCharArray()
        assertNotNull(vault().recover(typed, passphrase(3)).recoveryCode)
    }

    @Test
    fun `a wrong code is rejected, counted, and changes nothing`() = runBlocking {
        enrolled()
        val vault = vault()

        for ((failures, code) in listOf(WRONG_CODE, "7".repeat(32), "bbbb-".repeat(8)).withIndex()) {
            refused<VaultCredentialRejectedException>(code) { vault.recover(code.toCharArray(), passphrase(2)) }
            assertEquals(failures + 1, counter().failedAttempts)
        }

        assertTrue(vault.isLocked())
        assertEquals(2, records().size)
    }

    @Test
    fun `a malformed code is refused, not counted, and changes nothing`() = runBlocking {
        enrolled()
        val vault = vault()
        failTimes(vault, 2)
        val counted = counter()
        val digits = "A".repeat(31)
        val malformed = listOf("", "example", digits, digits + "AA") + listOf("0", "1", "8", "=", "_", "\n", "é").map { digits + it }

        for (code in malformed) {
            val error = refused<VaultCredentialInvalidException>(code) { vault.recover(code.toCharArray(), passphrase(2)) }
            assertEquals("the recovery code is not 32 base32 digits", error.message)
            assertEquals(code, counted, counter())
        }

        assertTrue(vault.isLocked())
        assertEquals(2, records().size)
        // The counter is not even read.
        counterFile.writeText("{}")
        for (code in malformed) {
            refused<VaultCredentialInvalidException>(code) { vault.recover(code.toCharArray(), passphrase(2)) }
        }
    }

    @Test
    fun `a code typed in lower case, with spaces or dashes, recovers`() = runBlocking {
        var code = String(enrolled().second)
        val forms = listOf<(String) -> String>(
            { it.lowercase() },
            { it.replace("-", "") },
            { it.replace('-', ' ') },
            { " " + it.lowercase().replace("-", " - ") + " " }
        )
        for ((i, form) in forms.withIndex()) {
            code = String(checkNotNull(vault().recover(form(code).toCharArray(), passphrase(i + 2)).recoveryCode))
        }
    }

    @Test
    fun `recover refuses an enrolled key and keeps the code`() = runBlocking {
        val (vault, code) = enrolled()
        val pair = ecKey()
        vault.enroll(keyEnrollment(pair))
        val session = vault()
        failTimes(session, 2)

        refused<VaultKeyExistsException> { session.recover(code, keyEnrollment(pair)) }

        assertTrue(session.isLocked())
        assertEquals(3, records().size)
        assertEquals("the count stays", 2, counter().failedAttempts)
        session.recover(code, passphrase(2))
        assertEquals(VaultUnlockAttempts(), counter())
    }

    @Test
    fun `a recovery that is stored stands when the counter cannot be cleared`() = runBlocking {
        val (_, code) = enrolled()
        val session = vault()
        onSync = {
            onSync = {}
            blockCounterWrites()
        }

        val new = checkNotNull(session.recover(code, passphrase(2)).recoveryCode)

        assertTrue(session.isUnlocked())
        assertEquals("the attempt stays counted", 1, counter().failedAttempts)
        unblockCounterWrites()
        vault().unlock(passphrase(2))
        assertNotNull(vault().recover(new, passphrase(3)).recoveryCode)
    }

    @Test
    fun `recover without a factor is not initialized`() {
        refused<VaultNotInitializedException> { vault().recover(WRONG_CODE.toCharArray(), passphrase(1)) }
    }

    @Test
    fun `a recovery cut short keeps the code, and can be repeated`() = runBlocking {
        for (records in 3..4) {
            directoryOf().deleteRecursively()
            val (_, code) = enrolled()
            failOnceAt(records, ::Crash)
            refused<Crash> { vault().recover(code, passphrase(2)) }

            val new = checkNotNull(vault().recover(code, passphrase(2)).recoveryCode)

            assertEquals("one code is left", 1, types().count { it == "recovery" })
            for (n in 1..2) vault().unlock(passphrase(n))
            refused<VaultCredentialRejectedException> { vault().recover(code, passphrase(3)) }
            vault().recover(new, passphrase(3))
        }
    }

    @Test
    fun `a recovery that cannot be stored leaves the vault as it was and can be repeated`() = runBlocking {
        val (_, code) = enrolled()
        val pair = ecKey()
        val before = records().map { it.id }
        val vault = vault()
        failTimes(vault, 1)
        for (records in 3..4) {
            failOnceAt(records) { IOException("no sync") }
            refused<IOException> { vault.recover(code, keyEnrollment(pair)) }
            assertEquals(before, records().map { it.id })
            assertTrue(vault.isLocked())
            assertEquals("the count stays", 1, counter().failedAttempts)
        }

        vault.recover(code, keyEnrollment(pair))

        assertEquals(listOf("passphrase", "piv", "recovery"), types().sorted())
        vault().unlock(keyUnlock(pair))
    }

    // --- Unlock and lock ---

    @Test
    fun `a wrong credential is rejected without detail and leaves the vault locked`() = runBlocking {
        val (vault, _) = enrolled()
        val pair = ecKey()
        vault.enroll(keyEnrollment(pair))
        val session = vault()
        val good = keyUnlock(pair)
        val wrong = listOf(
            passphrase(2),
            PasswordVaultCredential.Key("piv", good.keyFingerprint, ByteArray(32)),
            PasswordVaultCredential.Key("piv", "ab".repeat(32), good.secret),
            PasswordVaultCredential.Key("tpm", good.keyFingerprint, good.secret)
        )

        for ((failures, credential) in wrong.withIndex()) {
            val error = refused<VaultCredentialRejectedException> { session.unlock(credential) }
            assertEquals("password vault credential rejected", error.message)
            assertEquals(failures + 1, counter().failedAttempts)
        }
        assertTrue(session.isLocked())
    }

    @Test
    fun `a malformed credential, a passkey and the recovery type are refused and not counted`() = runBlocking {
        enrolled()
        val vault = vault()

        refused<VaultRecoveryFactorException> { vault.unlock(PasswordVaultCredential.Key("recovery", null, null)) }
        refused<VaultCredentialInvalidException>("enroll body") { vault.unlock(keyEnrollment(ecKey())) }
        refused<VaultCredentialInvalidException>("unknown type") {
            vault.unlock(PasswordVaultCredential.Key("example", "ab".repeat(32), ByteArray(32)))
        }
        refused<VaultCredentialInvalidException>("passkey") {
            vault.unlock(PasswordVaultCredential.Passkey(ByteArray(16), ByteArray(32), null))
        }

        assertTrue(vault.isLocked())
        assertEquals(VaultUnlockAttempts(), counter())
    }

    @Test
    fun `a key credential with a malformed secret or fingerprint is refused and not counted`() = runBlocking {
        val (enrolled, _) = enrolled()
        val pair = ecKey()
        enrolled.enroll(keyEnrollment(pair))
        val good = keyUnlock(pair)
        val fingerprint = checkNotNull(good.keyFingerprint)
        val secret = checkNotNull(good.secret)
        val vault = vault()
        failTimes(vault, 2)
        val counted = counter()
        val malformed = listOf(0, 31, 33).map { PasswordVaultCredential.Key("piv", fingerprint, secret.copyOf(it)) } +
            listOf("", "ab", fingerprint.dropLast(1), fingerprint + "a", fingerprint.uppercase(), "SHA256:$fingerprint", "g".repeat(64))
                .map { PasswordVaultCredential.Key("piv", it, secret) }

        for (credential in malformed) {
            val what = "${credential.keyFingerprint} ${credential.secret?.size}"
            refused<VaultCredentialInvalidException>(what) { vault.unlock(credential) }
            assertEquals(what, counted, counter())
        }

        // The counter is not even read.
        val stored = counterFile.readText()
        counterFile.writeText("{}")
        for (credential in malformed) refused<VaultCredentialInvalidException> { vault.unlock(credential) }
        counterFile.writeText(stored)
        assertTrue(vault.isLocked())
        vault.unlock(good)
    }

    @Test
    fun `unlock and lock before any enrollment are not initialized, and the store stays open`() = runBlocking {
        val vault = vault()

        refused<VaultNotInitializedException> { vault.unlock(passphrase(1)) }
        refused<VaultNotInitializedException> { vault.lock() }

        assertFalse(vault.isLocked())
        assertEquals(VaultUnlockAttempts(), counter())
    }

    @Test
    fun `a wrong credential on an open vault is counted and leaves it open`() = runBlocking {
        val (vault, _) = enrolled()

        refused<VaultCredentialRejectedException> { vault.unlock(passphrase(2)) }

        assertTrue(vault.isUnlocked())
        assertEquals(1, counter().failedAttempts)
    }

    @Test
    fun `lock zeroes the data key and locks this session only`() = runBlocking {
        val (vault, _) = enrolled()
        val other = vault().apply { unlock(passphrase(1)) }
        val dek = checkNotNull(dekOf(vault))

        vault.lock()

        assertArrayEquals(ByteArray(32), dek)
        assertNull(dekOf(vault))
        assertTrue(vault.isLocked())
        assertTrue(other.isUnlocked())
        vault.unlock(passphrase(1))
        assertTrue(vault.isUnlocked())
    }

    @Test
    fun `a second unlock zeroes the data key it replaces`() = runBlocking {
        val (vault, _) = enrolled()
        val dek = checkNotNull(dekOf(vault))

        vault.unlock(passphrase(1))

        assertArrayEquals(ByteArray(32), dek)
        assertNotEquals(dek.toList(), dekOf(vault)?.toList())
    }

    @Test
    fun `a lock during an unlock leaves the vault locked`() = runBlocking {
        enrolled()
        val vault = vault()
        val deriving = CountDownLatch(1)
        val release = CountDownLatch(1)
        duringDerivation = {
            deriving.countDown()
            release.await(30, TimeUnit.SECONDS)
        }

        coroutineScope {
            launch(Dispatchers.IO) { vault.unlock(passphrase(1)) }
            withContext(Dispatchers.IO) { assertTrue(deriving.await(30, TimeUnit.SECONDS)) }
            launch(Dispatchers.IO) { vault.lock() }
            release.countDown()
        }

        assertFalse(vault.isUnlocked())
        assertNull(dekOf(vault))
    }

    @Test
    fun `a close zeroes the data key and refuses every later call`() = runBlocking {
        val (vault, code) = enrolled()
        val dek = checkNotNull(dekOf(vault))
        val factor = records().last().id

        vault.close()

        assertArrayEquals(ByteArray(32), dek)
        assertTrue(vault.isLocked())
        refused<PasswordStoreLockedException>("status") { vault.status() }
        refused<PasswordStoreLockedException>("enroll") { vault.enroll(passphrase(2)) }
        refused<PasswordStoreLockedException>("rotate") { vault.rotate(factor, passphrase(2)) }
        refused<PasswordStoreLockedException>("remove") { vault.removeFactor(factor) }
        refused<PasswordStoreLockedException>("recover") { vault.recover(code, passphrase(2)) }
        refused<PasswordStoreLockedException>("unlock") { vault.unlock(passphrase(1)) }
        refused<PasswordStoreLockedException>("lock") { vault.lock() }
        assertNull(dekOf(vault))
        assertEquals(VaultUnlockAttempts(), counter())
        vault().unlock(passphrase(1))
    }

    @Test
    fun `a close during an unlock does not wait, and the vault stays locked`() = runBlocking {
        val (vault, _) = enrolled()
        duringDerivation = {
            vault.close()
            assertNull("wiped at once", dekOf(vault))
        }

        refused<PasswordStoreLockedException> { vault.unlock(passphrase(1)) }

        assertFalse(vault.isUnlocked())
        assertNull(dekOf(vault))
        assertEquals("the credential was right", VaultUnlockAttempts(), counter())
    }

    @Test
    fun `a vault without a factor that closes while its gate waits answers locked`() = runBlocking {
        val vault = vault()
        val other = vault()
        assertFalse(vault.isLocked())
        lateinit var gate: Deferred<Boolean>
        // The other session holds the lock of the records, and enrolls nothing.
        duringDerivation = {
            gate = async(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { vault.isLocked() }
            assertFalse("the gate waits", gate.isCompleted)
            vault.close()
            throw Crash()
        }

        refused<Crash> { other.enroll(passphrase(1)) }

        assertTrue(gate.await())
        assertEquals("no factor", 0, records().size)
    }

    @Test
    fun `a vault without a factor that closes while its records are read answers locked`() = runBlocking {
        var duringList: () -> Unit = {}
        val vault = PasswordVault(attempts, { limits }, lockoutClock) { subject ->
            val stored = VaultKeyring(root, PasswordVault.TENANT, subject)
            mockk { coEvery { list() } coAnswers { stored.list().also { duringList() } } }
        }
        vault.bind(DESKTOP)
        assertFalse("open without a factor", vault.isLocked())

        duringList = vault::close

        assertTrue(vault.isLocked())
    }

    @Test
    fun `a recovery that is stored when the vault closes stands and opens nothing`() = runBlocking {
        val (_, code) = enrolled()
        val vault = vault()
        duringDerivation = vault::close

        val new = checkNotNull(vault.recover(code, passphrase(2)).recoveryCode)

        assertNull(dekOf(vault))
        duringDerivation = {}
        vault().unlock(passphrase(2))
        assertNotNull(vault().recover(new, passphrase(3)).recoveryCode)
    }

    @Test
    fun `a lock that cannot read the factors still locks an unlocked vault`() = runBlocking {
        val (vault, _) = enrolled()
        val dek = checkNotNull(dekOf(vault))
        File(directoryOf(), "example").writeText("")

        refused<PasswordVaultFactorsUnreadableException> { vault.lock() }

        assertFalse("a failed lock must not leave the vault unlocked", vault.isUnlocked())
        assertArrayEquals(ByteArray(32), dek)
        refused<PasswordVaultFactorsUnreadableException> { vault.isLocked() }
        withContext(SessionPasswordVault(vault)) {
            refused<PasswordVaultFactorsUnreadableException> { requireUnlocked(vault) }
        }
        Unit
    }

    @Test
    fun `factors that cannot be read refuse every call and count no attempt`() = runBlocking {
        val (vault, code) = enrolled()
        val factor = records().last().id
        val file = File(directoryOf(), "$factor.json")
        val damaged = file.readText().dropLast(1)
        file.writeText(damaged)

        refused<PasswordVaultFactorsUnreadableException>("status") { vault.status() }
        refused<PasswordVaultFactorsUnreadableException>("enroll") { vault.enroll(passphrase(2)) }
        refused<PasswordVaultFactorsUnreadableException>("rotate") { vault.rotate(factor, passphrase(2)) }
        refused<PasswordVaultFactorsUnreadableException>("remove") { vault.removeFactor(factor) }
        refused<PasswordVaultFactorsUnreadableException>("recover") { vault.recover(code, passphrase(2)) }
        refused<PasswordVaultFactorsUnreadableException>("unlock") { vault.unlock(passphrase(1)) }
        refused<PasswordVaultFactorsUnreadableException>("isLocked") { vault().isLocked() }

        assertEquals(VaultUnlockAttempts(), counter())
        assertEquals(damaged, file.readText())
        assertEquals(2, directoryOf().list()?.size)
    }

    // --- Attempt limit: the PIN's lockout rule, per desktop ---

    @Test
    fun `the PIN attempt limit is the threshold, for unlocks and recoveries together`() = runBlocking {
        enrolled()
        val vault = vault()
        val max = PinSettingsData().maxPinAttempts

        failTimes(vault, max - 1)
        assertEquals(VaultUnlockAttempts(failedAttempts = max - 1), counter())
        refused<VaultCredentialRejectedException> { vault.recover(WRONG_CODE.toCharArray(), passphrase(2)) }

        assertEquals(max, counter().failedAttempts)
        refused<VaultUnlockLockedOutException> { vault.unlock(passphrase(1)) }
        refused<VaultUnlockLockedOutException> { vault.recover(WRONG_CODE.toCharArray(), passphrase(2)) }
        Unit
    }

    @Test
    fun `a locked-out call derives nothing, counts nothing and tells nothing`() = runBlocking {
        val (_, code) = enrolled()
        // A new session: a USB reconnect does not lift it.
        failTimes(vault(), limits.maxAttempts)
        val vault = vault()
        val derived = derivations.get()
        val counted = counter()

        val error = refused<VaultUnlockLockedOutException> { vault.unlock(passphrase(1)) }
        refused<VaultUnlockLockedOutException> { vault.recover(code, passphrase(2)) }

        assertEquals("password vault unlock is locked out", error.message)
        assertEquals(derived, derivations.get())
        assertEquals(counted, counter())
        assertTrue(vault.isLocked())
        assertEquals(2, records().size)
    }

    @Test
    fun `one desktop's lockout does not touch another's vault`() = runBlocking {
        enrolled()
        enrolled(OTHER_DESKTOP)

        failTimes(vault(), limits.maxAttempts)

        assertEquals(VaultUnlockAttempts(), counter(OTHER_DESKTOP))
        vault(OTHER_DESKTOP).unlock(passphrase(1))
        refused<VaultUnlockLockedOutException> { vault().unlock(passphrase(1)) }
        Unit
    }

    @Test
    fun `the lockout lasts the PIN lockout duration and each later failure relocks for it again`() = runBlocking {
        limits = VaultUnlockLimits(maxAttempts = 3, lockoutDurationSeconds = 60)
        enrolled()
        val vault = vault()
        failTimes(vault, 3)
        assertEquals(now + 60_000L, counter().lockedUntil)

        now += 59_999L
        refused<VaultUnlockLockedOutException> { vault.unlock(passphrase(9)) }

        // Without the PIN's backoff the rule is a fixed duration: no doubling.
        now += 1L
        failTimes(vault, 1)
        val relocked = VaultUnlockAttempts(
            failedAttempts = 4,
            lockedUntil = now + 60_000L,
            remainingMs = 60_000L,
            anchorElapsedMs = now,
            anchorBootId = "example-boot"
        )
        assertEquals(relocked, counter())
        refused<VaultUnlockLockedOutException> { vault.unlock(passphrase(1)) }
        Unit
    }

    @Test
    fun `with the PIN's backoff a later lockout is longer, and it ends`() = runBlocking {
        limits = VaultUnlockLimits(maxAttempts = 3, lockoutDurationSeconds = 60, backoffEnabled = true)
        enrolled()
        val vault = vault()
        failTimes(vault, 3)
        now += counter().remainingMs

        failTimes(vault, 1)

        assertEquals(120_000L, counter().remainingMs)
        now += 120_000L
        vault.unlock(passphrase(1))
    }

    @Test
    fun `a successful unlock or recovery resets the counter`() = runBlocking {
        val (_, code) = enrolled()
        val vault = vault()
        for (succeed in listOf<suspend () -> Unit>({ vault.unlock(passphrase(1)) }, { vault.recover(code, passphrase(2)) })) {
            failTimes(vault, limits.maxAttempts - 1)

            succeed()

            assertEquals(VaultUnlockAttempts(), counter())
        }
    }

    @Test
    fun `a cancelled unlock is not counted`() = runBlocking {
        enrolled()
        val vault = vault()
        val deriving = CountDownLatch(1)
        val release = CountDownLatch(1)
        duringDerivation = {
            deriving.countDown()
            release.await(30, TimeUnit.SECONDS)
        }

        val unlock = launch(Dispatchers.IO) { vault.unlock(passphrase(1)) }
        withContext(Dispatchers.IO) { assertTrue(deriving.await(30, TimeUnit.SECONDS)) }
        unlock.cancel()
        release.countDown()
        unlock.join()

        assertTrue(vault.isLocked())
        assertEquals(VaultUnlockAttempts(), counter())
    }

    @Test
    fun `a counter that cannot be read refuses the credential without checking it`() = runBlocking {
        val (_, code) = enrolled()
        failTimes(vault(), 1)
        val file = File(filesDir, "password_vault_attempts/${sha256Hex(DESKTOP)}.json")
        file.writeText("{}")
        val derived = derivations.get()

        refused<PasswordVaultFactorsUnreadableException> { vault().unlock(passphrase(1)) }
        refused<PasswordVaultFactorsUnreadableException> { vault().recover(code, passphrase(2)) }

        assertEquals(derived, derivations.get())
        assertEquals("{}", file.readText())
    }

    @Test
    fun `an attempt is on disk as a failed one before its credential is checked`() = runBlocking {
        enrolled()
        val vault = vault()
        val seen = mutableListOf<Int>()
        duringDerivation = { seen += runBlocking { counter().failedAttempts } }

        failTimes(vault, 1)
        vault.unlock(passphrase(1))

        assertEquals(listOf(1, 2), seen)
        assertEquals(VaultUnlockAttempts(), counter())
    }

    @Test
    fun `a counter that cannot be written refuses a right and a wrong credential without checking it`() = runBlocking {
        val (_, code) = enrolled()
        failTimes(vault(), 1)
        val vault = vault()
        val derived = derivations.get()
        blockCounterWrites()

        for (n in listOf(1, 9)) refused<IOException>("passphrase $n") { vault.unlock(passphrase(n)) }
        for (typed in listOf(code, WRONG_CODE.toCharArray())) {
            refused<IOException> { vault.recover(typed, passphrase(2)) }
        }

        assertEquals(derived, derivations.get())
        assertEquals(1, counter().failedAttempts)
        assertTrue(vault.isLocked())
        assertEquals(2, records().size)
    }

    @Test
    fun `a malformed, an unreadable and a cancelled attempt leave the count as it was`() = runBlocking {
        val (enrolled, _) = enrolled()
        val pair = ecKey()
        val key = enrolled.enroll(keyEnrollment(pair)).factor
        val vault = vault()
        failTimes(vault, limits.maxAttempts - 1)
        val counted = counter()

        refused<VaultCredentialInvalidException> {
            vault.unlock(PasswordVaultCredential.Key(key.type, key.keyFingerprint, secret = null))
        }
        assertEquals("malformed", counted, counter())

        val file = File(directoryOf(), "${key.id}.json")
        val record = file.readText()
        file.writeText(record.dropLast(1))
        refused<PasswordVaultFactorsUnreadableException> { vault.unlock(passphrase(1)) }
        file.writeText(record)
        assertEquals("unreadable", counted, counter())

        val unlock = launch(Dispatchers.IO, CoroutineStart.LAZY) { vault.unlock(passphrase(1)) }
        duringDerivation = { unlock.cancel() }
        unlock.join()
        duringDerivation = {}
        assertTrue(unlock.isCancelled)
        assertTrue(vault.isLocked())
        assertEquals("cancelled", counted, counter())

        vault.unlock(passphrase(1))
    }

    @Test
    fun `an attempt whose count cannot be put back stays counted and throws its own failure`() = runBlocking {
        enrolled()
        duringDerivation = {
            blockCounterWrites()
            throw Crash()
        }

        refused<Crash> { vault().unlock(passphrase(1)) }

        assertEquals(1, counter().failedAttempts)
    }

    // --- A policy that asks for approved algorithms ---

    /** The version of each passphrase factor's record, by its id. */
    private fun versions(): Map<String, Int> =
        records().mapNotNull { record -> record.derivation?.let { record.id to it.version } }.toMap()

    @Test
    fun `under the policy a new passphrase factor is version 2`() = runBlocking {
        approvedRequired = true
        val (vault, code) = enrolled()
        val rotated = vault.enroll(passphrase(2)).factor.id
        vault.rotate(rotated, passphrase(3))
        vault().recover(code, passphrase(4))

        assertEquals(listOf(2, 2, 2), versions().values.toList())
        assertEquals("no Argon2id was run", 0, derivations.get())
        for (n in listOf(1, 3, 4)) vault().unlock(passphrase(n))
        assertEquals("no Argon2id was run", 0, derivations.get())

        approvedRequired = false
        vault().unlock(passphrase(1))
        assertEquals("nothing converts back", listOf(2, 2, 2), versions().values.toList())
        val later = vault.enroll(passphrase(5)).factor.id
        assertEquals("without the policy a new factor is version 1", 1, versions()[later])
    }

    @Test
    fun `an unlock replaces a version 1 factor under its id and keeps the vault key`() = runBlocking {
        val first = vault()
        first.enroll(passphrase(1, "example label"))
        val key = checkNotNull(dekOf(first)).copyOf()
        val old = records().single { it.type != PasswordVaultCredential.FACTOR_RECOVERY }
        failTimes(vault(), 1)
        approvedRequired = true

        val vault = vault()
        vault.unlock(passphrase(1))

        val new = records().single { it.type != PasswordVaultCredential.FACTOR_RECOVERY }
        assertEquals(1, old.derivation?.version)
        assertEquals(2, new.derivation?.version)
        assertEquals(old.id, new.id)
        assertEquals("example label", new.label)
        assertEquals(old.createdAt, new.createdAt)
        assertArrayEquals(key, dekOf(vault))
        assertEquals(VaultUnlockAttempts(), counter())

        val derived = derivations.get()
        refused<VaultCredentialRejectedException> { vault().unlock(passphrase(9)) }
        val next = vault()
        next.unlock(passphrase(1))
        assertArrayEquals(key, dekOf(next))
        assertEquals("the converted factor runs no Argon2id", derived, derivations.get())
    }

    @Test
    fun `a factor nobody entered stays version 1 until its own correct entry`() = runBlocking {
        val (enrolled, _) = enrolled()
        val pair = ecKey()
        enrolled.enroll(keyEnrollment(pair))
        val one = versions().keys.single()
        val two = enrolled.enroll(passphrase(2)).factor.id
        approvedRequired = true

        failTimes(vault(), 1)
        vault().unlock(keyUnlock(pair))
        assertEquals("a wrong passphrase and a key", mapOf(one to 1, two to 1), versions())

        vault().unlock(passphrase(2))
        assertEquals(mapOf(one to 1, two to 2), versions())

        vault().unlock(passphrase(1))
        assertEquals(mapOf(one to 2, two to 2), versions())
    }

    @Test
    fun `an unlock whose conversion fails opens nothing, is not counted and keeps the factor`() = runBlocking {
        enrolled()
        failTimes(vault(), 1)
        val counted = counter()
        val file = File(directoryOf(), "${versions().keys.single()}.json")
        val record = file.readText()
        approvedRequired = true
        val vault = vault()

        val platform = ApprovedPbkdf2.platform
        ApprovedPbkdf2.platform = { throw NoSuchAlgorithmException("example") }
        try {
            refused<ApprovedDerivationException> { vault.unlock(passphrase(1)) }
        } finally {
            ApprovedPbkdf2.platform = platform
        }
        assertEquals(record, file.readText())
        assertEquals("not derived", counted, counter())
        assertTrue(vault.isLocked())

        failOnceAt(records().size) { IOException("example") }
        refused<IOException> { vault.unlock(passphrase(1)) }
        assertEquals("not stored", counted, counter())
        assertTrue(vault.isLocked())

        vault.unlock(passphrase(1))
        assertEquals(listOf(2), versions().values.toList())
    }

    // --- Two sessions of one desktop at once ---

    @Test
    fun `two sessions that enroll one key at once enroll it once`() = runBlocking {
        val (first, _) = enrolled()
        val second = vault().apply { unlock(passphrase(1)) }
        repeat(ROUNDS) {
            val pair = ecKey()
            val results = atOnce({ first.enroll(keyEnrollment(pair)) }, { second.enroll(keyEnrollment(pair)) })
            assertTrue("$results", results.filterNotNull().single() is VaultKeyExistsException)
        }
        assertEquals(2 + ROUNDS, records().size)
    }

    @Test
    fun `two sessions that remove the last two factors at once leave one`() = runBlocking {
        val (first, _) = enrolled()
        val second = vault().apply { unlock(passphrase(1)) }
        repeat(ROUNDS) {
            val enrolled = first.status().factors.last().id
            val added = first.enroll(passphrase(2)).factor.id
            val results = atOnce({ first.removeFactor(enrolled) }, { second.removeFactor(added) })
            assertTrue("$results", results.filterNotNull().single() is VaultLastFactorException)
        }
        assertEquals(2, records().size)
    }

    @Test
    fun `failures of two sessions at once are all counted`() = runBlocking {
        limits = VaultUnlockLimits(maxAttempts = 100, lockoutDurationSeconds = 60)
        enrolled()
        val sessions = listOf(vault(), vault())

        coroutineScope {
            sessions.flatMap { session -> List(ROUNDS) { async(Dispatchers.IO) { failTimes(session, 1) } } }.awaitAll()
        }

        assertEquals(2 * ROUNDS, counter().failedAttempts)
    }

    /** Runs both calls at once; the failure of each, or null. */
    private suspend fun atOnce(vararg calls: suspend () -> Any): List<Throwable?> = coroutineScope {
        calls.map { call -> async(Dispatchers.IO) { runCatching { call() }.exceptionOrNull() } }.awaitAll()
    }

    // --- The gate for what has no session vault ---

    private suspend fun requireUnlocked(vault: PasswordVault? = null) {
        val gate = PasswordVaults(filesDir)
        if (vault == null) requirePasswordStoreUnlocked(gate)
        else withContext(SessionPasswordVault(vault)) { requirePasswordStoreUnlocked(gate) }
    }

    @Test
    fun `without a session vault the store is open until any desktop's vault has a factor`() = runBlocking {
        requireUnlocked()
        assertTrue(root.mkdir())
        requireUnlocked()
        // Neither is a desktop's vault.
        assertTrue(File(root, "example").mkdir())
        assertTrue(File(root, "AB".repeat(32)).mkdir())
        File(root, "example.json").writeText("[]")
        requireUnlocked()

        enrolled(OTHER_DESKTOP)

        refused<PasswordStoreLockedException> { requireUnlocked() }
        Unit
    }

    @Test
    fun `an interrupted first enrollment does not close the store`() = runBlocking {
        failOnceAt(1, ::Crash)
        refused<Crash> { vault().enroll(passphrase(1)) }

        requireUnlocked()
    }

    @Test
    fun `without a session vault, one that cannot be read closes the store`() = runBlocking {
        val directory = directoryOf()
        assertTrue(directory.mkdirs())
        File(directory, "example").writeText("")
        refused<PasswordVaultFactorsUnreadableException>("a foreign file") { requireUnlocked() }

        directory.deleteRecursively()
        directory.writeText("")
        refused<PasswordVaultFactorsUnreadableException>("a file for a directory") { requireUnlocked() }

        root.deleteRecursively()
        root.writeText("")
        refused<PasswordVaultFactorsUnreadableException>("a file for the root") { requireUnlocked() }
        Unit
    }

    @Test
    fun `vaults the process may not read close the store`() = runBlocking {
        enrolled()
        val directory = directoryOf()
        for (closed in listOf(root, directory, directory.listFiles().orEmpty().first())) {
            assertTrue(closed.setReadable(false, false))
            try {
                // Root reads it regardless; the cases above cover root.
                assumeFalse("running as root: permission bits are not enforced", closed.canRead())
                refused<PasswordVaultFactorsUnreadableException>(closed.name) { requireUnlocked() }
            } finally {
                closed.setReadable(true, false)
            }
        }
    }

    @Test
    fun `a session's own vault decides, whatever the others hold`() = runBlocking {
        val (open, _) = enrolled()

        requireUnlocked(open)
        requireUnlocked(vault(OTHER_DESKTOP))
        refused<PasswordStoreLockedException>("locked") { requireUnlocked(vault()) }
        refused<PasswordStoreLockedException>("not bound") { requireUnlocked(unboundVault()) }
        Unit
    }

    private companion object {
        /** The Noise static keys of two desktops. */
        val DESKTOP = ByteArray(32) { it.toByte() }
        val OTHER_DESKTOP = ByteArray(32) { (it + 1).toByte() }

        const val FACTOR_ID = "0123456789abcdef"
        val KEY_REF = VaultKeyRef("piv", "9d", null)

        /** Of a recovery code's form, and nobody's. */
        val WRONG_CODE = "A".repeat(32)

        const val ROUNDS = 10
    }
}
