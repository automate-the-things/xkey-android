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

import com.automatethethings.xkey.pin.Argon2KatVectors
import com.automatethethings.xkey.pin.Argon2MemoryException
import com.automatethethings.xkey.pin.PasswordKeyParams
import com.automatethethings.xkey.pin.PinHasher
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.encodings.OAEPEncoding
import org.bouncycastle.crypto.engines.RSABlindedEngine
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.util.BigIntegers
import org.bouncycastle.util.encoders.Hex
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Unit tests for [VaultKeyring]: the construction against fixed known answers,
 * each factor type through the disk and a fresh keyring, and what must not open.
 */
class VaultKeyringTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val root: File by lazy { File(folder.root, "vaults") }
    private val directory: File by lazy { File(root, SUBJECT) }

    /** The data key 40 41 .. 5f. */
    private val dek = ByteArray(32) { (0x40 + it).toByte() }

    private fun keyring(
        tenant: String = TENANT,
        subject: String = SUBJECT,
        at: Instant = NOW,
        derivation: CoroutineDispatcher = Dispatchers.Default,
        root: File = this.root,
        sync: (Path) -> Unit = VaultFiles::syncDirectory
    ) = VaultKeyring(root, tenant, subject, derivation, Clock.fixed(at, ZoneOffset.UTC), sync)

    /** Each directory synced through [recordSync], in order, with the names it held at that moment. */
    private val syncs = mutableListOf<Pair<File, Set<String>>>()

    private fun recordSync(directory: Path) {
        syncs += directory.toFile().let { it to it.list().orEmpty().toSet() }
    }

    private fun ascending(first: Int, size: Int) = ByteArray(size) { (first + it).toByte() }

    private fun passphrase(n: Int) = PasswordVaultCredential.Passphrase(fixtureSecret(n, 12))

    private fun enrollment(
        factor: String,
        publicKey: ByteArray? = null,
        certificate: ByteArray? = null,
        keyRef: VaultKeyRef? = null
    ) = PasswordVaultCredential.Key(factor, null, null, publicKey, certificate, keyRef, "example key")

    private fun certificate(pair: KeyPair, signature: String): ByteArray {
        val name = X500Name("CN=example.com")
        return JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(1000), name, pair.public)
            .build(JcaContentSignerBuilder(signature).build(pair.private)).encoded
    }

    /** The desktop's side of a key factor: the private key opens the stored challenge. */
    private fun openChallenge(pair: KeyPair, key: VaultFactorKey): ByteArray {
        val private = PrivateKeyFactory.createKey(pair.private.encoded)
        if (private !is ECPrivateKeyParameters) {
            return OAEPEncoding(RSABlindedEngine(), SHA256Digest(), SHA256Digest(), null).run {
                init(false, private)
                processBlock(key.challenge, 0, key.challenge.size)
            }
        }
        val z = ECDHBasicAgreement().run {
            init(private)
            BigIntegers.asUnsignedByteArray(fieldSize, calculateAgreement(PublicKeyFactory.createKey(key.challenge)))
        }
        val info = "xkms/staticpw/vault/v1/key-secret|ECDH-ES+HKDF-SHA256|${key.fingerprint}"
        return HKDFBytesGenerator(SHA256Digest()).run {
            init(HKDFParameters(z, null, info.toByteArray(Charsets.UTF_8)))
            ByteArray(32).also { generateBytes(it, 0, it.size) }
        }
    }

    private fun VaultFactorRecord.with(
        id: String = this.id,
        wrappedDek: ByteArray = this.wrappedDek,
        derivation: PasswordKeyParams? = this.derivation
    ) = VaultFactorRecord(id, type, label, createdAt, key, salt.takeIf { derivation == null }, wrappedDek, derivation)

    private fun JSONObject.members(): Map<String, Any?> = keys().asSequence().associateWith { opt(it) }

    private fun recordFile(id: String) = File(directory, "$id.json")

    private inline fun <reified T : Throwable> refused(what: String = "", crossinline block: suspend () -> Unit): T =
        assertThrows(what, T::class.java) { runBlocking { block() } }

    @Test
    fun `the key factor known answer is reproduced`() = runBlocking {
        val secret = ascending(0, 32)
        val salt = ascending(0, 16)

        val kek = VaultKeyring.keyFactorKek(secret, salt, FINGERPRINT)
        val wrapped = keyring().seal(kek, dek, FACTOR_ID, NONCE)

        assertEquals(KEY_FACTOR_KEK.replace(" ", ""), Hex.toHexString(kek))
        assertEquals(KEY_FACTOR_WRAP, Hex.toHexString(wrapped))
        val key = VaultFactorKey(
            FINGERPRINT,
            VaultKeySeal.ALGORITHM_ECDH,
            ByteArray(1),
            VaultKeySeal.check(secret),
            null,
            null
        )
        val record = VaultFactorRecord(FACTOR_ID, "piv", null, NOW, key, salt, wrapped)
        assertArrayEquals(dek, keyring().unwrap(record, PasswordVaultCredential.Key("piv", FINGERPRINT, secret)))
    }

    @Test
    fun `the recovery known answer is reproduced`() = runBlocking {
        val secret = ByteArray(32) { 'A'.code.toByte() }
        val salt = ascending(0, 16)

        val kek = VaultKeyring.recoveryKek(secret, salt)
        val wrapped = keyring().seal(kek, dek, FACTOR_ID, NONCE)

        assertEquals(RECOVERY_KEK.replace(" ", ""), Hex.toHexString(kek))
        assertEquals(RECOVERY_WRAP, Hex.toHexString(wrapped))
        val record = VaultFactorRecord(FACTOR_ID, "recovery", null, NOW, null, salt, wrapped)
        assertArrayEquals(dek, keyring().unwrapRecovery(record, secret))
    }

    @Test
    fun `the passphrase known answer is reproduced`() = runBlocking {
        val vector = Argon2KatVectors.named("vault-passphrase")

        val derivation = PasswordKeyParams.version1(vector.salt)

        assertEquals(PASSPHRASE_RECORD, derivation.text())
        val wrapped = keyring().seal(vector.tag, dek, FACTOR_ID, NONCE, derivation)

        assertEquals(PASSPHRASE_WRAP, Hex.toHexString(wrapped))
        val record = VaultFactorRecord(FACTOR_ID, "passphrase", null, NOW, null, null, wrapped, derivation)
        val credential = PasswordVaultCredential.Passphrase(vector.password)
        assertArrayEquals(dek, keyring().unwrap(record, credential))
    }

    @Test
    fun `a passphrase opens its wrap through the disk, and another does not`() = runBlocking {
        val enrolled = PasswordVaultCredential.Passphrase(passphrase(1).passphraseBytes, "example label")
        keyring().run { put(wrap(dek, enrolled)) }

        val record = keyring().list().single()

        assertEquals("passphrase", record.type)
        assertEquals("example label", record.label)
        assertEquals(NOW, record.createdAt)
        assertNull(record.key)
        assertArrayEquals(dek, keyring().unwrap(record, passphrase(1)))
        refused<VaultCredentialRejectedException> { keyring().unwrap(record, passphrase(2)) }
        val stored = JSONObject(recordFile(record.id).readText()).getJSONObject("derivation")
        assertEquals(listOf(3, 65536, 4), listOf("time", "memory_kib", "threads").map(stored::getInt))
        assertStoredWithout(record.id, enrolled.passphraseBytes, dek)
    }

    @Test
    fun `a passphrase factor stores its derivation`() = runBlocking {
        val records = List(2) { keyring().run { wrap(dek, passphrase(1)).also { put(it) } } }

        val salts = records.map { record ->
            val stored = JSONObject(recordFile(record.id).readText())
            assertEquals(setOf("id", "type", "created_at", "derivation", "wrapped_dek"), stored.members().keys)
            val derivation = stored.getJSONObject("derivation")
            val salt = derivation.getString("salt")
            assertEquals(32, Base64.getDecoder().decode(salt).size)
            val expected = mapOf(
                "version" to 1,
                "algorithm" to "Argon2id",
                "salt" to salt,
                "time" to 3,
                "memory_kib" to 65536,
                "threads" to 4,
                "key_length" to 32
            )
            assertEquals(expected, derivation.members())
            salt
        }
        assertNotEquals("each factor has a salt of its own", salts[0], salts[1])

        // The other factors keep their salt and have no derivation.
        val others = listOf(
            keyring().wrap(dek, enrollment("piv", publicKey = EC.public.encoded)),
            keyring().wrapRecovery(dek, ByteArray(32))
        )
        for (record in others) {
            keyring().put(record)
            val stored = JSONObject(recordFile(record.id).readText())
            assertEquals(16, Base64.getDecoder().decode(stored.getString("salt")).size)
            assertFalse(record.type, stored.has("derivation"))
        }
    }

    @Test
    fun `a wrap whose derivation is changed does not open`() = runBlocking {
        val vector = Argon2KatVectors.named("vault-passphrase")
        val credential = PasswordVaultCredential.Passphrase(vector.password)
        val derivation = PasswordKeyParams.version1(vector.salt)
        val other = PasswordKeyParams.version1(ByteArray(32) { 7 })
        fun sealed(over: PasswordKeyParams?) = keyring().seal(vector.tag, dek, FACTOR_ID, NONCE, over)
        val record = VaultFactorRecord(FACTOR_ID, "passphrase", null, NOW, null, null, sealed(derivation), derivation)
        assertArrayEquals(dek, keyring().unwrap(record, credential))

        // The key is the right one each time: only the additional data differs.
        for (over in listOf(null, other)) {
            refused<VaultCredentialRejectedException>("sealed over ${over?.text()}") {
                keyring().unwrap(record.with(wrappedDek = sealed(over)), credential)
            }
        }
        refused<VaultCredentialRejectedException>("another salt") {
            keyring().unwrap(record.with(derivation = other), credential)
        }

        fun changed(name: String, value: Any) = "derivation" to JSONObject(derivation.text()).put(name, value)
        assertUnreadable(record, listOf(changed("time", 2), changed("memory_kib", 1024), changed("threads", 1)))
    }

    @Test
    fun `each key factor opens with the secret its private key recovers`() = runBlocking {
        val ref = VaultKeyRef("pkcs11", "01", null)
        val cases = listOf(
            EC to enrollment("piv", publicKey = EC.public.encoded, keyRef = ref),
            RSA to enrollment("piv", certificate = certificate(RSA, "SHA256withRSA")),
            EC to enrollment("certificate", certificate = certificate(EC, "SHA256withECDSA")),
            EC to enrollment("tpm", publicKey = EC.public.encoded),
            RSA to enrollment("tpm", publicKey = RSA.public.encoded, keyRef = ref)
        )
        for ((pair, credential) in cases) {
            val what = "${credential.factor} ${pair.public.algorithm}"
            val id = keyring().run { wrap(dek, credential).also { put(it) }.id }

            val record = keyring().list().single { it.id == id }
            val key = checkNotNull(record.key)
            val secret = openChallenge(pair, key)

            assertEquals(what, credential.factor, record.type)
            assertEquals(what, "example key", record.label)
            assertEquals(what, credential.keyRef, key.ref)
            assertEquals(what, if (credential.certificate != null) "CN=example.com" else null, key.certificateSubject)
            assertArrayEquals(what, VaultKeySeal.check(secret), key.check)
            fun unlock(value: ByteArray, fingerprint: String = key.fingerprint, factor: String = record.type) =
                PasswordVaultCredential.Key(factor, fingerprint, value)
            assertArrayEquals(what, dek, keyring().unwrap(record, unlock(secret)))
            for (wrong in listOf(
                unlock(ByteArray(32)),
                unlock(secret, fingerprint = FINGERPRINT),
                unlock(secret, factor = if (record.type == "tpm") "piv" else "tpm")
            )) {
                refused<VaultCredentialRejectedException>(what) { keyring().unwrap(record, wrong) }
            }
            assertStoredWithout(id, secret, dek)
        }
    }

    @Test
    fun `a recovery code opens its wrap through the disk, and another does not`() = runBlocking {
        val code = VaultRecoveryCode.generate()
        val secret = VaultRecoveryCode.normalize(code)
        keyring().run { put(wrapRecovery(dek, secret)) }

        val record = keyring().list().single()

        assertEquals("recovery", record.type)
        assertArrayEquals(dek, keyring().unwrapRecovery(record, VaultRecoveryCode.normalize(code)))
        refused<VaultCredentialRejectedException> {
            keyring().unwrapRecovery(record, VaultRecoveryCode.normalize(VaultRecoveryCode.generate()))
        }
        refused<VaultCredentialRejectedException> { keyring().unwrap(record, passphrase(1)) }
        assertStoredWithout(record.id, secret, dek)
        assertFalse(recordFile(record.id).readText().contains(String(code)))
    }

    /** No [secrets] in the record of [id], as text, base64 or hex. */
    private fun assertStoredWithout(id: String, vararg secrets: ByteArray) {
        val stored = String(recordFile(id).readBytes(), Charsets.ISO_8859_1)
        for (secret in secrets) {
            assertFalse(stored.contains(String(secret, Charsets.ISO_8859_1)))
            assertFalse(stored.contains(Base64.getEncoder().encodeToString(secret)))
            assertFalse(stored.contains(Hex.toHexString(secret), ignoreCase = true))
        }
    }

    @Test
    fun `a tampered or moved wrap does not open`() = runBlocking {
        val secret = VaultRecoveryCode.normalize(VaultRecoveryCode.generate())
        val record = keyring().wrapRecovery(dek, secret)

        for (index in listOf(0, 12, record.wrappedDek.size - 1)) {
            val tampered = record.wrappedDek.clone().also { it[index] = (it[index].toInt() xor 1).toByte() }
            refused<VaultCredentialRejectedException>("byte $index") {
                keyring().unwrapRecovery(record.with(wrappedDek = tampered), secret)
            }
        }
        refused<VaultCredentialRejectedException> { keyring().unwrapRecovery(record.with(id = FACTOR_ID), secret) }
        refused<VaultCredentialRejectedException> { keyring(tenant = "tenant-b").unwrapRecovery(record, secret) }
        refused<VaultCredentialRejectedException> { keyring(subject = "cd".repeat(32)).unwrapRecovery(record, secret) }
        assertArrayEquals(dek, keyring().unwrapRecovery(record, secret))
    }

    @Test
    fun `every wrap has its own id, salt and nonce`() = runBlocking {
        val secret = VaultRecoveryCode.normalize(VaultRecoveryCode.generate())
        val first = keyring().wrapRecovery(dek, secret)
        val second = keyring().wrapRecovery(dek, secret)

        assertNotEquals(first.id, second.id)
        assertFalse(first.salt.contentEquals(second.salt))
        assertFalse(first.wrappedDek.copyOf(12).contentEquals(second.wrappedDek.copyOf(12)))
    }

    @Test
    fun `a credential that cannot be enrolled or opened is invalid`() = runBlocking {
        val passkey = PasswordVaultCredential.Passkey(ByteArray(16), ByteArray(32), ByteArray(32), "example.com")
        val bareKey = EC.public.encoded
        val record = keyring().wrap(dek, enrollment("piv", publicKey = bareKey))

        refused<VaultCredentialInvalidException> { keyring().wrap(dek, passkey) }
        refused<VaultCredentialInvalidException> { keyring().unwrap(record, passkey) }
        refused<VaultCredentialInvalidException> { keyring().wrap(dek, enrollment("certificate", publicKey = bareKey)) }
        refused<VaultCredentialInvalidException> { keyring().wrap(dek, enrollment("recovery", publicKey = bareKey)) }
        refused<VaultCredentialInvalidException> { keyring().wrap(dek, enrollment("piv")) }
        refused<VaultCredentialInvalidException> { keyring().unwrap(record, enrollment("piv", publicKey = bareKey)) }
        refused<IllegalArgumentException> { keyring().wrapRecovery(dek, ByteArray(20)) }
        refused<IllegalArgumentException> { keyring().wrapRecovery(ByteArray(16), ByteArray(32)) }
        Unit
    }

    @Test
    fun `factors list oldest first, then by id, and are replaced and removed`() = runBlocking {
        assertEquals(emptyList<VaultFactorRecord>(), keyring().list())
        val template = keyring().wrapRecovery(dek, ByteArray(32))
        fun record(id: String, at: Instant) =
            VaultFactorRecord(id, "recovery", null, at, null, template.salt, template.wrappedDek)
        val oldest = record("ff".repeat(8), NOW)
        val low = record("00".repeat(8), NOW.plusNanos(1))
        val high = record("11".repeat(8), NOW.plusNanos(1))

        for (record in listOf(high, low, oldest, high)) keyring().put(record)

        assertEquals(listOf(oldest.id, low.id, high.id), keyring().list().map { it.id })
        assertEquals(3, directory.list()?.size)
        assertEquals(emptyList<VaultFactorRecord>(), keyring(subject = "cd".repeat(32)).list())
        assertTrue(keyring().remove(low.id))
        assertFalse(keyring().remove(low.id))
        assertEquals(listOf(oldest.id, high.id), keyring().list().map { it.id })
        keyring().run { list().forEach { remove(it.id) } }
        assertEquals(emptyList<VaultFactorRecord>(), keyring().list())
    }

    @Test
    fun `a leftover temporary file is not a factor`() = runBlocking {
        val record = keyring().wrapRecovery(dek, ByteArray(32))
        directory.mkdirs()
        File(directory, "${record.id}.json.tmp").writeText("{")

        assertEquals(emptyList<VaultFactorRecord>(), keyring().list())
        keyring().put(record)
        assertEquals(listOf("${record.id}.json"), directory.list()?.toList())
    }

    @Test
    fun `every put syncs the directories above the record, then the record's own after the rename`() = runBlocking {
        val record = keyring().wrapRecovery(dek, ByteArray(32))
        val expected = listOf(
            folder.root to setOf(root.name),
            root to setOf(SUBJECT),
            directory to setOf("${record.id}.json")
        )

        keyring(sync = ::recordSync).put(record)
        assertEquals(expected, syncs)

        // A crash may have cut the first put short of a sync: the next one repeats them all.
        syncs.clear()
        keyring(sync = ::recordSync).put(record)
        assertEquals(expected, syncs)
    }

    @Test
    fun `a put syncs the parent of every directory it made`() = runBlocking {
        val deep = File(folder.root, "a/b/vaults")

        keyring(root = deep, sync = ::recordSync).put(keyring().wrapRecovery(dek, ByteArray(32)))

        assertEquals(
            listOf(folder.root, File(folder.root, "a"), File(folder.root, "a/b"), deep, File(deep, SUBJECT)),
            syncs.map { it.first }
        )
    }

    @Test
    fun `a removal unlinks the record and its own leftover, then syncs`() = runBlocking {
        val record = keyring().wrapRecovery(dek, ByteArray(32))
        val other = "$FACTOR_ID.json.tmp"
        assertFalse(keyring(sync = ::recordSync).remove(record.id))
        assertEquals("nothing to sync", emptyList<Any>(), syncs)

        keyring().put(record)
        File(directory, "${record.id}.json.tmp").writeText("{")
        File(directory, other).writeText("{")

        assertTrue(keyring(sync = ::recordSync).remove(record.id))
        assertEquals(listOf(directory to setOf(other)), syncs)

        // Only the record counts as a factor, and a removal is synced even when it is gone already.
        assertFalse(keyring(sync = ::recordSync).remove(FACTOR_ID))
        assertFalse(keyring(sync = ::recordSync).remove(FACTOR_ID))
        assertEquals(listOf(setOf(other), emptySet(), emptySet()), syncs.map { it.second })
    }

    @Test
    fun `a failed sync reaches the caller, and the call can be repeated`() = runBlocking {
        val record = keyring().wrapRecovery(dek, ByteArray(32))
        for (failing in listOf(folder.root, root, directory)) {
            val error = refused<IOException>("put, ${failing.name}") {
                keyring(sync = { if (it.toFile() == failing) throw IOException("no sync") }).put(record)
            }
            assertEquals("no sync", error.message)
            assertEquals(failing == directory, recordFile(record.id).exists())
        }
        keyring(sync = ::recordSync).put(record)
        assertEquals(record.id, keyring().list().single().id)

        val error = refused<IOException>("remove") { keyring(sync = { throw IOException("no sync") }).remove(record.id) }
        assertEquals("no sync", error.message)
        syncs.clear()
        assertFalse(keyring(sync = ::recordSync).remove(record.id))
        assertEquals(listOf(directory to emptySet<String>()), syncs)
    }

    @Test
    fun `the default sync takes a directory and refuses a missing one`() {
        VaultFiles.syncDirectory(folder.root.toPath())

        assertThrows(NoSuchFileException::class.java) { VaultFiles.syncDirectory(root.toPath()) }
    }

    @Test
    fun `a malformed subject or factor id is refused before any file access`() = runBlocking {
        for (subject in listOf("", "ab", "AB".repeat(32), "../" + "ab".repeat(32), "ab".repeat(32) + "\n")) {
            assertThrows(subject, IllegalArgumentException::class.java) { keyring(subject = subject) }
        }
        assertThrows(IllegalArgumentException::class.java) { keyring(tenant = "") }
        val record = keyring().wrapRecovery(dek, ByteArray(32))
        for (id in listOf("", "..", "0011", "AABBCCDDEEFF0011", "../0011223344556", "$FACTOR_ID\n")) {
            refused<IllegalArgumentException>(id) { keyring().remove(id) }
            refused<IllegalArgumentException>(id) { keyring().put(record.with(id = id)) }
        }
        assertFalse(root.exists())
    }

    /** Stores each edit of [record]'s JSON in turn; none may read as a factor, or as none. */
    private suspend fun assertUnreadable(record: VaultFactorRecord, edits: List<Pair<String, Any?>>) {
        keyring().put(record)
        val file = recordFile(record.id)
        val whole = file.readText()
        for ((name, value) in edits) {
            file.writeText(JSONObject(whole).apply { if (value == null) remove(name) else put(name, value) }.toString())
            val error = refused<PasswordVaultFactorsUnreadableException>("$name = $value") { keyring().list() }
            val messages = generateSequence<Throwable>(error) { it.cause }.joinToString { it.message.orEmpty() }
            assertFalse(messages, messages.contains(Base64.getEncoder().encodeToString(record.wrappedDek)))
        }
        file.writeText(whole)
        assertEquals(record.id, keyring().list().single().id)
        assertTrue(keyring().remove(record.id))
    }

    @Test
    fun `an incomplete or malformed record is unreadable, never no factor`() = runBlocking {
        val short = Base64.getEncoder().encodeToString(ByteArray(15))
        fun malformed(name: String) = listOf(name to null, name to "", name to "?", name to 7, name to JSONObject.NULL)
        val common = listOf("id", "type", "created_at", "wrapped_dek").flatMap(::malformed) +
            listOf("wrapped_dek" to short, "id" to FACTOR_ID, "label" to 7, "type" to "passkey")
        val salt = malformed("salt") + ("salt" to short)

        val record = keyring().wrap(dek, passphrase(1))
        val costs = listOf("version" to 1, "time" to 3, "memory_kib" to 65536, "threads" to 4, "key_length" to 32)
            .flatMap { (name, cost) -> listOf(name to null, name to cost + 1, name to cost.toString()) }
        val derivations = (salt + malformed("algorithm") + costs + ("argon_time" to 3)).map { (name, value) ->
            val derivation = JSONObject(checkNotNull(record.derivation).text())
            "derivation" to derivation.apply { if (value == null) remove(name) else put(name, value) }
        }
        assertUnreadable(record, common + malformed("derivation") + ("derivation" to JSONObject()) + derivations)

        val key = listOf("key_fingerprint", "key_algorithm", "key_challenge", "key_check")
            .flatMap { listOf(it to null, it to "?", it to 7) } +
            listOf("key_check" to short, "key_ref" to "slot", "certificate_subject" to 7)
        assertUnreadable(keyring().wrap(dek, enrollment("piv", publicKey = EC.public.encoded)), common + salt + key)

        assertUnreadable(keyring().wrapRecovery(dek, ByteArray(32)), common + salt)
    }

    @Test
    fun `a challenge its key's algorithm cannot have made is unreadable`() = runBlocking {
        fun challenge(bytes: ByteArray) = "key_challenge" to Base64.getEncoder().encodeToString(bytes)
        val ecdh = keyring().wrap(dek, enrollment("piv", publicKey = EC.public.encoded))
        assertUnreadable(
            ecdh,
            listOf(
                challenge(ByteArray(91) { 7 }),
                challenge(RSA.public.encoded),
                challenge(checkNotNull(ecdh.key).challenge + 0.toByte()),
                "key_algorithm" to VaultKeySeal.ALGORITHM_RSA
            )
        )
        val rsa = keyring().wrap(dek, enrollment("tpm", publicKey = RSA.public.encoded))
        assertUnreadable(
            rsa,
            listOf(challenge(ByteArray(255) { 7 }), "key_algorithm" to VaultKeySeal.ALGORITHM_ECDH)
        )
    }

    @Test
    fun `the records of every kind of key load`() = runBlocking {
        val pairs = listOf("secp256r1", "secp384r1", "secp521r1").map { curve ->
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()
        } + RSA
        val ids = pairs.map { pair ->
            keyring().run { wrap(dek, enrollment("piv", publicKey = pair.public.encoded)).also { put(it) }.id }
        }

        assertEquals(ids.toSet(), keyring().list().map { it.id }.toSet())
    }

    @Test
    fun `a passphrase under the minimum is refused before any derivation`() = runBlocking {
        fun credential(text: String) = PasswordVaultCredential.Passphrase(text.toByteArray())
        var derivations = 0
        val generate = PinHasher.generator
        try {
            PinHasher.generator = { _, input, out ->
                derivations++
                input.copyInto(out)
            }
            val short = fixtureSecret(1).take(7)
            val refusal = refused<VaultCredentialInvalidException> { keyring().wrap(dek, credential(short)) }
            assertEquals("passphrase must be at least 8 UTF-8 bytes", refusal.message)
            assertEquals(0, derivations)

            // Bytes count, not characters.
            for (text in listOf(fixtureSecret(1).take(8), "é".repeat(4))) {
                val record = keyring().wrap(dek, credential(text))
                assertArrayEquals(dek, keyring().unwrap(record, credential(text)))
            }
            assertEquals(4, derivations)
            val record = keyring().wrap(dek, passphrase(1))
            refused<VaultCredentialRejectedException>("an unlock has no minimum") {
                keyring().unwrap(record, credential(short))
            }
        } finally {
            PinHasher.generator = generate
        }
        Unit
    }

    @Test
    fun `a file that is not a whole record under its own name is unreadable`() = runBlocking {
        val record = keyring().wrapRecovery(dek, ByteArray(32))
        keyring().put(record)
        val file = recordFile(record.id)
        val whole = file.readText()
        for (size in listOf(0, 1, whole.length / 2, whole.length - 1)) {
            file.writeText(whole.take(size))
            refused<PasswordVaultFactorsUnreadableException>("$size bytes") { keyring().list() }
        }
        assertTrue(file.delete())
        for (name in listOf("$FACTOR_ID.json", "${record.id}.txt", record.id)) {
            val other = File(directory, name).apply { writeText(whole) }
            refused<PasswordVaultFactorsUnreadableException>(name) { keyring().list() }
            assertTrue(other.delete())
        }
        assertTrue(file.mkdir())
        refused<PasswordVaultFactorsUnreadableException>("a directory") { keyring().list() }
        assertTrue(file.delete() && directory.delete())
        directory.writeText(whole)
        refused<PasswordVaultFactorsUnreadableException>("no directory") { keyring().list() }
        Unit
    }

    @Test
    fun `a record followed by anything but whitespace, or not UTF-8, is unreadable`() = runBlocking {
        val template = keyring().wrapRecovery(dek, ByteArray(32))
        val record = template.run { VaultFactorRecord(id, type, "example label", createdAt, key, salt, wrappedDek) }
        keyring().put(record)
        val file = recordFile(record.id)
        val whole = file.readBytes()

        for (tail in listOf("x", "{}", " {}", ",", "]", "\"", "# x", "// x", "\u0000", "\u0000\u0000\u0000", "\n\u0000")) {
            file.writeBytes(whole + tail.toByteArray())
            refused<PasswordVaultFactorsUnreadableException>("followed by $tail") { keyring().list() }
        }
        val label = String(whole, Charsets.UTF_8).indexOf("example label")
        // A byte UTF-8 never uses, a lone continuation byte, and a character cut short.
        for (bad in listOf(0xff, 0x80, 0xc3)) {
            file.writeBytes(whole.clone().also { it[label] = bad.toByte() })
            refused<PasswordVaultFactorsUnreadableException>("byte $bad") { keyring().list() }
        }
        for (tail in listOf(" ", "\n", " \t\r\n")) {
            file.writeBytes(whole + tail.toByteArray())
            assertEquals("example label", keyring().list().single().label)
        }
    }

    @Test
    fun `only the temporary file of a put is passed over, and nothing is deleted`() = runBlocking {
        val record = keyring().wrapRecovery(dek, ByteArray(32))
        keyring().put(record)
        val whole = recordFile(record.id).readText()
        val leftover = "$FACTOR_ID.json.tmp"

        for (name in listOf(".tmp", "foo.tmp", "$FACTOR_ID.tmp", "AABBCCDDEEFF0011.json.tmp", "$leftover.tmp")) {
            val entry = File(directory, name).apply { writeText(whole) }
            refused<PasswordVaultFactorsUnreadableException>(name) { keyring().list() }
            assertTrue(name, entry.delete())
        }
        val entry = File(directory, leftover)
        assertTrue(entry.mkdir())
        refused<PasswordVaultFactorsUnreadableException>("a directory") { keyring().list() }
        assertTrue(entry.delete())
        Files.createSymbolicLink(entry.toPath(), recordFile(record.id).toPath())
        refused<PasswordVaultFactorsUnreadableException>("a link") { keyring().list() }
        assertTrue(entry.delete())

        entry.writeText("{")
        assertEquals(record.id, keyring().list().single().id)
        assertTrue(entry.exists())
    }

    @Test
    fun `a temporary file that is gone when it is looked up is passed over, a record is not`() {
        val gone = directory.toPath()

        assertTrue(keyring().isLeftover(gone.resolve("$FACTOR_ID.json.tmp")))
        assertFalse(keyring().isLeftover(gone.resolve("$FACTOR_ID.json")))
    }

    @Test
    fun `a passphrase key is derived on the given dispatcher and zeroed on every path`() = runBlocking {
        val dispatched = AtomicInteger()
        val derivation = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                dispatched.incrementAndGet()
                Dispatchers.Default.dispatch(context, block)
            }
        }
        val keks = mutableListOf<ByteArray>()
        val generate = PinHasher.generator
        try {
            // Not Argon2: only what becomes of the output is under test.
            PinHasher.generator = { _, input, out ->
                input.copyInto(out)
                keks += out
            }
            val keyring = keyring(derivation = derivation)
            val record = keyring.wrap(dek, passphrase(1))
            assertEquals(1, dispatched.get())
            assertArrayEquals(dek, keyring.unwrap(record, passphrase(1)))
            assertEquals(2, dispatched.get())
            refused<VaultCredentialRejectedException> { keyring.unwrap(record, passphrase(2)) }
            assertEquals(3, keks.size)
            assertTrue(keks.all { kek -> kek.all { it == 0.toByte() } })

            PinHasher.generator = { _, _, _ -> throw OutOfMemoryError() }
            refused<Argon2MemoryException> { keyring.wrap(dek, passphrase(1)) }
            refused<Argon2MemoryException> { keyring.unwrap(record, passphrase(1)) }
        } finally {
            PinHasher.generator = generate
        }
        assertArrayEquals("the caller's key is left alone", ByteArray(32) { (0x40 + it).toByte() }, dek)
    }

    private companion object {
        const val TENANT = "tenant-a"
        val SUBJECT = "ab".repeat(32)
        const val FACTOR_ID = "0011223344556677"
        val NOW: Instant = Instant.parse("2026-01-02T03:04:05Z")

        /** The nonce a0 a1 .. ab of the known answers. */
        val NONCE = ByteArray(12) { (0xa0 + it).toByte() }

        const val FINGERPRINT = "412ae803cfb9f0eda9249822d5d7930c3b8befb5188d7b3281a5b6fb45fe414a"
        const val KEY_FACTOR_KEK = "f1f50406 35c620e7 60c7bd58 0c2bd065 3d9bb7f8 fea26a79 4ff12516 ec755706"
        const val KEY_FACTOR_WRAP =
            "a0a1a2a3a4a5a6a7a8a9aaab4efb21305533d9ac08b5d850e3fcd3b5a04b6b7a1e11afc787f8c32ad7344548b0d0b39a4ffd9ea3cd052763508bb675"
        const val RECOVERY_KEK = "2bc42c22 6b3f634b 1f9f331c 977fdf24 a1c749ed 44fa8d5c f316ce21 e51eda1a"
        const val RECOVERY_WRAP =
            "a0a1a2a3a4a5a6a7a8a9aaab741e4c0de286202ac2565726a8799ef44eaf9ed1ceeff71661cdcf17030f8869cd518c30436826e2f799d9198b6363e8"
        const val PASSPHRASE_RECORD =
            """{"version":1,"algorithm":"Argon2id","salt":"paWlpaWlpaVaWlpaWlpaWg==","time":3,"memory_kib":65536,"threads":4,"key_length":32}"""
        const val PASSPHRASE_WRAP =
            "a0a1a2a3a4a5a6a7a8a9aaab859b4d16ca84c04f9848a737ba9f2296419f7d19a200a5ce7092c5b12a54ee91434ff7078531a8cf195282487c6aaab3"

        val EC: KeyPair by lazy {
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        }
        val RSA: KeyPair by lazy { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() }
    }
}
