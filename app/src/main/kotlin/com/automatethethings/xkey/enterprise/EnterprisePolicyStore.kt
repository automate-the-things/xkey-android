package com.automatethethings.xkey.enterprise

import android.content.Context
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.policy.CanonicalJson
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.JsonString
import com.automatethethings.xkey.policy.PolicyPayload
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.KeyStoreException
import java.time.Clock
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.bouncycastle.util.encoders.Hex

/** Where the store reports each apply, refusal and key rotation. */
interface PolicyAuditSink {
    /** [origin] names who delivered the policy (a pushing desktop's key hex), when the carrier knows. */
    fun applied(
        serial: Long,
        orgId: String,
        source: PolicySourceKind,
        keyId: String,
        origin: String? = null,
    )

    fun refused(
        reason: RefusalReason,
        source: PolicySourceKind,
        serial: Long?,
        origin: String? = null,
    )

    /**
     * As the other [refused], with [keyId], the retired key of a
     * [RefusalReason.RETIRED_KEY], null for every other reason. The store and
     * [PolicyIntake] report a refusal by the store here, once. [Default]
     * writes the id to the audit log; a sink with no use for it may leave this
     * body in place.
     */
    fun refused(
        reason: RefusalReason,
        source: PolicySourceKind,
        serial: Long?,
        origin: String?,
        keyId: String?,
    ) = refused(reason, source, serial, origin)

    fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long)

    /**
     * A managed pin replaced the stored pin [fromKeyId] with [toKeyId].
     * [Default] writes it to the audit log; a sink with no use for it may
     * leave this empty body in place.
     */
    fun pinReplaced(fromKeyId: String, toKeyId: String, serial: Long, source: PolicySourceKind) = Unit

    /** The app's audit log. */
    object Default : PolicyAuditSink {
        override fun applied(
            serial: Long,
            orgId: String,
            source: PolicySourceKind,
            keyId: String,
            origin: String?,
        ) = AuditLogger.logPolicyApplied(serial, orgId, source.name, keyId, origin)

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
        ) = refused(reason, source, serial, origin, keyId = null)

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
            keyId: String?,
        ) = AuditLogger.logPolicyRefused(reason.name, source.name, serial, origin, keyId)

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) =
            AuditLogger.logPolicyKeyRotated(fromKeyId, toKeyId, serial)

        override fun pinReplaced(fromKeyId: String, toKeyId: String, serial: Long, source: PolicySourceKind) =
            AuditLogger.logPolicyPinReplaced(fromKeyId, toKeyId, serial, source.name)
    }
}

/** The outcome of [EnterprisePolicyStore.applyPolicy]. */
sealed interface ApplyResult {
    /** [policy] is now in force; [rotated] when it moved the pinned signing key. */
    data class Applied(val policy: PolicyPayload, val rotated: Boolean) : ApplyResult

    /** Nothing changed; [reason] says why. */
    data class Refused(val reason: RefusalReason) : ApplyResult

    /** The bytes are the policy already in force: nothing written, nothing logged. */
    data object Unchanged : ApplyResult
}

/**
 * The security officer policy in force, with its signing key pin and its
 * anti-rollback serial and the ids of the keys the pin has moved away from,
 * kept in one app-private file.
 *
 * The file is sealed with AES-256-GCM under an Android Keystore key of its
 * own, a new one for each write ([KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX]
 * and the write's generation); the previous key is deleted once the new
 * record is in place, so a saved copy of an older record no longer opens.
 * The keys are not made through the app data
 * key layer of [KeystoreAeadCipher]: that layer opens nothing while the app is
 * sealed, and the policy must stay readable and in force while the app is
 * sealed and at boot. The pin and the serial are inside the sealed record;
 * the serial and the key's generation are also in the file's clear header
 * and bound to the seal as associated data.
 *
 * There is no way to clear the store: a policy is removed only by wiping the
 * app (clear data or uninstall), which deletes the file and its key.
 *
 * @param file The sealed record.
 * @param clock The clock a policy's validity window is checked against.
 * @param audit Where each apply, refusal and key rotation is reported.
 * @param aliasPrefix What the alias of each of the store's keys starts with.
 *   The app has one, [KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX]; a
 *   test on a device gives another, so it neither reads nor deletes the app's
 *   keys. Neither of two prefixes in use may begin with the other.
 * @param monotonicMillis Milliseconds from a fixed but arbitrary start, which
 *   limit how often an unreadable record is read again. Unlike [clock], it
 *   never goes back and no change of the phone's time moves it. It may stand
 *   still while the phone sleeps, which only makes the pause between two reads
 *   longer.
 */
class EnterprisePolicyStore internal constructor(
    private val file: File,
    private val clock: Clock,
    private val audit: PolicyAuditSink,
    private val aliasPrefix: String,
    private val monotonicMillis: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    /** The store kept in [file], under the app's own key names. */
    constructor(
        file: File,
        clock: Clock = Clock.systemUTC(),
        audit: PolicyAuditSink = PolicyAuditSink.Default,
    ) : this(file, clock, audit, KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX)

    /** The store kept at [FILE_NAME] in [context]'s files directory. */
    constructor(
        context: Context,
        clock: Clock = Clock.systemUTC(),
        audit: PolicyAuditSink = PolicyAuditSink.Default,
    ) : this(File(context.filesDir, FILE_NAME), clock, audit)

    /**
     * What the sealed record holds. [retiredKeyIds] are the
     * [PinnedKey.keyId]s of every key the pin has moved away from, never the
     * pinned key's own. No entry is ever dropped.
     */
    private class Record(
        val pin: PinnedKey,
        val serial: Long,
        val envelope: ByteArray,
        val policy: PolicyPayload,
        val retiredKeyIds: Set<String>,
    )

    private sealed interface Loaded {
        data object Empty : Loaded
        class Ok(val record: Record) : Loaded
        data object Broken : Loaded
    }

    /** Shared by every store on this file, so one apply at a time reads and writes it. */
    private val mutex = lockOf(file)

    /** The Keystore [keyStore] opened; used only under [mutex]. */
    private var openedKeyStore: KeyStore? = null

    /** When the last [load] started, by [monotonicMillis], or null before the first; used only under [mutex]. */
    private var lastLoadAt: Long? = null

    /** Opened on first use, inside [load], so a Keystore that fails reads as unreadable. */
    private val keyStore: KeyStore
        get() = openedKeyStore
            ?: KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }.also { openedKeyStore = it }

    /**
     * The result of the last [load]. A new store takes the lock if it is free
     * and reads the record. It does not wait for another store on this file:
     * it then starts as [Loaded.Broken] with no read made, so its next use
     * reads at once ([readAgainIfUnreadable]).
     */
    private var loaded: Loaded = if (mutex.tryLock()) {
        try {
            load()
        } finally {
            mutex.unlock()
        }
    } else {
        Loaded.Broken
    }

    private val state = MutableStateFlow(effectiveOf(loaded))

    /**
     * The policy in force: [EffectivePolicy.None] when none was ever applied,
     * [EffectivePolicy.Unreadable] when the record exists but does not open
     * or parse, or was not read yet because another store on the file held the
     * lock (fail closed: never [EffectivePolicy.None]). An applied policy
     * stays in force after it expires.
     */
    val effectivePolicy: StateFlow<EffectivePolicy> = state.asStateFlow()

    /**
     * Reads the record again, with the Keystore opened anew, if the last read
     * failed and started at least [READ_AGAIN_AFTER_MS] ago, or for the first
     * time if this store has not read it yet: a Keystore that
     * failed once must not leave the policy unreadable for the life of the
     * process, and a damaged record, which fails again and stays
     * [EffectivePolicy.Unreadable], must not be read at every use. Never
     * waits: it does nothing while another thread reads the record or an
     * apply, which reads the record itself, holds the lock.
     */
    internal fun readAgainIfUnreadable() {
        if (state.value != EffectivePolicy.Unreadable || !mutex.tryLock()) return
        try {
            if (loaded != Loaded.Broken) return
            val last = lastLoadAt
            if (last != null && monotonicMillis() - last < READ_AGAIN_AFTER_MS) return
            loaded = load()
            state.value = effectiveOf(loaded)
        } finally {
            mutex.unlock()
        }
    }

    /**
     * Verifies [bytes] against the stored pin and serial at the clock's now
     * ([PolicyEnvelopeVerifier.verify]) and, when accepted, stores the new pin
     * (the policy's next key if it names one, else its signing key), its
     * serial, [bytes] and the ids of every retired key in one atomic write.
     *
     * A key is retired when the pin moves from it, by a policy's next key or
     * by a managed pin that names another key, and does not come back: a
     * policy signed by it, or naming it as the next key, is refused
     * [RefusalReason.RETIRED_KEY] and the record stays as it is.
     *
     * A [managedPin], when present, is authoritative and replaces a stored pin
     * that differs from it; without one, [offeredKey] counts only on first
     * import (no stored pin). Then it must be the key [managedName] names, if
     * it names one. The name is read only for a first import, under the lock
     * and after the record, so it is the one that holds when the key is pinned.
     *
     * Bytes identical to the policy in force are [ApplyResult.Unchanged],
     * with no write and no audit entry, so a carrier may deliver the same
     * policy at every start. While the store is unreadable every apply is
     * refused ([RefusalReason.STORE_UNREADABLE]) and nothing is written.
     *
     * Every store on the same file in this process shares one lock, and each
     * apply re-reads the record under it, so a store that loaded an older
     * record cannot write a lower serial over a higher one.
     */
    suspend fun applyPolicy(
        bytes: ByteArray,
        source: PolicySourceKind,
        managedPin: ByteArray?,
        managedName: ManagedKeyName,
        offeredKey: ByteArray? = null,
        origin: String? = null,
    ): ApplyResult = mutex.withLock {
        // Another store on this file may have written since this one loaded:
        // check the serial against the record on disk, not a cached copy.
        loaded = load()
        state.value = effectiveOf(loaded)
        val current = when (val now = loaded) {
            Loaded.Broken -> return refuse(RefusalReason.STORE_UNREADABLE, source, null, origin)
            Loaded.Empty -> null
            is Loaded.Ok -> now.record
        }
        if (current != null && current.envelope.contentEquals(bytes)) return ApplyResult.Unchanged

        val verified = PolicyEnvelopeVerifier.verify(
            bytes, current?.pin, managedPin, offeredKey, current?.serial, clock.instant(),
            current?.retiredKeyIds.orEmpty(), namedKeyFor(current, managedName),
        )
        val accepted = when (verified) {
            is VerifyResult.Refused -> return refuse(verified.reason, source, verified.serial, origin, verified.keyId)
            is VerifyResult.Accepted -> verified
        }
        val policy = accepted.policy
        val retired = current?.retiredKeyIds.orEmpty() + listOfNotNull(
            accepted.replacedPin?.keyId,
            accepted.key.keyId.takeIf { accepted.rotatedTo != null },
        )
        val record = Record(accepted.rotatedTo ?: accepted.key, policy.policySerial, bytes.copyOf(), policy, retired)
        try {
            write(record)
        } catch (e: Exception) {
            // Any failure, a Keystore ProviderException included, keeps the record in place.
            return refuse(RefusalReason.STORE_WRITE_FAILED, source, policy.policySerial, origin)
        }
        loaded = Loaded.Ok(record)
        state.value = EffectivePolicy.Applied(policy)

        audit.applied(policy.policySerial, policy.orgId, source, accepted.key.keyId, origin)
        accepted.replacedPin?.let { audit.pinReplaced(it.keyId, accepted.key.keyId, policy.policySerial, source) }
        accepted.rotatedTo?.let { audit.keyRotated(accepted.key.keyId, it.keyId, policy.policySerial) }
        ApplyResult.Applied(policy, rotated = accepted.rotatedTo != null)
    }

    /**
     * What [applyPolicy] would do with [bytes] now, from any carrier with no
     * managed pin: the same verification against the stored pin and serial at
     * the clock's now, under the same lock. It writes nothing, changes no
     * state and audits nothing. [offeredKey] counts only when no pin is
     * stored, and must then be the key [managedName] names, as for an apply.
     * Bytes identical to the policy in force are refused
     * [RefusalReason.LOW_SERIAL], since their serial is not above its own.
     */
    suspend fun previewPolicy(
        bytes: ByteArray,
        managedName: ManagedKeyName,
        offeredKey: ByteArray?,
    ): PolicyPreview = mutex.withLock {
        val current = when (val now = loaded) {
            Loaded.Broken -> return PolicyPreview.Refused(RefusalReason.STORE_UNREADABLE)
            Loaded.Empty -> null
            is Loaded.Ok -> now.record
        }
        if (current != null && current.envelope.contentEquals(bytes)) {
            return PolicyPreview.Refused(RefusalReason.LOW_SERIAL, current.serial)
        }
        val verified = PolicyEnvelopeVerifier.verify(
            bytes, current?.pin, null, offeredKey, current?.serial, clock.instant(),
            current?.retiredKeyIds.orEmpty(), namedKeyFor(current, managedName),
        )
        when (verified) {
            is VerifyResult.Refused -> PolicyPreview.Refused(verified.reason, verified.serial, verified.keyId)
            is VerifyResult.Accepted -> PolicyPreview.Accepted(verified.policy, verified.key.keyId, firstPin = current == null)
        }
    }

    /** The name that decides on a first key; with a key pinned in [current] it counts for nothing and is not read. */
    private suspend fun namedKeyFor(current: Record?, managedName: ManagedKeyName): NamedKey =
        if (current == null) managedName.read() else NamedKey.None

    private fun refuse(
        reason: RefusalReason,
        source: PolicySourceKind,
        serial: Long?,
        origin: String?,
        keyId: String? = null,
    ): ApplyResult {
        audit.refused(reason, source, serial, origin, keyId)
        return ApplyResult.Refused(reason)
    }

    private fun effectiveOf(loaded: Loaded): EffectivePolicy = when (loaded) {
        Loaded.Empty -> EffectivePolicy.None
        Loaded.Broken -> EffectivePolicy.Unreadable
        is Loaded.Ok -> EffectivePolicy.Applied(loaded.record.policy)
    }

    /**
     * Reads the record and notes when. A failed read drops the opened
     * Keystore, so the next one, an apply's too, opens it anew.
     */
    private fun load(): Loaded {
        lastLoadAt = monotonicMillis()
        return readRecord().also { if (it == Loaded.Broken) openedKeyStore = null }
    }

    /**
     * Reads the record. The stored envelope's signature is not checked again:
     * after a rotation the pin is the next key, not the one that signed it,
     * and the GCM seal already covers the record's integrity.
     *
     * Only the newest generation key is used, so a saved copy of an older
     * record, sealed under a key since deleted, never opens. A generation key
     * with no record means the record was removed, not that no policy was ever
     * applied: fail closed. A record left in the temporary file by a write
     * that stopped before its rename opens under the newest key and is moved
     * into place. Older generation keys, left by a write that stopped after its
     * rename, are deleted once the newest opens.
     */
    private fun readRecord(): Loaded {
        return try {
            val generations = generations()
            val newest = generations.maxOrNull()
                ?: return if (file.exists()) Loaded.Broken else Loaded.Empty
            val key = keyStore.getKey(aliasOf(newest), null) as? SecretKey ?: return Loaded.Broken
            val record = readSealed(file, key, newest)
                ?: readSealed(tmpFile(), key, newest)?.also { moveIntoPlace(tmpFile()) }
                ?: return Loaded.Broken
            generations.filter { it != newest }.forEach(::deleteKeyQuietly)
            Loaded.Ok(record)
        } catch (e: Exception) {
            // Any failure, a Keystore ProviderException included, fails closed.
            Loaded.Broken
        }
    }

    /**
     * Seals [record] under a new generation key and moves it into place, then
     * deletes every older generation key. On failure the new key and the
     * temporary file are removed and the record in place is untouched. The
     * rename is atomic or the write fails: there is no copy-and-delete fallback.
     */
    private fun write(record: Record) {
        val previous = generations()
        val generation = (previous.maxOrNull() ?: 0L) + 1
        val dir = file.absoluteFile.parentFile ?: throw IOException("no directory for ${file.name}")
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("cannot make ${dir.name}")
        val tmp = tmpFile()
        var written = false
        try {
            val key = KeystoreAeadCipher.keystoreKey(keyStore, aliasOf(generation))
            val sealed = seal(key, generation, record.serial, encode(record))
            FileOutputStream(tmp).use { out ->
                out.write(sealed)
                out.fd.sync()
            }
            moveIntoPlace(tmp)
            written = true
        } finally {
            if (!written) {
                tmp.delete()
                deleteKeyQuietly(generation)
            }
        }
        previous.forEach(::deleteKeyQuietly)
    }

    private fun tmpFile(): File = File(file.absoluteFile.parentFile, file.name + TMP_SUFFIX)

    /** Renames [tmp] over the record atomically; with no atomic rename it throws and nothing moves. */
    private fun moveIntoPlace(tmp: File) {
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }

    /** The generation of every policy store key in the Keystore. */
    private fun generations(): List<Long> = keyStore.aliases().toList().mapNotNull { alias ->
        if (!alias.startsWith(aliasPrefix)) return@mapNotNull null
        alias.removePrefix(aliasPrefix).toLongOrNull()?.takeIf { it > 0 }
    }

    /** The Keystore alias of the policy store key of [generation]. */
    private fun aliasOf(generation: Long) = aliasPrefix + generation

    private fun deleteKeyQuietly(generation: Long) {
        try {
            keyStore.deleteEntry(aliasOf(generation))
        } catch (e: KeyStoreException) {
            // Left behind, it is deleted by the next load or write.
        }
    }

    /** The record in [source] if it is sealed under [key] as generation [generation], else null. */
    private fun readSealed(source: File, key: SecretKey, generation: Long): Record? {
        if (!source.exists()) return null
        return try {
            open(key, generation, source.readBytes())?.let(::decode)
        } catch (e: IOException) {
            null
        } catch (e: GeneralSecurityException) {
            null
        }
    }

    /** `generation (8) | serial (8) | IV | ciphertext | tag`, with `MAGIC | generation | serial` as the AAD. */
    private fun seal(key: SecretKey, generation: Long, serial: Long, plain: ByteArray): ByteArray {
        val header = header(generation, serial)
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(MAGIC + header)
        return header + cipher.iv + cipher.doFinal(plain)
    }

    /**
     * The plaintext of [sealed] if its header names [generation] and it opens
     * under [key], else null; the record inside must carry the header's serial.
     */
    private fun open(key: SecretKey, generation: Long, sealed: ByteArray): ByteArray? {
        if (sealed.size < HEADER_BYTES + GCM_IV_BYTES + GCM_TAG_BITS / 8) return null
        val buf = ByteBuffer.wrap(sealed, 0, HEADER_BYTES)
        if (buf.long != generation) return null
        val serial = buf.long
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, sealed, HEADER_BYTES, GCM_IV_BYTES))
        cipher.updateAAD(MAGIC + header(generation, serial))
        val start = HEADER_BYTES + GCM_IV_BYTES
        val plain = cipher.doFinal(sealed, start, sealed.size - start)
        val recordSerial = ByteBuffer.wrap(plain).takeIf { it.remaining() >= MAGIC.size + Long.SIZE_BYTES }
            ?.apply { position(MAGIC.size) }?.long
        return plain.takeIf { recordSerial == serial }
    }

    companion object {
        /** The record's name in the app's files directory. */
        const val FILE_NAME = "enterprise_policy.bin"

        /** How long after a failed read [readAgainIfUnreadable] reads the record again. */
        internal const val READ_AGAIN_AFTER_MS = 5_000L

        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val AES_GCM = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val TMP_SUFFIX = ".tmp"
        private const val HEADER_BYTES = 2 * Long.SIZE_BYTES

        /** One lock per record file in this process, keyed by its canonical path. */
        private val fileLocks = ConcurrentHashMap<String, Mutex>()

        private fun lockOf(file: File): Mutex {
            val path = try {
                file.canonicalPath
            } catch (e: IOException) {
                file.absolutePath
            }
            return fileLocks.computeIfAbsent(path) { Mutex() }
        }

        /** The clear header of a sealed file: `generation (8) | serial (8)`, big-endian. */
        private fun header(generation: Long, serial: Long): ByteArray =
            ByteBuffer.allocate(HEADER_BYTES).putLong(generation).putLong(serial).array()

        /** The largest pin (an SPKI DER) and envelope a record holds. */
        private const val MAX_PIN_BYTES = 1024
        private const val MAX_ENVELOPE_BYTES = 65536

        /** Starts every record and is the AAD of its seal: format version 1. */
        private val MAGIC = "XEP1".toByteArray(Charsets.US_ASCII)

        /** The form of a [PinnedKey.keyId], and of a stored policy's `kid`. */
        private val KEY_ID = Regex("[0-9a-f]{64}")
        private const val KEY_ID_BYTES = 32

        /**
         * `MAGIC | serial (8) | pin length (4) | pin | envelope length (4) |
         * envelope | retired key ids (32 each)`, big-endian. The ids run to the
         * end of the record; a record that ends after the envelope lists none.
         */
        private fun encode(record: Record): ByteArray {
            val out = ByteArrayOutputStream()
            DataOutputStream(out).use { data ->
                data.write(MAGIC)
                data.writeLong(record.serial)
                data.writeInt(record.pin.spkiDer.size)
                data.write(record.pin.spkiDer)
                data.writeInt(record.envelope.size)
                data.write(record.envelope)
                record.retiredKeyIds.forEach { data.write(Hex.decode(it)) }
            }
            return out.toByteArray()
        }

        /** The record in [plain], or null unless it is exactly one well-formed record. */
        private fun decode(plain: ByteArray): Record? {
            val buf = ByteBuffer.wrap(plain)
            if (buf.remaining() < MAGIC.size + Long.SIZE_BYTES + Int.SIZE_BYTES) return null
            val magic = ByteArray(MAGIC.size).also { buf.get(it) }
            if (!magic.contentEquals(MAGIC)) return null
            val serial = buf.long
            val pin = readBlock(buf, MAX_PIN_BYTES) ?: return null
            val envelope = readBlock(buf, MAX_ENVELOPE_BYTES) ?: return null
            if (serial <= 0) return null
            val pinned = PinnedKey(pin)
            val listed = readRetiredKeyIds(buf, pinned) ?: return null
            val stored = try {
                storedEnvelope(envelope) ?: return null
            } catch (e: Exception) {
                return null
            }
            if (stored.policy.policySerial != serial) return null
            // A policy whose signer is not the pinned key moved the pin from
            // it, also in a record written before the ids were listed.
            val retired = if (stored.keyId == pinned.keyId) listed else listed + stored.keyId
            return Record(pinned, serial, envelope, stored.policy, retired)
        }

        /**
         * The retired key ids in the rest of [buf], or null unless they are
         * whole, each there once and none of them the id of [pin].
         */
        private fun readRetiredKeyIds(buf: ByteBuffer, pin: PinnedKey): Set<String>? {
            if (buf.remaining() % KEY_ID_BYTES != 0) return null
            val ids = LinkedHashSet<String>()
            while (buf.hasRemaining()) {
                val id = Hex.toHexString(ByteArray(KEY_ID_BYTES).also { buf.get(it) })
                if (id == pin.keyId || !ids.add(id)) return null
            }
            return ids
        }

        /** What the store reads of a stored policy file: its [policy] and the [keyId] of its signer. */
        private class StoredEnvelope(val policy: PolicyPayload, val keyId: String)

        /**
         * The `payload` and `kid` of a stored policy file: [stored] is one
         * strict JSON object, in which `-0` is 0
         * ([CanonicalJson.parseStoredRecord]), whose `payload` member is an
         * object and whose `kid` member is a key id, else this is null or
         * throws. It reads only bytes from the store's own sealed record, whose
         * signature was checked when it was accepted, and checks no signature;
         * it is no way in for a delivered file.
         */
        private fun storedEnvelope(stored: ByteArray): StoredEnvelope? {
            val members = (CanonicalJson.parseStoredRecord(stored) as? JsonObject)?.members ?: return null
            val payload = members["payload"] as? JsonObject ?: return null
            val keyId = (members["kid"] as? JsonString)?.value?.takeIf(KEY_ID::matches) ?: return null
            return StoredEnvelope(PolicyPayload.from(payload), keyId)
        }

        private fun readBlock(buf: ByteBuffer, max: Int): ByteArray? {
            if (buf.remaining() < Int.SIZE_BYTES) return null
            val size = buf.int
            if (size <= 0 || size > max || size > buf.remaining()) return null
            return ByteArray(size).also { buf.get(it) }
        }
    }
}
