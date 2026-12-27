package com.automatethethings.xkey.enterprise

import android.content.Context
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.PolicyFile
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.policy.PolicySignatureClass
import com.automatethethings.xkey.policy.StrictJson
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
        ) = AuditLogger.logPolicyRefused(reason.name, source.name, serial, origin)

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

    /** The file is the policy already in force: nothing written, nothing logged. */
    data object Unchanged : ApplyResult
}

/**
 * The security officer policy in force, with its signing key pin and its
 * anti-rollback serial, kept in one app-private file.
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
 * @param managedSignatureClass Reads the signature class the managed
 *   configuration requires at the time of the call, null for none. It throws
 *   [PolicyFormatException] for a value that names no class. The store asks it
 *   for every file, whichever way the file came.
 */
class EnterprisePolicyStore(
    private val file: File,
    private val clock: Clock = Clock.systemUTC(),
    private val audit: PolicyAuditSink = PolicyAuditSink.Default,
    private val managedSignatureClass: () -> PolicySignatureClass? = { null },
) {
    /** The store kept at [FILE_NAME] in [context]'s files directory. */
    constructor(
        context: Context,
        clock: Clock = Clock.systemUTC(),
        audit: PolicyAuditSink = PolicyAuditSink.Default,
        managedSignatureClass: () -> PolicySignatureClass? = { null },
    ) : this(File(context.filesDir, FILE_NAME), clock, audit, managedSignatureClass)

    /**
     * What the sealed record holds; [file] is the policy file without its line
     * break. [policy] and [signatureClass] are not stored beside it: a load
     * reads them from [file].
     */
    private class Record(
        val pin: PinnedKey,
        val serial: Long,
        val file: ByteArray,
        val policy: PolicyPayload,
        val signatureClass: PolicySignatureClass,
    )

    private sealed interface Loaded {
        data object Empty : Loaded
        class Ok(val record: Record) : Loaded
        data object Broken : Loaded
    }

    /** Shared by every store on this file, so one apply at a time reads and writes it. */
    private val mutex = lockOf(file)
    /** Opened on first use, inside [load], so a Keystore that fails reads as unreadable. */
    private val keyStore: KeyStore by lazy { KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) } }

    private var loaded: Loaded = load()

    private val state = MutableStateFlow(effectiveOf(loaded))

    /**
     * The policy in force: [EffectivePolicy.None] when none was ever applied,
     * [EffectivePolicy.Unreadable] when the record exists but does not open
     * or parse (fail closed: never [EffectivePolicy.None]). An applied policy
     * stays in force after it expires.
     */
    val effectivePolicy: StateFlow<EffectivePolicy> = state.asStateFlow()

    /**
     * Verifies [bytes] against the stored pin, the serial and the organization
     * of the stored policy at the clock's now
     * ([PolicyFileVerifier.verify]) and, when accepted, stores the new pin
     * (the policy's next key if it names one, else its signing key), its
     * serial and the file, without the line break at its end, in one atomic
     * write.
     *
     * A [managedPin], when present, is authoritative and replaces a stored pin
     * that differs from it; without one, [offeredKey] counts only on first
     * import (no stored pin). The file already in force, with or without its
     * line break, is [ApplyResult.Unchanged], with no write and no audit
     * entry, so a carrier may deliver the same policy at every start. While
     * the store is unreadable every apply is refused
     * ([RefusalReason.STORE_UNREADABLE]) and nothing is written.
     *
     * A signature class that the policy in force or the managed configuration
     * requires binds every other file ([RefusalReason.BAD_ALG]), a first import
     * included. The file already in force stays [ApplyResult.Unchanged] whatever
     * its own class is.
     *
     * Every store on the same file in this process shares one lock, and each
     * apply re-reads the record under it, so a store that loaded an older
     * record cannot write a lower serial over a higher one.
     */
    suspend fun applyPolicy(
        bytes: ByteArray,
        source: PolicySourceKind,
        managedPin: ByteArray?,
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
        val stored = storedForm(bytes)
        if (current != null && current.file.contentEquals(stored)) return ApplyResult.Unchanged

        val accepted = when (val verified = verifyNow(bytes, current, managedPin, offeredKey)) {
            is VerifyResult.Refused -> return refuse(verified.reason, source, verified.serial, origin)
            is VerifyResult.Accepted -> verified
        }
        val policy = accepted.policy
        // The verifier accepts only what has the form, so there is a stored form.
        val record = Record(
            accepted.rotatedTo ?: accepted.key, policy.policySerial, checkNotNull(stored), policy, classOf(accepted)
        )
        try {
            write(record)
        } catch (e: Exception) {
            // Any failure, a Keystore ProviderException included, keeps the record in place.
            return refuse(RefusalReason.STORE_WRITE_FAILED, source, policy.policySerial, origin)
        }
        loaded = Loaded.Ok(record)
        state.value = EffectivePolicy.Applied(policy, record.signatureClass)

        audit.applied(policy.policySerial, policy.orgId, source, accepted.key.keyId, origin)
        accepted.replacedPin?.let { audit.pinReplaced(it.keyId, accepted.key.keyId, policy.policySerial, source) }
        accepted.rotatedTo?.let { audit.keyRotated(accepted.key.keyId, it.keyId, policy.policySerial) }
        ApplyResult.Applied(policy, rotated = accepted.rotatedTo != null)
    }

    /**
     * What [applyPolicy] would do with [bytes] now, from any carrier with no
     * managed pin: the same verification against the stored pin, serial and
     * organization at the clock's now and the same required signature class,
     * under the same lock. It writes nothing, changes no state and audits nothing. [offeredKey] counts only when no pin is
     * stored. The file already in force, with or without its line break, is
     * refused [RefusalReason.LOW_SERIAL], since its serial is not above its own.
     */
    suspend fun previewPolicy(bytes: ByteArray, offeredKey: ByteArray?): PolicyPreview = mutex.withLock {
        val current = when (val now = loaded) {
            Loaded.Broken -> return PolicyPreview.Refused(RefusalReason.STORE_UNREADABLE)
            Loaded.Empty -> null
            is Loaded.Ok -> now.record
        }
        if (current != null && current.file.contentEquals(storedForm(bytes))) {
            return PolicyPreview.Refused(RefusalReason.LOW_SERIAL, current.serial)
        }
        when (val verified = verifyNow(bytes, current, managedPin = null, offeredKey)) {
            is VerifyResult.Refused -> PolicyPreview.Refused(verified.reason, verified.serial)
            is VerifyResult.Accepted -> PolicyPreview.Accepted(
                verified.policy, verified.key.keyId, firstPin = current == null, signatureClass = classOf(verified)
            )
        }
    }

    /**
     * The one check of a file, for [applyPolicy] and [previewPolicy] alike:
     * [PolicyFileVerifier.verify] against [current], the record in force.
     *
     * The signature class is required when the policy in force requires it or
     * the managed configuration does; either is enough. A managed value that
     * names no class refuses the file [RefusalReason.BAD_FORMAT], and a managed
     * configuration that cannot be read refuses it
     * [RefusalReason.STORE_UNREADABLE], also when the policy in force already
     * requires a class: an unknown requirement is never taken for none.
     */
    private fun verifyNow(
        bytes: ByteArray,
        current: Record?,
        managedPin: ByteArray?,
        offeredKey: ByteArray?,
    ): VerifyResult {
        val managedClass = try {
            managedSignatureClass()
        } catch (e: PolicyFormatException) {
            return VerifyResult.Refused(RefusalReason.BAD_FORMAT)
        } catch (e: Exception) {
            return VerifyResult.Refused(RefusalReason.STORE_UNREADABLE)
        }
        return PolicyFileVerifier.verify(
            bytes, current?.pin, managedPin, offeredKey, current?.serial, current?.policy?.orgId,
            current?.policy?.requiredSignatureClass ?: managedClass, clock.instant()
        )
    }

    private fun refuse(reason: RefusalReason, source: PolicySourceKind, serial: Long?, origin: String?): ApplyResult {
        audit.refused(reason, source, serial, origin)
        return ApplyResult.Refused(reason)
    }

    /** The class of the key that signed; a key whose signature verified has one. */
    private fun classOf(accepted: VerifyResult.Accepted): PolicySignatureClass =
        checkNotNull(PolicySignature.classOfKey(accepted.key.spkiDer))

    private fun effectiveOf(loaded: Loaded): EffectivePolicy = when (loaded) {
        Loaded.Empty -> EffectivePolicy.None
        Loaded.Broken -> EffectivePolicy.Unreadable
        is Loaded.Ok -> EffectivePolicy.Applied(loaded.record.policy, loaded.record.signatureClass)
    }

    /**
     * Reads the record. The stored file's signature is not checked again:
     * after a rotation the pin is the next key, not the one that signed it,
     * and the GCM seal already covers the record's integrity. For the same
     * reason the class of the signature comes from the file's `alg`, which the
     * import checked against the signing key, and never from the pin.
     *
     * Only the newest generation key is used, so a saved copy of an older
     * record, sealed under a key since deleted, never opens. A generation key
     * with no record means the record was removed, not that no policy was ever
     * applied: fail closed. A record left in the temporary file by a write
     * that stopped before its rename opens under the newest key and is moved
     * into place. Older generation keys, left by a write that stopped after its
     * rename, are deleted once the newest opens.
     */
    private fun load(): Loaded {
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
        if (!alias.startsWith(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX)) return@mapNotNull null
        alias.removePrefix(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX).toLongOrNull()?.takeIf { it > 0 }
    }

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

        /** The Keystore alias of the policy store key of [generation]. */
        private fun aliasOf(generation: Long) = KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX + generation

        /** The clear header of a sealed file: `generation (8) | serial (8)`, big-endian. */
        private fun header(generation: Long, serial: Long): ByteArray =
            ByteBuffer.allocate(HEADER_BYTES).putLong(generation).putLong(serial).array()

        /** The largest pin (an SPKI DER) a record holds; [PolicyFile.MAX_BYTES] limits the policy file. */
        private const val MAX_PIN_BYTES = SoKeyPin.MAX_KEY_BYTES

        /** Starts every record and is the AAD of its seal: format version 1. */
        private val MAGIC = "XEP1".toByteArray(Charsets.US_ASCII)

        /** `MAGIC | serial (8) | pin length (4) | pin | file length (4) | policy file`, big-endian. */
        private fun encode(record: Record): ByteArray {
            val out = ByteArrayOutputStream()
            DataOutputStream(out).use { data ->
                data.write(MAGIC)
                data.writeLong(record.serial)
                data.writeInt(record.pin.spkiDer.size)
                data.write(record.pin.spkiDer)
                data.writeInt(record.file.size)
                data.write(record.file)
            }
            return out.toByteArray()
        }

        /**
         * The record in [plain], or null unless it is exactly one well-formed
         * record. A file whose `alg` names no signature class is not well
         * formed: no import accepts one.
         */
        private fun decode(plain: ByteArray): Record? {
            val buf = ByteBuffer.wrap(plain)
            if (buf.remaining() < MAGIC.size + Long.SIZE_BYTES + Int.SIZE_BYTES) return null
            val magic = ByteArray(MAGIC.size).also { buf.get(it) }
            if (!magic.contentEquals(MAGIC)) return null
            val serial = buf.long
            val pin = readBlock(buf, MAX_PIN_BYTES) ?: return null
            val file = readBlock(buf, PolicyFile.MAX_BYTES) ?: return null
            if (buf.hasRemaining() || serial <= 0) return null
            val signatureClass: PolicySignatureClass
            val policy = try {
                val read = PolicyFile.read(file)
                signatureClass = PolicySignature.classOfAlg(read.alg) ?: return null
                PolicyPayload.from(StrictJson.parse(read.payload) as? JsonObject ?: return null)
            } catch (e: Exception) {
                return null
            }
            if (policy.policySerial != serial) return null
            return Record(PinnedKey(pin), serial, file, policy, signatureClass)
        }

        /**
         * [bytes] as a record keeps them: the policy file without the line
         * break at its end. Null when they have not the form of a policy file;
         * the verifier refuses those.
         */
        private fun storedForm(bytes: ByteArray): ByteArray? = try {
            PolicyFile.read(bytes).text.toByteArray(Charsets.US_ASCII)
        } catch (e: PolicyFormatException) {
            null
        }

        private fun readBlock(buf: ByteBuffer, max: Int): ByteArray? {
            if (buf.remaining() < Int.SIZE_BYTES) return null
            val size = buf.int
            if (size <= 0 || size > max || size > buf.remaining()) return null
            return ByteArray(size).also { buf.get(it) }
        }
    }
}
