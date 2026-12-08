package com.automatethethings.xkey.enterprise

import android.content.Context
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.policy.PolicyEnvelope
import com.automatethethings.xkey.policy.PolicyPayload
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.time.Clock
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
    fun applied(serial: Long, orgId: String, source: PolicySourceKind, keyId: String)

    fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?)

    fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long)

    /** The app's audit log. */
    object Default : PolicyAuditSink {
        override fun applied(serial: Long, orgId: String, source: PolicySourceKind, keyId: String) =
            AuditLogger.logPolicyApplied(serial, orgId, source.name, keyId)

        override fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?) =
            AuditLogger.logPolicyRefused(reason.name, source.name, serial)

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) =
            AuditLogger.logPolicyKeyRotated(fromKeyId, toKeyId, serial)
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
 * anti-rollback serial, kept in one app-private file.
 *
 * The file is sealed with AES-256-GCM under its own Android Keystore key
 * ([KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS]), not through the app data
 * key layer of [KeystoreAeadCipher]: that layer opens nothing while the app is
 * sealed, and the policy must stay readable and in force while the app is
 * sealed and at boot. The pin and the serial are inside the sealed record.
 *
 * There is no way to clear the store: a policy is removed only by wiping the
 * app (clear data or uninstall), which deletes the file and its key.
 *
 * @param file The sealed record.
 * @param clock The clock a policy's validity window is checked against.
 * @param audit Where each apply, refusal and key rotation is reported.
 */
class EnterprisePolicyStore(
    private val file: File,
    private val clock: Clock = Clock.systemUTC(),
    private val audit: PolicyAuditSink = PolicyAuditSink.Default,
) {
    /** The store kept at [FILE_NAME] in [context]'s files directory. */
    constructor(
        context: Context,
        clock: Clock = Clock.systemUTC(),
        audit: PolicyAuditSink = PolicyAuditSink.Default,
    ) : this(File(context.filesDir, FILE_NAME), clock, audit)

    /** What the sealed record holds. */
    private class Record(val pin: PinnedKey, val serial: Long, val envelope: ByteArray, val policy: PolicyPayload)

    private sealed interface Loaded {
        data object Empty : Loaded
        class Ok(val record: Record) : Loaded
        data object Broken : Loaded
    }

    private val mutex = Mutex()
    private val keyStore: KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }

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
     * Verifies [bytes] against the stored pin and serial at the clock's now
     * ([PolicyEnvelopeVerifier.verify]) and, when accepted, stores the new pin
     * (the policy's next key if it names one, else its signing key), its
     * serial and [bytes] in one atomic write.
     *
     * [managedPin] and [offeredKey] count only on first import (no stored
     * pin). Bytes identical to the policy in force are [ApplyResult.Unchanged],
     * with no write and no audit entry, so a carrier may deliver the same
     * policy at every start. While the store is unreadable every apply is
     * refused ([RefusalReason.STORE_UNREADABLE]) and nothing is written.
     */
    suspend fun applyPolicy(
        bytes: ByteArray,
        source: PolicySourceKind,
        managedPin: ByteArray?,
        offeredKey: ByteArray? = null,
    ): ApplyResult = mutex.withLock {
        val current = when (val now = loaded) {
            Loaded.Broken -> return refuse(RefusalReason.STORE_UNREADABLE, source, null)
            Loaded.Empty -> null
            is Loaded.Ok -> now.record
        }
        if (current != null && current.envelope.contentEquals(bytes)) return ApplyResult.Unchanged

        val verified = PolicyEnvelopeVerifier.verify(
            bytes, current?.pin, managedPin, offeredKey, current?.serial, clock.instant()
        )
        val accepted = when (verified) {
            is VerifyResult.Refused -> return refuse(verified.reason, source, verified.serial)
            is VerifyResult.Accepted -> verified
        }
        val policy = accepted.policy
        val record = Record(accepted.rotatedTo ?: accepted.key, policy.policySerial, bytes.copyOf(), policy)
        try {
            write(record)
        } catch (e: IOException) {
            return refuse(RefusalReason.STORE_WRITE_FAILED, source, policy.policySerial)
        } catch (e: GeneralSecurityException) {
            return refuse(RefusalReason.STORE_WRITE_FAILED, source, policy.policySerial)
        }
        loaded = Loaded.Ok(record)
        state.value = EffectivePolicy.Applied(policy)

        audit.applied(policy.policySerial, policy.orgId, source, accepted.key.keyId)
        accepted.rotatedTo?.let { audit.keyRotated(accepted.key.keyId, it.keyId, policy.policySerial) }
        ApplyResult.Applied(policy, rotated = accepted.rotatedTo != null)
    }

    /**
     * What [applyPolicy] would do with [bytes] now, from any carrier with no
     * managed pin: the same verification against the stored pin and serial at
     * the clock's now, under the same lock. It writes nothing, changes no
     * state and audits nothing. [offeredKey] counts only when no pin is
     * stored. Bytes identical to the policy in force are refused
     * [RefusalReason.LOW_SERIAL], since their serial is not above its own.
     */
    suspend fun previewPolicy(bytes: ByteArray, offeredKey: ByteArray?): PolicyPreview = mutex.withLock {
        val current = when (val now = loaded) {
            Loaded.Broken -> return PolicyPreview.Refused(RefusalReason.STORE_UNREADABLE)
            Loaded.Empty -> null
            is Loaded.Ok -> now.record
        }
        if (current != null && current.envelope.contentEquals(bytes)) {
            return PolicyPreview.Refused(RefusalReason.LOW_SERIAL, current.serial)
        }
        when (val verified = PolicyEnvelopeVerifier.verify(bytes, current?.pin, null, offeredKey, current?.serial, clock.instant())) {
            is VerifyResult.Refused -> PolicyPreview.Refused(verified.reason, verified.serial)
            is VerifyResult.Accepted -> PolicyPreview.Accepted(verified.policy, verified.key.keyId, firstPin = current == null)
        }
    }

    private fun refuse(reason: RefusalReason, source: PolicySourceKind, serial: Long?): ApplyResult {
        audit.refused(reason, source, serial)
        return ApplyResult.Refused(reason)
    }

    private fun effectiveOf(loaded: Loaded): EffectivePolicy = when (loaded) {
        Loaded.Empty -> EffectivePolicy.None
        Loaded.Broken -> EffectivePolicy.Unreadable
        is Loaded.Ok -> EffectivePolicy.Applied(loaded.record.policy)
    }

    /**
     * Reads the record. The stored envelope's signature is not checked again:
     * after a rotation the pin is the next key, not the one that signed it,
     * and the GCM seal already covers the record's integrity.
     */
    private fun load(): Loaded {
        if (!file.exists()) return Loaded.Empty
        return try {
            val key = keyStore.getKey(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS, null) as? SecretKey
                ?: return Loaded.Broken
            val plain = open(key, file.readBytes()) ?: return Loaded.Broken
            decode(plain)?.let { Loaded.Ok(it) } ?: Loaded.Broken
        } catch (e: IOException) {
            Loaded.Broken
        } catch (e: GeneralSecurityException) {
            Loaded.Broken
        }
    }

    private fun write(record: Record) {
        val key = KeystoreAeadCipher.keystoreKey(keyStore, KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS)
        val sealed = seal(key, encode(record))
        val dir = file.absoluteFile.parentFile ?: throw IOException("no directory for ${file.name}")
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("cannot make ${dir.name}")
        val tmp = File(dir, file.name + TMP_SUFFIX)
        FileOutputStream(tmp).use { out ->
            out.write(sealed)
            out.fd.sync()
        }
        try {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: AtomicMoveNotSupportedException) {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun seal(key: SecretKey, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(MAGIC)
        return cipher.iv + cipher.doFinal(plain)
    }

    private fun open(key: SecretKey, sealed: ByteArray): ByteArray? {
        if (sealed.size < GCM_IV_BYTES + GCM_TAG_BITS / 8) return null
        val cipher = Cipher.getInstance(AES_GCM)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, sealed, 0, GCM_IV_BYTES))
        cipher.updateAAD(MAGIC)
        return cipher.doFinal(sealed, GCM_IV_BYTES, sealed.size - GCM_IV_BYTES)
    }

    companion object {
        /** The record's name in the app's files directory. */
        const val FILE_NAME = "enterprise_policy.bin"

        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val AES_GCM = "AES/GCM/NoPadding"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val TMP_SUFFIX = ".tmp"

        /** The largest pin (an SPKI DER) and envelope a record holds. */
        private const val MAX_PIN_BYTES = 1024
        private const val MAX_ENVELOPE_BYTES = 65536

        /** Starts every record and is the AAD of its seal: format version 1. */
        private val MAGIC = "XEP1".toByteArray(Charsets.US_ASCII)

        /** `MAGIC | serial (8) | pin length (4) | pin | envelope length (4) | envelope`, big-endian. */
        private fun encode(record: Record): ByteArray {
            val out = ByteArrayOutputStream()
            DataOutputStream(out).use { data ->
                data.write(MAGIC)
                data.writeLong(record.serial)
                data.writeInt(record.pin.spkiDer.size)
                data.write(record.pin.spkiDer)
                data.writeInt(record.envelope.size)
                data.write(record.envelope)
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
            if (buf.hasRemaining() || serial <= 0) return null
            val policy = try {
                PolicyPayload.from(PolicyEnvelope.parse(envelope).payload)
            } catch (e: Exception) {
                return null
            }
            if (policy.policySerial != serial) return null
            return Record(PinnedKey(pin), serial, envelope, policy)
        }

        private fun readBlock(buf: ByteBuffer, max: Int): ByteArray? {
            if (buf.remaining() < Int.SIZE_BYTES) return null
            val size = buf.int
            if (size <= 0 || size > max || size > buf.remaining()) return null
            return ByteArray(size).also { buf.get(it) }
        }
    }
}
