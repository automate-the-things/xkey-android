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

import com.automatethethings.xkey.pin.LockoutClock
import com.automatethethings.xkey.pin.LockoutState
import com.automatethethings.xkey.pin.PinHasher
import com.automatethethings.xkey.pin.PinLockout
import com.automatethethings.xkey.settings.PinSettingsRepository
import java.io.File
import java.io.IOException
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.bouncycastle.util.encoders.Hex

/** Base type for the password vault's typed refusals. */
sealed class PasswordVaultException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The credential is malformed, or of a kind the vault does not take. */
class VaultCredentialInvalidException(message: String) : PasswordVaultException(message)

/** The vault has no factor yet that could unlock it. */
class VaultNotInitializedException : PasswordVaultException("password vault is not initialized")

/**
 * The credential unwrapped no enrolled factor. Deliberately carries no detail:
 * which part was wrong is exactly what a guesser wants to learn.
 */
class VaultCredentialRejectedException : PasswordVaultException("password vault credential rejected")

/** The vault is initialized and locked, or no desktop is confirmed yet. */
class PasswordStoreLockedException : PasswordVaultException("password store is locked")

/**
 * Too many failed unlocks and recoveries: the vault refuses every credential,
 * without checking it, until the lockout ends. Carries no detail, as a PIN
 * lockout over USB need not tell a guesser when to resume.
 */
class VaultUnlockLockedOutException : PasswordVaultException("password vault unlock is locked out")

/** The recovery factor was named where only an unlock factor is taken. */
class VaultRecoveryFactorException :
    PasswordVaultException("the recovery factor is changed and used through recovery only")

/** The key is enrolled as a factor of this vault already. */
class VaultKeyExistsException : PasswordVaultException("the key is already enrolled in the password vault")

/** The vault has no factor with the given id. */
class VaultFactorNotFoundException : PasswordVaultException("password vault factor not found")

/** The factor is the last one that unlocks the vault. */
class VaultLastFactorException : PasswordVaultException("the last factor of the password vault cannot be removed")

/**
 * The records or the counter of a vault exist but cannot be read. Never taken
 * for "no factor enrolled" or "no failure": that would open a locked store or
 * lift a lockout, so every gate fails closed and the RPC answers INTERNAL_ERROR.
 */
class PasswordVaultFactorsUnreadableException(cause: Throwable) :
    PasswordVaultException("password vault factors cannot be read", cause)

/** The PIN lockout thresholds the vault is held to, the PIN's backoff included. */
class VaultUnlockLimits(
    val maxAttempts: Int,
    val lockoutDurationSeconds: Int,
    val backoffEnabled: Boolean = false
)

/**
 * What may be told about an enrolled factor. The salt, the wrap and the nonce
 * of its [VaultFactorRecord] are not among it.
 *
 * @property keyAlgorithm How a key factor's secret was sealed to its key, see [VaultKeySeal].
 * @property keyChallenge What the holder of the private key derives the unlock
 *   secret from, in base64; null for a factor without a key. Not a secret.
 * @property keyCheck What that secret is compared with before it is sent, in
 *   base64; null for a factor without a key. Not a secret.
 */
data class VaultFactorInfo(
    val id: String,
    val type: String,
    val label: String?,
    val createdAt: Instant,
    val keyFingerprint: String?,
    val keyAlgorithm: String?,
    val keyChallenge: String?,
    val keyCheck: String?,
    val keyRef: VaultKeyRef?,
    val certificateSubject: String?
) {
    internal constructor(record: VaultFactorRecord) : this(
        id = record.id,
        type = record.type,
        label = record.label,
        createdAt = record.createdAt,
        keyFingerprint = record.key?.fingerprint,
        keyAlgorithm = record.key?.algorithm,
        keyChallenge = record.key?.challenge?.let(Base64.getEncoder()::encodeToString),
        keyCheck = record.key?.check?.let(Base64.getEncoder()::encodeToString),
        keyRef = record.key?.ref,
        certificateSubject = record.key?.certificateSubject
    )
}

/**
 * The state of one desktop's vault.
 *
 * @property initialized Whether a factor that unlocks the vault is enrolled.
 * @property unlocked Whether the vault is open in this session.
 * @property factors The factors, the recovery factor included, oldest first;
 *   empty if the vault is not initialized.
 */
data class VaultStatus(val initialized: Boolean, val unlocked: Boolean, val factors: List<VaultFactorInfo>)

/**
 * A new factor, and the new recovery code if the call made one. The code is
 * shown once and is stored nowhere; whoever receives it zeroes it.
 */
class VaultEnrollment(val factor: VaultFactorInfo, val recoveryCode: CharArray?)

/**
 * Argon2id of a passphrase, with the parameters
 * [com.automatethethings.xkey.pin.PinHasher] uses (64 MiB, 3 iterations, 4
 * lanes, 32-byte output) and without the PIN's length rule.
 */
object Argon2PassphraseHasher {
    fun hash(passphrase: String, salt: ByteArray): ByteArray =
        PinHasher.derive(passphrase.toByteArray(Charsets.UTF_8), salt, "vault passphrase verifier")
}

/**
 * Names the [PasswordVault] of the session a request arrived on, for code
 * that reaches the password store below the transport, such as sync.
 *
 * A session that owns a vault (USB) adds this to the coroutine context of
 * every request it routes. The element is per request: the request handler is
 * shared by every transport, so session state on it would leak an unlocked USB
 * vault to a BLE peer.
 */
class SessionPasswordVault(val vault: PasswordVault) : AbstractCoroutineContextElement(SessionPasswordVault) {
    companion object Key : CoroutineContext.Key<SessionPasswordVault>
}

/**
 * The password store's lock check for every path without a vault of its own.
 *
 * Under a [SessionPasswordVault] the store is locked exactly when that vault
 * is. Without one (BLE, TCP, a phone-initiated sync) no credential can have
 * unlocked anything, so the store is locked once any desktop's vault has a
 * factor. With no factor in any vault the store is open. Nothing is derived,
 * so a locked refusal costs no Argon2id.
 *
 * @throws PasswordStoreLockedException if the store is locked.
 * @throws PasswordVaultFactorsUnreadableException if the factors cannot be
 *   read: whether the store is locked is unknown, so it stays shut.
 */
suspend fun requirePasswordStoreUnlocked(vaults: PasswordVaults) {
    val vault = currentCoroutineContext()[SessionPasswordVault]?.vault
    val locked = vault?.isLocked() ?: vaults.anyHasFactor()
    if (locked) throw PasswordStoreLockedException()
}

/** One lock per subject for the whole process: a new USB attach builds a new [PasswordVault] of the same records. */
private val subjectLocks = ConcurrentHashMap<String, Mutex>()

private fun lockOf(subject: String): Mutex = subjectLocks.computeIfAbsent(subject) { Mutex() }

/** Whether this factor unlocks the vault: every one does but the recovery factor. */
private val VaultFactorRecord.unlocks: Boolean get() = type != PasswordVaultCredential.FACTOR_RECOVERY

/** The vaults of all desktops, for what asks about them without being one's session. */
class PasswordVaults internal constructor(
    private val root: File,
    private val keyring: (subject: String) -> VaultKeyring
) {
    /** The vaults under the app's [filesDir]. */
    constructor(filesDir: File) : this(
        File(filesDir, PasswordVault.VAULTS_DIR),
        { subject -> PasswordVault.keyringOf(filesDir, subject) }
    )

    /**
     * Whether any desktop's vault has a factor that unlocks it. A missing or
     * empty root is no vault, and an entry that is not named like a subject is
     * not one either.
     *
     * @throws PasswordVaultFactorsUnreadableException if the root, or a vault
     *   met before one with a factor, cannot be read.
     */
    suspend fun anyHasFactor(): Boolean = subjects().any { subject ->
        lockOf(subject).withLock { keyring(subject).list().any { it.unlocks } }
    }

    private suspend fun subjects(): List<String> = withContext(Dispatchers.IO) {
        try {
            Files.newDirectoryStream(root.toPath()).use { entries ->
                entries.map { it.fileName.toString() }.filter(::isVaultSubject)
            }
        } catch (e: NoSuchFileException) {
            emptyList()
        } catch (e: IOException) {
            throw PasswordVaultFactorsUnreadableException(e)
        } catch (e: DirectoryIteratorException) {
            throw PasswordVaultFactorsUnreadableException(e)
        }
    }
}

/**
 * One desktop's password vault for one USB session.
 *
 * The vault is a random data key (DEK), wrapped once per enrolled factor on a
 * [VaultKeyring]; any factor opens it. This class holds the open DEK, in
 * memory only and per instance, so that a new session starts locked. While a
 * vault has a factor and is locked, the password store refuses the session.
 *
 * The desktop is named by [bind] with the static key its Noise handshake
 * proved. Until then nothing is read or written: [isLocked] is true and every
 * other call throws [PasswordStoreLockedException]. Neither the records nor
 * the counter of one desktop are within reach of another.
 *
 * A vault has a recovery factor beside the ones that unlock it. Its code is
 * made at the first enrollment and at every recovery, and returned once. A
 * vault that has recovery records only is what an interrupted first
 * enrollment leaves: it counts as not initialized, and the next first
 * enrollment removes them once its own records are written.
 *
 * New records are written before an old one is removed, and a call succeeds
 * only when the removal is durable, so that no restart brings the old
 * credential back. If a write or the removal fails, the old record is put back
 * and the new ones are taken back, so that the same call can be made again. If the
 * process dies between two writes, a factor too many is left, never one too
 * few; a key left enrolled that way is refused by the same call with
 * [VaultKeyExistsException], and unlocks the vault.
 *
 * Unlocks and recoveries share one counter per desktop ([VaultAttempts]), held
 * to the PIN's lockout rule ([PinLockout]) with the PIN's thresholds: once the
 * consecutive failures reach the limit, both are refused for the lockout
 * duration without deriving anything, measured on the monotonic clock so a
 * wall-clock change neither ends nor extends it. With the PIN's backoff each
 * later lockout doubles (capped at [PinLockout.MAX_LOCKOUT_MS]); the vault is
 * never blocked for good, since nothing could reset it without losing its
 * contents. Only a success clears the counter. Only a wrong credential counts:
 * a malformed one, an unreadable store or a cancellation does not. The failure
 * is on disk before the credential is checked and is taken back when it was
 * none, so an attempt that cannot be counted is refused unchecked, and a
 * process that dies during the check costs the user one attempt.
 *
 * [close] ends the vault with its session, and it does not open again.
 *
 * All calls on one desktop's vault run one after the other, across instances.
 * A credential or code passed in stays the caller's to zero.
 */
class PasswordVault internal constructor(
    private val attempts: VaultAttempts,
    private val limits: suspend () -> VaultUnlockLimits,
    private val clock: LockoutClock,
    private val keyring: (subject: String) -> VaultKeyring
) {
    /** The vault kept under the app's [filesDir], held to the PIN lockout of [settings]. */
    constructor(filesDir: File, settings: PinSettingsRepository) : this(
        attempts = VaultAttempts(File(filesDir, ATTEMPTS_DIR)),
        limits = {
            settings.getSettings()
                .let { VaultUnlockLimits(it.maxPinAttempts, it.lockoutDurationSeconds, it.backoffEnabled) }
        },
        clock = settings.lockoutClock,
        keyring = { subject -> keyringOf(filesDir, subject) }
    )

    /** The desktop this vault belongs to. */
    private class Owner(val subject: String, val keyring: VaultKeyring) {
        val lock: Mutex = lockOf(subject)
    }

    @Volatile
    private var owner: Owner? = null

    private val dekMonitor = Any()

    /** The open data key; null while locked. Guarded by [dekMonitor]. */
    private var dek: ByteArray? = null

    /** Whether [close] was called. Guarded by [dekMonitor]. */
    private var closed = false

    /**
     * Makes this the vault of the desktop with the Noise static key
     * [peerStaticKey]. Reads and writes nothing. The same key again changes nothing.
     *
     * @throws IllegalStateException if it is another desktop's already, and stays so.
     * @throws IllegalArgumentException if the key is not 32 bytes long.
     */
    @Synchronized
    fun bind(peerStaticKey: ByteArray) {
        val subject = subjectOf(peerStaticKey)
        val bound = owner
        check(bound == null || bound.subject == subject) { "the password vault belongs to another desktop" }
        if (bound == null) owner = Owner(subject, keyring(subject))
    }

    /** Whether a credential has unlocked the vault in this session. */
    fun isUnlocked(): Boolean = synchronized(dekMonitor) { dek != null }

    /**
     * Whether the store is gated: the vault is not bound yet or is closed, or
     * it is initialized and not unlocked. The entries are in one store for all
     * desktops, and no request enrolls a factor yet, so a desktop without a
     * factor sees them as before.
     *
     * An unlocked vault is told without reading its records. A vault that is
     * closed while this waits for the lock or for the records is locked.
     *
     * @throws PasswordVaultFactorsUnreadableException if that cannot be told.
     */
    suspend fun isLocked(): Boolean {
        val owner = owner ?: return true
        lockedWithoutRecords()?.let { return it }
        return owner.lock.withLock {
            lockedWithoutRecords() ?: run {
                val hasFactor = owner.keyring.list().any { it.unlocks }
                // Asked again: a close does not wait for the lock.
                lockedWithoutRecords() ?: hasFactor
            }
        }
    }

    /** Whether the vault is locked, from one view of its state; null if its records decide. */
    private fun lockedWithoutRecords(): Boolean? = synchronized(dekMonitor) {
        when {
            closed -> true
            dek != null -> false
            else -> null
        }
    }

    /**
     * The vault's state and what may be told about its factors.
     *
     * @throws PasswordStoreLockedException if the vault is not bound.
     * @throws PasswordVaultFactorsUnreadableException if the factors cannot be read.
     */
    suspend fun status(): VaultStatus = serialised { owner ->
        val records = owner.keyring.list()
        val initialized = records.any { it.unlocks }
        VaultStatus(
            initialized = initialized,
            unlocked = isUnlocked(),
            factors = if (initialized) records.map { VaultFactorInfo(it) } else emptyList()
        )
    }

    /**
     * Enrolls a factor. The first one makes the data key, opens the vault and
     * comes with the recovery code; a later one needs the vault open.
     *
     * @throws PasswordStoreLockedException if the vault is not bound, or has a factor and is locked.
     * @throws VaultCredentialInvalidException if the credential cannot be enrolled.
     * @throws VaultRecoveryFactorException if it names the recovery factor.
     * @throws VaultKeyExistsException if its key is enrolled.
     * @throws PasswordVaultFactorsUnreadableException if the factors cannot be read; nothing changes.
     * @throws IOException if the factor could not be stored.
     */
    suspend fun enroll(credential: PasswordVaultCredential): VaultEnrollment = serialised { owner ->
        val fingerprint = requireEnrollable(credential)
        val records = owner.keyring.list()
        if (records.none { it.unlocks }) return@serialised enrollFirst(owner.keyring, credential, records)
        withOpenDek(records) { dek ->
            requireNewKey(fingerprint, records)
            val factor = owner.keyring.wrap(dek, credential)
            exchange(owner.keyring, added = listOf(factor))
            VaultEnrollment(VaultFactorInfo(factor), recoveryCode = null)
        }
    }

    /** The recovery record goes first: a vault with a factor and no recovery code never exists. */
    private suspend fun enrollFirst(
        keyring: VaultKeyring,
        credential: PasswordVaultCredential,
        abandoned: List<VaultFactorRecord>
    ): VaultEnrollment {
        val newDek = ByteArray(VaultKeyring.DEK_SIZE).also { SecureRandom().nextBytes(it) }
        try {
            return withNewRecoveryCode(keyring, newDek) { recovery ->
                val factor = keyring.wrap(newDek, credential)
                withContext(NonCancellable) {
                    exchange(keyring, added = listOf(recovery, factor))
                    open(newDek)
                    removeUnneeded(keyring, abandoned)
                }
                factor
            }
        } finally {
            newDek.fill(0)
        }
    }

    /**
     * Replaces the factor [id] by a new one of the same type, under a new id.
     *
     * @throws PasswordStoreLockedException if the vault is not bound or is locked.
     * @throws VaultNotInitializedException if no factor is enrolled.
     * @throws VaultFactorNotFoundException if the vault has no factor [id].
     * @throws VaultRecoveryFactorException if [id] or [credential] is the recovery factor.
     * @throws VaultCredentialInvalidException if the credential cannot be enrolled or is of another type.
     * @throws VaultKeyExistsException if its key is enrolled as another factor.
     * @throws PasswordVaultFactorsUnreadableException if the factors cannot be read; nothing changes.
     * @throws IOException if the new factor could not be stored, or the removal
     *   of the old one not be made durable; the old one stays. If it cannot be
     *   put back, the new one stays.
     */
    suspend fun rotate(id: String, credential: PasswordVaultCredential): VaultFactorInfo = serialised { owner ->
        val fingerprint = requireEnrollable(credential)
        val records = owner.keyring.list()
        withOpenDek(records) { dek ->
            val old = unlockFactor(id, records)
            if (old.type != credential.factor) {
                throw VaultCredentialInvalidException("the new credential must be of the factor's type, ${old.type}")
            }
            requireNewKey(fingerprint, records - old)
            val factor = owner.keyring.wrap(dek, credential)
            exchange(owner.keyring, added = listOf(factor), replaced = old)
            VaultFactorInfo(factor)
        }
    }

    /**
     * Removes the factor [id]. The vault stays open.
     *
     * @throws PasswordStoreLockedException if the vault is not bound or is locked.
     * @throws VaultNotInitializedException if no factor is enrolled.
     * @throws VaultFactorNotFoundException if the vault has no factor [id].
     * @throws VaultRecoveryFactorException if [id] is the recovery factor.
     * @throws VaultLastFactorException if no other factor would unlock the vault.
     * @throws PasswordVaultFactorsUnreadableException if the factors cannot be read; nothing changes.
     * @throws IOException if the removal could not be made durable; the factor
     *   stays, unless it cannot be put back either.
     */
    suspend fun removeFactor(id: String) {
        serialised { owner ->
            val records = owner.keyring.list()
            withOpenDek(records) {
                val factor = unlockFactor(id, records)
                if (records.count { it.unlocks } == 1) throw VaultLastFactorException()
                exchange(owner.keyring, added = emptyList(), replaced = factor)
            }
        }
    }

    /**
     * Opens the vault with the recovery [code], enrolls [credential] as a new
     * factor and replaces the code: [code] opens nothing afterwards. The other
     * factors stay. The counter is cleared once that is stored: a call that
     * fails after [code] matched leaves the counter as it was, and one whose
     * recovery is stored succeeds even if the counter cannot be cleared.
     *
     * @throws PasswordStoreLockedException if the vault is not bound.
     * @throws VaultCredentialInvalidException if the credential cannot be
     *   enrolled, or [code] is not 32 base32 digits once
     *   [VaultRecoveryCode.normalize] has read it. No key is derived and
     *   nothing is counted.
     * @throws VaultRecoveryFactorException if it names the recovery factor.
     * @throws VaultNotInitializedException if no factor is enrolled.
     * @throws VaultUnlockLockedOutException if the lockout has not ended. The code is not tried.
     * @throws VaultCredentialRejectedException if [code] is not the vault's. The failure is counted.
     * @throws VaultKeyExistsException if the credential's key is enrolled.
     * @throws PasswordVaultFactorsUnreadableException if the factors or the
     *   counter cannot be read; nothing changes.
     * @throws IOException if the new records could not be stored, or the removal
     *   of the used one not be made durable; [code] stays valid. If its record
     *   cannot be put back, the new factor stays.
     */
    suspend fun recover(code: CharArray, credential: PasswordVaultCredential): VaultEnrollment = serialised { owner ->
        val fingerprint = requireEnrollable(credential)
        val secret = VaultRecoveryCode.normalize(code)
        try {
            if (!VaultRecoveryCode.isWellFormed(secret)) {
                throw VaultCredentialInvalidException(
                    "the recovery code is not ${VaultRecoveryCode.CODE_DIGITS} base32 digits"
                )
            }
            recoverWith(owner, secret, credential, fingerprint)
        } finally {
            secret.fill(0)
        }
    }

    /** [recover] with the code's well-formed [secret], which stays the caller's to zero. */
    private suspend fun recoverWith(
        owner: Owner,
        secret: ByteArray,
        credential: PasswordVaultCredential,
        fingerprint: String?
    ): VaultEnrollment {
        val records = owner.keyring.list()
        if (records.none { it.unlocks }) throw VaultNotInitializedException()
        val recoveries = records.filterNot { it.unlocks }
        var used: VaultFactorRecord? = null
        return attempt(
            owner,
            evaluate = {
                firstOpened(recoveries) { record ->
                    owner.keyring.unwrapRecovery(record, secret).also { used = record }
                }
            },
            accepted = { dek, clear ->
                requireNewKey(fingerprint, records)
                withNewRecoveryCode(owner.keyring, dek) { recovery ->
                    val factor = owner.keyring.wrap(dek, credential)
                    withContext(NonCancellable) {
                        exchange(owner.keyring, added = listOf(factor, recovery), replaced = used)
                        open(dek)
                        removeUnneeded(owner.keyring, recoveries.filterNot { it.id == used?.id })
                        try {
                            clear()
                        } catch (e: IOException) {
                            // The recovery is stored, and its code must reach the user.
                            Unit
                        }
                    }
                    factor
                }
            }
        )
    }

    /**
     * Unlocks the vault with [credential]. On an open vault it is checked like
     * any other, and a wrong one leaves the vault open.
     *
     * @throws PasswordStoreLockedException if the vault is not bound.
     * @throws VaultRecoveryFactorException if the credential names the recovery factor. Nothing is counted.
     * @throws VaultCredentialInvalidException if it is not an unlock credential of a type the vault takes.
     * @throws VaultUnlockLockedOutException if the lockout has not ended. The credential is not checked.
     * @throws VaultNotInitializedException if no factor is enrolled.
     * @throws VaultCredentialRejectedException if the credential opens no
     *   enrolled factor. The failure is counted.
     * @throws PasswordVaultFactorsUnreadableException if the factors or the counter cannot be read.
     */
    suspend fun unlock(credential: PasswordVaultCredential) = serialised { owner ->
        requireUnlockBody(credential)
        attempt(
            owner,
            evaluate = {
                val factors = owner.keyring.list().filter { it.unlocks }
                if (factors.isEmpty()) throw VaultNotInitializedException()
                firstOpened(factors.filter { it.type == credential.factor }) { owner.keyring.unwrap(it, credential) }
            },
            accepted = { dek, clear ->
                clear()
                if (!open(dek)) throw PasswordStoreLockedException()
            }
        )
    }

    /**
     * Locks the vault.
     *
     * The data key is zeroed on every exit, the failures below included, and
     * before anything that can fail or wait. An unlock that is under way ends
     * before this returns, and leaves the vault locked.
     *
     * @throws PasswordStoreLockedException if the vault is not bound.
     * @throws VaultNotInitializedException if no factor is enrolled: a vault
     *   that nothing can unlock must not be lockable.
     * @throws PasswordVaultFactorsUnreadableException if the factors cannot be read.
     */
    suspend fun lock() {
        wipe()
        withContext(NonCancellable) {
            serialised { owner ->
                wipe()
                if (owner.keyring.list().none { it.unlocks }) throw VaultNotInitializedException()
            }
        }
    }

    /**
     * Ends the vault with its session: zeroes the data key at once, without
     * waiting for a call under way, and keeps the vault locked for good. An
     * unlock under way can no longer open it, and every later call but [lock]'s
     * zeroing is refused with [PasswordStoreLockedException].
     */
    fun close() = synchronized(dekMonitor) {
        closed = true
        wipe()
    }

    private fun isClosed(): Boolean = synchronized(dekMonitor) { closed }

    /** Runs [block] alone among all calls on this desktop's vault, once there is one and until it is closed. */
    private suspend inline fun <T> serialised(block: (Owner) -> T): T {
        val owner = owner ?: throw PasswordStoreLockedException()
        return owner.lock.withLock {
            if (isClosed()) throw PasswordStoreLockedException()
            block(owner)
        }
    }

    /** Runs [block] on a copy of the open data key, and zeroes the copy. */
    private inline fun <T> withOpenDek(records: List<VaultFactorRecord>, block: (ByteArray) -> T): T {
        if (records.none { it.unlocks }) throw VaultNotInitializedException()
        val copy = synchronized(dekMonitor) { dek?.copyOf() } ?: throw PasswordStoreLockedException()
        try {
            return block(copy)
        } finally {
            copy.fill(0)
        }
    }

    /**
     * Keeps a copy of [opened] as the open data key, unless the vault is
     * closed. Returns whether it is open now: a call that has stored its
     * records by then stands either way.
     */
    private fun open(opened: ByteArray): Boolean = synchronized(dekMonitor) {
        if (closed) return false
        dek?.fill(0)
        dek = opened.copyOf()
        true
    }

    private fun wipe() = synchronized(dekMonitor) {
        dek?.fill(0)
        dek = null
    }

    /**
     * Wraps [dek] for a new recovery code and hands the record to [store],
     * which returns the new factor. The code is zeroed unless it is returned.
     */
    private suspend inline fun withNewRecoveryCode(
        keyring: VaultKeyring,
        dek: ByteArray,
        store: (recovery: VaultFactorRecord) -> VaultFactorRecord
    ): VaultEnrollment {
        val code = VaultRecoveryCode.generate()
        var returned = false
        try {
            val secret = VaultRecoveryCode.normalize(code)
            val recovery = try {
                keyring.wrapRecovery(dek, secret)
            } finally {
                secret.fill(0)
            }
            return VaultEnrollment(VaultFactorInfo(store(recovery)), code).also { returned = true }
        } finally {
            if (!returned) code.fill('\u0000')
        }
    }

    /**
     * Stores [added] in their order, then removes [replaced] durably. Runs to
     * its end once begun. A failure puts [replaced] back and takes back what
     * was added, last first, so that the vault is as before. If [replaced]
     * cannot be put back, what was added stays, so that the vault still opens.
     */
    private suspend fun exchange(
        keyring: VaultKeyring,
        added: List<VaultFactorRecord>,
        replaced: VaultFactorRecord? = null
    ) = withContext(NonCancellable) {
        val begun = ArrayDeque<VaultFactorRecord>()
        try {
            for (record in added) {
                begun.addFirst(record)
                keyring.put(record)
            }
        } catch (e: IOException) {
            takeBack(keyring, begun, e)
            throw e
        }
        if (replaced == null) return@withContext
        try {
            removeDurably(keyring, replaced.id)
        } catch (e: IOException) {
            try {
                keyring.put(replaced)
            } catch (restoring: IOException) {
                throw IOException("the replaced factor could be neither removed durably nor put back", e)
                    .apply { addSuppressed(restoring) }
            }
            takeBack(keyring, begun, e)
            throw e
        }
    }

    /** Removes [records] until one cannot be removed: a factor that stays keeps the recovery record stored before it. */
    private suspend fun takeBack(keyring: VaultKeyring, records: Iterable<VaultFactorRecord>, cause: IOException) {
        try {
            for (record in records) removeDurably(keyring, record.id)
        } catch (e: IOException) {
            cause.addSuppressed(e)
        }
    }

    /**
     * Removes the record [id], and returns only when the removal is synced: one
     * that is not could be undone by a restart, and the credential would open
     * the vault again. A failure is tried again, [REMOVAL_TRIES] times in all.
     */
    private suspend fun removeDurably(keyring: VaultKeyring, id: String) {
        for (failed in 1 until REMOVAL_TRIES) {
            try {
                keyring.remove(id)
                return
            } catch (e: IOException) {
                continue
            }
        }
        keyring.remove(id)
    }

    /**
     * Removes recovery [records] whose code nobody was told. One that cannot be
     * removed is harmless, and the call that made a new code must not fail for it.
     */
    private suspend fun removeUnneeded(keyring: VaultKeyring, records: List<VaultFactorRecord>) {
        for (record in records) {
            try {
                keyring.remove(record.id)
            } catch (e: IOException) {
                continue
            }
        }
    }

    /**
     * Holds [evaluate] to the lockout: refuses without running it while the
     * vault is locked out, and takes a null for a wrong credential. The data
     * key it returns goes to [accepted], with the call that clears the counter,
     * and is zeroed afterwards.
     *
     * The attempt is on disk as a failed one before [evaluate] runs, so that no
     * credential is tried that is not counted. A wrong one leaves it so. When
     * anything else ends the attempt before the counter is cleared, a
     * cancellation included, the counter from before the call is written back;
     * if it cannot be, the failed attempt stands. It stands also when the
     * process dies in between: that costs the user one attempt.
     */
    private suspend fun <T> attempt(
        owner: Owner,
        evaluate: suspend () -> ByteArray?,
        accepted: suspend (dek: ByteArray, clear: suspend () -> Unit) -> T
    ): T {
        val counter = attempts.read(owner.subject)
        val limits = limits()
        val policy = PinLockout.Policy(
            maxAttempts = limits.maxAttempts,
            lockoutDurationSeconds = limits.lockoutDurationSeconds,
            backoff = limits.backoffEnabled,
            // A permanent block would lose the vault's contents for good:
            // no other credential can reset it.
            permanentBlock = false
        )
        val state = PinLockout.fromStored(
            failedAttempts = counter.failedAttempts,
            remainingMs = counter.remainingMs,
            anchorElapsedMs = counter.anchorElapsedMs,
            anchorBootId = counter.anchorBootId,
            legacyLockedUntil = counter.lockedUntil,
            wallNow = clock.currentTimeMillis()
        )
        if (PinLockout.isLocked(state, policy, clock)) {
            val reanchored = PinLockout.reanchor(state, clock)
            if (reanchored != state) attempts.write(owner.subject, counterOf(reanchored, policy))
            throw VaultUnlockLockedOutException()
        }
        var opened: ByteArray? = null
        var settled = false
        try {
            attempts.write(owner.subject, counterOf(PinLockout.recordFailure(state, policy, clock), policy))
            opened = evaluate()
            if (opened == null) {
                settled = true
                throw VaultCredentialRejectedException()
            }
            return accepted(opened) {
                attempts.write(owner.subject, VaultUnlockAttempts())
                settled = true
            }
        } finally {
            opened?.fill(0)
            if (!settled) putBack(owner, counter)
        }
    }

    /** Writes [counter] again. If that fails, the attempt stays counted, and the caller's own failure is the one to throw. */
    private suspend fun putBack(owner: Owner, counter: VaultUnlockAttempts) = withContext(NonCancellable) {
        try {
            attempts.write(owner.subject, counter)
        } catch (e: IOException) {
            Unit
        }
    }

    /** The persisted counter of [state], with its informational wall-clock deadline. */
    private fun counterOf(state: LockoutState, policy: PinLockout.Policy) = VaultUnlockAttempts(
        failedAttempts = state.failedAttempts,
        lockedUntil = PinLockout.displayDeadline(state, policy, clock),
        remainingMs = state.remainingMs,
        anchorElapsedMs = state.anchorElapsedMs,
        anchorBootId = state.anchorBootId
    )

    /** The data key from the first of [records] that [unwrap] opens; null if it opens none. */
    private suspend fun firstOpened(
        records: List<VaultFactorRecord>,
        unwrap: suspend (VaultFactorRecord) -> ByteArray
    ): ByteArray? {
        for (record in records) {
            try {
                return unwrap(record)
            } catch (e: VaultCredentialRejectedException) {
                continue
            }
        }
        return null
    }

    /** The factor [id] among [records], if it is one that unlocks the vault. */
    private fun unlockFactor(id: String, records: List<VaultFactorRecord>): VaultFactorRecord {
        val factor = records.find { it.id == id } ?: throw VaultFactorNotFoundException()
        if (!factor.unlocks) throw VaultRecoveryFactorException()
        return factor
    }

    private fun requireNewKey(fingerprint: String?, records: List<VaultFactorRecord>) {
        if (fingerprint != null && records.any { it.key?.fingerprint == fingerprint }) throw VaultKeyExistsException()
    }

    /** Refuses a credential that cannot be enrolled, before anything is derived. Returns the fingerprint of its key, if it has one. */
    private fun requireEnrollable(credential: PasswordVaultCredential): String? = when (credential) {
        is PasswordVaultCredential.Passphrase -> {
            PasswordVaultCredential.requirePassphraseLength(credential.passphraseBytes)
            null
        }
        is PasswordVaultCredential.Key -> {
            requireKeyFactor(credential)
            if (credential.factor == PasswordVaultCredential.FACTOR_CERTIFICATE && credential.certificate == null) {
                throw VaultCredentialInvalidException("certificate is required")
            }
            VaultKeySeal.fingerprint(VaultKeySeal.parsePublicKey(credential.publicKey, credential.certificate))
        }
        is PasswordVaultCredential.Passkey -> throw passkeyRefused()
    }

    /** Refuses a credential that can open no factor for its form, before the counter is read. */
    private fun requireUnlockBody(credential: PasswordVaultCredential) {
        when (credential) {
            is PasswordVaultCredential.Passphrase -> Unit
            is PasswordVaultCredential.Key -> {
                requireKeyFactor(credential)
                if (credential.keyFingerprint == null || credential.secret == null) {
                    throw VaultCredentialInvalidException("key_fingerprint and secret are required")
                }
                if (credential.secret.size != PasswordVaultCredential.KEY_SECRET_SIZE) {
                    throw VaultCredentialInvalidException(
                        "secret must be ${PasswordVaultCredential.KEY_SECRET_SIZE} bytes"
                    )
                }
                if (!VaultKeySeal.isFingerprint(credential.keyFingerprint)) {
                    throw VaultCredentialInvalidException("key_fingerprint must be a lower-case hex SHA-256")
                }
            }
            is PasswordVaultCredential.Passkey -> throw passkeyRefused()
        }
    }

    private fun requireKeyFactor(credential: PasswordVaultCredential.Key) {
        if (credential.factor == PasswordVaultCredential.FACTOR_RECOVERY) throw VaultRecoveryFactorException()
        if (credential.factor !in PasswordVaultCredential.KEY_FACTORS) {
            throw VaultCredentialInvalidException("unknown factor")
        }
    }

    private fun passkeyRefused() = VaultCredentialInvalidException("factor passkey is not supported")

    companion object {
        /** The directory of all desktop vaults under the app's `filesDir`, one directory per subject in it. */
        const val VAULTS_DIR = "password_vault"

        /** The directory of the failed-attempt counters under the app's `filesDir`. */
        const val ATTEMPTS_DIR = "password_vault_attempts"

        /**
         * The tenant of every desktop vault on this phone. It is part of the
         * authenticated data of every wrap and must never change: no enrolled
         * factor would open its vault again.
         */
        const val TENANT = "xkey"

        private const val STATIC_KEY_SIZE = 32

        /** How often the removal of a record is tried before the call fails. */
        private const val REMOVAL_TRIES = 3

        /** The subject of the desktop with the Noise static key [peerStaticKey]: the key's SHA-256, in lower-case hex. */
        internal fun subjectOf(peerStaticKey: ByteArray): String {
            require(peerStaticKey.size == STATIC_KEY_SIZE) { "a Noise static key is $STATIC_KEY_SIZE bytes" }
            return Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(peerStaticKey))
        }

        /** The keyring of [subject]'s vault under the app's [filesDir]. */
        internal fun keyringOf(filesDir: File, subject: String) =
            VaultKeyring(File(filesDir, VAULTS_DIR), TENANT, subject)
    }
}
