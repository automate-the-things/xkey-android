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
import com.automatethethings.xkey.pin.SystemLockoutClock
import com.automatethethings.xkey.settings.PinSettingsRepository
import com.automatethethings.xkey.settings.VaultUnlockAttempts
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/** Base type for the password vault's typed refusals. */
sealed class PasswordVaultException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The credential body is malformed. */
class VaultCredentialInvalidException(message: String) : PasswordVaultException(message)

/** An unlock or lock arrived before any factor was enrolled. */
class VaultNotInitializedException : PasswordVaultException("password vault is not initialized")

/**
 * The credential unwrapped no enrolled factor. Deliberately carries no detail:
 * which part was wrong is exactly what a guesser wants to learn.
 */
class VaultCredentialRejectedException : PasswordVaultException("password vault credential rejected")

/** The vault is initialized and locked. */
class PasswordStoreLockedException : PasswordVaultException("password store is locked")

/**
 * Too many failed unlocks: the vault refuses every credential, without
 * checking it, until the lockout ends. Carries no detail, as a PIN lockout
 * over USB need not tell a guesser when to resume.
 */
class VaultUnlockLockedOutException : PasswordVaultException("password vault unlock is locked out")

/**
 * The enrolled factors exist but cannot be read. Never taken for "no factor
 * enrolled": that would open a locked store, so every gate fails closed and
 * the RPC answers INTERNAL_ERROR.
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
 * Persistence for the vault's failed-unlock counter, and the thresholds that
 * counter is held to. The counter outlives a [PasswordVault] instance, so a
 * USB reconnect or an app restart does not reset it.
 */
interface VaultUnlockAttemptStore {

    /** The thresholds: the PIN's own. */
    suspend fun limits(): VaultUnlockLimits

    /** The persisted counter. */
    suspend fun read(): VaultUnlockAttempts

    /** Replaces the persisted counter. */
    suspend fun write(attempts: VaultUnlockAttempts)
}

/**
 * [VaultUnlockAttemptStore] backed by the PIN settings DataStore: the counter
 * is persisted beside the PIN counters, and the thresholds are the PIN's
 * configured `maxPinAttempts` and `lockoutDurationSeconds`.
 */
class PinSettingsVaultUnlockAttemptStore(
    private val repository: PinSettingsRepository
) : VaultUnlockAttemptStore {

    override suspend fun limits(): VaultUnlockLimits {
        val settings = repository.getSettings()
        return VaultUnlockLimits(settings.maxPinAttempts, settings.lockoutDurationSeconds, settings.backoffEnabled)
    }

    override suspend fun read(): VaultUnlockAttempts = repository.getVaultUnlockAttempts()

    override suspend fun write(attempts: VaultUnlockAttempts) = repository.updateVaultUnlockAttempts(attempts)
}

/**
 * One enrolled vault factor as the phone persists it.
 *
 * Only passphrase factors exist on the phone today: [verifier] is the
 * Argon2id hash of the passphrase under [salt], never the passphrase itself.
 */
class PasswordVaultFactorRecord(
    val id: String,
    val factor: String,
    val label: String?,
    val createdAt: Long,
    val salt: ByteArray,
    val verifier: ByteArray
) {
    internal companion object {
        const val SALT_SIZE = 16

        /** The output size of [Argon2PassphraseHasher]. */
        const val VERIFIER_SIZE = 32
    }
}

/** Persistence for enrolled vault factors. */
interface PasswordVaultFactorStore {

    /**
     * Every enrolled factor, oldest first: empty only when none is enrolled.
     *
     * @throws PasswordVaultFactorsUnreadableException if the factors cannot be read.
     */
    suspend fun list(): List<PasswordVaultFactorRecord>

    /**
     * Appends an enrolled factor. If [record] is stored already, this only
     * makes it durable.
     *
     * @throws PasswordVaultFactorsUnreadableException if the stored factors cannot be read; nothing is added.
     * @throws IOException if [record] may not be durable, or if another factor
     *   is stored under its id; then nothing is added. After a failure
     *   [record] can already be stored, so the vault can be initialized.
     *   Calling again with the same record is safe.
     */
    suspend fun add(record: PasswordVaultFactorRecord)
}

/**
 * [PasswordVaultFactorStore] backed by one JSON file, `factors.json`, in [dir]
 * (app-private storage, like the PIN verifiers in `PinSettings`). Writes go to a
 * temporary file first and are renamed into place, so a crash mid-write leaves
 * the previous list intact; an added factor is durable once [add] returns.
 *
 * @param syncDirectory makes a directory's entries durable, or throws an [IOException].
 */
class FilePasswordVaultFactorStore internal constructor(
    dir: File,
    private val syncDirectory: (Path) -> Unit
) : PasswordVaultFactorStore {

    /** The store in [dir], whose writes are synced to the disk. */
    constructor(dir: File) : this(dir, VaultFiles::syncDirectory)

    // Absolute, so that it has the parent its own entry is synced in.
    private val directory: Path = dir.toPath().toAbsolutePath()

    private val file: Path = directory.resolve("factors.json")

    override suspend fun list(): List<PasswordVaultFactorRecord> = withContext(Dispatchers.IO) {
        try {
            val array = VaultFiles.readArray(file)
            // Nothing writes an empty list, and it would read as "no factor yet".
            if (array.length() == 0) throw IOException("vault factor list is empty")
            (0 until array.length()).map { index ->
                read(array.opt(index) as? JSONObject ?: throw IOException("vault factor record is not an object"))
            }
        } catch (e: java.nio.file.NoSuchFileException) {
            // Only a file that is not there means "no factor yet". File.exists()
            // also answers false when the lookup itself fails, which would read a
            // locked vault as uninitialized.
            emptyList()
        } catch (e: IOException) {
            throw PasswordVaultFactorsUnreadableException(e)
        }
    }

    /**
     * Adds [record] to the stored ones. If it is among them already, the file
     * stays as it is and only the directories are synced.
     *
     * @throws PasswordVaultFactorsUnreadableException if those cannot be read; the file stays as it is.
     * @throws IOException if another factor is stored under the id of
     *   [record]; the file stays as it is. Also if the new list may not be
     *   durable: the old one stays, unless only the last sync failed. Then the
     *   new one is in place, so the vault can be initialized. Calling again
     *   with the same record is safe.
     */
    override suspend fun add(record: PasswordVaultFactorRecord) {
        val stored = list()
        val sameId = stored.filter { it.id == record.id }
        if (sameId.any { !sameContent(it, record) }) {
            throw IOException("vault factor record: another factor is stored under its id")
        }
        withContext(Dispatchers.IO) {
            if (sameId.isNotEmpty()) {
                VaultFiles.createDirectories(directory, outermost = directory, syncDirectory)
                syncDirectory(directory)
                return@withContext
            }
            val records = stored + record
            val array = JSONArray()
            records.forEach { r ->
                array.put(
                    JSONObject().apply {
                        put("id", r.id)
                        put("factor", r.factor)
                        if (r.label != null) put("label", r.label)
                        put("created_at", r.createdAt)
                        put("salt", Base64.getEncoder().encodeToString(r.salt))
                        put("verifier", Base64.getEncoder().encodeToString(r.verifier))
                    }
                )
            }
            VaultFiles.createDirectories(directory, outermost = directory, syncDirectory)
            VaultFiles.replace(
                file,
                directory.resolve("factors.json.tmp"),
                array.toString().toByteArray(Charsets.UTF_8),
                syncDirectory
            )
        }
    }

    /** Whether two records of one id are the same factor. */
    private fun sameContent(a: PasswordVaultFactorRecord, b: PasswordVaultFactorRecord) =
        a.factor == b.factor &&
            a.label == b.label &&
            a.createdAt == b.createdAt &&
            a.salt.contentEquals(b.salt) &&
            a.verifier.contentEquals(b.verifier)

    /** A damaged field makes the file unreadable: a later unlock would take it for a wrong passphrase. */
    private fun read(json: JSONObject) = PasswordVaultFactorRecord(
        id = json.requiredText("id"),
        factor = json.requiredText("factor")
            .also { if (it != PasswordVaultCredential.FACTOR_PASSPHRASE) throw malformedField("factor") },
        label = json.optionalText("label"),
        createdAt = when (val millis = json.opt("created_at")) {
            is Int -> millis.toLong()
            is Long -> millis
            else -> throw malformedField("created_at")
        },
        salt = json.requiredBytes("salt", PasswordVaultFactorRecord.SALT_SIZE),
        verifier = json.requiredBytes("verifier", PasswordVaultFactorRecord.VERIFIER_SIZE)
    )
}

/** Derives a passphrase verifier. A seam so tests can stand in a fast hasher. */
fun interface PassphraseHasher {
    fun hash(passphrase: String, salt: ByteArray): ByteArray
}

/**
 * Argon2id with the parameters [com.automatethethings.xkey.pin.PinHasher]
 * uses (64 MiB, 3 iterations, 4 lanes, 32-byte output), without the PIN
 * length rule, which does not apply to a passphrase. Derived through Bouncy
 * Castle's Argon2 (Argon2id version 1.3) in [PinHasher.derive], which runs
 * one derivation at a time and turns a heap that cannot hold the matrix into
 * [com.automatethethings.xkey.pin.Argon2MemoryException].
 */
object Argon2PassphraseHasher : PassphraseHasher {
    override fun hash(passphrase: String, salt: ByteArray): ByteArray =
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
 * unlocked anything, so the store is locked once any factor is enrolled. With
 * no factor enrolled the store is open, as before the vault existed. Nothing
 * is hashed, so a locked refusal costs no Argon2id.
 *
 * @throws PasswordStoreLockedException if the store is locked.
 * @throws PasswordVaultFactorsUnreadableException if the enrolled factors
 *   cannot be read: whether the store is locked is unknown, so it stays shut.
 */
suspend fun requirePasswordStoreUnlocked(factors: PasswordVaultFactorStore) {
    val vault = currentCoroutineContext()[SessionPasswordVault]?.vault
    val locked = vault?.isLocked() ?: factors.list().isNotEmpty()
    if (locked) throw PasswordStoreLockedException()
}

/**
 * The phone's per-user password vault: the lock in front of the password store.
 *
 * Stored passwords are encrypted with a Keystore key (see [PasswordRepository]);
 * that key never leaves the TEE and is not derived from any factor. What the
 * vault adds is the gate: once a factor is enrolled the store is locked until
 * a credential for an enrolled factor unlocks it. Before any enrollment the
 * vault is uninitialized, unlock and lock answer [VaultNotInitializedException],
 * and the store stays usable as it was before the vault existed.
 *
 * The unlocked state lives in memory only, per instance: a new USB session
 * starts locked.
 *
 * Factors: only the passphrase factor can be enrolled on the phone
 * ([enrollPassphrase]). A passkey or key factor credential is parsed and
 * checked for shape, but no such factor can be enrolled here yet, so it
 * unwraps nothing and is rejected.
 *
 * Unlock attempts are limited by the PIN's lockout rule ([PinLockout]) with
 * the PIN's thresholds, through [attempts]: once the consecutive failures
 * reach the limit, unlocks are refused for the lockout duration without
 * hashing anything, measured on the monotonic clock so a wall-clock change
 * neither ends nor extends it. With the PIN's backoff each later lockout
 * doubles (capped at [PinLockout.MAX_LOCKOUT_MS]); the vault is never blocked
 * for good, since nothing could reset it without losing its contents. The
 * counter is persisted and only a successful unlock clears it.
 *
 * A verifier is derived on [hashDispatcher], never on the caller's thread:
 * Argon2id takes seconds and may wait for the process-wide derivation lock,
 * so an unlock or enrol called from the main thread would freeze the UI.
 *
 * @param clock The PIN lockout's monotonic time base.
 * @param hashDispatcher Where passphrase verifiers are derived.
 */
class PasswordVault(
    private val factors: PasswordVaultFactorStore,
    private val attempts: VaultUnlockAttemptStore,
    private val hasher: PassphraseHasher = Argon2PassphraseHasher,
    private val random: SecureRandom = SecureRandom(),
    private val clock: LockoutClock = SystemLockoutClock(),
    private val hashDispatcher: CoroutineDispatcher = Dispatchers.Default
) {
    companion object {
        /**
         * The factor store's directory under the app's `filesDir`. The service
         * that builds the USB session's vault names the same directory
         * (`XKeyGattService.PASSWORD_VAULT_DIR`); the two must stay equal.
         */
        const val FACTOR_DIR = "password_vault"

        /**
         * Serializes the counter's read-modify-write across every vault
         * instance, as `PinManager`'s PIN state mutex does for the PINs.
         */
        private val attemptsMutex = Mutex()
    }

    private val mutex = Mutex()

    @Volatile
    private var unlocked = false

    /** Whether any factor is enrolled. */
    suspend fun isInitialized(): Boolean = factors.list().isNotEmpty()

    /** Whether a credential has unlocked the vault in this session. */
    fun isUnlocked(): Boolean = unlocked

    /** Whether the store is gated: initialized and not unlocked. */
    suspend fun isLocked(): Boolean = !unlocked && isInitialized()

    /**
     * Unlocks the vault with [credential].
     *
     * @throws VaultUnlockLockedOutException if too many unlocks have failed and
     *   the lockout has not ended. The credential is not checked.
     * @throws VaultNotInitializedException if no factor is enrolled.
     * @throws VaultCredentialRejectedException if the credential matches no
     *   enrolled factor. The vault stays locked and the failure is counted.
     */
    suspend fun unlock(credential: PasswordVaultCredential) = mutex.withLock {
        attemptsMutex.withLock {
            val counter = attempts.read()
            val limits = attempts.limits()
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
                if (reanchored != state) attempts.write(counterOf(reanchored, policy))
                throw VaultUnlockLockedOutException()
            }
            val enrolled = factors.list()
            if (enrolled.isEmpty()) throw VaultNotInitializedException()
            val matched = when (credential) {
                is PasswordVaultCredential.Passphrase -> enrolled
                    .filter { it.factor == PasswordVaultCredential.FACTOR_PASSPHRASE }
                    .any { MessageDigest.isEqual(verifierOf(credential.passphrase, it.salt), it.verifier) }
                // No passkey or key factor can be enrolled on the phone yet.
                is PasswordVaultCredential.Passkey -> false
                is PasswordVaultCredential.Key -> false
            }
            if (!matched) {
                attempts.write(counterOf(PinLockout.recordFailure(state, policy, clock), policy))
                throw VaultCredentialRejectedException()
            }
            if (counter != VaultUnlockAttempts()) attempts.write(VaultUnlockAttempts())
            unlocked = true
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

    /**
     * Locks the vault.
     *
     * The vault is locked on every exit, the failures below included: access
     * is withdrawn before the fallible factor read, so a lock that throws
     * never leaves the store open.
     *
     * @throws VaultNotInitializedException if no factor is enrolled: a vault
     *   that nothing can unlock must not be lockable.
     * @throws PasswordVaultFactorsUnreadableException if the factors cannot be
     *   read. The vault is locked regardless.
     */
    suspend fun lock() = mutex.withLock {
        unlocked = false
        if (!isInitialized()) throw VaultNotInitializedException()
    }

    /**
     * Enrolls a passphrase factor and returns its record.
     *
     * Not reachable over any transport yet: the vault enroll verb is go-xkms'
     * to send (issue #15's remaining scope).
     *
     * @throws VaultCredentialInvalidException if [passphrase] is empty or
     *   under [PasswordVaultCredential.MIN_PASSPHRASE_BYTES].
     * @throws PasswordVaultFactorsUnreadableException if the stored factors cannot be read; nothing is enrolled.
     * @throws IOException if the factor may not be durable. It can already be
     *   stored, so the vault can be initialized, and a second call stores
     *   another factor under a new id: list the factors before trying again.
     */
    suspend fun enrollPassphrase(
        passphrase: String,
        label: String? = null,
        now: Long = System.currentTimeMillis()
    ): PasswordVaultFactorRecord = mutex.withLock {
        if (passphrase.isEmpty()) throw VaultCredentialInvalidException("passphrase is required")
        val bytes = passphrase.toByteArray(Charsets.UTF_8)
        try {
            PasswordVaultCredential.requirePassphraseLength(bytes)
        } finally {
            bytes.fill(0)
        }
        val salt = ByteArray(PasswordVaultFactorRecord.SALT_SIZE).also { random.nextBytes(it) }
        val record = PasswordVaultFactorRecord(
            id = UUID.randomUUID().toString(),
            factor = PasswordVaultCredential.FACTOR_PASSPHRASE,
            label = label,
            createdAt = now,
            salt = salt,
            verifier = verifierOf(passphrase, salt)
        )
        factors.add(record)
        record
    }

    /** The verifier of [passphrase] under [salt], derived on [hashDispatcher]. */
    private suspend fun verifierOf(passphrase: String, salt: ByteArray): ByteArray =
        withContext(hashDispatcher) { hasher.hash(passphrase, salt) }
}
