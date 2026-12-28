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

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.pin.LockoutClock
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.bouncycastle.util.encoders.Hex
import org.json.JSONObject

/** The device has no screen lock, so nothing would keep the phone vault shut. */
class PhoneVaultNoScreenLockException :
    PasswordVaultException("the phone's password vault needs a screen lock on the device")

/** The device is locked. */
class PhoneVaultDeviceLockedException :
    PasswordVaultException("the phone's password vault is closed while the device is locked")

/** There is a phone vault already, whether or not it opens. */
class PhoneVaultExistsException : PasswordVaultException("the phone's password vault exists already")

/**
 * The Keystore key around the phone vault's data key, or the one of the second
 * check, is gone for good, as it is once the screen lock was removed. The
 * recovery code opens the vault.
 */
class PhoneVaultKeyGoneException(cause: Throwable? = null) :
    PasswordVaultException("the Keystore key of the phone's password vault is gone", cause)

/**
 * The Keystore refuses the phone vault's key now, and nothing says that the
 * key is gone: the vault can open later. Android 12 to 14 may refuse the key
 * after an unlock by a weak biometric, until the device credential is entered.
 */
class PhoneVaultKeyRefusedException(cause: Throwable) :
    PasswordVaultException("the Keystore refuses the key of the phone's password vault now", cause)

/**
 * The phone vault's file is missing, damaged or was not made with the present
 * Keystore key. Never taken for "no vault". The recovery code opens the vault.
 */
class PhoneVaultUnreadableException(cause: Throwable? = null) :
    PasswordVaultException("the file of the phone's password vault does not open", cause)

/** The phone vault was not recovered, for its Keystore key opens it. */
class PhoneVaultRecoveryNotNeededException :
    PasswordVaultException("the phone's password vault opens without its recovery code")

/** No recovery code that is still the phone vault's was returned to be confirmed. */
class PhoneVaultNoCodeToConfirmException :
    PasswordVaultException("the phone's password vault has no new recovery code to confirm")

/** The user has confirmed the phone vault's recovery code, so it is not replaced. */
class PhoneVaultCodeConfirmedException :
    PasswordVaultException("the recovery code of the phone's password vault is confirmed already")

/** One lock for the whole process, as there is one Keystore key. */
private val changes = Mutex()

/**
 * The data key (DEK) of the phone's own password vault: on disk only under a
 * Keystore key that needs an unlocked device and under a recovery code, and in
 * memory only while the vault is open.
 *
 * The files, all in [directory]:
 * - `dek`: a version byte, the 12-byte IV and the DEK under AES-256-GCM with
 *   its tag, with `xkey/password-vault/phone/v1` as associated data. While the
 *   second check is on, all of that lies under the layer of [VaultCheck],
 *   behind a version byte of its own and the name of the layer's key;
 * - `recovery`: the recovery records, a [VaultKeyring] of its own;
 * - `attempts`: the counter of wrong recovery codes, a [VaultAttempts];
 * - `confirmed.json`: names the recovery record whose code the user confirmed.
 *
 * With the second check on, [open] and [recover] ask the user for it, and
 * nothing else does. A cancelled check changes nothing and counts nothing.
 *
 * A vault exists once `dek` or `confirmed.json` does. Recovery records with
 * neither are what a [create] that was cut short leaves, and the next one
 * removes them. A `dek` that is missing beside `confirmed.json` is a vault
 * that does not open, never "no vault".
 *
 * A code is unconfirmed until [confirmRecoveryCode], and nobody may have
 * written it down: an entry may be stored only once [isRecoveryCodeConfirmed].
 * [renewRecoveryCode] replaces a code that was lost before that.
 *
 * The caller closes the vault when the screen turns off with the device
 * locked, and also when the app seals. [dataKey] asks on each use whether the
 * device is locked, so a lock that nobody told of ends the vault all the same.
 *
 * What changes the vault runs one after the other, across instances. [close]
 * waits for none of it, and ends an opening under way closed. No refusal
 * deletes a file, makes a key or makes a DEK. Every plain array of the DEK
 * made here is zeroed; the copies in the platform's ciphers are out of reach.
 *
 * @param directory the vault's own directory, made when the vault is.
 * @param outermost the level from which directories are synced: [directory] or above it.
 * @param screenLockSet whether the device has a screen lock.
 * @param deviceLocked whether the device is locked now.
 * @param limits the lockout's limits, read before each check of a recovery code.
 * @param clock the lockout's clock.
 * @param check the second check, the one that the desktops' vaults have too.
 * @param syncDirectory makes a directory's entries durable, or throws an [IOException].
 */
internal class PhoneVaultKeyring(
    directory: File,
    outermost: File,
    private val screenLockSet: () -> Boolean,
    private val deviceLocked: () -> Boolean,
    limits: suspend () -> VaultUnlockLimits,
    clock: LockoutClock,
    private val check: VaultCheck,
    private val random: SecureRandom = SecureRandom(),
    private val syncDirectory: (Path) -> Unit = VaultFiles::syncDirectory
) {
    private val directory: Path = directory.toPath().toAbsolutePath()
    private val outermost: Path = outermost.toPath().toAbsolutePath()
    private val dekFile: Path = this.directory.resolve("dek")
    private val confirmedFile: Path = this.directory.resolve("confirmed.json")

    private val recovery = VaultKeyring(
        root = File(directory, "recovery"),
        tenant = PasswordVault.TENANT,
        subject = SUBJECT,
        syncDirectory = syncDirectory
    )

    private val lockout = VaultLockout(VaultAttempts(File(directory, "attempts"), syncDirectory), limits, clock)

    /** The id of the recovery record whose code was returned last. Guarded by [changes]. */
    private var told: String? = null

    private val monitor = Any()

    /** The open DEK; null while the vault is closed. Guarded by [monitor]. */
    private var held: AppDataKey? = null

    /** How often [close] was called: what began before the last one does not open the vault. Guarded by [monitor]. */
    private var closes = 0L

    /**
     * This vault's file, for a change of the second check. It needs neither
     * the vault open nor its Keystore key. A file that does not open is left
     * as it is: a recovery replaces it, in line with the check.
     */
    val checked = CheckedVaults { key ->
        changes.withLock { uninterrupted { relayer(key) } }
    }

    /** Whether the vault holds its DEK. It says nothing of the device: [dataKey] does. */
    fun isOpen(): Boolean = synchronized(monitor) { held != null }

    /**
     * Zeroes the DEK, at once and any number of times. An opening under way
     * ends closed. The vault can be opened again.
     */
    fun close() = synchronized(monitor) {
        closes++
        held?.wipe()
        held = null
    }

    /**
     * The DEK for one operation. The caller does not keep it: a vault that is
     * closed later cannot take it back.
     *
     * @throws PhoneVaultDeviceLockedException if the device is locked. That closes the vault.
     * @throws PasswordStoreLockedException if the vault is closed.
     */
    fun dataKey(): SecretKey {
        requireUnlockedDevice()
        return synchronized(monitor) { held?.secretKey() } ?: throw PasswordStoreLockedException()
    }

    /**
     * Makes the vault, opens it, and returns its recovery code, which is shown
     * once, is stored nowhere and is the caller's to zero. If the vault is
     * closed meanwhile, it stays closed and the code is returned all the same.
     *
     * @throws PhoneVaultNoScreenLockException if the device has no screen lock.
     * @throws PhoneVaultDeviceLockedException if the device is locked.
     * @throws PhoneVaultExistsException if there is a vault, also one that does not open.
     * @throws PhoneVaultKeyRefusedException if the Keystore makes no key.
     * @throws PasswordVaultFactorsUnreadableException if a recovery record that was left over cannot be read.
     * @throws IOException if a file could not be stored. The vault is closed;
     *   it exists if its file is in place by then, with a code nobody was told.
     */
    suspend fun create(): CharArray {
        val before = closesSoFar()
        return changes.withLock {
            requireUsableDevice()
            uninterrupted {
                if (exists(dekFile) || exists(confirmedFile)) throw PhoneVaultExistsException()
                VaultFiles.createDirectories(directory, outermost, syncDirectory)
                for (abandoned in recovery.list()) recovery.removeDurably(abandoned.id)
                val key = newKey()
                val dek = ByteArray(VaultKeyring.DEK_SIZE).also(random::nextBytes)
                try {
                    withNewRecoveryCode(dek) { record ->
                        recovery.exchange(added = listOf(record))
                        store(dek, key)
                        hold(dek, before)
                    }
                } finally {
                    dek.fill(0)
                }
            }
        }
    }

    /**
     * Opens the vault, after the second check if it is on. An open one stays
     * as it is, and nobody is asked.
     *
     * @throws PhoneVaultNoScreenLockException if the device has no screen lock.
     * @throws PhoneVaultDeviceLockedException if the device is locked, or locks meanwhile.
     * @throws VaultNotInitializedException if there is no vault.
     * @throws UserCancelledException if the user cancels the second check, or does not answer in time.
     * @throws PhoneVaultKeyGoneException if the Keystore key is gone, or the second check's.
     * @throws PhoneVaultKeyRefusedException if the Keystore refuses the key now, or the second check cannot be made.
     * @throws PhoneVaultUnreadableException if the vault's file does not open.
     * @throws PasswordStoreLockedException if [close] was called meanwhile.
     */
    suspend fun open() {
        val before = closesSoFar()
        changes.withLock {
            requireUsableDevice()
            if (isOpen()) return
            withContext(Dispatchers.IO) {
                val content = sealedDek()
                val key = authorized()
                val dek = try {
                    unwrap(content, key)
                } finally {
                    key?.wipe()
                }
                try {
                    hold(dek, before)
                } finally {
                    dek.fill(0)
                }
            }
            if (!isOpen()) {
                requireUnlockedDevice()
                throw PasswordStoreLockedException()
            }
        }
    }

    /**
     * Opens a vault whose Keystore key is gone or whose file does not open,
     * with its recovery [code]: makes a new Keystore key, stores the same DEK
     * under it, and replaces the code. Returns the new code, which is
     * unconfirmed and is the caller's to zero, as [code] is. If the vault is
     * closed or the device locks meanwhile, the vault ends closed and the new
     * code is returned all the same.
     *
     * If the second check is on the user is asked for it first, unless its key
     * is gone: the code is what is left then.
     *
     * The code is typed on the phone's own screen. No method that a desktop
     * can call may come here.
     *
     * A call that is cut short leaves a vault that opens, or one that [code]
     * opens still. One that throws keeps [code] valid, unless an
     * [IOException] says otherwise.
     *
     * @throws PhoneVaultNoScreenLockException if the device has no screen lock.
     * @throws PhoneVaultDeviceLockedException if the device is locked.
     * @throws VaultNotInitializedException if there is no vault.
     * @throws PhoneVaultRecoveryNotNeededException if the vault opens.
     * @throws UserCancelledException if the user cancels the second check, or does not answer in time.
     * @throws PhoneVaultKeyRefusedException if the Keystore refuses the present
     *   key now, or makes no new one, or the second check cannot be made. [code] stays valid.
     * @throws VaultCredentialInvalidException if [code] is not well formed. Nothing is counted.
     * @throws VaultUnlockLockedOutException if the lockout has not ended. The code is not tried.
     * @throws VaultCredentialRejectedException if [code] is not the vault's. The failure is counted.
     * @throws PasswordVaultFactorsUnreadableException if the recovery records or the counter cannot be read.
     * @throws IOException if a file could not be stored, or the removal of the
     *   used record not be made durable. [code] stays valid, unless its record
     *   cannot be put back: then the vault opens without a code, and
     *   [renewRecoveryCode] makes one.
     */
    suspend fun recover(code: CharArray): CharArray {
        val before = closesSoFar()
        val secret = VaultRecoveryCode.normalize(code)
        try {
            if (!VaultRecoveryCode.isWellFormed(secret)) {
                throw VaultCredentialInvalidException(
                    "the recovery code is not ${VaultRecoveryCode.CODE_DIGITS} base32 digits"
                )
            }
            return changes.withLock {
                requireUsableDevice()
                // Nothing is written yet, and a user may be waited for: this can be cancelled.
                withContext(Dispatchers.IO) { requireNeedOfRecovery() }
                uninterrupted { recoverWith(secret, before) }
            }
        } finally {
            secret.fill(0)
        }
    }

    /** Returns only if the vault is there, only its recovery code opens it, and the user has passed the check there is. */
    private suspend fun requireNeedOfRecovery() {
        val content = try {
            sealedDek()
        } catch (e: PhoneVaultKeyGoneException) {
            null
        } catch (e: PhoneVaultUnreadableException) {
            null
        }
        val key = try {
            authorized()
        } catch (e: PhoneVaultKeyGoneException) {
            return
        }
        val opens = try {
            content != null && unwrap(content, key).fill(0).let { true }
        } catch (e: PhoneVaultKeyGoneException) {
            false
        } catch (e: PhoneVaultUnreadableException) {
            false
        } finally {
            key?.wipe()
        }
        if (opens) throw PhoneVaultRecoveryNotNeededException()
    }

    private suspend fun recoverWith(secret: ByteArray, before: Long): CharArray {
        val records = recovery.list()
        var used: VaultFactorRecord? = null
        return lockout.attempt(
            SUBJECT,
            evaluate = {
                records.firstNotNullOfOrNull { record ->
                    try {
                        recovery.unwrapRecovery(record, secret).also { used = record }
                    } catch (e: VaultCredentialRejectedException) {
                        null
                    }
                }
            },
            accepted = { dek, clear ->
                withNewRecoveryCode(dek) { record ->
                    // The used record goes last: until then its code opens a
                    // vault whose file is not under the new key yet.
                    store(dek, newKey())
                    recovery.exchange(added = listOf(record), replaced = used)
                    hold(dek, before)
                    recovery.removeUnneeded(records.filterNot { it.id == used?.id })
                    clearIfPossible(clear)
                }
            }
        )
    }

    /** Clears the counter. The recovery is stored by now, and its code must reach the user even if this fails. */
    private suspend fun clearIfPossible(clear: suspend () -> Unit) = try {
        clear()
    } catch (e: IOException) {
        Unit
    }

    /**
     * Whether the user has confirmed the vault's present recovery code. A
     * confirmation that cannot be read is none.
     *
     * @throws PasswordVaultFactorsUnreadableException if the recovery records cannot be read.
     */
    suspend fun isRecoveryCodeConfirmed(): Boolean = changes.withLock {
        withContext(Dispatchers.IO) { isConfirmed(recovery.list()) }
    }

    /**
     * Takes the code this instance returned last for confirmed: the user has
     * written it down. Calling it again is safe.
     *
     * @throws PhoneVaultNoCodeToConfirmException if this instance has returned
     *   no code, or the code is not the vault's any more.
     * @throws PasswordVaultFactorsUnreadableException if the recovery records cannot be read.
     * @throws IOException if the confirmation could not be stored.
     */
    suspend fun confirmRecoveryCode() = changes.withLock {
        uninterrupted {
            val record = recovery.list().find { it.id == told } ?: throw PhoneVaultNoCodeToConfirmException()
            VaultFiles.replace(
                confirmedFile,
                directory.resolve("confirmed.json.tmp"),
                JSONObject().put(FIELD_RECORD, record.id).toString().toByteArray(Charsets.UTF_8),
                syncDirectory
            )
        }
    }

    /**
     * Replaces the unconfirmed recovery code of an open vault. Returns the new
     * one, which is unconfirmed and is the caller's to zero. The code before it
     * opens nothing afterwards.
     *
     * @throws PhoneVaultNoScreenLockException if the device has no screen lock.
     * @throws PhoneVaultDeviceLockedException if the device is locked.
     * @throws PasswordStoreLockedException if the vault is closed.
     * @throws PhoneVaultCodeConfirmedException if the present code is confirmed.
     * @throws PasswordVaultFactorsUnreadableException if the recovery records cannot be read.
     * @throws IOException if the new record could not be stored, or the removal
     *   of an old one not be made durable. The vault keeps a code, and it is
     *   unconfirmed still: call again.
     */
    suspend fun renewRecoveryCode(): CharArray = changes.withLock {
        requireUsableDevice()
        val dek = synchronized(monitor) { held?.copyBytes() } ?: throw PasswordStoreLockedException()
        try {
            uninterrupted {
                val records = recovery.list()
                if (isConfirmed(records)) throw PhoneVaultCodeConfirmedException()
                withNewRecoveryCode(dek) { record ->
                    // More than one is what an earlier call that failed left.
                    for (old in records.dropLast(1)) recovery.removeDurably(old.id)
                    recovery.exchange(added = listOf(record), replaced = records.lastOrNull())
                }
            }
        } finally {
            dek.fill(0)
        }
    }

    /** Whether the confirmation names one of [records]. */
    private fun isConfirmed(records: List<VaultFactorRecord>): Boolean {
        val confirmed = try {
            VaultFiles.readObject(confirmedFile).opt(FIELD_RECORD)
        } catch (e: IOException) {
            return false
        }
        return records.any { it.id == confirmed }
    }

    /** Refuses, and closes the vault, unless the device has a screen lock and is unlocked. */
    private fun requireUsableDevice() {
        if (!screenLockSet()) {
            close()
            throw PhoneVaultNoScreenLockException()
        }
        requireUnlockedDevice()
    }

    private fun requireUnlockedDevice() {
        if (deviceLocked()) {
            close()
            throw PhoneVaultDeviceLockedException()
        }
    }

    private fun closesSoFar(): Long = synchronized(monitor) { closes }

    /**
     * Holds a copy of [dek], unless the vault was closed since [before]. The
     * device may have locked since the caller asked, and whoever tells of that
     * may have found the vault closed still: so it is asked again.
     */
    private fun hold(dek: ByteArray, before: Long) {
        synchronized(monitor) {
            if (closes != before) return
            held?.wipe()
            held = AppDataKey.adopt(dek.copyOf())
        }
        if (deviceLocked()) close()
    }

    /**
     * Runs [block], which writes files, to its end: a caller that is cancelled
     * leaves no change half made and no new code unzeroed.
     */
    private suspend fun <T> uninterrupted(block: suspend () -> T): T =
        withContext(NonCancellable) { withContext(Dispatchers.IO) { block() } }

    /** Whether [file] is there; a file of which that cannot be told counts as one. */
    private fun exists(file: Path): Boolean = !Files.notExists(file)

    /**
     * Wraps [dek] for a new recovery code and hands the record to [store].
     * Returns the code, and zeroes it if [store] fails.
     */
    private suspend inline fun withNewRecoveryCode(dek: ByteArray, store: (VaultFactorRecord) -> Unit): CharArray {
        val code = VaultRecoveryCode.generate(random)
        var stored = false
        try {
            val secret = VaultRecoveryCode.normalize(code)
            val record = try {
                recovery.wrapRecovery(dek, secret)
            } finally {
                secret.fill(0)
            }
            store(record)
            stored = true
            told = record.id
            return code
        } finally {
            if (!stored) code.fill('\u0000')
        }
    }

    /**
     * The content of the vault's file, in the form of either version. A
     * missing Keystore key is told here, before the user is asked for anything.
     */
    private fun sealedDek(): ByteArray {
        val content = try {
            Files.readAllBytes(dekFile)
        } catch (e: NoSuchFileException) {
            throw if (exists(confirmedFile)) PhoneVaultUnreadableException(e) else VaultNotInitializedException()
        } catch (e: IOException) {
            throw PhoneVaultUnreadableException(e)
        }
        if (!isPlain(content) && !isLayered(content)) throw PhoneVaultUnreadableException()
        withKeystore { presentKey() }
        return content
    }

    private fun isPlain(content: ByteArray) = content.size == FILE_SIZE && content[0] == FILE_VERSION

    private fun isLayered(content: ByteArray) = content.size == LAYERED_FILE_SIZE && content[0] == LAYERED_FILE_VERSION

    /** The second check's key, after the check; null if it is off. */
    private suspend fun authorized(): VaultCheckKey? = try {
        check.authorize()
    } catch (e: VaultCheckGoneException) {
        throw PhoneVaultKeyGoneException(e)
    } catch (e: VaultCheckRefusedException) {
        throw PhoneVaultKeyRefusedException(e)
    }

    /**
     * The DEK in [content] of the vault's file, which is the caller's to zero.
     * A file that has no layer yet, because turning the check on was cut
     * short, gets it here.
     */
    private fun unwrap(content: ByteArray, checkKey: VaultCheckKey?): ByteArray {
        val plain = if (isPlain(content)) content else lifted(content, checkKey) ?: throw PhoneVaultKeyGoneException()
        if (!isPlain(plain)) throw PhoneVaultUnreadableException()
        val dek = withKeystore {
            Cipher.getInstance(TRANSFORMATION).run {
                init(Cipher.DECRYPT_MODE, presentKey(), GCMParameterSpec(TAG_SIZE * Byte.SIZE_BITS, plain, 1, IV_SIZE))
                updateAAD(ASSOCIATED_DATA)
                doFinal(plain, 1 + IV_SIZE, plain.size - 1 - IV_SIZE)
            }
        }
        if (checkKey != null && plain === content) writeIfPossible(plain)
        return dek
    }

    /** What lies under the layer of [content]; null if the layer is not [key]'s, or does not open. */
    private fun lifted(content: ByteArray, key: VaultCheckKey?): ByteArray? {
        val generation = Hex.toHexString(content, 1, VaultCheck.GENERATION_BYTES)
        if (key == null || key.generation != generation) return null
        return try {
            key.open(CHECK_PLACE, content.copyOfRange(1 + VaultCheck.GENERATION_BYTES, content.size))
        } catch (e: VaultCheckGoneException) {
            null
        }
    }

    /** Writes the vault's file: [dek] under the Keystore's [key], with an IV of the Keystore's, and the layer if there is one. */
    private fun store(dek: ByteArray, key: SecretKey) {
        val content = withKeystore {
            Cipher.getInstance(TRANSFORMATION).run {
                init(Cipher.ENCRYPT_MODE, key)
                updateAAD(ASSOCIATED_DATA)
                byteArrayOf(FILE_VERSION) + iv + doFinal(dek)
            }
        }
        check(content.size == FILE_SIZE) { "the Keystore sealed the vault's key in ${content.size} bytes" }
        write(content)
    }

    /**
     * Writes [plain], a file's content without a layer, with the layer that
     * the second check asks for now.
     *
     * @throws IOException also if the check's state cannot be read or its lost key not be replaced.
     */
    private fun write(plain: ByteArray) = try {
        check.storing { sealer ->
            val content = if (sealer == null) {
                plain
            } else {
                byteArrayOf(LAYERED_FILE_VERSION) + Hex.decode(sealer.generation) + sealer.seal(CHECK_PLACE, plain)
            }
            VaultFiles.replace(dekFile, directory.resolve("dek.tmp"), content, syncDirectory)
        }
    } catch (e: VaultCheckRefusedException) {
        throw IOException("the phone vault's file cannot be stored under the second check", e)
    }

    /** Gives the file the layer it lacks. If that fails the next opening tries again. */
    private fun writeIfPossible(plain: ByteArray) = try {
        write(plain)
    } catch (e: IOException) {
        Unit
    }

    /** Brings the vault's file in line with the second check, as [CheckedVaults.relayer] says. */
    private fun relayer(key: VaultCheckKey?) {
        val content = try {
            Files.readAllBytes(dekFile)
        } catch (e: NoSuchFileException) {
            return
        }
        val plain = if (key == null) content else if (isLayered(content)) lifted(content, key) else null
        if (plain != null && isPlain(plain)) write(plain)
    }

    /** The vault's Keystore key. A missing one is told, never made. */
    private fun presentKey(): SecretKey =
        VaultKeystore.find(ALIAS) as? SecretKey ?: throw PhoneVaultKeyGoneException()

    /** Makes the vault's Keystore key, in place of the one there may be. */
    private fun newKey(): SecretKey = withKeystore {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(KEY_SIZE_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUnlockedDeviceRequired(true)
            .build()
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, VaultKeystore.PROVIDER).run {
            init(spec)
            generateKey()
        }
    }

    /** Runs [block], and names a failure of the Keystore's for what it says of the vault. */
    private inline fun <T> withKeystore(block: () -> T): T = try {
        block()
    } catch (e: BadPaddingException) {
        // The tag does not fit: the key was used, and the file is not its own.
        throw PhoneVaultUnreadableException(e)
    } catch (e: GeneralSecurityException) {
        throw refusalOf(e)
    } catch (e: ProviderException) {
        throw refusalOf(e)
    }

    private fun refusalOf(e: Exception): PasswordVaultException =
        if (VaultKeystore.saysKeyIsGone(e)) PhoneVaultKeyGoneException(e) else PhoneVaultKeyRefusedException(e)

    private companion object {
        const val ALIAS = KeystoreAeadCipher.PASSWORD_VAULT_PHONE_ALIAS
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_SIZE_BITS = 256
        const val IV_SIZE = 12
        const val TAG_SIZE = 16

        const val FILE_VERSION: Byte = 1
        const val FILE_SIZE = 1 + IV_SIZE + VaultKeyring.DEK_SIZE + TAG_SIZE

        /** The version of a file under the second check's layer: then the name of the layer's key, then the layer. */
        const val LAYERED_FILE_VERSION: Byte = 2
        const val LAYERED_FILE_SIZE = 1 + VaultCheck.GENERATION_BYTES + VaultCheckLayer.OVERHEAD + FILE_SIZE

        /** What the layer is bound to. No desktop vault's place has this form. */
        const val CHECK_PLACE = "phone"

        /** The field of the confirmation: the id of a recovery record. */
        const val FIELD_RECORD = "record"

        val ASSOCIATED_DATA = "xkey/password-vault/phone/v1".toByteArray(Charsets.UTF_8)

        /** The vault's name in its recovery records and its counter, in the form of a desktop vault's. */
        val SUBJECT: String = Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(ASSOCIATED_DATA))
    }
}
