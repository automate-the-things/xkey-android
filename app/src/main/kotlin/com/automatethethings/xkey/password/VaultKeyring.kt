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

import com.automatethethings.xkey.pin.PasswordKeyParams
import com.automatethethings.xkey.pin.UnknownDerivationException
import java.io.File
import java.io.IOException
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.SecureRandom
import java.time.Clock
import java.time.DateTimeException
import java.time.Instant
import java.util.Base64
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.security.auth.x500.X500Principal
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.util.encoders.Hex
import org.json.JSONObject

/**
 * What a key factor's record holds beside its wrap: the sealed secret of
 * [VaultKeySeal], which the desktop opens with the private key.
 */
class VaultFactorKey(
    val fingerprint: String,
    val algorithm: String,
    val challenge: ByteArray,
    val check: ByteArray,
    val ref: VaultKeyRef?,
    /** The certificate's subject in RFC 2253 text, for display only. */
    val certificateSubject: String?
)

/**
 * One enrolled factor of a desktop vault: the vault's data key wrapped under
 * the factor, and what unwrapping needs besides the factor's secret. [key] is
 * set for the key factors and for no other. A passphrase factor, and no other,
 * has the record of its [derivation], and its [salt] is the one in there.
 */
class VaultFactorRecord internal constructor(
    val id: String,
    val type: String,
    val label: String?,
    val createdAt: Instant,
    val key: VaultFactorKey?,
    salt: ByteArray?,
    internal val wrappedDek: ByteArray,
    internal val derivation: PasswordKeyParams? = null
) {
    init {
        require((type == PasswordVaultCredential.FACTOR_PASSPHRASE) == (derivation != null)) {
            "a passphrase factor and no other has a derivation"
        }
        require((salt == null) == (derivation != null)) { "a factor's salt is its own or its derivation's" }
    }

    internal val salt: ByteArray = salt ?: checkNotNull(derivation).salt

    internal fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("type", type)
        if (!label.isNullOrEmpty()) put("label", label)
        put("created_at", createdAt.toString())
        if (key != null) {
            put("key_fingerprint", key.fingerprint)
            put("key_algorithm", key.algorithm)
            put("key_challenge", base64(key.challenge))
            put("key_check", base64(key.check))
            if (key.ref != null) put(VaultKeyRef.FIELD, key.ref.toJson())
            if (!key.certificateSubject.isNullOrEmpty()) put("certificate_subject", key.certificateSubject)
        }
        if (derivation != null) put(DERIVATION, JSONObject(derivation.text())) else put("salt", base64(salt))
        put("wrapped_dek", base64(wrappedDek))
    }

    internal companion object {
        const val SALT_SIZE = 16

        /** Nonce, 32-byte data key and tag. */
        const val WRAPPED_DEK_SIZE = 12 + 32 + 16

        private const val KEY_CHECK_SIZE = 32

        /** An RSA challenge is as long as the modulus, which the record does not hold. */
        private const val MIN_RSA_CHALLENGE_SIZE = VaultKeySeal.MIN_RSA_BITS / 8

        private const val DERIVATION = "derivation"

        private val FACTOR_ID = Regex("[0-9a-f]{16}")

        fun isFactorId(id: String): Boolean = FACTOR_ID.matches(id)

        /**
         * Reads a whole record. A message names the field at fault, never its value.
         *
         * @throws IOException if a field is missing, malformed or not one this version writes.
         */
        fun fromJson(json: JSONObject): VaultFactorRecord {
            val type = json.requiredText("type")
            val key = when (type) {
                in PasswordVaultCredential.KEY_FACTORS -> factorKey(json)
                PasswordVaultCredential.FACTOR_PASSPHRASE, PasswordVaultCredential.FACTOR_RECOVERY -> null
                else -> throw malformedField("type")
            }
            val derived = type == PasswordVaultCredential.FACTOR_PASSPHRASE
            return VaultFactorRecord(
                id = json.requiredText("id").also { if (!isFactorId(it)) throw malformedField("id") },
                type = type,
                label = json.optionalText("label")?.ifEmpty { null },
                createdAt = try {
                    Instant.parse(json.requiredText("created_at"))
                } catch (e: DateTimeException) {
                    throw malformedField("created_at")
                },
                key = key,
                salt = if (derived) null else json.requiredBytes("salt", SALT_SIZE),
                wrappedDek = json.requiredBytes("wrapped_dek", WRAPPED_DEK_SIZE),
                derivation = if (derived) derivationOf(json) else null
            )
        }

        /** The derivation of a passphrase factor, one the app knows: there is no other way to read its wrap. */
        private fun derivationOf(json: JSONObject): PasswordKeyParams = try {
            PasswordKeyParams.fromJson(json.opt(DERIVATION) as? JSONObject ?: throw malformedField(DERIVATION))
        } catch (e: UnknownDerivationException) {
            throw malformedField(DERIVATION)
        }

        private fun factorKey(json: JSONObject): VaultFactorKey {
            val algorithm = json.requiredText("key_algorithm")
            val challenge = json.requiredBytes("key_challenge")
            when (algorithm) {
                VaultKeySeal.ALGORITHM_ECDH -> if (!isEphemeralKey(challenge)) throw malformedField("key_challenge")
                VaultKeySeal.ALGORITHM_RSA -> if (challenge.size < MIN_RSA_CHALLENGE_SIZE) throw malformedField("key_challenge")
                else -> throw malformedField("key_algorithm")
            }
            return VaultFactorKey(
                fingerprint = json.requiredText("key_fingerprint")
                    .also { if (!VaultKeySeal.isFingerprint(it)) throw malformedField("key_fingerprint") },
                algorithm = algorithm,
                challenge = challenge,
                check = json.requiredBytes("key_check", KEY_CHECK_SIZE),
                ref = try {
                    VaultKeyRef.fromField(json)
                } catch (e: VaultCredentialInvalidException) {
                    throw malformedField(VaultKeyRef.FIELD)
                },
                certificateSubject = json.optionalText("certificate_subject")?.ifEmpty { null }
            )
        }

        /**
         * Whether [challenge] is an EC public key the seal could have made.
         * Whether it is on the enrolled key's curve is not known here: the
         * record names that key by its fingerprint only.
         */
        private fun isEphemeralKey(challenge: ByteArray): Boolean = try {
            VaultKeySeal.parsePublicKey(challenge).algorithm == VaultKeySeal.ALGORITHM_ECDH
        } catch (e: VaultCredentialInvalidException) {
            false
        }

        private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    }
}

/**
 * The keyring of one desktop's password vault: the vault's data key (DEK),
 * wrapped once per enrolled factor by the construction of go-xkms's password
 * vault, and the records on disk, one file per factor in `<root>/<subject>/`.
 *
 * The keyring holds no key: a caller gives [wrap] the open DEK and zeroes the
 * one [unwrap] returns. A factor's key-encryption key (KEK) is
 * - derived from a passphrase as the factor's [PasswordKeyParams] says;
 * - HKDF-SHA256 of a key factor's 32-byte secret, its info naming the key;
 * - HKDF-SHA256 of the normalized recovery code.
 *
 * It wraps the DEK with AES-256-GCM, whose associated data names the
 * [tenant], the subject and the factor: a wrap opens in its own place only.
 * For a passphrase they are followed by the text of its derivation record, so
 * the wrap opens under the record it was sealed with and no other.
 * Every buffer made here that holds a secret is zeroed; the copies inside the
 * platform's ciphers are out of reach.
 *
 * Calls that change the records are the caller's to serialise.
 *
 * @param root the directory of all desktop vaults.
 * @param tenant the first part of the associated data.
 * @param subject the vault's owner, 64 lower-case hex digits.
 * @param derivation runs the key derivations, which take long and block.
 * @param syncDirectory makes a directory's entries durable, or throws an [IOException].
 * @throws IllegalArgumentException if [tenant] is empty or [subject] malformed.
 */
class VaultKeyring internal constructor(
    root: File,
    private val tenant: String,
    private val subject: String,
    private val derivation: CoroutineDispatcher = Dispatchers.Default,
    private val clock: Clock = Clock.systemUTC(),
    private val syncDirectory: (Path) -> Unit
) {
    /** The keyring whose writes are synced to the disk. */
    constructor(
        root: File,
        tenant: String,
        subject: String,
        derivation: CoroutineDispatcher = Dispatchers.Default,
        clock: Clock = Clock.systemUTC()
    ) : this(root, tenant, subject, derivation, clock, VaultFiles::syncDirectory)

    init {
        require(tenant.isNotEmpty()) { "the tenant is empty" }
        require(SUBJECT.matches(subject)) { "the subject is not 64 lower-case hex digits" }
    }

    // Absolute, so that every directory has the parent its entry is synced in.
    private val root: Path = root.toPath().toAbsolutePath()

    private val directory: Path = this.root.resolve(subject)

    /**
     * Every enrolled factor, oldest first, then by id: empty only when the
     * directory is not there or holds no record. The temporary file of a [put]
     * that was cut short is passed over; every other entry has to be a record.
     *
     * @throws PasswordVaultFactorsUnreadableException if any record cannot be read whole.
     */
    suspend fun list(): List<VaultFactorRecord> = withContext(Dispatchers.IO) {
        val entries = try {
            Files.newDirectoryStream(directory)
        } catch (e: NoSuchFileException) {
            return@withContext emptyList()
        } catch (e: IOException) {
            throw PasswordVaultFactorsUnreadableException(e)
        }
        try {
            entries.use { paths -> paths.filterNot(::isLeftover).map(::read) }.sortedWith(compareBy({ it.createdAt }, { it.id }))
        } catch (e: IOException) {
            throw PasswordVaultFactorsUnreadableException(e)
        } catch (e: DirectoryIteratorException) {
            throw PasswordVaultFactorsUnreadableException(e)
        }
    }

    /**
     * Stores [record], replacing the one with its id. The file is written
     * aside and renamed, so a crash leaves the old record or the new one;
     * once this returns, the new one is durable.
     *
     * @throws IOException if the record may not be durable. The old one stays,
     *   unless only the last sync failed: then the new one is already in place.
     *   Calling again is safe either way.
     */
    suspend fun put(record: VaultFactorRecord) {
        val file = factorFile(record.id)
        withContext(Dispatchers.IO) {
            VaultFiles.createDirectories(directory, outermost = root, syncDirectory)
            VaultFiles.replace(
                file,
                temporaryOf(file),
                record.toJson().toString().toByteArray(Charsets.UTF_8),
                syncDirectory
            )
        }
    }

    /**
     * Removes the factor [id], and what a [put] of it that was cut short left
     * behind. Returns whether the record existed.
     *
     * @throws IOException if the removal may not be durable; the record can be
     *   gone already. Calling again is safe, and syncs also when it is gone.
     * @throws IllegalArgumentException if [id] is not a factor id.
     */
    suspend fun remove(id: String): Boolean {
        val file = factorFile(id)
        return withContext(Dispatchers.IO) {
            if (Files.notExists(directory)) return@withContext false
            val existed = Files.deleteIfExists(file)
            Files.deleteIfExists(temporaryOf(file))
            syncDirectory(directory)
            existed
        }
    }

    /**
     * Stores [added] in their order, then removes [replaced] durably. Runs to
     * its end once begun. A failure puts [replaced] back and takes back what
     * was added, last first, so that the vault is as before. If [replaced]
     * cannot be put back, what was added stays, so that the vault still opens.
     */
    internal suspend fun exchange(
        added: List<VaultFactorRecord>,
        replaced: VaultFactorRecord? = null
    ) = withContext(NonCancellable) {
        val begun = ArrayDeque<VaultFactorRecord>()
        try {
            for (record in added) {
                begun.addFirst(record)
                put(record)
            }
        } catch (e: IOException) {
            takeBack(begun, e)
            throw e
        }
        if (replaced == null) return@withContext
        try {
            removeDurably(replaced.id)
        } catch (e: IOException) {
            try {
                put(replaced)
            } catch (restoring: IOException) {
                throw IOException("the replaced factor could be neither removed durably nor put back", e)
                    .apply { addSuppressed(restoring) }
            }
            takeBack(begun, e)
            throw e
        }
    }

    /** Removes [records] until one cannot be removed: a factor that stays keeps the recovery record stored before it. */
    private suspend fun takeBack(records: Iterable<VaultFactorRecord>, cause: IOException) {
        try {
            for (record in records) removeDurably(record.id)
        } catch (e: IOException) {
            cause.addSuppressed(e)
        }
    }

    /**
     * Removes the record [id], and returns only when the removal is synced: one
     * that is not could be undone by a restart, and the credential would open
     * the vault again. A failure is tried again, [REMOVAL_TRIES] times in all.
     */
    internal suspend fun removeDurably(id: String) {
        for (failed in 1 until REMOVAL_TRIES) {
            try {
                remove(id)
                return
            } catch (e: IOException) {
                continue
            }
        }
        remove(id)
    }

    /**
     * Removes recovery [records] whose code nobody was told. One that cannot be
     * removed is harmless, and the call that made a new code must not fail for it.
     */
    internal suspend fun removeUnneeded(records: List<VaultFactorRecord>) {
        for (record in records) {
            try {
                remove(record.id)
            } catch (e: IOException) {
                continue
            }
        }
    }

    /**
     * Wraps [dek] for a new factor made from an enroll [credential]. The
     * record is not stored: that is [put]. [dek] and [credential] stay the
     * caller's to zero.
     *
     * @param version the version of the [PasswordKeyParams] a passphrase is
     *   derived by; a key factor has none.
     * @throws VaultCredentialInvalidException if the credential cannot be
     *   enrolled: a passkey, an unlock body, a passphrase under
     *   [PasswordVaultCredential.MIN_PASSPHRASE_BYTES], a `certificate` factor
     *   without a certificate, or a key [VaultKeySeal.parsePublicKey] refuses.
     */
    suspend fun wrap(
        dek: ByteArray,
        credential: PasswordVaultCredential,
        version: Int = PasswordKeyParams.ARGON2ID_VERSION
    ): VaultFactorRecord =
        withContext(derivation) {
            when (credential) {
                is PasswordVaultCredential.Passphrase -> {
                    PasswordVaultCredential.requirePassphraseLength(credential.passphraseBytes)
                    val params = PasswordKeyParams.create(version)
                    val kek = PasswordKeyParams.derive(params, credential.passphraseBytes, PASSPHRASE_DERIVATION)
                    sealRecord(kek, dek, credential.factor, credential.label, derivation = params)
                }
                is PasswordVaultCredential.Key -> wrapKey(dek, credential)
                is PasswordVaultCredential.Passkey -> throw passkeyRefused()
            }
        }

    /**
     * [record], a passphrase factor, with [dek] wrapped again under a new
     * derivation of its [credential] by a record of [version]. The factor
     * keeps its id, label and creation time, so that [put] replaces the old
     * record. The caller has opened [record] with [credential]; both, and
     * [dek], stay its to zero.
     */
    suspend fun wrapAgain(
        record: VaultFactorRecord,
        dek: ByteArray,
        credential: PasswordVaultCredential.Passphrase,
        version: Int
    ): VaultFactorRecord {
        require(record.derivation != null) { "not a passphrase factor" }
        return withContext(derivation) {
            val params = PasswordKeyParams.create(version)
            val kek = PasswordKeyParams.derive(params, credential.passphraseBytes, PASSPHRASE_DERIVATION)
            try {
                val wrappedDek = seal(kek, dek, record.id, randomBytes(NONCE_SIZE), params)
                VaultFactorRecord(
                    record.id, record.type, record.label, record.createdAt, record.key, salt = null, wrappedDek, params
                )
            } finally {
                kek.fill(0)
            }
        }
    }

    /**
     * Wraps [dek] for a new recovery factor. [secret] is what
     * [VaultRecoveryCode.normalize] returns, and stays the caller's to zero.
     */
    suspend fun wrapRecovery(dek: ByteArray, secret: ByteArray): VaultFactorRecord {
        require(secret.size == VaultRecoveryCode.CODE_DIGITS) { "not a normalized recovery code" }
        return withContext(derivation) {
            newRecord(dek, PasswordVaultCredential.FACTOR_RECOVERY, label = null) { salt -> recoveryKek(secret, salt) }
        }
    }

    /**
     * The DEK in [record], opened by an unlock [credential]. The DEK is the
     * caller's to zero, and so is [credential].
     *
     * @throws VaultCredentialRejectedException if the credential does not open the record.
     * @throws VaultCredentialInvalidException if it is a passkey or a key factor's enroll body.
     */
    suspend fun unwrap(record: VaultFactorRecord, credential: PasswordVaultCredential): ByteArray =
        when (credential) {
            is PasswordVaultCredential.Passphrase -> open(record, credential.factor) {
                PasswordKeyParams.derive(checkNotNull(record.derivation), credential.passphraseBytes, PASSPHRASE_DERIVATION)
            }
            is PasswordVaultCredential.Key -> {
                val fingerprint = credential.keyFingerprint
                val secret = credential.secret
                if (fingerprint == null || secret == null) {
                    throw VaultCredentialInvalidException("key_fingerprint and secret are required")
                }
                if (fingerprint != record.key?.fingerprint) throw VaultCredentialRejectedException()
                open(record, credential.factor) { keyFactorKek(secret, record.salt, fingerprint) }
            }
            is PasswordVaultCredential.Passkey -> throw passkeyRefused()
        }

    /**
     * The DEK in the recovery factor's [record], opened by [secret], what
     * [VaultRecoveryCode.normalize] makes of the typed code. The DEK is the
     * caller's to zero, and so is [secret].
     *
     * @throws VaultCredentialRejectedException if the secret does not open the record.
     */
    suspend fun unwrapRecovery(record: VaultFactorRecord, secret: ByteArray): ByteArray =
        open(record, PasswordVaultCredential.FACTOR_RECOVERY) { recoveryKek(secret, record.salt) }

    private fun wrapKey(dek: ByteArray, credential: PasswordVaultCredential.Key): VaultFactorRecord {
        if (credential.factor !in PasswordVaultCredential.KEY_FACTORS) {
            throw VaultCredentialInvalidException("unknown factor")
        }
        val certificate = credential.certificate
        if (credential.factor == PasswordVaultCredential.FACTOR_CERTIFICATE && certificate == null) {
            throw VaultCredentialInvalidException("certificate is required")
        }
        val publicKey = VaultKeySeal.parsePublicKey(credential.publicKey, certificate)
        val fingerprint = VaultKeySeal.fingerprint(publicKey)
        val certificateSubject = certificate?.let(::subjectOf)
        val sealed = VaultKeySeal.seal(publicKey)
        try {
            val key = VaultFactorKey(
                fingerprint = fingerprint,
                algorithm = sealed.algorithm,
                challenge = sealed.challenge,
                check = sealed.check,
                ref = credential.keyRef,
                certificateSubject = certificateSubject
            )
            return newRecord(dek, credential.factor, credential.label, key) { salt ->
                keyFactorKek(sealed.secret, salt, fingerprint)
            }
        } finally {
            sealed.zero()
        }
    }

    /** A new factor whose KEK [deriveKek] makes with a new random salt. */
    private inline fun newRecord(
        dek: ByteArray,
        type: String,
        label: String?,
        key: VaultFactorKey? = null,
        deriveKek: (salt: ByteArray) -> ByteArray
    ): VaultFactorRecord {
        val salt = randomBytes(VaultFactorRecord.SALT_SIZE)
        return sealRecord(deriveKek(salt), dek, type, label, key, salt)
    }

    /** A new factor with [dek] sealed under [kek], which is zeroed. */
    private fun sealRecord(
        kek: ByteArray,
        dek: ByteArray,
        type: String,
        label: String?,
        key: VaultFactorKey? = null,
        salt: ByteArray? = null,
        derivation: PasswordKeyParams? = null
    ): VaultFactorRecord {
        try {
            val id = Hex.toHexString(randomBytes(FACTOR_ID_BYTES))
            val wrappedDek = seal(kek, dek, id, randomBytes(NONCE_SIZE), derivation)
            return VaultFactorRecord(
                id, type, label?.ifEmpty { null }, clock.instant(), key, salt, wrappedDek, derivation
            )
        } finally {
            kek.fill(0)
        }
    }

    /**
     * `nonce || AES-256-GCM(kek, nonce, dek)` for the factor [id], with the
     * [params] a passphrase was derived by. A nonce is never used twice but in
     * a known-answer test.
     */
    internal fun seal(
        kek: ByteArray,
        dek: ByteArray,
        id: String,
        nonce: ByteArray,
        params: PasswordKeyParams? = null
    ): ByteArray {
        require(dek.size == DEK_SIZE) { "the vault key is not $DEK_SIZE bytes" }
        return nonce + cipher(Cipher.ENCRYPT_MODE, kek, nonce, id, params).doFinal(dek)
    }

    /** Opens [record], a [type] factor, under the KEK of [deriveKek]. A refusal or a cancellation leaves no DEK behind. */
    private suspend fun open(record: VaultFactorRecord, type: String, deriveKek: () -> ByteArray): ByteArray {
        if (record.type != type) throw VaultCredentialRejectedException()
        val dek = ByteArray(DEK_SIZE)
        var opened = false
        try {
            withContext(derivation) {
                val kek = deriveKek()
                try {
                    val wrapped = record.wrappedDek
                    // Into a new array: Android's provider refuses a buffer without room for the tag.
                    val plaintext = cipher(Cipher.DECRYPT_MODE, kek, wrapped.copyOf(NONCE_SIZE), record.id, record.derivation)
                        .doFinal(wrapped, NONCE_SIZE, wrapped.size - NONCE_SIZE)
                    plaintext.copyInto(dek)
                    plaintext.fill(0)
                } catch (e: BadPaddingException) {
                    throw VaultCredentialRejectedException()
                } finally {
                    kek.fill(0)
                }
            }
            opened = true
            return dek
        } finally {
            if (!opened) dek.fill(0)
        }
    }

    /** The additional data ends with the text of [params] as the app writes it, never as a file has it. */
    private fun cipher(mode: Int, kek: ByteArray, nonce: ByteArray, id: String, params: PasswordKeyParams?): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(kek, "AES"), GCMParameterSpec(TAG_BITS, nonce))
            val bound = if (params == null) "" else "|${params.text()}"
            updateAAD("$AAD_PREFIX$tenant|$subject|$id$bound".toByteArray(Charsets.UTF_8))
        }

    private fun factorFile(id: String): Path {
        require(VaultFactorRecord.isFactorId(id)) { "not a factor id" }
        return directory.resolve(id + RECORD_SUFFIX)
    }

    private fun temporaryOf(file: Path): Path = file.resolveSibling(file.fileName.toString() + TEMPORARY_SUFFIX)

    /**
     * Whether [entry] is what a [put] that was cut short leaves behind, and no
     * record. So is one that is gone by now: a [put] has renamed it since the
     * directory was listed, or a [remove] has deleted it.
     *
     * @throws IOException if that cannot be told.
     */
    internal fun isLeftover(entry: Path): Boolean {
        if (!LEFTOVER.matches(entry.fileName.toString())) return false
        return try {
            Files.readAttributes(entry, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS).isRegularFile
        } catch (e: NoSuchFileException) {
            true
        }
    }

    /** The record in [file], whose name must be the record's id. */
    private fun read(file: Path): VaultFactorRecord {
        val record = VaultFactorRecord.fromJson(VaultFiles.readObject(file))
        if (file.fileName.toString() != record.id + RECORD_SUFFIX) {
            throw IOException("vault factor record is stored under another id")
        }
        return record
    }

    private fun randomBytes(size: Int) = ByteArray(size).also { SecureRandom().nextBytes(it) }

    private fun subjectOf(certificate: ByteArray): String = try {
        X500Principal(Certificate.getInstance(certificate).subject.encoded).name
    } catch (e: IllegalArgumentException) {
        throw VaultCredentialInvalidException("certificate has a malformed subject")
    }

    private fun passkeyRefused() = VaultCredentialInvalidException("factor passkey is not supported")

    internal companion object {
        /** Size of the vault's data key. */
        const val DEK_SIZE = 32

        private const val KEK_SIZE = 32
        private const val NONCE_SIZE = 12
        private const val TAG_BITS = 128
        private const val FACTOR_ID_BYTES = 8

        /** How often the removal of a record is tried before the call fails. */
        private const val REMOVAL_TRIES = 3

        private const val AAD_PREFIX = "xkms/staticpw/vault/v1|"
        private const val KEY_INFO_PREFIX = "xkms/staticpw/vault/v1/key|"
        private const val RECOVERY_INFO = "xkms/staticpw/vault/v1/recovery"
        private const val PASSPHRASE_DERIVATION = "vault passphrase"

        private const val RECORD_SUFFIX = ".json"
        private const val TEMPORARY_SUFFIX = ".tmp"

        private val SUBJECT = Regex("[0-9a-f]{64}")
        private val LEFTOVER = Regex("""[0-9a-f]{16}\.json\.tmp""")

        /** The KEK of the key factor whose key has [fingerprint]. */
        fun keyFactorKek(secret: ByteArray, salt: ByteArray, fingerprint: String): ByteArray =
            hkdf(secret, salt, KEY_INFO_PREFIX + fingerprint)

        /** The KEK of a recovery factor. */
        fun recoveryKek(secret: ByteArray, salt: ByteArray): ByteArray = hkdf(secret, salt, RECOVERY_INFO)

        private fun hkdf(secret: ByteArray, salt: ByteArray, info: String): ByteArray =
            HKDFBytesGenerator(SHA256Digest()).run {
                init(HKDFParameters(secret, salt, info.toByteArray(Charsets.UTF_8)))
                ByteArray(KEK_SIZE).also { generateBytes(it, 0, it.size) }
            }
    }
}
