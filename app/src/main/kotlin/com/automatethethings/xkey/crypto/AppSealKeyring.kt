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
package com.automatethethings.xkey.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.annotation.RequiresApi
import androidx.annotation.VisibleForTesting
import com.automatethethings.xkey.lock.AppSeal
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * Keeps the [AppDataKey] wrapped at rest and holds it in memory while the app
 * is unsealed.
 *
 * Two wrapped copies live in [dir]:
 * - the credential copy, under the public half of the Keystore RSA key
 *   [KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS]. Writing it needs no user;
 *   opening it needs the private half, which the Keystore releases only after
 *   the device credential (API 30+: for each use, credential only; API 28-29:
 *   within [LEGACY_UNLOCK_WINDOW_SECONDS] of a credential confirmation). It is
 *   what [unsealWith] opens.
 * - the resume copy, under the Keystore AES key
 *   [KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS], which needs no user, bound to
 *   the boot count it was written at. It keeps the app unsealed across a
 *   process restart ([resumeAtStart]); [seal] deletes it and its key. With
 *   [sealOnReboot] on the app seals on every process restart, so the copy is
 *   not written at all while the credential copy can be opened: only a boot
 *   record (the boot count alone) is kept, so a start after a reboot still
 *   seals for the reboot.
 *
 * File formats: credential `[version 1][RSA-OAEP ciphertext]`; resume
 * `[version 1][boot count, 4 bytes big-endian][IV 12][AES-GCM ciphertext + tag]`,
 * the first five bytes authenticated as associated data.
 *
 * @param dir where the wrapped copies live; outside backups.
 * @param bootCount the device's boot count, recorded with the resume copy.
 * @param sdkInt the device's API level, which picks the credential binding.
 * @param sealOnReboot whether the app seals on every process restart; read
 *   each time a resume copy would be written.
 */
class AppSealKeyring(
    private val dir: File,
    private val bootCount: () -> Int,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val random: SecureRandom = SecureRandom(),
    private val screenLockSet: () -> Boolean = { true },
    private val sealOnReboot: () -> Boolean = { AppSeal.sealOnReboot },
) {

    companion object {
        /** The credential copy's file name in the keyring directory. */
        const val CREDENTIAL_FILE = "credential.bin"

        /** The resume copy's file name in the keyring directory. */
        const val RESUME_FILE = "resume.bin"

        /** The boot count alone, kept instead of the resume copy while seal on reboot is on. */
        const val BOOT_FILE = "boot.bin"

        /** Present while a new credential copy is being written. */
        const val REWRAP_MARKER_FILE = "credential.rewrap"

        /** API 28-29: how long after a credential confirmation the credential key opens. */
        const val LEGACY_UNLOCK_WINDOW_SECONDS = 5

        private const val FORMAT_VERSION: Byte = 1
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        private const val RSA_KEY_SIZE_BITS = 3072
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_SIZE = 12
        private const val GCM_TAG_LENGTH_BITS = 128
        private const val RESUME_HEADER_SIZE = 5

        /** SHA-256 OAEP with MGF1 over SHA-1, the MGF1 digest every Keystore version accepts. */
        private val OAEP = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

        @Volatile
        private var installedKeyring: AppSealKeyring? = null

        /**
         * Makes [keyring] the process's keyring, the one every
         * [KeystoreAeadCipher] takes the data key from. The first install
         * stays for the life of the process; a later one changes nothing.
         * Returns the installed keyring.
         */
        @Synchronized
        fun install(keyring: AppSealKeyring): AppSealKeyring =
            installedKeyring ?: keyring.also { installedKeyring = it }

        /** The process's keyring, or null before [install]. */
        fun installed(): AppSealKeyring? = installedKeyring

        /** Forgets the installed keyring, so each test starts from none. */
        @VisibleForTesting
        @Synchronized
        internal fun uninstallForTest() {
            installedKeyring = null
        }
    }

    private val keyStore: KeyStore by lazy { KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) } }

    @Volatile
    private var held: AppDataKey? = null

    /** The data key while held (unsealed), else null. */
    val dataKey: AppDataKey? get() = held

    private val credentialFile get() = File(dir, CREDENTIAL_FILE)
    private val resumeFile get() = File(dir, RESUME_FILE)
    private val bootFile get() = File(dir, BOOT_FILE)

    /**
     * The held data key as an AES key for one operation.
     *
     * @throws AppSealedException while sealed, including when the seal wipes
     *   the key during this call.
     */
    internal fun requireDataKey(): SecretKey {
        val key = held ?: throw AppSealedException()
        return try {
            key.secretKey()
        } catch (e: IllegalStateException) {
            throw AppSealedException()
        }
    }

    /** True when a data key was created here: its credential copy exists. */
    fun exists(): Boolean = credentialFile.isFile

    /**
     * Makes a new data key, writes its credential copy and then its resume copy
     * (see [storeResume]), and holds it.
     *
     * @throws IllegalStateException when a data key already exists: replacing it
     *   would strand what it encrypts.
     */
    @Synchronized
    fun create(): AppDataKey {
        check(!exists()) { "An app data key already exists" }
        if (!dir.isDirectory && !dir.mkdirs()) throw IOException("Cannot make the app seal directory")
        val key = AppDataKey.generate(random)
        val bytes = key.copyBytes()
        try {
            val publicKey = generateCredentialKey()
            val wrapped = Cipher.getInstance(RSA_TRANSFORMATION).run {
                init(Cipher.ENCRYPT_MODE, publicKey, OAEP)
                doFinal(bytes)
            }
            writeAtomically(credentialFile, byteArrayOf(FORMAT_VERSION) + wrapped)
            storeResume(bytes, bootCount())
        } finally {
            bytes.fill(0)
        }
        held = key
        return key
    }

    /**
     * Wipes the held key and deletes the resume copy and its key, once the
     * credential copy is known to open.
     *
     * Removing the screen lock destroys the credential key, so while it is
     * gone the resume copy is the only way back to the data key. Sealing
     * then would lose every store it encrypts: the credential copy is first
     * rewrapped under a new credential key ([rewrapCredential]), and when
     * that cannot happen (no screen lock yet) nothing is wiped or deleted.
     *
     * @return true when sealed; false when refused, the key and resume copy kept.
     */
    @Synchronized
    fun seal(): Boolean {
        if (!credentialUsable() && !rewrapCredential()) return false
        held?.wipe()
        held = null
        discardResume()
        return true
    }

    /**
     * Whether the credential copy can still be opened: it exists, no rewrap
     * was cut short, and its Keystore key is there and not invalidated. A
     * key that only waits for a fresh unlock (API 28-29) counts as usable.
     * Any other failure counts as unusable, which keeps the resume copy.
     */
    fun credentialUsable(): Boolean {
        if (!exists() || File(dir, REWRAP_MARKER_FILE).exists()) return false
        return try {
            val privateKey = keyStore.getKey(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS, null) as? PrivateKey
                ?: return false
            Cipher.getInstance(RSA_TRANSFORMATION).init(Cipher.DECRYPT_MODE, privateKey, OAEP)
            true
        } catch (e: UserNotAuthenticatedException) {
            true
        } catch (e: KeyPermanentlyInvalidatedException) {
            false
        } catch (e: GeneralSecurityException) {
            false
        } catch (e: ProviderException) {
            false
        }
    }

    /**
     * Writes a new credential copy of the held key under a new credential key.
     * Needs the held key and a screen lock; the marker file makes a rewrap cut
     * short read as unusable, so the resume copy stays until one completes.
     *
     * @return true when the new credential copy is written.
     */
    @Synchronized
    private fun rewrapCredential(): Boolean {
        val key = held ?: return false
        if (!screenLockSet()) return false
        val marker = File(dir, REWRAP_MARKER_FILE)
        val bytes = try {
            key.copyBytes()
        } catch (e: IllegalStateException) {
            return false
        }
        return try {
            writeAtomically(marker, byteArrayOf(FORMAT_VERSION))
            val publicKey = generateCredentialKey()
            val wrapped = Cipher.getInstance(RSA_TRANSFORMATION).run {
                init(Cipher.ENCRYPT_MODE, publicKey, OAEP)
                doFinal(bytes)
            }
            writeAtomically(credentialFile, byteArrayOf(FORMAT_VERSION) + wrapped)
            marker.delete()
        } catch (e: GeneralSecurityException) {
            false
        } catch (e: IOException) {
            false
        } catch (e: ProviderException) {
            false
        } catch (e: IllegalStateException) {
            false
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * The cipher for the unlock prompt's crypto object: it opens the credential
     * copy once the device credential authorises it. Hand it back to [unsealWith].
     *
     * @throws IllegalStateException when there is no data key or its credential key is gone.
     */
    fun unsealCipher(): Cipher {
        check(exists()) { "No app data key exists" }
        val privateKey = keyStore.getKey(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS, null) as? PrivateKey
            ?: throw IllegalStateException("The app data key's credential key is gone")
        return Cipher.getInstance(RSA_TRANSFORMATION).apply { init(Cipher.DECRYPT_MODE, privateKey, OAEP) }
    }

    /**
     * Opens the credential copy with [cipher] from [unsealCipher], after the
     * device credential authorised it; holds the key and rewrites the resume
     * copy (see [storeResume]).
     */
    @Synchronized
    fun unsealWith(cipher: Cipher): AppDataKey {
        val stored = credentialFile.readBytes()
        if (stored.size < 2 || stored[0] != FORMAT_VERSION) throw GeneralSecurityException("Unknown app data key format")
        val key = AppDataKey.adopt(cipher.doFinal(stored, 1, stored.size - 1))
        val bytes = key.copyBytes()
        try {
            storeResume(bytes, bootCount())
        } finally {
            bytes.fill(0)
        }
        held?.takeIf { it !== key }?.wipe()
        held = key
        return key
    }

    /**
     * At process start: with [sealOnReboot] off, opens the resume copy when it
     * exists, at any boot count, and records [bootCount]. With [sealOnReboot]
     * on the resume copy is not used at all, in the same boot or after a
     * reboot: it is deleted and the app starts sealed, so a process death
     * needs an unseal. A copy that does not open is deleted.
     *
     * While the credential copy cannot be opened (the screen lock was removed)
     * the resume copy is the only way to the data key: it is opened at any
     * boot count and either setting, and never deleted; once a screen lock is
     * set the key is rewrapped under a new credential key ([rewrapCredential]),
     * and with [sealOnReboot] on the seal put off that way happens right after
     * the rewrap.
     *
     * @return the held key, or null: the app starts sealed.
     */
    @Synchronized
    fun resumeAtStart(bootCount: Int, sealOnReboot: Boolean): AppDataKey? {
        held?.let { return it }
        val stored = readResume() ?: run {
            // A boot record counts once: the next start in this boot is no reboot.
            bootFile.delete()
            return null
        }
        val recorded = ByteBuffer.wrap(stored, 1, 4).int
        val credentialOk = credentialUsable()
        if (credentialOk && sealOnReboot) {
            discardResume()
            return null
        }
        val key = try {
            val secret = keyStore.getKey(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS, null) as? SecretKey
                ?: throw GeneralSecurityException("The resume key is gone")
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE, secret,
                GCMParameterSpec(GCM_TAG_LENGTH_BITS, stored, RESUME_HEADER_SIZE, GCM_IV_SIZE)
            )
            cipher.updateAAD(stored, 0, RESUME_HEADER_SIZE)
            val bodyStart = RESUME_HEADER_SIZE + GCM_IV_SIZE
            AppDataKey.adopt(cipher.doFinal(stored, bodyStart, stored.size - bodyStart))
        } catch (e: GeneralSecurityException) {
            if (credentialOk) discardResume()
            return null
        } catch (e: IllegalArgumentException) {
            if (credentialOk) discardResume()
            return null
        }
        if (!credentialOk) {
            held = key
            val rewrapped = rewrapCredential()
            if (sealOnReboot) {
                if (rewrapped && seal()) return null
                // The old boot count stays, so the seal stays owed.
                return key
            }
        }
        if (recorded != bootCount) {
            val bytes = key.copyBytes()
            try {
                writeResume(bytes, bootCount)
            } finally {
                bytes.fill(0)
            }
        }
        held = key
        return key
    }

    /**
     * The boot count the resume copy, or else the boot record, was written at;
     * null when there is neither.
     */
    fun recordedBootCount(): Int? =
        readResume()?.let { ByteBuffer.wrap(it, 1, 4).int } ?: readBootRecord()

    /**
     * Writes the resume copy of [keyBytes] at [bootCount], unless [sealOnReboot]
     * is on: then any older copy and its key are deleted and only a boot record
     * is written. The copy is still written while the credential copy cannot be
     * opened, where it is the only way back to the data key.
     */
    private fun storeResume(keyBytes: ByteArray, bootCount: Int) {
        if (!sealOnReboot() || !credentialUsable()) {
            writeResume(keyBytes, bootCount)
            return
        }
        discardResume()
        writeAtomically(bootFile, ByteBuffer.allocate(RESUME_HEADER_SIZE).put(FORMAT_VERSION).putInt(bootCount).array())
    }

    private fun readBootRecord(): Int? {
        val file = bootFile
        if (!file.isFile) return null
        val stored = file.readBytes()
        if (stored.size != RESUME_HEADER_SIZE || stored[0] != FORMAT_VERSION) return null
        return ByteBuffer.wrap(stored, 1, 4).int
    }

    private fun readResume(): ByteArray? {
        val file = resumeFile
        if (!file.isFile) return null
        val stored = file.readBytes()
        val minimum = RESUME_HEADER_SIZE + GCM_IV_SIZE + GCM_TAG_LENGTH_BITS / 8
        return stored.takeIf { it.size > minimum && it[0] == FORMAT_VERSION }
    }

    private fun writeResume(keyBytes: ByteArray, bootCount: Int) {
        val header = ByteBuffer.allocate(RESUME_HEADER_SIZE).put(FORMAT_VERSION).putInt(bootCount).array()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, resumeKey())
        cipher.updateAAD(header)
        val body = cipher.doFinal(keyBytes)
        val iv = cipher.iv
        check(iv.size == GCM_IV_SIZE) { "Unexpected IV size ${iv.size}" }
        writeAtomically(resumeFile, header + iv + body)
        bootFile.delete()
    }

    /** Deletes the resume copy, its key and any boot record. */
    private fun discardResume() {
        resumeFile.delete()
        bootFile.delete()
        if (keyStore.containsAlias(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)) {
            keyStore.deleteEntry(KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)
        }
    }

    /** The resume key, needing no user: made like every app AES key, under its alias lock. */
    private fun resumeKey(): SecretKey =
        KeystoreAeadCipher.keystoreKey(keyStore, KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)

    /** A new credential key pair; returns a software copy of its public half for wrapping. */
    private fun generateCredentialKey(): PublicKey {
        val alias = KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(RSA_KEY_SIZE_BITS)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
        if (sdkInt >= Build.VERSION_CODES.R && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            requireCredentialEachUse(builder)
        } else {
            requireRecentUnlock(builder)
        }
        val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, KEYSTORE_PROVIDER)
            .apply { initialize(builder.build()) }
            .generateKeyPair()
        // Wrapping with a software copy of the public key keeps the Keystore's
        // OAEP digest limits to the private half.
        return KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_RSA)
            .generatePublic(X509EncodedKeySpec(pair.public.encoded))
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun requireCredentialEachUse(builder: KeyGenParameterSpec.Builder) {
        builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL)
    }

    @Suppress("DEPRECATION")
    private fun requireRecentUnlock(builder: KeyGenParameterSpec.Builder) {
        builder.setUserAuthenticationValidityDurationSeconds(LEGACY_UNLOCK_WINDOW_SECONDS)
    }

    private fun writeAtomically(target: File, bytes: ByteArray) {
        val temporary = File(dir, "${target.name}.tmp")
        FileOutputStream(temporary).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        if (!temporary.renameTo(target)) {
            temporary.delete()
            throw IOException("Cannot write ${target.name}")
        }
    }
}
