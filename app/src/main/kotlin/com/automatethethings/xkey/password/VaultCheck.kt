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

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.annotation.RequiresApi
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.settings.VaultCheckMode
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.util.encoders.Hex
import org.json.JSONObject

/**
 * The key of the second check is gone for good: the screen lock was removed,
 * or a biometric enrolled. What it guarded opens with the vault's recovery
 * code only.
 */
class VaultCheckGoneException(cause: Throwable? = null) :
    PasswordVaultException("the key of the password vaults' second check is gone", cause)

/**
 * The second check cannot be done, or its key not be made, now: the Keystore
 * refuses, or the check's state cannot be read. Nothing is known to be lost.
 */
class VaultCheckRefusedException(cause: Throwable? = null) :
    PasswordVaultException("the password vaults' second check is refused now", cause)

/** Asks the user for the second check. */
internal fun interface VaultCheckPrompt {
    /**
     * Has the user confirm with [mode], and returns the cipher that this lets
     * be used once. [cipher] makes it. Where a key needs a confirmation for
     * each use the prompt is given the cipher; where it is usable for some
     * seconds after one (the device credential before API 30) the user
     * confirms first and [cipher] is called after that.
     *
     * @throws UserCancelledException if the user or the system ends the prompt.
     */
    suspend fun confirm(mode: VaultCheckMode, cipher: () -> Cipher): Cipher
}

/** Vaults whose wrapped data keys carry the layer of the second check. */
internal fun interface CheckedVaults {
    /**
     * Rewrites what is stored of every vault, without opening one: with a
     * [key], its layers are taken off; without one, what has no layer gets it.
     * What is under the layer of another key is left as it is.
     */
    suspend fun relayer(key: VaultCheckKey?)
}

/** What puts the layer on. It holds no secret. */
internal class VaultCheckSealer(val generation: String, private val publicKey: ByteArray) {

    /** [content] under the layer, which opens for the same [place] only. */
    fun seal(place: String, content: ByteArray): ByteArray {
        val ephemeral = X25519PrivateKeyParameters(SecureRandom())
        val challenge = ephemeral.generatePublicKey().encoded
        val nonce = ByteArray(VaultCheckLayer.NONCE_SIZE).also { SecureRandom().nextBytes(it) }
        val key = VaultCheckLayer.key(ephemeral, publicKey, challenge, publicKey)
        try {
            return challenge + nonce + VaultCheckLayer.cipher(Cipher.ENCRYPT_MODE, key, nonce, place).doFinal(content)
        } finally {
            key.fill(0)
        }
    }
}

/** What takes the layer off, after one check of the user's. The caller wipes it as soon as the vault is open. */
internal class VaultCheckKey(val generation: String, private val privateKey: ByteArray) {

    /**
     * What is under [layer], which was put on for [place].
     *
     * @throws VaultCheckGoneException if this key does not open it there.
     */
    fun open(place: String, layer: ByteArray): ByteArray {
        if (layer.size < VaultCheckLayer.OVERHEAD) throw VaultCheckGoneException()
        val challenge = layer.copyOf(VaultCheckLayer.KEY_SIZE)
        val nonce = layer.copyOfRange(VaultCheckLayer.KEY_SIZE, VaultCheckLayer.KEY_SIZE + VaultCheckLayer.NONCE_SIZE)
        val private = X25519PrivateKeyParameters(privateKey, 0)
        val key = try {
            VaultCheckLayer.key(private, challenge, challenge, private.generatePublicKey().encoded)
        } catch (e: IllegalStateException) {
            // The challenge is of low order: nothing the sealer makes.
            throw VaultCheckGoneException(e)
        }
        try {
            val start = VaultCheckLayer.KEY_SIZE + VaultCheckLayer.NONCE_SIZE
            return VaultCheckLayer.cipher(Cipher.DECRYPT_MODE, key, nonce, place).doFinal(layer, start, layer.size - start)
        } catch (e: BadPaddingException) {
            throw VaultCheckGoneException(e)
        } finally {
            key.fill(0)
        }
    }

    fun wipe() = privateKey.fill(0)

    /** The key itself, to be wrapped anew. The caller zeroes it. */
    fun privateKeyCopy(): ByteArray = privateKey.copyOf()
}

/**
 * The layer: an ephemeral X25519 public key, a nonce, and AES-256-GCM under
 * HKDF-SHA256 of the shared secret, salted with both public keys.
 */
internal object VaultCheckLayer {
    const val KEY_SIZE = 32
    const val NONCE_SIZE = 12
    private const val TAG_SIZE = 16

    /** How much longer the layer makes its content. */
    const val OVERHEAD = KEY_SIZE + NONCE_SIZE + TAG_SIZE

    private const val INFO = "xkey/password-vault/check/v1"

    fun key(own: X25519PrivateKeyParameters, other: ByteArray, ephemeral: ByteArray, static: ByteArray): ByteArray {
        val shared = ByteArray(KEY_SIZE)
        try {
            X25519Agreement().run {
                init(own)
                calculateAgreement(X25519PublicKeyParameters(other, 0), shared, 0)
            }
            return HKDFBytesGenerator(SHA256Digest()).run {
                init(HKDFParameters(shared, ephemeral + static, INFO.toByteArray(Charsets.UTF_8)))
                ByteArray(KEY_SIZE).also { generateBytes(it, 0, it.size) }
            }
        } finally {
            shared.fill(0)
        }
    }

    fun cipher(mode: Int, key: ByteArray, nonce: ByteArray, place: String): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE * Byte.SIZE_BITS, nonce))
            updateAAD("$INFO|$place".toByteArray(Charsets.UTF_8))
        }
}

/** One change of the check at a time in the process, each with its rewrite of every vault. */
private val turning = Mutex()

/**
 * Held while the check's state is replaced, and while a vault's file is
 * written with or without the layer that the state asks for. Nothing else is
 * locked, and no user waited for, under it.
 */
private val writing = Any()

/**
 * The second check of the password vaults.
 *
 * It is a property of keys, not a screen: while it is on, every wrapped data
 * key that a factor or the phone's Keystore key opens lies under one more
 * layer, and the key that takes the layer off is wrapped by a Keystore key
 * that needs the user's authentication for each use. One check opens the layer
 * of every vault, so no opening asks twice. Putting the layer on needs a
 * public key only: a factor is added without a check.
 *
 * The state is one file in [directory], and it alone says what is in force:
 * the user's setting is a wish. A recovery record never has the layer, because
 * its code is what opens a vault whose check key is gone.
 *
 * @param directory where the state is kept, outside the directories of the vaults.
 * @param outermost the level from which directories are synced.
 */
internal class VaultCheck(
    directory: File,
    outermost: File,
    private val prompt: VaultCheckPrompt,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val syncDirectory: (Path) -> Unit = VaultFiles::syncDirectory
) {
    private val directory: Path = directory.toPath().toAbsolutePath()
    private val outermost: Path = outermost.toPath().toAbsolutePath()
    private val file: Path = this.directory.resolve("check.json")

    /**
     * What the file says.
     *
     * @property generation names the layer's key pair, or is empty for a file
     *   that is damaged: no layer has that.
     * @property ending set while the check is being turned off. An opening
     *   needs the check still, but what is written gets no layer.
     */
    private class State(
        val generation: String,
        val mode: VaultCheckMode,
        val alias: String,
        val publicKey: ByteArray,
        val sealedPrivateKey: ByteArray,
        val ending: Boolean = false
    ) {
        fun isAs(other: State?) = other != null && generation == other.generation && alias == other.alias
    }

    /**
     * What is in force.
     *
     * @throws VaultCheckRefusedException if the state cannot be read.
     */
    suspend fun mode(): VaultCheckMode = withContext(Dispatchers.IO) { state()?.mode ?: VaultCheckMode.OFF }

    /**
     * Asks the user for the check, and returns the key that takes the layer
     * off; null, without asking, while the check is off.
     *
     * @throws UserCancelledException if the user cancels, or does not answer in [TIMEOUT_MILLIS].
     * @throws VaultCheckGoneException if the Keystore key is gone. The user is not asked.
     * @throws VaultCheckRefusedException if the Keystore refuses the key now, or the state cannot be read.
     */
    suspend fun authorize(): VaultCheckKey? = withContext(Dispatchers.IO) {
        val state = state() ?: return@withContext null
        try {
            unseal(state)
        } catch (e: VaultCheckGoneException) {
            if (state.isAs(state())) throw e
            // The kind was changed while the user was asked: the old key went then.
            authorize()
        }
    }

    /**
     * Runs [write], which stores what a vault opens with: under a layer of the
     * given sealer's, or without one if it is null. The check is neither
     * turned on nor off meanwhile. If the check's key is gone it is made anew
     * first, so that nothing goes under a layer that cannot be opened.
     *
     * @throws VaultCheckRefusedException if the state cannot be read, or a new
     *   key not be made. Nothing is written.
     */
    fun <T> storing(write: (VaultCheckSealer?) -> T): T = synchronized(writing) {
        val state = state()
        if (state == null || state.ending) return write(null)
        val usable = if (isGone(state)) renewed(state) else state
        write(VaultCheckSealer(usable.generation, usable.publicKey))
    }

    /**
     * Brings [target] in force, and the layer of all [vaults] in line with it.
     * No data key changes. If the check is on, the user is asked for it once,
     * in the mode that was in force; if its key is gone, for a new one of that
     * mode.
     *
     * A change that is cut short, or throws once the user has confirmed, leaves
     * the check on. Calling again finishes it.
     *
     * @throws UserCancelledException if the user cancels, or does not answer in time. Nothing is changed.
     * @throws VaultCheckRefusedException if the Keystore refuses, as it does without a
     *   screen lock, or without a biometric for that mode.
     * @throws PasswordVaultFactorsUnreadableException if a vault's records cannot be read.
     * @throws IOException if a file could not be stored.
     */
    suspend fun change(target: VaultCheckMode, vaults: List<CheckedVaults>) = turning.withLock {
        withContext(Dispatchers.IO) {
            val state = state()
            when {
                target == VaultCheckMode.OFF -> if (state != null) turnOff(vaults)
                state == null || (state.mode == target && !state.ending && !isGone(state)) -> uninterrupted {
                    if (state == null) synchronized(writing) { put(newState(target, ALIASES.first())) }
                    vaults.forEach { it.relayer(null) }
                }
                else -> turnTo(target, vaults)
            }
        }
    }

    /** Wraps the layer's key for a check of [target]'s. The layers stay as they are. */
    private suspend fun turnTo(target: VaultCheckMode, vaults: List<CheckedVaults>) {
        val (state, key) = confirmed()
        try {
            uninterrupted {
                synchronized(writing) { put(state.sealedAnew(target, key.privateKeyCopy())) }
                vaults.forEach { it.relayer(null) }
            }
        } finally {
            key.wipe()
        }
    }

    private suspend fun turnOff(vaults: List<CheckedVaults>) {
        val (state, key) = confirmed()
        try {
            uninterrupted {
                synchronized(writing) { put(state.copy(ending = true)) }
                vaults.forEach { it.relayer(key) }
                synchronized(writing) {
                    Files.deleteIfExists(file)
                    syncDirectory(directory)
                }
                ALIASES.forEach(::forget)
            }
        } finally {
            key.wipe()
        }
    }

    /** The state in force and its key, after one check. A key that is gone is made anew first. */
    private suspend fun confirmed(): Pair<State, VaultCheckKey> {
        val state = synchronized(writing) {
            // Only a change removes the state, and this is the only one.
            val state = checkNotNull(state()) { "the second check is off" }
            if (isGone(state)) renewed(state) else state
        }
        return state to unseal(state)
    }

    private suspend fun <T> uninterrupted(block: suspend () -> T): T = withContext(NonCancellable) { block() }

    // The state

    private fun state(): State? {
        try {
            Files.readAllBytes(file)
        } catch (e: NoSuchFileException) {
            return null
        } catch (e: IOException) {
            throw VaultCheckRefusedException(e)
        }
        return try {
            read(VaultFiles.readObject(file))
        } catch (e: NoSuchFileException) {
            null
        } catch (e: IOException) {
            // The file was read just now, so its content is at fault. What it
            // said is lost: the check is on, in the stricter kind.
            State("", VaultCheckMode.DEFAULT_KIND, ALIASES.last(), ByteArray(0), ByteArray(0))
        }
    }

    private fun read(json: JSONObject): State {
        val version = json.opt(FIELD_VERSION)
        if (version is Int && version > VERSION) throw VaultCheckRefusedException()
        if (version != VERSION) throw malformedField(FIELD_VERSION)
        return State(
            generation = json.requiredText(FIELD_GENERATION).also { if (!isGeneration(it)) throw malformedField(FIELD_GENERATION) },
            mode = VaultCheckMode.of(json.requiredText(FIELD_MODE))?.takeIf { it != VaultCheckMode.OFF }
                ?: throw malformedField(FIELD_MODE),
            alias = json.requiredText(FIELD_ALIAS).also { if (it !in ALIASES) throw malformedField(FIELD_ALIAS) },
            publicKey = json.requiredBytes(FIELD_PUBLIC_KEY, VaultCheckLayer.KEY_SIZE),
            sealedPrivateKey = json.requiredBytes(FIELD_PRIVATE_KEY, RSA_KEY_SIZE_BITS / Byte.SIZE_BITS),
            ending = json.opt(FIELD_ENDING) as? Boolean ?: throw malformedField(FIELD_ENDING)
        )
    }

    /** Stores [state], then forgets the Keystore key it does not name. */
    private fun put(state: State): State {
        val json = JSONObject()
            .put(FIELD_VERSION, VERSION)
            .put(FIELD_GENERATION, state.generation)
            .put(FIELD_MODE, state.mode.stored)
            .put(FIELD_ALIAS, state.alias)
            .put(FIELD_PUBLIC_KEY, Base64.getEncoder().encodeToString(state.publicKey))
            .put(FIELD_PRIVATE_KEY, Base64.getEncoder().encodeToString(state.sealedPrivateKey))
            .put(FIELD_ENDING, state.ending)
        VaultFiles.createDirectories(directory, outermost, syncDirectory)
        VaultFiles.replace(
            file,
            directory.resolve("check.json.tmp"),
            json.toString().toByteArray(Charsets.UTF_8),
            syncDirectory
        )
        forget(other(state.alias))
        return state
    }

    private fun State.copy(ending: Boolean) = State(generation, mode, alias, publicKey, sealedPrivateKey, ending)

    /** This state's layer key, which is [privateKey] and is zeroed here, for a check of [mode] under a new Keystore key. */
    private fun State.sealedAnew(mode: VaultCheckMode, privateKey: ByteArray): State = try {
        val alias = other(alias)
        State(generation, mode, alias, publicKey, wrap(newKey(alias, mode), privateKey))
    } finally {
        privateKey.fill(0)
    }

    /** A new layer key, under a new Keystore key [alias]. */
    private fun newState(mode: VaultCheckMode, alias: String): State {
        val pair = X25519PrivateKeyParameters(SecureRandom())
        val privateKey = pair.encoded
        try {
            val generation = Hex.toHexString(ByteArray(GENERATION_BYTES).also { SecureRandom().nextBytes(it) })
            return State(generation, mode, alias, pair.generatePublicKey().encoded, wrap(newKey(alias, mode), privateKey))
        } finally {
            privateKey.fill(0)
        }
    }

    /** Replaces [state], whose key is gone, by a new one of its mode. What is under the old layer stays shut. */
    private fun renewed(state: State): State = try {
        put(newState(state.mode, other(state.alias)))
    } catch (e: IOException) {
        throw VaultCheckRefusedException(e)
    }

    // The Keystore key

    /** Whether the key of [state] is gone for certain. A key that is refused now is not. */
    private fun isGone(state: State): Boolean = try {
        requirePresent(state)
        false
    } catch (e: VaultCheckGoneException) {
        true
    } catch (e: VaultCheckRefusedException) {
        false
    }

    /** Returns unless the Keystore's key is gone or refused; one that only waits for the user is neither. */
    private fun requirePresent(state: State) {
        if (state.generation.isEmpty()) throw VaultCheckGoneException()
        withKeystore {
            try {
                unwrapping(state)
            } catch (e: UserNotAuthenticatedException) {
                Unit
            }
        }
    }

    private suspend fun unseal(state: State): VaultCheckKey {
        requirePresent(state)
        return withKeystore {
            val cipher = withTimeoutOrNull(TIMEOUT_MILLIS) { prompt.confirm(state.mode) { unwrapping(state) } }
                ?: throw UserCancelledException(byUser = false)
            val privateKey = cipher.doFinal(state.sealedPrivateKey)
            if (privateKey.size != VaultCheckLayer.KEY_SIZE ||
                !X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded.contentEquals(state.publicKey)
            ) {
                privateKey.fill(0)
                throw VaultCheckGoneException()
            }
            VaultCheckKey(state.generation, privateKey)
        }
    }

    private fun unwrapping(state: State): Cipher {
        val key = VaultKeystore.find(state.alias) as? PrivateKey ?: throw VaultCheckGoneException()
        return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.DECRYPT_MODE, key, OAEP) }
    }

    private fun wrap(key: PublicKey, privateKey: ByteArray): ByteArray = withKeystore {
        // A software copy: before API 30 the Keystore asks for the user for its public key too.
        val copy = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(key.encoded))
        Cipher.getInstance(TRANSFORMATION).run {
            init(Cipher.ENCRYPT_MODE, copy, OAEP)
            doFinal(privateKey)
        }
    }

    /** Makes the Keystore key [alias], in place of the one there may be. */
    private fun newKey(alias: String, mode: VaultCheckMode): PublicKey = withKeystore {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(RSA_KEY_SIZE_BITS)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
        if (sdkInt >= Build.VERSION_CODES.R && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            requireEachUse(spec, mode)
        } else if (mode == VaultCheckMode.DEVICE_CREDENTIAL) {
            requireRecentUnlock(spec)
        }
        // Without either, a key before API 30 needs a biometric for each use.
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, VaultKeystore.PROVIDER).run {
            initialize(spec.build())
            generateKeyPair().public
        }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun requireEachUse(spec: KeyGenParameterSpec.Builder, mode: VaultCheckMode) {
        val type = if (mode == VaultCheckMode.BIOMETRIC) {
            KeyProperties.AUTH_BIOMETRIC_STRONG
        } else {
            KeyProperties.AUTH_DEVICE_CREDENTIAL
        }
        spec.setUserAuthenticationParameters(0, type)
    }

    /** Before API 30 no key can ask for the credential at each use: it is usable for some seconds after one. */
    @Suppress("DEPRECATION")
    private fun requireRecentUnlock(spec: KeyGenParameterSpec.Builder) {
        spec.setUserAuthenticationValidityDurationSeconds(CREDENTIAL_VALIDITY_SECONDS)
    }

    /** Deletes the Keystore key [alias] if there is one. One that stays opens nothing that is stored. */
    private fun forget(alias: String) = try {
        VaultKeystore.delete(alias)
    } catch (e: GeneralSecurityException) {
        Unit
    } catch (e: ProviderException) {
        Unit
    }

    private inline fun <T> withKeystore(block: () -> T): T = try {
        block()
    } catch (e: BadPaddingException) {
        // The key was used, and the state is not its own.
        throw VaultCheckGoneException(e)
    } catch (e: GeneralSecurityException) {
        throw refusalOf(e)
    } catch (e: ProviderException) {
        throw refusalOf(e)
    }

    private fun refusalOf(e: Exception): PasswordVaultException =
        if (VaultKeystore.saysKeyIsGone(e)) VaultCheckGoneException(e) else VaultCheckRefusedException(e)

    internal companion object {
        /** How long the user has for the check. */
        const val TIMEOUT_MILLIS = 60_000L

        private const val RSA_KEY_SIZE_BITS = 3072
        private const val TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        private const val CREDENTIAL_VALIDITY_SECONDS = 5

        /** The size of a layer key's name, which is written as hex digits. */
        const val GENERATION_BYTES = 8

        /** SHA-256 OAEP with MGF1 over SHA-1, the MGF1 digest every Keystore version accepts. */
        private val OAEP = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

        /** Two, so that a new key never takes the place of the one the state still names. */
        private val ALIASES =
            listOf(KeystoreAeadCipher.PASSWORD_VAULT_CHECK_ALIAS, KeystoreAeadCipher.PASSWORD_VAULT_CHECK_ALIAS_2)

        private const val VERSION = 1
        private const val FIELD_VERSION = "version"
        private const val FIELD_GENERATION = "generation"
        private const val FIELD_MODE = "mode"
        private const val FIELD_ALIAS = "alias"
        private const val FIELD_PUBLIC_KEY = "public_key"
        private const val FIELD_PRIVATE_KEY = "private_key"
        private const val FIELD_ENDING = "ending"

        private val GENERATION = Regex("[0-9a-f]{16}")

        /** Whether [text] can name a layer's key. */
        fun isGeneration(text: String): Boolean = GENERATION.matches(text)

        private fun other(alias: String): String = ALIASES.first { it != alias }
    }
}
