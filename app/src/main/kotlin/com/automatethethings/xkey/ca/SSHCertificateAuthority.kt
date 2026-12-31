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
package com.automatethethings.xkey.ca

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import androidx.annotation.StringRes
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.AlgorithmClass
import com.automatethethings.xkey.crypto.FormatAlgorithm
import com.automatethethings.xkey.crypto.KeyInfoUnavailableException
import com.automatethethings.xkey.crypto.KeySecurityLevel
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SSHCertificateEncoder
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Result of SSH certificate issuance.
 *
 * @property algorithmClass What the signature on the certificate withstands: it is
 *   classical, an ECDSA signature.
 */
data class IssuedSSHCertificate(
    val certificate: String,
    val certificateType: String,
    val serialNumber: Long,
    val keyId: String,
    val validPrincipals: List<String>,
    val validAfter: Long,
    val validBefore: Long,
    val fingerprint: String,
    val algorithmClass: AlgorithmClass
) {
    /** The text shown for [algorithmClass], the one the certificate screens show. */
    @get:StringRes
    val algorithmClassLabel: Int
        get() = when (algorithmClass) {
            AlgorithmClass.HYBRID -> R.string.algorithm_class_hybrid
            AlgorithmClass.CLASSICAL -> R.string.algorithm_class_classical
        }
}

/** A CA key as the authority uses it: its public half, and [sign], which returns a DER-encoded signature. */
internal class SSHCertificateSigner(
    val publicKey: PublicKey,
    val sign: (ByteArray) -> ByteArray
)

/** What the app has stored about the authority's own key. */
private sealed interface OwnKeyState {
    /** Nothing: there was no generation, or the key is from before the marker. */
    object None : OwnKeyState

    /** A generation was started and not finished. Nothing was signed with its key. */
    object Making : OwnKeyState

    /** The key of [publicKey] (its X.509 encoding) is the authority's, and may have signed. */
    class Ready(val publicKey: ByteArray) : OwnKeyState
}

/**
 * The marker of the authority's own key: an [OwnKeyState] in a preferences file of its
 * own. The Keystore can report an entry that is there as absent, so its answer alone
 * does not say whether the authority has a key. No backup holds the preferences.
 */
private class OwnKeyMarker(context: Context, name: String) {
    private val prefs = context.getSharedPreferences(name, Context.MODE_PRIVATE)

    fun read(): OwnKeyState = when (val state = prefs.getString(STATE, null)) {
        null -> OwnKeyState.None
        STATE_MAKING -> OwnKeyState.Making
        STATE_READY -> {
            val publicKey = prefs.getString(PUBLIC_KEY, null)
            check(!publicKey.isNullOrEmpty()) { "The marker of the SSH CA key names no key" }
            OwnKeyState.Ready(Base64.decode(publicKey, Base64.NO_WRAP))
        }
        else -> throw IllegalStateException("The marker of the SSH CA key cannot be read: $state")
    }

    /**
     * Stores [state], or fails. A commit that fails has still changed the preferences in
     * memory, so they are set back to what the file holds.
     */
    fun store(state: OwnKeyState) {
        val before = read()
        if (!commit(state)) {
            commit(before)
            throw IllegalStateException("The marker of the SSH CA key could not be stored")
        }
    }

    /** Removes the marker, whatever it says, or fails. */
    fun clear() {
        check(commit(OwnKeyState.None)) { "The marker of the SSH CA key could not be removed" }
    }

    private fun commit(state: OwnKeyState): Boolean {
        val editor = prefs.edit().clear()
        when (state) {
            OwnKeyState.None -> Unit
            OwnKeyState.Making -> editor.putString(STATE, STATE_MAKING)
            is OwnKeyState.Ready -> editor.putString(STATE, STATE_READY)
                .putString(PUBLIC_KEY, Base64.encodeToString(state.publicKey, Base64.NO_WRAP))
        }
        return editor.commit()
    }

    private companion object {
        const val STATE = "state"
        const val STATE_MAKING = "making"
        const val STATE_READY = "ready"
        const val PUBLIC_KEY = "public_key"
    }
}

/**
 * Held while the authority's own key is made or removed, and from its lookup until it has
 * signed, so the process makes it once and does not remove it halfway. It is a coroutine
 * lock because a generation suspends while it is held, which a thread's lock does not
 * allow. It is not reentrant.
 */
private val ownKeyLock = Mutex()

/** Removes the authority's own key [alias] and then its marker. The caller holds [ownKeyLock]. */
private fun removeOwnKey(keyStore: KeyStore, alias: String, marker: OwnKeyMarker) {
    // Without a lookup first, which could report an entry that is there as absent. To
    // delete an entry that is not there is no error.
    keyStore.deleteEntry(alias)
    marker.clear()
}

/**
 * The CA keys in the Android Keystore. The authority's own key is [ownAlias], and
 * [recordName] names its marker.
 */
private class KeystoreSigners(
    private val context: Context,
    private val policyGate: EnterprisePolicyGate,
    private val ownAlias: String,
    private val recordName: String
) {

    /**
     * Runs [issue] with the signer of [alias]. The authority's own key is made when it was
     * never made; any other alias must exist.
     *
     * For the own key the lock is held from the lookup until [issue] has returned: a reset
     * or another issuance does not change the key between the lookup and the signature. The
     * lookup is under it too because a StrongBox attempt that fails can leave an entry for a
     * moment, which must not be taken for the key.
     */
    suspend fun <T> withSigner(alias: String, issue: (SSHCertificateSigner) -> T): T {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (alias != ownAlias) return issue(existingSigner(keyStore, alias))
        return ownKeyLock.withLock { issue(ownSigner(keyStore, alias, OwnKeyMarker(context, recordName))) }
    }

    private suspend fun ownSigner(keyStore: KeyStore, alias: String, marker: OwnKeyMarker): SSHCertificateSigner =
        when (val state = marker.read()) {
            is OwnKeyState.Ready -> {
                val key = existingKey(keyStore, alias)
                check(key.public.encoded.contentEquals(state.publicKey)) { "Another key is under the alias: $alias" }
                hardwareLevel(alias, key, strongBoxSpec = false)
                signerOf(key)
            }

            OwnKeyState.Making -> {
                removeOwnKey(keyStore, alias, marker)
                makeOwnKey(keyStore, alias, marker)
            }

            // A key that cannot be read makes getKey throw, or is still listed when getKey
            // returns null. Either is an error: a new key is made only where there is none.
            OwnKeyState.None -> if (keyStore.getKey(alias, null) == null && !keyStore.containsAlias(alias)) {
                makeOwnKey(keyStore, alias, marker)
            } else {
                val key = existingKey(keyStore, alias)
                hardwareLevel(alias, key, strongBoxSpec = false)
                marker.store(OwnKeyState.Ready(key.public.encoded))
                signerOf(key)
            }
        }

    /**
     * Makes the authority's own key where there is none, if the enterprise policy allows
     * it. The marker says so before the generation, and names the key only once it passed
     * every check. A key that fails on the way is removed; when that fails too, the marker
     * still says that it was never finished.
     */
    private suspend fun makeOwnKey(keyStore: KeyStore, alias: String, marker: OwnKeyMarker): SSHCertificateSigner {
        val hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        policyGate.checkKeyCreation(KEY_ALGORITHM, strongBox = hasStrongBox, exportable = false)
        marker.store(OwnKeyState.Making)
        try {
            val strongBoxSpec = generateKey(keyStore, alias)
            val key = existingKey(keyStore, alias)
            policyGate.refuseOutsideStrongBox(KEY_ALGORITHM, hardwareLevel(alias, key, strongBoxSpec))
            marker.store(OwnKeyState.Ready(key.public.encoded))
            return signerOf(key)
        } catch (e: Throwable) {
            runCatching { removeOwnKey(keyStore, alias, marker) }.onFailure(e::addSuppressed)
            throw e
        }
    }

    private fun existingSigner(keyStore: KeyStore, alias: String): SSHCertificateSigner =
        signerOf(existingKey(keyStore, alias))

    private fun existingKey(keyStore: KeyStore, alias: String): KeyPair {
        val key = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw IllegalStateException("CA key not found for alias: $alias")
        val certificate = keyStore.getCertificate(alias)
            ?: throw IllegalStateException("CA certificate not found for alias: $alias")
        return KeyPair(certificate.publicKey, key)
    }

    private fun signerOf(key: KeyPair) = SSHCertificateSigner(key.public) { data ->
        Signature.getInstance(SIGNATURE_ALGORITHM).run {
            initSign(key.private)
            update(data)
            sign()
        }
    }

    /**
     * Where the Keystore holds [key]: in the TEE or in StrongBox. A key in software is
     * refused, and a level that cannot be read is an error.
     *
     * @param strongBoxSpec Whether the key was just made by the StrongBox attempt, which
     *   is all that tells StrongBox from the TEE before API 31.
     */
    private fun hardwareLevel(alias: String, key: KeyPair, strongBoxSpec: Boolean): KeySecurityLevel {
        val info = try {
            KeyFactory.getInstance(key.private.algorithm, KEYSTORE_PROVIDER)
                .getKeySpec(key.private, KeyInfo::class.java)
        } catch (e: Exception) {
            throw KeyInfoUnavailableException(alias, e)
        }
        val keyInfoLevel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // The platform's own "unknown" does not say hardware.
            if (info.securityLevel == KeyProperties.SECURITY_LEVEL_UNKNOWN) {
                throw KeyInfoUnavailableException(alias, null)
            }
            info.securityLevel
        } else {
            NO_KEY_INFO_LEVEL
        }
        @Suppress("DEPRECATION")
        val insideSecureHardware = info.isInsideSecureHardware
        val level = KeystoreManager.securityLevelOf(
            Build.VERSION.SDK_INT, keyInfoLevel, insideSecureHardware, strongBoxSpec
        )
        check(level != KeySecurityLevel.SOFTWARE) { "The CA key is not in hardware for alias: $alias" }
        return level
    }

    /**
     * Makes the key in StrongBox, or in the TEE when StrongBox cannot make it and the
     * enterprise policy allows a key outside StrongBox. Returns whether StrongBox made it.
     */
    private suspend fun generateKey(keyStore: KeyStore, alias: String): Boolean {
        try {
            generateKeyPair(alias, strongBox = true)
            return true
        } catch (e: Exception) {
            Log.w(TAG, "StrongBox unavailable for $alias, falling back to TEE", e)
        }
        // The failed attempt can leave a half-made entry behind. No key was there before it.
        runCatching { keyStore.deleteEntry(alias) }
        policyGate.checkKeyCreation(KEY_ALGORITHM, strongBox = false, exportable = false)
        generateKeyPair(alias, strongBox = false)
        return false
    }

    private fun generateKeyPair(alias: String, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
            .apply { if (strongBox) setIsStrongBoxBacked(true) }
            .build()

        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER)
            .apply { initialize(spec) }
            .generateKeyPair()
    }

    private companion object {
        const val TAG = "SSHCertificateAuthority"
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val SIGNATURE_ALGORITHM = "SHA256withECDSA"

        /** The key's algorithm as the enterprise policy names it. */
        const val KEY_ALGORITHM = "ES256"

        /** Passed for the level of `KeyInfo` where the platform has none, before API 31. */
        const val NO_KEY_INFO_LEVEL = -1
    }
}

/**
 * SSH Certificate Authority that signs OpenSSH certificates with a P-256 key of its
 * own, [SSH_CA_ALIAS], made on first use and never replaced by an issuance. By default it
 * does not use the keys of [AndroidCA], so it does not depend on the form of the X.509
 * authority.
 *
 * Supports issuing both user and host certificates. All signing operations use
 * Android Keystore (StrongBox/TEE) — private keys never leave hardware.
 *
 * @param ownAlias The alias of the authority's own key, which signs unless another alias
 *   is asked for.
 * @param withSigner Runs the issuance of one certificate with the signer of a CA key
 *   alias, whose key stays as it is meanwhile.
 */
class SSHCertificateAuthority private constructor(
    private val ownAlias: String,
    private val withSigner:
        suspend (String, (SSHCertificateSigner) -> IssuedSSHCertificate) -> IssuedSSHCertificate
) {

    /** An authority whose keys come from [signerFor], for tests. */
    internal constructor(signerFor: suspend (String) -> SSHCertificateSigner) :
        this(SSH_CA_ALIAS, { alias, issue -> issue(signerFor(alias)) })

    /**
     * An authority with the keys of the Android Keystore. [context] holds the marker of
     * the authority's own key, and [policyGate] is asked before that key is made.
     *
     * [alias] and [recordName] name that key and its marker. The app always uses the
     * defaults; a test on a phone passes names of its own, so it does not touch the app's.
     */
    internal constructor(
        context: Context,
        policyGate: EnterprisePolicyGate,
        alias: String = SSH_CA_ALIAS,
        recordName: String = OWN_KEY_RECORD
    ) : this(alias, KeystoreSigners(context, policyGate, alias, recordName)::withSigner)

    /** An authority with the keys of the Android Keystore, under the enterprise policy of the phone. */
    constructor(context: Context) : this(context, EnterprisePolicyGate(enterprisePolicyFlow(context)))

    companion object {
        private const val TAG = "SSHCertificateAuthority"

        /** The authority's own signing key. */
        const val SSH_CA_ALIAS = "xkey_ssh_ca"

        /** The name of the record of the authority's own key. */
        internal const val OWN_KEY_RECORD = "xkey_ssh_ca"

        private const val DEFAULT_USER_VALIDITY_DAYS = 365
        private const val DEFAULT_HOST_VALIDITY_DAYS = 730

        val DEFAULT_USER_EXTENSIONS: Map<String, String> = mapOf(
            "permit-X11-forwarding" to "",
            "permit-agent-forwarding" to "",
            "permit-port-forwarding" to "",
            "permit-pty" to "",
            "permit-user-rc" to ""
        )

        /**
         * Removes the authority's own key [alias] from [keyStore], and then its marker
         * [recordName]: the reset of the authority. It waits for a generation that runs. The
         * next issuance makes a new key. When it fails the key may still be there, and an
         * issuance goes on with what is left.
         */
        internal suspend fun removeSigningKey(
            context: Context,
            keyStore: KeyStore,
            alias: String = SSH_CA_ALIAS,
            recordName: String = OWN_KEY_RECORD
        ) = ownKeyLock.withLock { removeOwnKey(keyStore, alias, OwnKeyMarker(context, recordName)) }
    }

    /**
     * Issue an SSH user certificate.
     *
     * @param publicKey The user's public key to certify
     * @param keyId Key identifier string (e.g., "user@example.com")
     * @param principals List of valid usernames
     * @param validityDays Certificate validity in days
     * @param extensions Map of extensions (default: standard user extensions)
     * @param criticalOptions Map of critical options (default: empty)
     * @param signingAlias Android Keystore alias of the CA signing key; one other than [SSH_CA_ALIAS] must exist
     * @return IssuedSSHCertificate with the full certificate string
     */
    suspend fun issueUserCertificate(
        publicKey: PublicKey,
        keyId: String,
        principals: List<String>,
        validityDays: Int = DEFAULT_USER_VALIDITY_DAYS,
        extensions: Map<String, String> = DEFAULT_USER_EXTENSIONS,
        criticalOptions: Map<String, String> = emptyMap(),
        signingAlias: String = ownAlias
    ): IssuedSSHCertificate = withContext(Dispatchers.Default) {
        Log.i(TAG, "Issuing SSH user certificate for: $keyId")

        issueCertificate(
            publicKey = publicKey,
            certType = SSHCertificateEncoder.SSH_CERT_TYPE_USER,
            keyId = keyId,
            principals = principals,
            validityDays = validityDays,
            extensions = extensions,
            criticalOptions = criticalOptions,
            signingAlias = signingAlias,
            certificateTypeLabel = "user"
        )
    }

    /**
     * Issue an SSH host certificate.
     *
     * @param publicKey The host's public key to certify
     * @param keyId Key identifier string (e.g., "server.example.com")
     * @param hostnames List of valid hostnames
     * @param validityDays Certificate validity in days
     * @param signingAlias Android Keystore alias of the CA signing key; one other than [SSH_CA_ALIAS] must exist
     * @return IssuedSSHCertificate with the full certificate string
     */
    suspend fun issueHostCertificate(
        publicKey: PublicKey,
        keyId: String,
        hostnames: List<String>,
        validityDays: Int = DEFAULT_HOST_VALIDITY_DAYS,
        signingAlias: String = ownAlias
    ): IssuedSSHCertificate = withContext(Dispatchers.Default) {
        Log.i(TAG, "Issuing SSH host certificate for: $keyId")

        issueCertificate(
            publicKey = publicKey,
            certType = SSHCertificateEncoder.SSH_CERT_TYPE_HOST,
            keyId = keyId,
            principals = hostnames,
            validityDays = validityDays,
            extensions = emptyMap(),
            criticalOptions = emptyMap(),
            signingAlias = signingAlias,
            certificateTypeLabel = "host"
        )
    }

    private suspend fun issueCertificate(
        publicKey: PublicKey,
        certType: Int,
        keyId: String,
        principals: List<String>,
        validityDays: Int,
        extensions: Map<String, String>,
        criticalOptions: Map<String, String>,
        signingAlias: String,
        certificateTypeLabel: String
    ): IssuedSSHCertificate = withSigner(signingAlias) { signer ->
        val serial = System.currentTimeMillis() / 1000
        val now = System.currentTimeMillis() / 1000
        val validAfter = now
        val validBefore = now + (validityDays.toLong() * 86400)

        val body = SSHCertificateEncoder.buildCertificateBody(
            subjectPublicKey = publicKey,
            serial = serial,
            certType = certType,
            keyId = keyId,
            validPrincipals = principals,
            validAfter = validAfter,
            validBefore = validBefore,
            criticalOptions = criticalOptions,
            extensions = extensions,
            caPublicKey = signer.publicKey
        )

        val certificate = SSHCertificateEncoder.buildSignedCertificate(
            body = body,
            sign = signer.sign,
            caPublicKey = signer.publicKey
        )

        val digest = MessageDigest.getInstance("SHA-256")
        val certBytes = android.util.Base64.decode(
            certificate.substringAfter(' '),
            android.util.Base64.NO_WRAP
        )
        val fingerprint = digest.digest(certBytes)
            .joinToString("") { "%02x".format(it) }

        Log.i(TAG, "SSH $certificateTypeLabel certificate issued: serial=$serial, keyId=$keyId")

        IssuedSSHCertificate(
            certificate = certificate,
            certificateType = certificateTypeLabel,
            serialNumber = serial,
            keyId = keyId,
            validPrincipals = principals,
            validAfter = validAfter,
            validBefore = validBefore,
            fingerprint = fingerprint,
            algorithmClass = FormatAlgorithm.SSH_ECDSA_P256.algorithmClass
        )
    }
}
