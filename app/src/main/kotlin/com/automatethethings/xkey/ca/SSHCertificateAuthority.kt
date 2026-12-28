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
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.annotation.StringRes
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.AlgorithmClass
import com.automatethethings.xkey.crypto.FormatAlgorithm
import com.automatethethings.xkey.crypto.SSHCertificateEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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

/** The CA keys in the Android Keystore. */
private object KeystoreSigners {
    private const val TAG = "SSHCertificateAuthority"
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val SIGNATURE_ALGORITHM = "SHA256withECDSA"

    /** Held while the authority's own key is looked up and made, so the process makes it once. */
    private val ownKeyLock = Any()

    /**
     * The signer of [alias]. The authority's own key is made when it is not there yet;
     * any other alias must exist.
     */
    fun signer(alias: String): SSHCertificateSigner {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (alias != SSHCertificateAuthority.SSH_CA_ALIAS) return existingSigner(keyStore, alias)
        // The lookup is under the lock too: a StrongBox attempt that fails can leave an
        // entry for a moment, which must not be taken for the key.
        return synchronized(ownKeyLock) {
            // A key that cannot be read makes getKey throw, or is still listed when getKey
            // returns null. Either is an error: a new key is made only where there is none.
            if (keyStore.getKey(alias, null) == null) {
                check(!keyStore.containsAlias(alias)) { "CA key cannot be read for alias: $alias" }
                generateKey(keyStore, alias)
            }
            existingSigner(keyStore, alias)
        }
    }

    private fun existingSigner(keyStore: KeyStore, alias: String): SSHCertificateSigner {
        val key = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw IllegalStateException("CA key not found for alias: $alias")
        val certificate = keyStore.getCertificate(alias)
            ?: throw IllegalStateException("CA certificate not found for alias: $alias")
        return SSHCertificateSigner(certificate.publicKey) { data ->
            Signature.getInstance(SIGNATURE_ALGORITHM).run {
                initSign(key)
                update(data)
                sign()
            }
        }
    }

    /** Makes the key in StrongBox, or in the TEE when StrongBox cannot make it. */
    private fun generateKey(keyStore: KeyStore, alias: String) {
        try {
            generateKeyPair(alias, strongBox = true)
        } catch (e: Exception) {
            Log.w(TAG, "StrongBox unavailable for $alias, falling back to TEE", e)
            // The failed attempt can leave a half-made entry behind. No key was there before it.
            runCatching { keyStore.deleteEntry(alias) }
            generateKeyPair(alias, strongBox = false)
        }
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
}

/**
 * SSH Certificate Authority that signs OpenSSH certificates with a P-256 key of its
 * own, [SSH_CA_ALIAS], made on first use. By default it does not use the keys of
 * [AndroidCA], so it does not depend on the form of the X.509 authority.
 *
 * Supports issuing both user and host certificates. All signing operations use
 * Android Keystore (StrongBox/TEE) — private keys never leave hardware.
 *
 * @param signerFor Supplies the signer of a CA key alias. Tests pass one in; the app
 *   takes the keys of the Android Keystore.
 */
class SSHCertificateAuthority internal constructor(
    private val signerFor: (String) -> SSHCertificateSigner
) {

    /** An authority with the keys of the Android Keystore, which needs nothing of [context]. */
    @Suppress("UNUSED_PARAMETER")
    constructor(context: Context) : this(KeystoreSigners::signer)

    companion object {
        private const val TAG = "SSHCertificateAuthority"

        /** The authority's own signing key. */
        const val SSH_CA_ALIAS = "xkey_ssh_ca"

        private const val DEFAULT_USER_VALIDITY_DAYS = 365
        private const val DEFAULT_HOST_VALIDITY_DAYS = 730

        val DEFAULT_USER_EXTENSIONS: Map<String, String> = mapOf(
            "permit-X11-forwarding" to "",
            "permit-agent-forwarding" to "",
            "permit-port-forwarding" to "",
            "permit-pty" to "",
            "permit-user-rc" to ""
        )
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
        signingAlias: String = SSH_CA_ALIAS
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
        signingAlias: String = SSH_CA_ALIAS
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

    private fun issueCertificate(
        publicKey: PublicKey,
        certType: Int,
        keyId: String,
        principals: List<String>,
        validityDays: Int,
        extensions: Map<String, String>,
        criticalOptions: Map<String, String>,
        signingAlias: String,
        certificateTypeLabel: String
    ): IssuedSSHCertificate {
        val signer = signerFor(signingAlias)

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

        return IssuedSSHCertificate(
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
