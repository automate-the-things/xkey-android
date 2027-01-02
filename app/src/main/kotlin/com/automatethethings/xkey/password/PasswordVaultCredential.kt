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

import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64

/**
 * One factor's credential for the per-user password vault: the body of
 * `PasswordStoreUnlock` and of `PasswordVaultEnroll`, mirroring go-xkms
 * `transport.PasswordVaultCredential`.
 *
 * Unlock forms (Go `[]byte` fields are standard base64):
 * - `{"factor":"passphrase","passphrase":"…"}`
 * - `{"factor":"passkey","credential_id":"<b64>","secret":"<b64>"}`, where
 *   `secret` is the 32-byte hmac-secret output (see [WebAuthnPrf])
 * - `{"factor":"piv"|"certificate"|"tpm","key_fingerprint":"…","secret":"<b64>"}`,
 *   where `secret` is the 32-byte secret the desktop recovered from the
 *   factor's key challenge
 *
 * Enroll forms add the optional `label` to each, and:
 * - passphrase: `passphrase` of [MIN_PASSPHRASE_BYTES] UTF-8 bytes or more
 * - passkey: `rp_id` and the 32-byte `prf_salt` (base64)
 * - key factors: exactly one of `public_key` (DER, base64) and `certificate`
 *   (DER, base64), for factor `certificate` always the latter, and the
 *   optional object `key_ref` ([VaultKeyRef]); no `key_fingerprint` or
 *   `secret`, which the phone derives when it seals the factor
 *
 * The enroll fields are null on a credential parsed for unlock. The
 * `recovery` factor is never enrolled directly: it comes from recovery only.
 * The deployment-wide `{"user_pin":…}` body this replaced is refused: the
 * device PIN no longer unlocks the password store.
 *
 * Secrets are byte arrays the caller zeroes with [zero] once used. Not a data
 * class, so a secret never reaches a log through `toString`.
 */
sealed class PasswordVaultCredential {

    /** The factor name exactly as it travels on the wire. */
    abstract val factor: String

    /** The user's name for the factor, read at enrollment only. */
    abstract val label: String?

    /** Overwrites every secret this credential holds with zeros. */
    abstract fun zero()

    /**
     * A passphrase factor, held as its UTF-8 bytes.
     */
    class Passphrase(
        val passphraseBytes: ByteArray,
        override val label: String? = null
    ) : PasswordVaultCredential() {
        constructor(passphrase: String) : this(passphrase.toByteArray(Charsets.UTF_8))

        override val factor: String get() = FACTOR_PASSPHRASE

        /**
         * The passphrase as a String, for the shipped verifier path only: the
         * String is a copy that cannot be zeroed. Prefer [passphraseBytes].
         */
        val passphrase: String get() = String(passphraseBytes, Charsets.UTF_8)

        override fun zero() = passphraseBytes.fill(0)
    }

    /**
     * A passkey factor: the authenticator's hmac-secret output for the
     * enrolled credential, evaluated over [WebAuthnPrf.hmacSecretSalt] of the
     * factor's PRF salt. At enrollment [prfSalt] and [rpId] are present.
     */
    class Passkey(
        val credentialId: ByteArray,
        val secret: ByteArray,
        val prfSalt: ByteArray?,
        val rpId: String? = null,
        override val label: String? = null
    ) : PasswordVaultCredential() {
        override val factor: String get() = FACTOR_PASSKEY

        override fun zero() = secret.fill(0)
    }

    /**
     * A key factor ([FACTOR_PIV], [FACTOR_CERTIFICATE] or [FACTOR_TPM]).
     * Parsed for unlock it holds [keyFingerprint] and the 32-byte [secret];
     * parsed for enrollment it holds exactly one of [publicKey] and
     * [certificate], and [keyRef] if the desktop sent one.
     */
    class Key(
        override val factor: String,
        val keyFingerprint: String?,
        val secret: ByteArray?,
        val publicKey: ByteArray? = null,
        val certificate: ByteArray? = null,
        val keyRef: VaultKeyRef? = null,
        override val label: String? = null
    ) : PasswordVaultCredential() {
        override fun zero() {
            secret?.fill(0)
        }
    }

    companion object {
        const val FACTOR_PASSPHRASE = "passphrase"
        const val FACTOR_PASSKEY = "passkey"
        const val FACTOR_PIV = "piv"
        const val FACTOR_CERTIFICATE = "certificate"
        const val FACTOR_TPM = "tpm"

        /** The factor recovery creates; never an enroll body. */
        const val FACTOR_RECOVERY = "recovery"

        /** Size of a CTAP2 hmac-secret output for one salt. */
        const val HMAC_SECRET_OUTPUT_SIZE = 32

        /** Size of a passkey factor's PRF salt. */
        const val PRF_SALT_SIZE = 32

        /** Size of the secret a key factor's challenge carries. */
        const val KEY_SECRET_SIZE = 32

        /** Shortest passphrase enrollment takes, in UTF-8 bytes. */
        const val MIN_PASSPHRASE_BYTES = 8

        internal val KEY_FACTORS = setOf(FACTOR_PIV, FACTOR_CERTIFICATE, FACTOR_TPM)

        /**
         * Parses a credential from request params: the unlock body, or with
         * [enrolling] the enroll body, which also carries the enroll fields.
         * Parsing only: whether a public key is one the vault can seal to is
         * checked when it seals.
         *
         * @throws VaultCredentialInvalidException if the body is malformed. The
         *   message names the field at fault, never a value.
         */
        fun fromJson(params: JSONObject?, enrolling: Boolean): PasswordVaultCredential {
            if (params == null) throw VaultCredentialInvalidException("missing credential")
            val factor = params.stringField("factor")
            if (factor.isNullOrEmpty()) {
                if (params.has("user_pin")) {
                    throw VaultCredentialInvalidException(
                        "user_pin no longer unlocks the password store: send a vault credential"
                    )
                }
                throw VaultCredentialInvalidException("factor is required")
            }
            val label = if (enrolling) params.stringField("label") else null
            return when (factor) {
                FACTOR_PASSPHRASE -> passphrase(params, enrolling, label)
                FACTOR_PASSKEY -> passkey(params, enrolling, label)
                in KEY_FACTORS -> if (enrolling) keyEnrollment(factor, params, label) else keyUnlock(factor, params)
                FACTOR_RECOVERY -> throw VaultCredentialInvalidException(
                    if (enrolling) "factor recovery is never enrolled: it comes from recovery only" else "unknown factor"
                )
                else -> throw VaultCredentialInvalidException("unknown factor")
            }
        }

        private fun passphrase(params: JSONObject, enrolling: Boolean, label: String?): Passphrase {
            val passphrase = params.stringField("passphrase")
            if (passphrase.isNullOrEmpty()) {
                throw VaultCredentialInvalidException("passphrase is required")
            }
            val bytes = passphrase.toByteArray(Charsets.UTF_8)
            if (enrolling) zeroOnRefusal(bytes) { requirePassphraseLength(bytes) }
            return Passphrase(bytes, label)
        }

        /**
         * Refuses to enroll a [passphrase], in UTF-8, shorter than
         * [MIN_PASSPHRASE_BYTES]. For every enrollment, before any derivation;
         * an unlock has no minimum.
         *
         * @throws VaultCredentialInvalidException if it is too short.
         */
        internal fun requirePassphraseLength(passphrase: ByteArray) {
            if (passphrase.size < MIN_PASSPHRASE_BYTES) {
                throw VaultCredentialInvalidException("passphrase must be at least $MIN_PASSPHRASE_BYTES UTF-8 bytes")
            }
        }

        private fun passkey(params: JSONObject, enrolling: Boolean, label: String?): Passkey {
            val credentialId = params.bytesField("credential_id")
            if (credentialId == null || credentialId.isEmpty()) {
                throw VaultCredentialInvalidException("credential_id is required")
            }
            val secret = params.bytesField("secret")
            if (secret == null || secret.size != HMAC_SECRET_OUTPUT_SIZE) {
                secret?.fill(0)
                throw VaultCredentialInvalidException(
                    "secret must be the $HMAC_SECRET_OUTPUT_SIZE-byte hmac-secret output"
                )
            }
            return zeroOnRefusal(secret) {
                val prfSalt = params.bytesField("prf_salt")
                var rpId: String? = null
                if (enrolling) {
                    if (prfSalt == null || prfSalt.size != PRF_SALT_SIZE) {
                        throw VaultCredentialInvalidException("prf_salt must be $PRF_SALT_SIZE bytes")
                    }
                    rpId = params.stringField("rp_id")
                    if (rpId.isNullOrEmpty()) {
                        throw VaultCredentialInvalidException("rp_id is required")
                    }
                }
                Passkey(credentialId, secret, prfSalt, rpId, label)
            }
        }

        private fun keyUnlock(factor: String, params: JSONObject): Key {
            val fingerprint = params.stringField("key_fingerprint")
            if (fingerprint.isNullOrEmpty()) {
                throw VaultCredentialInvalidException("key_fingerprint is required")
            }
            val secret = params.bytesField("secret")
            if (secret == null || secret.size != KEY_SECRET_SIZE) {
                secret?.fill(0)
                throw VaultCredentialInvalidException("secret must be $KEY_SECRET_SIZE bytes")
            }
            return Key(factor, fingerprint, secret)
        }

        private fun keyEnrollment(factor: String, params: JSONObject, label: String?): Key {
            val publicKey = params.bytesField("public_key")?.takeIf { it.isNotEmpty() }
            val certificate = params.bytesField("certificate")?.takeIf { it.isNotEmpty() }
            if (factor == FACTOR_CERTIFICATE && certificate == null) {
                throw VaultCredentialInvalidException("certificate is required")
            }
            if (publicKey == null && certificate == null) {
                throw VaultCredentialInvalidException("public_key or certificate is required")
            }
            if (publicKey != null && certificate != null) {
                throw VaultCredentialInvalidException("send one of public_key and certificate, not both")
            }
            val keyRef = VaultKeyRef.fromField(params)
            return Key(
                factor = factor,
                keyFingerprint = null,
                secret = null,
                publicKey = publicKey,
                certificate = certificate,
                keyRef = keyRef,
                label = label
            )
        }

        /** Runs [block], zeroing [secret] if it throws. */
        private inline fun <T> zeroOnRefusal(secret: ByteArray, block: () -> T): T =
            try {
                block()
            } catch (e: VaultCredentialInvalidException) {
                secret.fill(0)
                throw e
            }

        private fun JSONObject.stringField(key: String): String? {
            if (!has(key) || isNull(key)) return null
            return get(key) as? String ?: throw VaultCredentialInvalidException("$key must be a string")
        }

        private fun JSONObject.bytesField(key: String): ByteArray? {
            val encoded = stringField(key) ?: return null
            return try {
                Base64.getDecoder().decode(encoded)
            } catch (e: IllegalArgumentException) {
                throw VaultCredentialInvalidException("$key must be base64")
            }
        }
    }
}

/**
 * Where the desktop finds a key factor's private key: the object `key_ref`,
 * `{"backend":"piv","key_id":"9d"}` for example. The phone reads no meaning
 * into it; it keeps it and hands it back. Every field is optional, and one that
 * is absent, null or empty is null here.
 */
data class VaultKeyRef(val backend: String?, val keyId: String?, val tpmPolicy: String?) {

    /** The wire object, without the fields that are null. */
    fun toJson(): JSONObject = JSONObject().apply {
        if (backend != null) put(BACKEND, backend)
        if (keyId != null) put(KEY_ID, keyId)
        if (tpmPolicy != null) put(TPM_POLICY, tpmPolicy)
    }

    companion object {
        /** The name of the field that holds a reference. */
        const val FIELD = "key_ref"

        private const val BACKEND = "backend"
        private const val KEY_ID = "key_id"
        private const val TPM_POLICY = "tpm_policy"

        /**
         * The reference in [holder]'s [FIELD], or null if it is absent, null
         * or has no field set.
         *
         * @throws VaultCredentialInvalidException if it is not an object of strings.
         */
        fun fromField(holder: JSONObject): VaultKeyRef? {
            if (!holder.has(FIELD) || holder.isNull(FIELD)) return null
            val ref = holder.get(FIELD) as? JSONObject
                ?: throw VaultCredentialInvalidException("$FIELD must be an object")
            return VaultKeyRef(ref.text(BACKEND), ref.text(KEY_ID), ref.text(TPM_POLICY))
                .takeIf { it.backend != null || it.keyId != null || it.tpmPolicy != null }
        }

        private fun JSONObject.text(key: String): String? {
            if (!has(key) || isNull(key)) return null
            val value = get(key) as? String
                ?: throw VaultCredentialInvalidException("$FIELD.$key must be a string")
            return value.ifEmpty { null }
        }
    }
}

/**
 * WebAuthn's PRF extension expressed as CTAP2 hmac-secret.
 *
 * A WebAuthn client never hands the relying party's PRF input to the
 * authenticator as is: it sends `SHA-256("WebAuthn PRF" || 0x00 || salt)` as
 * the hmac-secret salt (WebAuthn Level 3, §10.1.4). Using the same transform
 * here means a passkey enrolled through a browser on any surface yields the
 * same 32-byte secret when the phone evaluates it, and so unlocks from the phone.
 */
object WebAuthnPrf {

    private val CONTEXT = "WebAuthn PRF".toByteArray(Charsets.US_ASCII)

    /** The hmac-secret salt for the PRF input [prfSalt]. */
    fun hmacSecretSalt(prfSalt: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(CONTEXT)
        digest.update(0.toByte())
        digest.update(prfSalt)
        return digest.digest()
    }
}
