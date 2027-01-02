// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Locale

/**
 * The typed payload of a [PolicyEnvelope]: the fields the phone reads from a
 * security-officer policy. A `phone_*` key the phone does not read is refused
 * as a format error, since a restriction the phone cannot enforce must not be
 * silently dropped. Other unknown keys and the desktop-only keys
 * (`allowed_backends`, `storage_type`, `extension_*`, `api_explorer_*`) are
 * ignored, so the desktop can add its own fields first.
 *
 * This is the format only: it trusts nothing and changes no setting. Whether
 * a payload is applied (key pin, serial, validity) is decided by its caller.
 */
data class PolicyPayload(
    /** The schema version of the policy format (`policy_version`). */
    val policyVersion: Int,
    /** The monotonic serial of this policy (`policy_serial`), distinct from [policyVersion]. */
    val policySerial: Long,
    val orgId: String,
    val notBefore: Instant,
    val expires: Instant,
    val organizationName: String?,
    /** The SPKI DER of the next signing key (`next_so_key_spki`), read only. */
    val nextSoKeySpki: ByteArray?,
    val phone: PhonePolicy,
) {
    /** True when [notBefore] <= [now] < [expires]. */
    fun isWithin(now: Instant): Boolean = !now.isBefore(notBefore) && now.isBefore(expires)

    override fun equals(other: Any?): Boolean =
        other is PolicyPayload &&
            policyVersion == other.policyVersion &&
            policySerial == other.policySerial &&
            orgId == other.orgId &&
            notBefore == other.notBefore &&
            expires == other.expires &&
            organizationName == other.organizationName &&
            nextSoKeySpki.contentEquals(other.nextSoKeySpki) &&
            phone == other.phone

    override fun hashCode(): Int {
        var result = policyVersion
        result = 31 * result + policySerial.hashCode()
        result = 31 * result + orgId.hashCode()
        result = 31 * result + notBefore.hashCode()
        result = 31 * result + expires.hashCode()
        result = 31 * result + (organizationName?.hashCode() ?: 0)
        result = 31 * result + (nextSoKeySpki?.contentHashCode() ?: 0)
        result = 31 * result + phone.hashCode()
        return result
    }

    override fun toString(): String =
        "PolicyPayload(policyVersion=$policyVersion, policySerial=$policySerial, orgId=$orgId, " +
            "notBefore=$notBefore, expires=$expires, organizationName=$organizationName, " +
            "nextSoKeySpki=${nextSoKeySpki?.let { "${it.size} bytes" }}, phone=$phone)"

    companion object {
        /**
         * Reads a payload. Throws [PolicyFormatException] when `policy_version`
         * (a positive int), `policy_serial` (a positive integer), `org_id` (a
         * non-blank string), `not_before` or `expires` (RFC 3339 UTC, `expires`
         * after `not_before`) is missing or wrong, or when any other known key
         * has the wrong type or value. A JSON null for an optional key means
         * the policy does not set it.
         */
        fun from(payload: JsonObject): PolicyPayload {
            val fields = PayloadFields(payload.members)
            val policySerial = fields.requiredLong("policy_serial")
            if (policySerial <= 0) throw PolicyFormatException("policy_serial must be positive")
            val orgId = fields.requiredString("org_id")
            if (orgId.isBlank()) throw PolicyFormatException("org_id must not be blank")
            val notBefore = fields.requiredInstant("not_before")
            val expires = fields.requiredInstant("expires")
            if (!expires.isAfter(notBefore)) throw PolicyFormatException("expires must be after not_before")
            return PolicyPayload(
                policyVersion = fields.requiredPositiveInt("policy_version"),
                policySerial = policySerial,
                orgId = orgId,
                notBefore = notBefore,
                expires = expires,
                organizationName = fields.string("organization_name"),
                nextSoKeySpki = fields.base64Url("next_so_key_spki"),
                phone = PhonePolicy.from(fields),
            )
        }
    }
}

/** The value of `phone_seal_timeout`: a duration, or `on_reboot`. */
sealed interface SealTimeout {
    /** Seal after this much idle time. */
    data class After(val duration: Duration) : SealTimeout

    /** Seal at every boot. */
    data object OnReboot : SealTimeout
}

/**
 * The phone and shared fields a policy can set. Each is null when the policy
 * does not set it. Enum-like values stay strings; the code that applies a
 * policy maps them.
 */
data class PhonePolicy(
    val phoneAllowTcpTransport: Boolean? = null,
    val phoneAllowNativeUsb: Boolean? = null,
    val phoneAllowBle: Boolean? = null,
    val phoneAllowedKeyAlgorithms: List<String>? = null,
    val phoneRequireStrongbox: Boolean? = null,
    /** `phone_require_approved_algorithms`: PINs and vault passphrases are derived with an approved algorithm. */
    val phoneRequireApprovedAlgorithms: Boolean? = null,
    val attestationMode: String? = null,
    val pairingAllowUnattestableDevices: Boolean? = null,
    val fido2AlwaysUv: Boolean? = null,
    val phoneAttestationBiometricPolicy: String? = null,
    val phoneAuthTimeWindowMax: Duration? = null,
    val minPinLength: Int? = null,
    val pinMaxAttempts: Int? = null,
    val phoneAllowDesktopBackup: Boolean? = null,
    val phoneAllowKeyExport: Boolean? = null,
    val phoneAllowedSharingPolicies: List<String>? = null,
    val phoneSyncAllowSecretExport: Boolean? = null,
    val phoneAllowStoreSync: Boolean? = null,
    val userCanViewAuditLog: Boolean? = null,
    /** Lowercase hex SHA-256 digests of the accepted verified-boot keys. */
    val phoneTrustedBootKeys: List<String>? = null,
    val phoneMaxIdleTimeout: Duration? = null,
    val phoneSealTimeout: SealTimeout? = null,
    val phoneLockOnScreenOff: Boolean? = null,
    val phoneAllowRequestsWhileLocked: Boolean? = null,
    /** Unlike the other fields, one that is not set does not allow: only true does. */
    val phoneAllowUnpromptedRead: Boolean? = null,
    /**
     * `vault_factor_rule`: which factors may open a desktop's vault,
     * [VAULT_FACTOR_ANY] or [VAULT_FACTOR_KEY_WITH_PIN]. [from] refuses the
     * second until the phone enforces it.
     */
    val vaultFactorRule: String? = null,
    /** `phone_vault_factor_roots`: the makers whose keys can show that they are used with a PIN. */
    val phoneVaultFactorRoots: List<X509Certificate>? = null,
    /**
     * `phone_tpm_certificate_validity`: how long the certificates this phone
     * issues for the keys of a desktop's TPM are valid. [from] takes whole days
     * only; [phoneTpmCertificateDays] is their number. The nine digits of each
     * part of a [PolicyDuration] end at 42372685 days, 41666666 in hours alone.
     */
    val phoneTpmCertificateValidity: Duration? = null,
    /**
     * `allowed_pcr_banks`: the PCR banks a desktop's quote may use, one or more
     * of [PCR_BANKS]. Not set, it restricts nothing.
     */
    val allowedPcrBanks: Set<String>? = null,
    /** Every `lock_*` key of the payload with its value; a key absent here is not set. */
    val locks: Map<String, Boolean> = emptyMap(),
) {
    /** `lock_phone_transport_policy`: locks the transport switches. */
    val lockPhoneTransportPolicy: Boolean? get() = locks[LOCK_PHONE_TRANSPORT_POLICY]

    /** [phoneTpmCertificateValidity] as the number of days the app works with. */
    val phoneTpmCertificateDays: Int?
        get() = phoneTpmCertificateValidity?.let { wholeDays(it, TPM_CERTIFICATE_VALIDITY) }

    companion object {
        const val LOCK_PREFIX = "lock_"
        const val LOCK_PHONE_TRANSPORT_POLICY = "lock_phone_transport_policy"

        /** The `vault_factor_rule` that lets every kind of factor open a vault. */
        const val VAULT_FACTOR_ANY = "any"

        /** The `vault_factor_rule` that lets only a key used with its PIN open a vault. */
        const val VAULT_FACTOR_KEY_WITH_PIN = "key_with_pin"

        /** The names `allowed_pcr_banks` can hold. The SHA-1 bank has none: no policy can allow it. */
        val PCR_BANKS: Set<String> = setOf("sha256", "sha384", "sha512")

        /** The most certificates `phone_vault_factor_roots` can hold. */
        private const val MAX_VAULT_FACTOR_ROOTS = 16
        private const val ON_REBOOT = "on_reboot"
        private const val TPM_CERTIFICATE_VALIDITY = "phone_tpm_certificate_validity"
        private val BOOT_KEY = Regex("[0-9a-fA-F]{64}")

        /** The prefix of the phone's own keys: one it does not know is refused. */
        const val PHONE_PREFIX = "phone_"

        /** Every `phone_*` key [from] reads. */
        private val PHONE_KEYS = setOf(
            "phone_allow_tcp_transport",
            "phone_allow_native_usb",
            "phone_allow_ble",
            "phone_allowed_key_algorithms",
            "phone_require_strongbox",
            "phone_require_approved_algorithms",
            "phone_attestation_biometric_policy",
            "phone_auth_time_window_max",
            "phone_allow_desktop_backup",
            "phone_allow_key_export",
            "phone_allowed_sharing_policies",
            "phone_sync_allow_secret_export",
            "phone_allow_store_sync",
            "phone_trusted_boot_keys",
            "phone_max_idle_timeout",
            "phone_seal_timeout",
            "phone_lock_on_screen_off",
            "phone_allow_requests_while_locked",
            "phone_allow_unprompted_read",
            "phone_vault_factor_roots",
            TPM_CERTIFICATE_VALIDITY,
        )

        internal fun from(fields: PayloadFields): PhonePolicy {
            refuseUnknownPhoneKeys(fields)
            return read(fields)
        }

        /**
         * A `phone_*` key the phone does not read is a restriction it cannot
         * enforce, so the whole policy is refused rather than half applied.
         */
        private fun refuseUnknownPhoneKeys(fields: PayloadFields) {
            val unknown = fields.keys().filter { it.startsWith(PHONE_PREFIX) && it !in PHONE_KEYS }.sorted()
            if (unknown.isNotEmpty()) {
                throw PolicyFormatException("unknown phone field: ${unknown.joinToString()}")
            }
        }

        private fun read(fields: PayloadFields): PhonePolicy = PhonePolicy(
            phoneAllowTcpTransport = fields.boolean("phone_allow_tcp_transport"),
            phoneAllowNativeUsb = fields.boolean("phone_allow_native_usb"),
            phoneAllowBle = fields.boolean("phone_allow_ble"),
            phoneAllowedKeyAlgorithms = fields.stringList("phone_allowed_key_algorithms"),
            phoneRequireStrongbox = fields.boolean("phone_require_strongbox"),
            phoneRequireApprovedAlgorithms = fields.boolean("phone_require_approved_algorithms"),
            attestationMode = fields.string("attestation_mode"),
            pairingAllowUnattestableDevices = fields.boolean("pairing_allow_unattestable_devices"),
            fido2AlwaysUv = fields.boolean("fido2_always_uv"),
            phoneAttestationBiometricPolicy = fields.string("phone_attestation_biometric_policy"),
            phoneAuthTimeWindowMax = fields.duration("phone_auth_time_window_max"),
            minPinLength = fields.positiveInt("min_pin_length"),
            pinMaxAttempts = fields.positiveInt("pin_max_attempts"),
            phoneAllowDesktopBackup = fields.boolean("phone_allow_desktop_backup"),
            phoneAllowKeyExport = fields.boolean("phone_allow_key_export"),
            phoneAllowedSharingPolicies = fields.stringList("phone_allowed_sharing_policies"),
            phoneSyncAllowSecretExport = fields.boolean("phone_sync_allow_secret_export"),
            phoneAllowStoreSync = fields.boolean("phone_allow_store_sync"),
            userCanViewAuditLog = fields.boolean("user_can_view_audit_log"),
            phoneTrustedBootKeys = fields.stringList("phone_trusted_boot_keys")?.map { bootKey(it) },
            phoneMaxIdleTimeout = fields.duration("phone_max_idle_timeout"),
            phoneSealTimeout = sealTimeout(fields),
            phoneLockOnScreenOff = fields.boolean("phone_lock_on_screen_off"),
            phoneAllowRequestsWhileLocked = fields.boolean("phone_allow_requests_while_locked"),
            phoneAllowUnpromptedRead = fields.boolean("phone_allow_unprompted_read"),
            vaultFactorRule = vaultFactorRule(fields),
            phoneVaultFactorRoots = fields.authorityCertificates("phone_vault_factor_roots", MAX_VAULT_FACTOR_ROOTS),
            phoneTpmCertificateValidity = fields.duration(TPM_CERTIFICATE_VALIDITY)
                ?.also { wholeDays(it, TPM_CERTIFICATE_VALIDITY) },
            allowedPcrBanks = allowedPcrBanks(fields),
            locks = fields.locks(),
        )

        /**
         * The number of days in [duration], the value of the field [key].
         * Anything but a whole number of days from one to [Int.MAX_VALUE] is
         * refused: rounding it would put another value in force than the policy
         * names.
         */
        internal fun wholeDays(duration: Duration, key: String): Int {
            val days = duration.toDays()
            if (days < 1 || Duration.ofDays(days) != duration) {
                throw PolicyFormatException("$key is not a whole number of days, such as 24h or 8760h")
            }
            if (days > Int.MAX_VALUE) throw PolicyFormatException("$key is more than ${Int.MAX_VALUE} days")
            return days.toInt()
        }

        private fun bootKey(text: String): String {
            if (!BOOT_KEY.matches(text)) {
                throw PolicyFormatException("phone_trusted_boot_keys entry is not 64 hex characters")
            }
            return text.lowercase(Locale.ROOT)
        }

        /** A rule the phone does not enforce must not pass as applied, so `key_with_pin` is refused. */
        private fun vaultFactorRule(fields: PayloadFields): String? {
            val key = "vault_factor_rule"
            return when (val text = fields.string(key)) {
                null, VAULT_FACTOR_ANY -> text
                VAULT_FACTOR_KEY_WITH_PIN ->
                    throw PolicyFormatException("$key $text is not enforced by this version of the app")
                else -> throw PolicyFormatException("$key is not $VAULT_FACTOR_ANY or $VAULT_FACTOR_KEY_WITH_PIN")
            }
        }

        /**
         * The banks are compared as they are written. An empty list is refused:
         * it would refuse every desktop, which is not what a list of allowed
         * banks is for.
         */
        private fun allowedPcrBanks(fields: PayloadFields): Set<String>? {
            val key = "allowed_pcr_banks"
            val banks = fields.stringList(key) ?: return null
            if (banks.isEmpty()) throw PolicyFormatException("$key is empty")
            if (!PCR_BANKS.containsAll(banks)) {
                throw PolicyFormatException("$key entry is not sha256, sha384 or sha512")
            }
            return banks.toSet()
        }

        private fun sealTimeout(fields: PayloadFields): SealTimeout? {
            val key = "phone_seal_timeout"
            val text = fields.string(key) ?: return null
            if (text == ON_REBOOT) return SealTimeout.OnReboot
            return SealTimeout.After(PolicyDuration.parse(text, key))
        }
    }
}

/**
 * Policy durations: one or more `<n>h`, `<n>m` and `<n>s` parts in that order,
 * each at most once, for example `5m`, `30s`, `1h` or `1h30m`. Zero is refused.
 */
object PolicyDuration {
    private val FORM = Regex("(?:([0-9]{1,9})h)?(?:([0-9]{1,9})m)?(?:([0-9]{1,9})s)?")

    fun parse(text: String): Duration = parse(text, "duration")

    internal fun parse(text: String, key: String): Duration {
        val match = FORM.matchEntire(text)
        if (text.isEmpty() || match == null) {
            throw PolicyFormatException("$key is not a duration such as 5m, 30s or 1h")
        }
        val (h, m, s) = match.destructured
        val seconds = part(h) * 3600 + part(m) * 60 + part(s)
        if (seconds <= 0) throw PolicyFormatException("$key must be longer than zero")
        return Duration.ofSeconds(seconds)
    }

    private fun part(digits: String): Long = if (digits.isEmpty()) 0 else digits.toLong()
}

/** Typed access to the members of a payload; a JSON null reads as absent. */
internal class PayloadFields(private val members: Map<String, JsonValue>) {

    private fun value(key: String): JsonValue? = members[key]?.takeUnless { it == JsonNull }

    /** Every member key, whatever its value. */
    fun keys(): Set<String> = members.keys

    private fun wrongType(key: String, expected: String): Nothing =
        throw PolicyFormatException("$key is not $expected")

    fun boolean(key: String): Boolean? = when (val v = value(key)) {
        null -> null
        is JsonBool -> v.value
        else -> wrongType(key, "a boolean")
    }

    fun string(key: String): String? = when (val v = value(key)) {
        null -> null
        is JsonString -> v.value
        else -> wrongType(key, "a string")
    }

    fun long(key: String): Long? = when (val v = value(key)) {
        null -> null
        is JsonInteger -> v.value
        else -> wrongType(key, "an integer")
    }

    fun positiveInt(key: String): Int? {
        val v = long(key) ?: return null
        if (v <= 0 || v > Int.MAX_VALUE) throw PolicyFormatException("$key is not a positive int")
        return v.toInt()
    }

    fun stringList(key: String): List<String>? = when (val v = value(key)) {
        null -> null
        is JsonArray -> v.elements.map { (it as? JsonString)?.value ?: wrongType(key, "a list of strings") }
        else -> wrongType(key, "a list of strings")
    }

    fun duration(key: String): Duration? = string(key)?.let { PolicyDuration.parse(it, key) }

    fun base64Url(key: String): ByteArray? {
        val text = string(key) ?: return null
        return try {
            PolicyFile.decodeBase64Url(text)
        } catch (e: PolicyFormatException) {
            // Only text that does not decode at all has a cause.
            val form = if (e.cause != null) "base64url" else "unpadded base64url"
            throw PolicyFormatException("$key is not $form", e)
        }
    }

    /**
     * A list of at most [max] certificates of authorities, each the DER of one
     * X.509 certificate as unpadded base64url. One with a key usage must allow
     * signing certificates. The dates are not checked: a
     * payload is read without a clock.
     */
    fun authorityCertificates(key: String, max: Int): List<X509Certificate>? {
        val texts = stringList(key) ?: return null
        if (texts.size > max) throw PolicyFormatException("$key has more than $max entries")
        if (texts.isEmpty()) return emptyList()
        val factory = CertificateFactory.getInstance("X.509")
        return texts.map { authorityCertificate(key, it, factory) }
    }

    private fun authorityCertificate(key: String, text: String, factory: CertificateFactory): X509Certificate {
        val der = try {
            PolicyFile.decodeBase64Url(text)
        } catch (e: PolicyFormatException) {
            throw PolicyFormatException("$key entry is not unpadded base64url", e)
        }
        return try {
            readAuthority(key, der, factory)
        } catch (e: PolicyFormatException) {
            throw e
        } catch (e: Exception) {
            // A provider may throw more than CertificateException on bytes it cannot read.
            throw PolicyFormatException("$key entry is not an X.509 certificate", e)
        }
    }

    private fun readAuthority(key: String, der: ByteArray, factory: CertificateFactory): X509Certificate {
        val certificate = factory.generateCertificate(ByteArrayInputStream(der)) as? X509Certificate
        // The factory also takes PEM text, and leaves bytes after the certificate unread.
        if (certificate == null || !certificate.encoded.contentEquals(der)) {
            throw PolicyFormatException("$key entry is not the DER of one X.509 certificate")
        }
        if (certificate.basicConstraints == NOT_AN_AUTHORITY) {
            throw PolicyFormatException("$key entry is not the certificate of an authority")
        }
        // A certificate without the extension may be used for anything.
        val usage = certificate.keyUsage
        if (usage != null && !usage[KEY_CERT_SIGN]) {
            throw PolicyFormatException("$key entry may not sign certificates")
        }
        return certificate
    }

    fun requiredLong(key: String): Long = long(key) ?: throw PolicyFormatException("$key is missing")

    fun requiredString(key: String): String = string(key) ?: throw PolicyFormatException("$key is missing")

    fun requiredPositiveInt(key: String): Int = positiveInt(key) ?: throw PolicyFormatException("$key is missing")

    fun requiredInstant(key: String): Instant {
        val text = requiredString(key)
        if (!RFC3339_UTC.matches(text)) throw PolicyFormatException("$key is not an RFC 3339 UTC time")
        return try {
            Instant.parse(text)
        } catch (e: DateTimeParseException) {
            throw PolicyFormatException("$key is not an RFC 3339 UTC time", e)
        }
    }

    fun locks(): Map<String, Boolean> = members.keys
        .filter { it.startsWith(PhonePolicy.LOCK_PREFIX) }
        .mapNotNull { key -> boolean(key)?.let { key to it } }
        .toMap()

    private companion object {
        /** What [X509Certificate.getBasicConstraints] answers for a certificate that is no CA. */
        const val NOT_AN_AUTHORITY = -1

        /** The place of `keyCertSign` in what [X509Certificate.getKeyUsage] answers. */
        const val KEY_CERT_SIGN = 5
        val RFC3339_UTC = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]{1,9})?Z")
    }
}
