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
package com.automatethethings.xkey.settings

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.refusePolicyWrite
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf

/**
 * Names the authority that signs device identity (IDevID) certificates.
 *
 * Device enrollment always needs an answer to "who signs?", and there are
 * exactly three: an xkms server, this phone, or nobody. The previous
 * `actAsCAServer` boolean could only express the last two.
 */
enum class CertificateAuthoritySource {
    /**
     * No certificate authority is configured, so enrollment cannot issue
     * anything. Pairing still works; it simply carries no device identity.
     */
    NONE,

    /**
     * This phone signs, using its own hardware-backed CA
     * ([com.automatethethings.xkey.ca.AndroidCA]).
     *
     * This is the standalone option, for a user with no key-management server.
     */
    THIS_DEVICE,

    /**
     * An xkms key-management server signs, reached at
     * [TrustedComputingSettingsData.xkmsEndpoint].
     *
     * Authoritative whenever it is configured: an enterprise deployment wants
     * one issuing CA, not one per phone.
     */
    XKMS
}

/**
 * Data class containing Trusted Computing settings.
 *
 * These settings control TPM-based device identity verification and
 * certificate authority integration for zero-trust device authentication.
 *
 * @property enabled Master switch for trusted computing features.
 * @property caSource Which authority signs device identity certificates.
 * @property xkmsEndpoint Base URL of the xkms server. Only meaningful when
 *                        [caSource] is [CertificateAuthoritySource.XKMS]; it is
 *                        also the URL the CA bundle is fetched from.
 * @property requireTrustedIDevID When true, reject connections from devices without
 *                                 a trusted Initial Device Identifier (IDevID) certificate.
 * @property requireFullAttestation When true, require TCG_CSR_IDEVID enrollment with
 *                                   Endorsement Key (EK) verification for device onboarding.
 * @property trustNewDevices When true, allow first-time pairing with desktops that
 *                           have not paired before. When false, only desktops already
 *                           paired may connect: a first-time pairing is refused before
 *                           the prompt, on every transport and on connections the
 *                           phone opens. The trust store holds CA certificates only,
 *                           so a new desktop cannot be pre-provisioned there.
 *
 * The last three are enforced only while [enabled]; [TrustedComputingPolicy]
 * decides what each refuses.
 * @property importToSystemStore When true, import CA certificates to the Android
 *                                system trust store for system-wide trust.
 * @property tpmCertificateDays How many days the two certificates this phone issues
 *                              for the keys of a desktop's TPM are valid. At least
 *                              one; read at each enrollment, so a certificate that
 *                              was issued before a change keeps its dates.
 */
data class TrustedComputingSettingsData(
    val enabled: Boolean = false,
    val caSource: CertificateAuthoritySource = CertificateAuthoritySource.NONE,
    val xkmsEndpoint: String? = null,
    val requireTrustedIDevID: Boolean = false,
    val requireFullAttestation: Boolean = false,
    val trustNewDevices: Boolean = true,
    val importToSystemStore: Boolean = false,
    val caSubjectOrganization: String = "",
    val caSubjectOU: String = "",
    val caSubjectLocality: String = "",
    val caSubjectProvince: String = "",
    val caSubjectCountry: String = "",
    val caSubjectCommonName: String = "",
    val platformCAAlias: String = "xkey_intermediate_ca",
    val tpmCertificateDays: Int = CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS
) {
    /**
     * Indicates whether an xkms server should be asked to sign.
     *
     * Returns `true` if trusted computing is enabled, xkms is the selected
     * source, and an endpoint is configured. A selected-but-unconfigured xkms
     * source is not usable, which is why the endpoint is part of the test.
     */
    val useXkmsCA: Boolean
        get() = enabled && xkmsServerConfigured

    /**
     * Indicates whether an xkms server is configured as the authority, also
     * while trusted computing is switched off.
     */
    val xkmsServerConfigured: Boolean
        get() = caSource == CertificateAuthoritySource.XKMS && !xkmsEndpoint.isNullOrBlank()

    /**
     * Indicates whether this phone's own CA should sign.
     */
    val useLocalCA: Boolean
        get() = enabled && caSource == CertificateAuthoritySource.THIS_DEVICE

    /**
     * Indicates whether device identity verification is active.
     *
     * Returns `true` if trusted computing is enabled and either trusted IDevID
     * or full attestation is required.
     */
    val isDeviceVerificationActive: Boolean
        get() = enabled && (requireTrustedIDevID || requireFullAttestation)

    companion object {
        /**
         * Default settings with trusted computing disabled.
         */
        val DEFAULT: TrustedComputingSettingsData = TrustedComputingSettingsData()

        /**
         * Permissive settings that trust new devices without verification.
         *
         * Suitable for initial setup and testing environments.
         */
        val PERMISSIVE: TrustedComputingSettingsData = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            trustNewDevices = true,
            requireTrustedIDevID = false,
            requireFullAttestation = false
        )

        /**
         * Strict settings requiring full device attestation.
         *
         * Suitable for high-security enterprise deployments where all
         * devices must be cryptographically verified before pairing. The xkms
         * endpoint is deliberately left unset: it is site-specific, and
         * [useXkmsCA] stays false until an operator supplies it.
         */
        val STRICT: TrustedComputingSettingsData = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.XKMS,
            requireTrustedIDevID = true,
            requireFullAttestation = true,
            trustNewDevices = false
        )
    }
}

/**
 * Extension property for the Trusted Computing settings DataStore.
 */
private val Context.trustedComputingDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "trusted_computing_settings"
)

/**
 * Repository for persisting and retrieving Trusted Computing settings.
 *
 * Uses Jetpack DataStore for persistence, following the same pattern as
 * [BiometricSettingsRepository].
 *
 * Usage:
 * ```kotlin
 * val repository = TrustedComputingSettingsRepository(context)
 *
 * // Observe settings changes
 * repository.settingsFlow.collect { settings ->
 *     if (settings.enabled) {
 *         configureTPMVerification(settings)
 *     }
 * }
 *
 * // Enable trusted computing with full attestation
 * repository.updateSettings(
 *     TrustedComputingSettingsData(
 *         enabled = true,
 *         requireFullAttestation = true,
 *         caSource = CertificateAuthoritySource.XKMS,
 *         xkmsEndpoint = "https://xkms.example.com"
 *     )
 * )
 * ```
 *
 * The enterprise policy overlays what the repository reports
 * (`attestation_mode`, `pairing_allow_unattestable_devices`,
 * `phone_tpm_certificate_validity`) and refuses a single-field write that asks
 * for a value the policy forbids. The stored user values are never changed by
 * the policy, so lifting it brings the user's choices back.
 *
 * @param dataStore The DataStore holding the settings.
 * @param policy The enterprise policy in force.
 */
class TrustedComputingSettingsRepository internal constructor(
    private val dataStore: DataStore<Preferences>,
    policy: Flow<EffectivePolicy> = flowOf(EffectivePolicy.None)
) {
    /**
     * @param context The Android context used to access DataStore and the
     *   process's enterprise policy store.
     */
    constructor(context: Context) : this(context.trustedComputingDataStore, enterprisePolicyFlow(context))

    /** The enterprise policy in force, as given to the constructor. */
    private val policyFlow: Flow<EffectivePolicy> = policy.distinctUntilChanged()

    /**
     * Flow of Trusted Computing settings that emits whenever settings or the
     * enterprise policy change.
     *
     * The values are the user's stored choices with the enterprise policy
     * applied (see [applyPolicy]); the stored choices themselves are left as
     * they are.
     *
     * Collectors will receive the current settings immediately upon subscription
     * and subsequent updates as they occur.
     */
    val settingsFlow: Flow<TrustedComputingSettingsData> = combine(dataStore.data, policyFlow) { preferences, current ->
        applyPolicy(mapPreferencesToSettings(preferences), current)
    }

    /**
     * Get the current Trusted Computing settings.
     *
     * @return The current [TrustedComputingSettingsData].
     */
    suspend fun getSettings(): TrustedComputingSettingsData {
        return settingsFlow.first()
    }

    /**
     * Update all Trusted Computing settings at once.
     *
     * The enterprise policy does not refuse this write: it stores the user's
     * values, and [settingsFlow] still applies the policy when they are read.
     *
     * @param settings The new settings to persist.
     * @throws IllegalArgumentException when
     *   [TrustedComputingSettingsData.tpmCertificateDays] is below one; nothing
     *   is stored.
     */
    suspend fun updateSettings(settings: TrustedComputingSettingsData) {
        requireTpmCertificateDays(settings.tpmCertificateDays)
        dataStore.edit { preferences ->
            preferences[KEY_ENABLED] = settings.enabled
            preferences[KEY_CA_SOURCE] = settings.caSource.name
            if (settings.xkmsEndpoint != null) {
                preferences[KEY_XKMS_ENDPOINT] = settings.xkmsEndpoint
            } else {
                preferences.remove(KEY_XKMS_ENDPOINT)
            }
            // A full write supersedes the legacy keys: left in place, a
            // legacy server URL would come back as the endpoint just cleared.
            preferences.remove(KEY_ACT_AS_CA_SERVER)
            preferences.remove(KEY_CA_SERVER_URL)
            preferences[KEY_REQUIRE_TRUSTED_IDEVID] = settings.requireTrustedIDevID
            preferences[KEY_REQUIRE_FULL_ATTESTATION] = settings.requireFullAttestation
            preferences[KEY_TRUST_NEW_DEVICES] = settings.trustNewDevices
            preferences[KEY_IMPORT_TO_SYSTEM_STORE] = settings.importToSystemStore
            preferences[KEY_CA_SUBJECT_ORG] = settings.caSubjectOrganization
            preferences[KEY_CA_SUBJECT_OU] = settings.caSubjectOU
            preferences[KEY_CA_SUBJECT_LOCALITY] = settings.caSubjectLocality
            preferences[KEY_CA_SUBJECT_PROVINCE] = settings.caSubjectProvince
            preferences[KEY_CA_SUBJECT_COUNTRY] = settings.caSubjectCountry
            preferences[KEY_CA_SUBJECT_CN] = settings.caSubjectCommonName
            preferences[KEY_PLATFORM_CA_ALIAS] = settings.platformCAAlias
            preferences[KEY_TPM_CERTIFICATE_DAYS] = settings.tpmCertificateDays
        }
    }

    /**
     * Enable or disable trusted computing features.
     *
     * @param enabled True to enable, false to disable.
     */
    suspend fun updateEnabled(enabled: Boolean) {
        setAudited("trustedComputingEnabled", { it.enabled.toString() }, enabled.toString()) {
            it[KEY_ENABLED] = enabled
        }
    }

    /**
     * Select the authority that signs device identity certificates.
     *
     * @param source The certificate authority to use.
     */
    suspend fun updateCASource(source: CertificateAuthoritySource) {
        setAudited("caSource", { it.caSource.name }, source.name) {
            it[KEY_CA_SOURCE] = source.name
        }
    }

    /**
     * Update the xkms server endpoint.
     *
     * Only consulted when [CertificateAuthoritySource.XKMS] is selected; a
     * selected-but-unconfigured xkms source is not usable. Clearing it also
     * removes the legacy server URL, which would otherwise be read back as
     * the endpoint.
     *
     * @param url The xkms endpoint, or null to clear.
     */
    suspend fun updateXkmsEndpoint(url: String?) {
        setAudited("xkmsEndpoint", { it.xkmsEndpoint.orEmpty() }, url.orEmpty()) { preferences ->
            if (url != null) {
                preferences[KEY_XKMS_ENDPOINT] = url
            } else {
                preferences.remove(KEY_XKMS_ENDPOINT)
                preferences.remove(KEY_CA_SERVER_URL)
            }
        }
    }

    /**
     * Set whether trusted IDevID is required for connections.
     *
     * @param required True to require trusted IDevID, false otherwise.
     * @throws PolicyLockedException when [required] is false and the
     *   enterprise policy's `attestation_mode` forces it on, or the policy
     *   cannot be read; nothing is stored.
     */
    suspend fun updateRequireTrustedIDevID(required: Boolean) {
        if (!required) refuseIfAttestationForced(AUDIT_REQUIRE_TRUSTED_IDEVID)
        setAudited(AUDIT_REQUIRE_TRUSTED_IDEVID, { it.requireTrustedIDevID.toString() }, required.toString()) {
            it[KEY_REQUIRE_TRUSTED_IDEVID] = required
        }
    }

    /**
     * Set whether full TCG_CSR_IDEVID attestation is required.
     *
     * @param required True to require full attestation, false otherwise.
     * @throws PolicyLockedException when [required] is false and the
     *   enterprise policy's `attestation_mode` forces it on, or the policy
     *   cannot be read; nothing is stored.
     */
    suspend fun updateRequireFullAttestation(required: Boolean) {
        if (!required) refuseIfAttestationForced(AUDIT_REQUIRE_FULL_ATTESTATION)
        setAudited(AUDIT_REQUIRE_FULL_ATTESTATION, { it.requireFullAttestation.toString() }, required.toString()) {
            it[KEY_REQUIRE_FULL_ATTESTATION] = required
        }
    }

    /**
     * Set whether new devices should be automatically trusted on first pairing.
     *
     * @param trust True to trust new devices, false to require pre-provisioning.
     * @throws PolicyLockedException when [trust] is true and the enterprise
     *   policy sets `pairing_allow_unattestable_devices` to false, or cannot
     *   be read; nothing is stored.
     */
    suspend fun updateTrustNewDevices(trust: Boolean) {
        if (trust) {
            when (val current = policyFlow.first()) {
                EffectivePolicy.None -> Unit
                EffectivePolicy.Unreadable -> refuseUnreadable(FIELD_PAIRING_UNATTESTABLE, AUDIT_TRUST_NEW_DEVICES)
                is EffectivePolicy.Applied -> if (current.policy.phone.pairingAllowUnattestableDevices == false) {
                    refuseSet(FIELD_PAIRING_UNATTESTABLE, "false", AUDIT_TRUST_NEW_DEVICES)
                }
            }
        }
        setAudited(AUDIT_TRUST_NEW_DEVICES, { it.trustNewDevices.toString() }, trust.toString()) {
            it[KEY_TRUST_NEW_DEVICES] = trust
        }
    }

    /**
     * Set how many days the certificates this phone issues for the keys of a
     * desktop's TPM are valid. It applies to certificates issued from then on.
     *
     * @param days The number of days, at least one.
     * @throws IllegalArgumentException when [days] is below one; nothing is
     *   stored.
     * @throws PolicyLockedException when the enterprise policy sets
     *   `phone_tpm_certificate_validity`, whatever [days] is, or cannot be
     *   read; nothing is stored.
     */
    suspend fun updateTpmCertificateDays(days: Int) {
        requireTpmCertificateDays(days)
        when (val current = policyFlow.first()) {
            EffectivePolicy.None -> Unit
            EffectivePolicy.Unreadable -> refuseUnreadable(FIELD_TPM_CERTIFICATE_VALIDITY, AUDIT_TPM_CERTIFICATE_DAYS)
            is EffectivePolicy.Applied -> current.policy.phone.phoneTpmCertificateDays?.let { set ->
                refuseSet(FIELD_TPM_CERTIFICATE_VALIDITY, "$set days", AUDIT_TPM_CERTIFICATE_DAYS)
            }
        }
        setAudited(AUDIT_TPM_CERTIFICATE_DAYS, { it.tpmCertificateDays.toString() }, days.toString()) {
            it[KEY_TPM_CERTIFICATE_DAYS] = days
        }
    }

    /**
     * Set whether CA certificates should be imported to the Android system store.
     *
     * @param importToStore True to import to system store, false otherwise.
     */
    suspend fun updateImportToSystemStore(importToStore: Boolean) {
        setAudited("importToSystemStore", { it.importToSystemStore.toString() }, importToStore.toString()) {
            it[KEY_IMPORT_TO_SYSTEM_STORE] = importToStore
        }
    }

    /**
     * Throws [PolicyLockedException], after logging the denial as
     * [operation], when the enterprise policy's `attestation_mode` forces the
     * attestation requirements on or the policy cannot be read.
     */
    private suspend fun refuseIfAttestationForced(operation: String) {
        when (val current = policyFlow.first()) {
            EffectivePolicy.None -> Unit
            EffectivePolicy.Unreadable -> refuseUnreadable(FIELD_ATTESTATION_MODE, operation)
            is EffectivePolicy.Applied -> current.policy.phone.attestationMode?.let { mode ->
                if (forcesAttestation(mode)) refuseSet(FIELD_ATTESTATION_MODE, mode, operation)
            }
        }
    }

    /**
     * Applies [write] and, when the value [current] reads before it differs
     * from [newValue], records the change as [settingName]. The write and its
     * entry go through [AuditLogger.editAuditedSetting], so a caller cancelled
     * after the commit still leaves the entry.
     */
    private suspend fun setAudited(
        settingName: String,
        current: (TrustedComputingSettingsData) -> String,
        newValue: String,
        write: (MutablePreferences) -> Unit
    ) {
        AuditLogger.editAuditedSetting(dataStore, settingName) { preferences ->
            val oldValue = current(mapPreferencesToSettings(preferences))
            write(preferences)
            if (oldValue == newValue) null else AuditLogger.SettingChange(oldValue, newValue)
        }
    }

    /**
     * Update the CA subject configuration fields.
     */
    suspend fun updateCASubject(
        org: String,
        ou: String,
        locality: String,
        province: String,
        country: String,
        cn: String
    ) {
        dataStore.edit { preferences ->
            preferences[KEY_CA_SUBJECT_ORG] = org
            preferences[KEY_CA_SUBJECT_OU] = ou
            preferences[KEY_CA_SUBJECT_LOCALITY] = locality
            preferences[KEY_CA_SUBJECT_PROVINCE] = province
            preferences[KEY_CA_SUBJECT_COUNTRY] = country
            preferences[KEY_CA_SUBJECT_CN] = cn
        }
    }

    /**
     * Update the platform CA alias (which CA signs device certificates).
     *
     * @param alias Either "xkey_root_ca" or "xkey_intermediate_ca"
     */
    suspend fun updatePlatformCAAlias(alias: String) {
        dataStore.edit { preferences ->
            preferences[KEY_PLATFORM_CA_ALIAS] = alias
        }
    }

    /**
     * Reset all settings to their default values.
     */
    suspend fun resetToDefaults() {
        updateSettings(TrustedComputingSettingsData.DEFAULT)
    }

    /**
     * Clear all stored settings.
     *
     * After calling this method, [settingsFlow] will emit default values
     * until new settings are saved.
     */
    suspend fun clearSettings() {
        dataStore.edit { preferences ->
            preferences.clear()
        }
    }

    /**
     * Reads the selected CA, migrating installs written before the choice
     * existed.
     *
     * The old model was a single `act_as_ca_server` boolean, which could not
     * say "xkms signs". A stored `true` meant this phone signs; a stored
     * `false` meant an external CA whose only expressible form was a URL, so a
     * URL present without a source is read as xkms. A single-field write leaves
     * the legacy keys in place, so a downgrade still finds what it wrote; a
     * full write and a cleared endpoint remove them, since they would bring
     * back a value the user replaced or cleared.
     */
    private fun readCASource(preferences: Preferences): CertificateAuthoritySource {
        preferences[KEY_CA_SOURCE]?.let { stored ->
            return runCatching { CertificateAuthoritySource.valueOf(stored) }
                .getOrDefault(CertificateAuthoritySource.NONE)
        }
        if (preferences[KEY_ACT_AS_CA_SERVER] == true) {
            return CertificateAuthoritySource.THIS_DEVICE
        }
        if (!preferences[KEY_CA_SERVER_URL].isNullOrBlank()) {
            return CertificateAuthoritySource.XKMS
        }
        return CertificateAuthoritySource.NONE
    }

    /**
     * Map DataStore preferences to [TrustedComputingSettingsData].
     */
    private fun mapPreferencesToSettings(preferences: Preferences): TrustedComputingSettingsData {
        return TrustedComputingSettingsData(
            enabled = preferences[KEY_ENABLED] ?: false,
            caSource = readCASource(preferences),
            xkmsEndpoint = preferences[KEY_XKMS_ENDPOINT] ?: preferences[KEY_CA_SERVER_URL],
            requireTrustedIDevID = preferences[KEY_REQUIRE_TRUSTED_IDEVID] ?: false,
            requireFullAttestation = preferences[KEY_REQUIRE_FULL_ATTESTATION] ?: false,
            trustNewDevices = preferences[KEY_TRUST_NEW_DEVICES] ?: true,
            importToSystemStore = preferences[KEY_IMPORT_TO_SYSTEM_STORE] ?: false,
            caSubjectOrganization = preferences[KEY_CA_SUBJECT_ORG] ?: "",
            caSubjectOU = preferences[KEY_CA_SUBJECT_OU] ?: "",
            caSubjectLocality = preferences[KEY_CA_SUBJECT_LOCALITY] ?: "",
            caSubjectProvince = preferences[KEY_CA_SUBJECT_PROVINCE] ?: "",
            caSubjectCountry = preferences[KEY_CA_SUBJECT_COUNTRY] ?: "",
            caSubjectCommonName = preferences[KEY_CA_SUBJECT_CN] ?: "",
            platformCAAlias = preferences[KEY_PLATFORM_CA_ALIAS] ?: "xkey_intermediate_ca",
            tpmCertificateDays = preferences[KEY_TPM_CERTIFICATE_DAYS]?.takeIf { it >= 1 }
                ?: CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS
        )
    }

    private companion object {
        val KEY_ENABLED = booleanPreferencesKey("enabled")
        val KEY_CA_SOURCE = stringPreferencesKey("ca_source")
        val KEY_XKMS_ENDPOINT = stringPreferencesKey("xkms_endpoint")

        /** Superseded by [KEY_CA_SOURCE]; read only, for migration. */
        val KEY_ACT_AS_CA_SERVER = booleanPreferencesKey("act_as_ca_server")

        /** Superseded by [KEY_XKMS_ENDPOINT]; read only, for migration. */
        val KEY_CA_SERVER_URL = stringPreferencesKey("ca_server_url")
        val KEY_REQUIRE_TRUSTED_IDEVID = booleanPreferencesKey("require_trusted_idevid")
        val KEY_REQUIRE_FULL_ATTESTATION = booleanPreferencesKey("require_full_attestation")
        val KEY_TRUST_NEW_DEVICES = booleanPreferencesKey("trust_new_devices")
        val KEY_IMPORT_TO_SYSTEM_STORE = booleanPreferencesKey("import_to_system_store")
        val KEY_CA_SUBJECT_ORG = stringPreferencesKey("ca_subject_org")
        val KEY_CA_SUBJECT_OU = stringPreferencesKey("ca_subject_ou")
        val KEY_CA_SUBJECT_LOCALITY = stringPreferencesKey("ca_subject_locality")
        val KEY_CA_SUBJECT_PROVINCE = stringPreferencesKey("ca_subject_province")
        val KEY_CA_SUBJECT_COUNTRY = stringPreferencesKey("ca_subject_country")
        val KEY_CA_SUBJECT_CN = stringPreferencesKey("ca_subject_cn")
        val KEY_PLATFORM_CA_ALIAS = stringPreferencesKey("platform_ca_alias")
        val KEY_TPM_CERTIFICATE_DAYS = intPreferencesKey("tpm_certificate_days")
        const val AUDIT_REQUIRE_TRUSTED_IDEVID = "requireTrustedIDevID"
        const val AUDIT_REQUIRE_FULL_ATTESTATION = "requireFullAttestation"
        const val AUDIT_TRUST_NEW_DEVICES = "trustNewDevices"
        const val AUDIT_TPM_CERTIFICATE_DAYS = "tpmCertificateDays"
        const val FIELD_ATTESTATION_MODE = "attestation_mode"
        const val FIELD_PAIRING_UNATTESTABLE = "pairing_allow_unattestable_devices"
        const val FIELD_TPM_CERTIFICATE_VALIDITY = "phone_tpm_certificate_validity"

        /**
         * [settings] as the enterprise [policy] lets the phone use them:
         * `attestation_mode` (see [forcesAttestation]) forces both attestation
         * requirements on, `pairing_allow_unattestable_devices = false` forces
         * [TrustedComputingSettingsData.trustNewDevices] off,
         * `phone_tpm_certificate_validity` replaces
         * [TrustedComputingSettingsData.tpmCertificateDays], longer or shorter,
         * and a policy that cannot be read gives the first three their strictest
         * values and the days the smaller of the user's number and the default.
         */
        fun applyPolicy(settings: TrustedComputingSettingsData, policy: EffectivePolicy): TrustedComputingSettingsData =
            when (policy) {
                EffectivePolicy.None -> settings
                EffectivePolicy.Unreadable -> settings.copy(
                    requireFullAttestation = true,
                    requireTrustedIDevID = true,
                    trustNewDevices = false,
                    tpmCertificateDays = minOf(
                        settings.tpmCertificateDays,
                        CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS
                    )
                )
                is EffectivePolicy.Applied -> {
                    val phone = policy.policy.phone
                    var result = settings
                    if (phone.attestationMode?.let(::forcesAttestation) == true) {
                        result = result.copy(requireFullAttestation = true, requireTrustedIDevID = true)
                    }
                    if (phone.pairingAllowUnattestableDevices == false) {
                        result = result.copy(trustNewDevices = false)
                    }
                    phone.phoneTpmCertificateDays?.let { result = result.copy(tpmCertificateDays = it) }
                    result
                }
            }

        /** Throws [IllegalArgumentException] when [days] is below one. */
        fun requireTpmCertificateDays(days: Int) =
            require(days >= 1) { "A certificate must be valid for at least one day, got $days" }

        fun refuseSet(field: String, value: String, operation: String): Nothing =
            refusePolicyWrite(field, "enterprise policy sets $field to $value", operation)

        fun refuseUnreadable(field: String, operation: String): Nothing =
            refusePolicyWrite(field, "enterprise policy unreadable: $field treated as strictest", operation)
    }
}

/**
 * The `attestation_mode` values that leave the attestation switches to the
 * user: the desktop attestor modes `auto` and `software`, and the empty string.
 */
private val USER_CHOICE_ATTESTATION_MODES = setOf("", "auto", "software")

/**
 * Whether `attestation_mode` [mode] forces [TrustedComputingSettingsData.requireFullAttestation]
 * and [TrustedComputingSettingsData.requireTrustedIDevID] on: `tpm2` and
 * `strict` do, and so does any value the phone does not know (fail closed).
 * The repository refuses those writes and Settings locks those controls by
 * this one rule.
 */
internal fun forcesAttestation(mode: String): Boolean = mode !in USER_CHOICE_ATTESTATION_MODES
