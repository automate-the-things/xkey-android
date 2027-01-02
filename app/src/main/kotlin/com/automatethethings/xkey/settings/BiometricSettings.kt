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
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.refusePolicyWrite
import com.automatethethings.xkey.policy.PhonePolicy
import java.time.Duration
import java.util.Locale
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf

/**
 * User verification policy for FIDO2/WebAuthn operations.
 *
 * This enum defines whether user verification (typically biometric authentication)
 * is required for passkey operations, aligning with the FIDO2 specification's
 * userVerification options.
 */
public enum class UserVerificationPolicy {
    /**
     * User verification is disabled.
     *
     * Operations will proceed without requiring biometric authentication.
     * This mode is less secure and should only be used in low-risk scenarios
     * or when the device lacks biometric capabilities.
     */
    DISABLED,

    /**
     * User verification is required for all operations.
     *
     * Every xKey operation will require successful biometric authentication
     * before proceeding. This is the recommended setting for maximum security
     * and FIDO2 compliance.
     */
    REQUIRED
}

/**
 * Authentication mode that determines when biometric verification is required.
 *
 * This enum controls the frequency and timing of biometric prompts,
 * balancing security with user experience.
 */
public enum class BiometricAuthMode {
    /**
     * Require biometric authentication for every cryptographic operation.
     *
     * This is the most secure mode, ensuring explicit user consent for
     * each signing or decryption operation. Recommended for high-security
     * environments.
     */
    PER_OPERATION,

    /**
     * Require biometric authentication once per time window.
     *
     * After successful authentication, subsequent operations within the
     * configured time window proceed without additional biometric prompts.
     * The window duration is configured via [BiometricSettingsData.timeWindowSeconds].
     */
    TIME_WINDOW,

    /**
     * Require biometric authentication once per desktop connection.
     *
     * The approval ends when the desktop disconnects, or
     * [BiometricSettingsData.sessionLengthSeconds] after the user was
     * verified, whichever is first.
     */
    PER_SESSION
}

/**
 * Policy for biometric authentication during key attestation operations.
 *
 * This enum controls when biometric verification is required before proving
 * key existence to remote parties via attestation.
 */
public enum class AttestationBiometricPolicy {
    /**
     * Always require biometric verification for attestation requests.
     *
     * Maximum security - proves user is present when proving key existence.
     * This is the recommended setting for high-security environments.
     */
    ALWAYS,

    /**
     * Skip biometric for paired/known devices, require for unknown.
     *
     * Balanced approach - trusted devices that have been previously paired
     * get a streamlined experience, while unknown devices still require
     * explicit user verification.
     */
    PAIRED_DEVICES_SKIP,

    /**
     * Never require biometric for attestation requests.
     *
     * Convenience mode - attestation only proves key exists, not user presence.
     * Use this only in low-security environments or when attestation is
     * performed frequently by trusted automation.
     */
    NEVER
}

/**
 * Pre-defined time window durations for [BiometricAuthMode.TIME_WINDOW] mode.
 *
 * Each value represents the number of seconds that authentication remains valid
 * after a successful biometric verification.
 *
 * @property seconds The duration in seconds.
 */
public enum class AuthTimeWindow(public val seconds: Int) {
    /**
     * 30-second authentication window.
     *
     * Shortest duration, suitable for high-security scenarios requiring
     * frequent re-authentication.
     */
    SECONDS_30(30),

    /**
     * 1-minute authentication window.
     *
     * Balanced option for moderate security with reasonable convenience.
     */
    MINUTES_1(60),

    /**
     * 2-minute authentication window.
     *
     * Default option providing good balance between security and usability
     * for typical passkey operations.
     */
    MINUTES_2(120),

    /**
     * 5-minute authentication window.
     *
     * Extended duration suitable for batch operations or workflows
     * requiring multiple authentications in sequence.
     */
    MINUTES_5(300),

    /**
     * 10-minute authentication window.
     *
     * Longest pre-defined duration, suitable for extended work sessions
     * where frequent prompts would be disruptive.
     */
    MINUTES_10(600);

    public companion object {
        /**
         * Find the [AuthTimeWindow] matching the given seconds value.
         *
         * @param seconds The duration in seconds to match.
         * @return The matching [AuthTimeWindow], or null if no match found.
         */
        public fun fromSeconds(seconds: Int): AuthTimeWindow? =
            entries.find { it.seconds == seconds }

        /**
         * Find the [AuthTimeWindow] matching the given seconds value,
         * returning a default if no match found.
         *
         * @param seconds The duration in seconds to match.
         * @param default The default value if no match found.
         * @return The matching [AuthTimeWindow], or [default] if no match found.
         */
        public fun fromSecondsOrDefault(
            seconds: Int,
            default: AuthTimeWindow = MINUTES_2
        ): AuthTimeWindow = fromSeconds(seconds) ?: default

        /**
         * Clamp a window in seconds into the offered range, [SECONDS_30] to [MINUTES_10].
         *
         * @param seconds The stored duration in seconds, which may be out of range.
         * @return The duration clamped to 30-600 s.
         */
        public fun clampSeconds(seconds: Int): Int =
            seconds.coerceIn(SECONDS_30.seconds, MINUTES_10.seconds)
    }
}

/**
 * The lengths offered for one [BiometricAuthMode.PER_SESSION] approval.
 *
 * No length at all, null in [BiometricSettingsData.sessionLengthSeconds],
 * means the approval ends only when the desktop disconnects. An enterprise
 * limit can make a session shorter than any of these.
 *
 * @property seconds The length in seconds.
 */
public enum class SessionLength(public val seconds: Int) {
    /** 5 minutes, the shortest length offered. */
    MINUTES_5(300),

    /** 15 minutes. */
    MINUTES_15(900),

    /** 30 minutes. */
    MINUTES_30(1_800),

    /** 1 hour. */
    HOURS_1(3_600),

    /** 4 hours. */
    HOURS_4(14_400),

    /** 8 hours, the longest length offered. */
    HOURS_8(28_800);

    public companion object {
        /**
         * Clamp a stored length into the offered range, [MINUTES_5] to
         * [HOURS_8]. The result is always a length, never "until the desktop
         * disconnects".
         *
         * @param seconds The stored length in seconds, which may be out of range.
         * @return The length clamped to 300-28800 s.
         */
        public fun clampSeconds(seconds: Int): Int =
            seconds.coerceIn(MINUTES_5.seconds, HOURS_8.seconds)
    }
}

/**
 * Data class containing biometric authentication settings.
 *
 * This immutable data class encapsulates all biometric-related configuration
 * for the xKey application, including verification policy, authentication
 * mode, and time window settings.
 *
 * Usage:
 * ```kotlin
 * val settings = BiometricSettingsData(
 *     uvPolicy = UserVerificationPolicy.REQUIRED,
 *     authMode = BiometricAuthMode.TIME_WINDOW,
 *     timeWindowSeconds = AuthTimeWindow.MINUTES_5.seconds
 * )
 *
 * if (settings.isBiometricEnabled) {
 *     // Perform biometric authentication
 * }
 * ```
 *
 * @property uvPolicy The user verification policy determining if biometric is required.
 * @property authMode The authentication mode controlling prompt frequency.
 * @property timeWindowSeconds The time window duration in seconds for [BiometricAuthMode.TIME_WINDOW] mode.
 */
public data class BiometricSettingsData(
    val uvPolicy: UserVerificationPolicy = UserVerificationPolicy.REQUIRED,
    val authMode: BiometricAuthMode = BiometricAuthMode.PER_OPERATION,
    val timeWindowSeconds: Int = AuthTimeWindow.MINUTES_2.seconds,
    val attestationBiometricPolicy: AttestationBiometricPolicy = AttestationBiometricPolicy.ALWAYS,
    /**
     * Enforce WebAuthn user-verification semantics exactly (default, and the
     * industry-standard behavior).
     *
     * When true, a ceremony whose relying party sets
     * `userVerification: "required"` fails if this device cannot actually
     * verify the user, rather than completing without verification. The `UV`
     * bit in authenticator data always reflects whether verification really
     * happened, in both modes — that flag is what a relying party trusts, so
     * it is never asserted falsely.
     *
     * Setting this to false only relaxes the *refusal*: such ceremonies are
     * allowed to proceed, still reporting `UV=0` honestly. Compliant relying
     * parties will reject those assertions, which is the correct outcome; the
     * option exists for local testing and for lenient internal deployments.
     */
    val strictUserVerification: Boolean = true,
    /**
     * How long one [BiometricAuthMode.PER_SESSION] approval lasts, in seconds
     * from the user verification, or null for "until the desktop
     * disconnects". The disconnect ends the approval in either case.
     */
    val sessionLengthSeconds: Int? = null,
    /**
     * The enterprise limit on a session in seconds, set when it is shorter
     * than [SessionLength.MINUTES_5], else null. Only the policy sets it, on
     * the settings [BiometricSettingsRepository.settingsFlow] reports; it is
     * never stored.
     */
    val sessionLimitSeconds: Int? = null
) {
    /**
     * Indicates whether biometric authentication is enabled.
     *
     * Returns `true` if [uvPolicy] is [UserVerificationPolicy.REQUIRED],
     * meaning biometric verification will be performed for passkey operations.
     */
    val isBiometricEnabled: Boolean
        get() = uvPolicy == UserVerificationPolicy.REQUIRED

    /**
     * The time window in seconds clamped to 30-600 s; read this, never [timeWindowSeconds].
     */
    val effectiveTimeWindowSeconds: Int
        get() = AuthTimeWindow.clampSeconds(timeWindowSeconds)

    /**
     * The session length in seconds, or null for "until the desktop
     * disconnects"; read this, never [sessionLengthSeconds]. A chosen length
     * counts as at least [SessionLength.MINUTES_5]; only [sessionLimitSeconds]
     * makes it shorter. It has no upper bound of its own: a stored length is
     * clamped to [SessionLength.HOURS_8] when it is read, and an enterprise
     * limit past that is a session's length when the user chose none.
     */
    val effectiveSessionLengthSeconds: Int?
        get() {
            val chosen = sessionLengthSeconds?.coerceAtLeast(SessionLength.MINUTES_5.seconds)
            val limit = sessionLimitSeconds ?: return chosen
            return minOf(chosen ?: limit, limit)
        }

    /**
     * Get the [AuthTimeWindow] enum value matching [timeWindowSeconds].
     *
     * @return The matching [AuthTimeWindow], or null if the current value
     *         doesn't match any pre-defined window.
     */
    public fun getAuthTimeWindow(): AuthTimeWindow? =
        AuthTimeWindow.fromSeconds(timeWindowSeconds)

    /**
     * Create a copy with a different time window from the [AuthTimeWindow] enum.
     *
     * @param timeWindow The new time window to use.
     * @return A new [BiometricSettingsData] with the updated time window.
     */
    public fun withTimeWindow(timeWindow: AuthTimeWindow): BiometricSettingsData =
        copy(timeWindowSeconds = timeWindow.seconds)

    public companion object {
        /**
         * Default settings with biometric required and per-operation authentication.
         */
        public val DEFAULT: BiometricSettingsData = BiometricSettingsData()

        /**
         * Settings with biometric disabled.
         */
        public val DISABLED: BiometricSettingsData = BiometricSettingsData(
            uvPolicy = UserVerificationPolicy.DISABLED
        )

        /**
         * High-security settings with per-operation authentication.
         */
        public val HIGH_SECURITY: BiometricSettingsData = BiometricSettingsData(
            uvPolicy = UserVerificationPolicy.REQUIRED,
            authMode = BiometricAuthMode.PER_OPERATION,
            timeWindowSeconds = AuthTimeWindow.SECONDS_30.seconds
        )

        /**
         * Convenience settings with session-based authentication.
         */
        public val CONVENIENCE: BiometricSettingsData = BiometricSettingsData(
            uvPolicy = UserVerificationPolicy.REQUIRED,
            authMode = BiometricAuthMode.PER_SESSION,
            timeWindowSeconds = AuthTimeWindow.MINUTES_10.seconds
        )
    }
}

/**
 * Extension property to create a DataStore instance for biometric settings.
 */
private val Context.biometricSettingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "biometric_settings"
)

/**
 * Repository for persisting and retrieving biometric authentication settings.
 *
 * This class provides a coroutine-based API for managing biometric settings
 * using Jetpack DataStore for persistence. Settings are stored as preferences
 * and automatically persisted to disk.
 *
 * Usage:
 * ```kotlin
 * val repository = BiometricSettingsRepository(context)
 *
 * // Observe settings changes
 * repository.settingsFlow.collect { settings ->
 *     updateUI(settings)
 * }
 *
 * // Update settings
 * repository.updateSettings(
 *     BiometricSettingsData(
 *         uvPolicy = UserVerificationPolicy.REQUIRED,
 *         authMode = BiometricAuthMode.TIME_WINDOW,
 *         timeWindowSeconds = AuthTimeWindow.MINUTES_5.seconds
 *     )
 * )
 * ```
 *
 * The enterprise policy overlays what the repository reports
 * (`fido2_always_uv`, `phone_auth_time_window_max`,
 * `phone_attestation_biometric_policy`) and refuses a single-field write that
 * asks for a value the policy forbids. The stored user values are never
 * changed by the policy, so lifting it brings the user's choices back.
 *
 * @param dataStore The DataStore holding the settings.
 * @param policy The enterprise policy in force.
 */
public class BiometricSettingsRepository internal constructor(
    private val dataStore: DataStore<Preferences>,
    policy: Flow<EffectivePolicy> = flowOf(EffectivePolicy.None)
) {
    /**
     * @param context The Android context used to access DataStore and the
     *   process's enterprise policy store.
     */
    public constructor(context: Context) : this(context.biometricSettingsDataStore, enterprisePolicyFlow(context))

    /** The enterprise policy in force, as given to the constructor. */
    private val policyFlow: Flow<EffectivePolicy> = policy.distinctUntilChanged()

    /**
     * Flow of biometric settings that emits whenever settings or the
     * enterprise policy change.
     *
     * The values are the user's stored choices with the enterprise policy
     * applied (see [applyPolicy]); the stored choices themselves are left as
     * they are.
     *
     * Collectors will receive the current settings immediately upon subscription
     * and subsequent updates as they occur.
     */
    public val settingsFlow: Flow<BiometricSettingsData> = combine(dataStore.data, policyFlow) { preferences, current ->
        applyPolicy(mapPreferencesToSettings(preferences), current)
    }

    /**
     * Get the current biometric settings, with the enterprise policy applied.
     *
     * This is a suspend function that retrieves the current settings
     * without setting up a continuous flow.
     *
     * @return The current [BiometricSettingsData].
     */
    public suspend fun getSettings(): BiometricSettingsData {
        return settingsFlow.first()
    }

    /**
     * Update all biometric settings at once.
     *
     * The enterprise policy refuses only a changed session length, by the rule
     * of [updateSessionLength]. The other values are stored as the user's, and
     * [settingsFlow] still applies the policy when they are read.
     *
     * @param settings The new settings to persist.
     * @throws PolicyLockedException when the session length differs from the
     *   stored one and [updateSessionLength] would refuse it; no field is
     *   stored.
     */
    public suspend fun updateSettings(settings: BiometricSettingsData) {
        editUnderPolicy { preferences, current ->
            val old = mapPreferencesToSettings(preferences)
            if (settings.sessionLengthSeconds != old.sessionLengthSeconds) {
                refuseLongerSession(current, old.sessionLengthSeconds, settings.sessionLengthSeconds)
            }
            preferences[KEY_UV_POLICY] = settings.uvPolicy.name
            preferences[KEY_AUTH_MODE] = settings.authMode.name
            preferences[KEY_TIME_WINDOW_SECONDS] = settings.timeWindowSeconds
            preferences[KEY_ATTESTATION_BIOMETRIC_POLICY] = settings.attestationBiometricPolicy.name
            preferences[KEY_STRICT_USER_VERIFICATION] = settings.strictUserVerification
            storeSessionLength(preferences, settings.sessionLengthSeconds)
            changesBetween(old, settings)
        }
    }

    /**
     * Update the user verification policy.
     *
     * @param policy The new user verification policy.
     * @throws PolicyLockedException when [policy] is
     *   [UserVerificationPolicy.DISABLED] and the enterprise policy sets
     *   `fido2_always_uv` or cannot be read; nothing is stored.
     */
    public suspend fun updateUserVerificationPolicy(policy: UserVerificationPolicy) {
        editUnderPolicy { preferences, current ->
            if (policy == UserVerificationPolicy.DISABLED) {
                when (current) {
                    EffectivePolicy.None -> Unit
                    EffectivePolicy.Unreadable -> refuseUnreadable(FIELD_FIDO2_ALWAYS_UV, AUDIT_UV_POLICY)
                    is EffectivePolicy.Applied -> if (current.policy.phone.fido2AlwaysUv == true) {
                        refuseSet(FIELD_FIDO2_ALWAYS_UV, "true", AUDIT_UV_POLICY)
                    }
                }
            }
            val oldValue = mapPreferencesToSettings(preferences).uvPolicy.name
            preferences[KEY_UV_POLICY] = policy.name
            listOfNotNull(AuditLogger.changeOf(AUDIT_UV_POLICY, oldValue, policy.name))
        }
    }

    /**
     * Update the biometric authentication mode.
     *
     * @param mode The new authentication mode.
     */
    public suspend fun updateAuthMode(mode: BiometricAuthMode) {
        AuditLogger.editAuditedSetting(dataStore, "authMode") { preferences ->
            val oldValue = mapPreferencesToSettings(preferences).authMode.name
            preferences[KEY_AUTH_MODE] = mode.name
            if (oldValue == mode.name) null else AuditLogger.SettingChange(oldValue, mode.name)
        }
    }

    /**
     * Update the time window duration for [BiometricAuthMode.TIME_WINDOW] mode.
     *
     * @param seconds The time window duration in seconds.
     * @throws PolicyLockedException when [seconds] is longer than the
     *   enterprise policy's `phone_auth_time_window_max`, or, when the policy
     *   cannot be read, longer than the stored window; nothing is stored.
     */
    public suspend fun updateTimeWindow(seconds: Int) {
        require(seconds > 0) { "Time window must be positive" }
        editUnderPolicy { preferences, current ->
            // The clamped read, the window the app was using.
            val stored = mapPreferencesToSettings(preferences).timeWindowSeconds
            when (current) {
                EffectivePolicy.None -> Unit
                EffectivePolicy.Unreadable ->
                    if (seconds > stored) refuseUnreadable(FIELD_TIME_WINDOW_MAX, AUDIT_TIME_WINDOW)
                is EffectivePolicy.Applied -> current.policy.phone.phoneAuthTimeWindowMax?.let { max ->
                    if (seconds > capSeconds(max)) {
                        refuseSet(FIELD_TIME_WINDOW_MAX, "${max.seconds}s", AUDIT_TIME_WINDOW)
                    }
                }
            }
            preferences[KEY_TIME_WINDOW_SECONDS] = seconds
            listOfNotNull(AuditLogger.changeOf(AUDIT_TIME_WINDOW, stored.toString(), seconds.toString()))
        }
    }

    /**
     * Update the time window duration using a pre-defined [AuthTimeWindow].
     *
     * @param timeWindow The time window enum value.
     */
    public suspend fun updateTimeWindow(timeWindow: AuthTimeWindow) {
        updateTimeWindow(timeWindow.seconds)
    }

    /**
     * Update how long one [BiometricAuthMode.PER_SESSION] approval lasts.
     *
     * @param seconds The length in seconds, or null for "until the desktop
     *   disconnects".
     * @throws PolicyLockedException when [seconds] is null or longer than the
     *   enterprise policy's `phone_auth_time_window_max`, or, when the policy
     *   cannot be read, longer than the stored length; nothing is stored.
     */
    public suspend fun updateSessionLength(seconds: Int?) {
        require(seconds == null || seconds > 0) { "Session length must be positive" }
        editUnderPolicy { preferences, current ->
            // The old value is the clamped read, the length the app was using.
            val stored = mapPreferencesToSettings(preferences).sessionLengthSeconds
            refuseLongerSession(current, stored, seconds)
            storeSessionLength(preferences, seconds)
            listOfNotNull(
                AuditLogger.changeOf(AUDIT_SESSION_LENGTH, sessionLengthText(stored), sessionLengthText(seconds))
            )
        }
    }

    /**
     * Update the session length using an offered [SessionLength].
     *
     * @param length The session length enum value.
     */
    public suspend fun updateSessionLength(length: SessionLength) {
        updateSessionLength(length.seconds)
    }

    /**
     * Update the biometric policy for attestation operations.
     *
     * @param policy The new attestation biometric policy.
     * @throws PolicyLockedException when the enterprise policy sets
     *   `phone_attestation_biometric_policy` to another value, or cannot be
     *   read and [policy] is not [AttestationBiometricPolicy.ALWAYS]; nothing
     *   is stored.
     */
    public suspend fun updateAttestationBiometricPolicy(policy: AttestationBiometricPolicy) {
        editUnderPolicy { preferences, current ->
            when (current) {
                EffectivePolicy.None -> Unit
                EffectivePolicy.Unreadable -> if (policy != AttestationBiometricPolicy.ALWAYS) {
                    refuseUnreadable(FIELD_ATTESTATION_BIOMETRIC, AUDIT_ATTESTATION_BIOMETRIC)
                }
                is EffectivePolicy.Applied -> current.policy.phone.phoneAttestationBiometricPolicy?.let { text ->
                    if (policy != attestationBiometricPolicyOf(text)) {
                        refuseSet(FIELD_ATTESTATION_BIOMETRIC, text, AUDIT_ATTESTATION_BIOMETRIC)
                    }
                }
            }
            val oldValue = mapPreferencesToSettings(preferences).attestationBiometricPolicy.name
            preferences[KEY_ATTESTATION_BIOMETRIC_POLICY] = policy.name
            listOfNotNull(AuditLogger.changeOf(AUDIT_ATTESTATION_BIOMETRIC, oldValue, policy.name))
        }
    }

    /**
     * Enable or disable biometric authentication.
     *
     * This is a convenience method that sets [UserVerificationPolicy.REQUIRED]
     * when enabled or [UserVerificationPolicy.DISABLED] when disabled.
     *
     * @param enabled True to enable biometric authentication, false to disable.
     * @throws PolicyLockedException when [enabled] is false and the
     *   enterprise policy sets `fido2_always_uv` or cannot be read; nothing is
     *   stored.
     */
    public suspend fun setBiometricEnabled(enabled: Boolean) {
        val policy = if (enabled) {
            UserVerificationPolicy.REQUIRED
        } else {
            UserVerificationPolicy.DISABLED
        }
        updateUserVerificationPolicy(policy)
    }

    /**
     * Reset all settings to their default values.
     *
     * @throws PolicyLockedException as [updateSettings] does: the default is no
     *   session length, which a limit refuses when one is stored.
     */
    public suspend fun resetToDefaults() {
        updateSettings(BiometricSettingsData.DEFAULT)
    }

    /**
     * Clear all stored settings.
     *
     * After calling this method, [settingsFlow] will emit default values
     * until new settings are saved.
     *
     * @throws PolicyLockedException as [resetToDefaults] does: the enterprise
     *   policy refuses to lose a stored session length; no field is removed.
     */
    public suspend fun clearSettings() {
        editUnderPolicy { preferences, current ->
            val old = mapPreferencesToSettings(preferences)
            if (old.sessionLengthSeconds != null) {
                refuseLongerSession(current, old.sessionLengthSeconds, null)
            }
            preferences.clear()
            changesBetween(old, mapPreferencesToSettings(preferences))
        }
    }

    /** The named changes to audit when a write replaces [old] with [new] as a whole. */
    private fun changesBetween(
        old: BiometricSettingsData,
        new: BiometricSettingsData
    ): List<Pair<String, AuditLogger.SettingChange>> =
        listOfNotNull(
            AuditLogger.changeOf("userVerificationPolicy", old.uvPolicy.name, new.uvPolicy.name),
            AuditLogger.changeOf("authMode", old.authMode.name, new.authMode.name),
            AuditLogger.changeOf(
                "timeWindowSeconds",
                old.timeWindowSeconds.toString(),
                new.timeWindowSeconds.toString()
            ),
            AuditLogger.changeOf(
                "attestationBiometricPolicy",
                old.attestationBiometricPolicy.name,
                new.attestationBiometricPolicy.name
            ),
            AuditLogger.changeOf(
                "strictUserVerification",
                old.strictUserVerification.toString(),
                new.strictUserVerification.toString()
            ),
            AuditLogger.changeOf(
                AUDIT_SESSION_LENGTH,
                sessionLengthText(old.sessionLengthSeconds),
                sessionLengthText(new.sessionLengthSeconds)
            )
        )

    /**
     * The one path of a write the enterprise policy can refuse: runs the
     * audited edit with the policy in force when the edit runs. Edits wait for
     * each other, so a policy read before the edit could be replaced by a
     * stricter one while the write is queued. A refusal thrown by [transform]
     * ends the edit, so nothing is stored.
     *
     * @param transform Checks the write against the policy, applies it and
     *   returns the setting names and changes to audit.
     */
    private suspend fun editUnderPolicy(
        transform: (MutablePreferences, EffectivePolicy) -> List<Pair<String, AuditLogger.SettingChange>>
    ) {
        AuditLogger.editAuditedSettings(dataStore) { preferences -> transform(preferences, policyFlow.first()) }
    }

    /**
     * Map DataStore preferences to [BiometricSettingsData].
     */
    private fun mapPreferencesToSettings(preferences: Preferences): BiometricSettingsData {
        val uvPolicyName = preferences[KEY_UV_POLICY]
        val authModeName = preferences[KEY_AUTH_MODE]
        val timeWindowSeconds = preferences[KEY_TIME_WINDOW_SECONDS]
        val attestationBiometricPolicyName = preferences[KEY_ATTESTATION_BIOMETRIC_POLICY]
        val strictUserVerification = preferences[KEY_STRICT_USER_VERIFICATION]

        return BiometricSettingsData(
            uvPolicy = uvPolicyName?.let { name ->
                runCatching { UserVerificationPolicy.valueOf(name) }.getOrNull()
            } ?: UserVerificationPolicy.REQUIRED,
            authMode = authModeName?.let { name ->
                runCatching { BiometricAuthMode.valueOf(name) }.getOrNull()
            } ?: BiometricAuthMode.PER_OPERATION,
            // A stored window outside the offered range is clamped into it.
            timeWindowSeconds = timeWindowSeconds?.let(AuthTimeWindow::clampSeconds) ?: AuthTimeWindow.MINUTES_2.seconds,
            attestationBiometricPolicy = attestationBiometricPolicyName?.let { name ->
                runCatching { AttestationBiometricPolicy.valueOf(name) }.getOrNull()
            } ?: AttestationBiometricPolicy.ALWAYS,
            // Absent preference means compliant: WebAuthn conformance is the default.
            strictUserVerification = strictUserVerification ?: true,
            // Absent means "until the desktop disconnects"; a stored number never does.
            sessionLengthSeconds = preferences[KEY_SESSION_LENGTH_SECONDS]?.let(SessionLength::clampSeconds)
        )
    }

    /** Stores [seconds] as the session length; null removes it. */
    private fun storeSessionLength(preferences: MutablePreferences, seconds: Int?) {
        if (seconds == null) {
            preferences.remove(KEY_SESSION_LENGTH_SECONDS)
        } else {
            preferences[KEY_SESSION_LENGTH_SECONDS] = seconds
        }
    }

    /** A session length as an audit entry names it. */
    private fun sessionLengthText(seconds: Int?): String = seconds?.toString() ?: "untilDisconnect"

    private companion object {
        val KEY_UV_POLICY = stringPreferencesKey("uv_policy")
        val KEY_AUTH_MODE = stringPreferencesKey("auth_mode")
        val KEY_TIME_WINDOW_SECONDS = intPreferencesKey("time_window_seconds")
        val KEY_ATTESTATION_BIOMETRIC_POLICY = stringPreferencesKey("attestation_biometric_policy")
        val KEY_STRICT_USER_VERIFICATION = booleanPreferencesKey("strict_user_verification")
        val KEY_SESSION_LENGTH_SECONDS = intPreferencesKey("session_length_seconds")
        const val AUDIT_UV_POLICY = "userVerificationPolicy"
        const val AUDIT_TIME_WINDOW = "timeWindowSeconds"
        const val AUDIT_SESSION_LENGTH = "sessionLengthSeconds"
        const val AUDIT_ATTESTATION_BIOMETRIC = "attestationBiometricPolicy"
        const val FIELD_FIDO2_ALWAYS_UV = "fido2_always_uv"
        const val FIELD_TIME_WINDOW_MAX = "phone_auth_time_window_max"
        const val FIELD_ATTESTATION_BIOMETRIC = "phone_attestation_biometric_policy"

        /**
         * [settings] as the enterprise [policy] lets the phone use them.
         *
         * - `fido2_always_uv = true` forces [UserVerificationPolicy.REQUIRED].
         * - `phone_auth_time_window_max` caps how long one verification lasts
         *   when verification is required: a [BiometricAuthMode.TIME_WINDOW]
         *   window is cut to the cap; a [BiometricAuthMode.PER_SESSION] approval
         *   lasts no longer than the cap, which is its length when the user
         *   chose none; a cap under the shortest window
         *   ([AuthTimeWindow.SECONDS_30]) makes either mode
         *   [BiometricAuthMode.PER_OPERATION].
         * - `phone_attestation_biometric_policy` sets the attestation policy
         *   (see [attestationBiometricPolicyOf]).
         * - A policy that cannot be read gives the strictest values.
         */
        fun applyPolicy(settings: BiometricSettingsData, policy: EffectivePolicy): BiometricSettingsData =
            when (policy) {
                EffectivePolicy.None -> settings
                EffectivePolicy.Unreadable -> settings.copy(
                    uvPolicy = UserVerificationPolicy.REQUIRED,
                    authMode = BiometricAuthMode.PER_OPERATION,
                    attestationBiometricPolicy = AttestationBiometricPolicy.ALWAYS
                )
                is EffectivePolicy.Applied -> applyPhonePolicy(settings, policy.policy.phone)
            }

        private fun applyPhonePolicy(settings: BiometricSettingsData, phone: PhonePolicy): BiometricSettingsData {
            var result = settings
            if (phone.fido2AlwaysUv == true) {
                result = result.copy(uvPolicy = UserVerificationPolicy.REQUIRED)
            }
            phone.phoneAttestationBiometricPolicy?.let { text ->
                result = result.copy(attestationBiometricPolicy = attestationBiometricPolicyOf(text))
            }
            phone.phoneAuthTimeWindowMax?.let { max ->
                result = capTimeWindow(result, capSeconds(max))
            }
            return result
        }

        private fun capTimeWindow(settings: BiometricSettingsData, cap: Int): BiometricSettingsData {
            if (settings.uvPolicy != UserVerificationPolicy.REQUIRED) return settings
            return when (settings.authMode) {
                BiometricAuthMode.PER_OPERATION -> settings
                BiometricAuthMode.TIME_WINDOW,
                BiometricAuthMode.PER_SESSION -> when {
                    cap < AuthTimeWindow.SECONDS_30.seconds ->
                        settings.copy(authMode = BiometricAuthMode.PER_OPERATION)
                    settings.authMode == BiometricAuthMode.TIME_WINDOW ->
                        settings.copy(timeWindowSeconds = minOf(settings.timeWindowSeconds, cap))
                    cap < SessionLength.MINUTES_5.seconds -> settings.copy(sessionLimitSeconds = cap)
                    else -> settings.copy(sessionLengthSeconds = minOf(settings.sessionLengthSeconds ?: cap, cap))
                }
            }
        }

        /** [max] in whole seconds, as an Int. */
        fun capSeconds(max: Duration): Int = max.seconds.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

        /**
         * The phone's values of `phone_attestation_biometric_policy`:
         * `always`, `paired_devices_skip` and `never`, in any case. Any other
         * value is [AttestationBiometricPolicy.ALWAYS] (fail closed).
         */
        fun attestationBiometricPolicyOf(text: String): AttestationBiometricPolicy =
            when (text.lowercase(Locale.ROOT)) {
                "paired_devices_skip" -> AttestationBiometricPolicy.PAIRED_DEVICES_SKIP
                "never" -> AttestationBiometricPolicy.NEVER
                else -> AttestationBiometricPolicy.ALWAYS
            }

        /**
         * Refuses the session length [seconds] when [policy] does not allow it
         * in place of [stored]. Called inside the edit that writes it, so
         * [stored] is the value being replaced and the refusal ends the edit.
         */
        fun refuseLongerSession(policy: EffectivePolicy, stored: Int?, seconds: Int?) {
            when (policy) {
                EffectivePolicy.None -> Unit
                EffectivePolicy.Unreadable -> if (stored != null && (seconds == null || seconds > stored)) {
                    refuseUnreadable(FIELD_TIME_WINDOW_MAX, AUDIT_SESSION_LENGTH)
                }
                is EffectivePolicy.Applied -> policy.policy.phone.phoneAuthTimeWindowMax?.let { max ->
                    if (seconds == null || seconds > capSeconds(max)) {
                        refuseSet(FIELD_TIME_WINDOW_MAX, "${max.seconds}s", AUDIT_SESSION_LENGTH)
                    }
                }
            }
        }

        fun refuseSet(field: String, value: String, operation: String): Nothing =
            refusePolicyWrite(field, "enterprise policy sets $field to $value", operation)

        fun refuseUnreadable(field: String, operation: String): Nothing =
            refusePolicyWrite(field, "enterprise policy unreadable: $field treated as strictest", operation)
    }
}
