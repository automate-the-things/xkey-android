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
import android.content.SharedPreferences
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.AppLockPolicySource
import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.lock.AppSeal
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import java.util.concurrent.TimeUnit

/**
 * The app lock settings.
 *
 * @property idleTimeoutMinutes Minutes without a touch before the app locks, 1 to 60.
 * @property lockOnScreenOff Whether the screen turning off locks the app.
 * @property sealTimeoutHours Hours without use before the app seals, 1 to 24, or
 *   null (the default) to never seal on idle.
 * @property sealOnReboot Whether the app starts sealed at every process start,
 *   after a reboot or not; off by default.
 */
data class AppLockSettingsData(
    val idleTimeoutMinutes: Int = AppLockMachine.DEFAULT_IDLE_TIMEOUT_MINUTES,
    val lockOnScreenOff: Boolean = true,
    val sealTimeoutHours: Int? = null,
    val sealOnReboot: Boolean = false
) {
    /** Sets [machine]'s idle timeout and screen-off flag from these settings. */
    fun applyTo(machine: AppLockMachine) {
        effective(null).applyTo(machine)
    }

    /** Sets the process-wide [AppSeal]'s timeout and reboot flag from these settings. */
    fun applyToSeal() {
        effective(null).applyToSeal()
    }

    /**
     * The settings in force under [policy]; with no policy, these settings.
     * The policy tightens these: the idle timeout is the shorter of the user's
     * and the cap (floored to whole minutes, at least 1), a forced screen-off
     * lock wins over the user's off, the seal timeout is the shorter of the
     * user's and the policy's, and any policy seal also starts the app sealed
     * at every process start. Requests while locked are allowed only when the
     * policy allows them.
     */
    fun effective(policy: AppLockPolicy?): EffectiveAppLockSettings {
        val userSealMs = sealTimeoutHours?.let { TimeUnit.HOURS.toMillis(it.toLong()) }
        val policySealMs = policy?.sealTimeoutMs
        return EffectiveAppLockSettings(
            user = this,
            idleTimeoutMinutes = policy?.maxIdleTimeoutMinutes?.let { minOf(idleTimeoutMinutes, it) }
                ?: idleTimeoutMinutes,
            lockOnScreenOff = policy?.lockOnScreenOff == true || lockOnScreenOff,
            sealTimeoutMs = listOfNotNull(userSealMs, policySealMs).minOrNull(),
            sealOnReboot = sealOnReboot || policy?.sealsOnReboot == true,
            requestsAllowedWhileLocked = policy?.allowRequestsWhileLocked == true,
            idleTimeoutCapMinutes = policy?.maxIdleTimeoutMinutes,
            lockOnScreenOffForced = policy?.lockOnScreenOff == true,
            policySealTimeoutMs = policySealMs,
            sealOnRebootForced = policy?.sealsOnReboot == true,
            policyRequestsWhileLocked = policy?.allowRequestsWhileLocked,
        )
    }

    companion object {
        /** The longest seal timeout in hours. */
        const val MAX_SEAL_TIMEOUT_HOURS = 24

        /** [hours] clamped to 1..24, or null for none or below 1 (off). */
        fun coerceSealTimeout(hours: Int?): Int? =
            hours?.takeIf { it >= 1 }?.coerceAtMost(MAX_SEAL_TIMEOUT_HOURS)
    }
}

/**
 * The app lock settings in force: the user's [AppLockSettingsData] tightened
 * by a policy ([AppLockSettingsData.effective]). The user's own values stay
 * in [user], unchanged, so removing the policy restores them.
 *
 * @property user The stored user settings.
 * @property idleTimeoutMinutes Minutes without a touch before the app locks.
 * @property lockOnScreenOff Whether the screen turning off locks the app.
 * @property sealTimeoutMs Milliseconds without use before the app seals, or null for never.
 * @property sealOnReboot Whether the app starts sealed at every process start,
 *   after a reboot or not.
 * @property requestsAllowedWhileLocked Whether a paired desktop's stored-secret
 *   reads go through while the app is locked.
 * @property idleTimeoutCapMinutes The policy's idle cap in minutes, or null for none.
 * @property lockOnScreenOffForced Whether the policy forces the screen-off lock on.
 * @property policySealTimeoutMs The policy's own seal timeout in milliseconds, or null for none.
 * @property sealOnRebootForced Whether the policy seals the app at every start.
 * @property policyRequestsWhileLocked The policy's value for requests while locked, or null when it sets none.
 */
data class EffectiveAppLockSettings(
    val user: AppLockSettingsData,
    val idleTimeoutMinutes: Int,
    val lockOnScreenOff: Boolean,
    val sealTimeoutMs: Long?,
    val sealOnReboot: Boolean,
    val requestsAllowedWhileLocked: Boolean = false,
    val idleTimeoutCapMinutes: Int? = null,
    val lockOnScreenOffForced: Boolean = false,
    val policySealTimeoutMs: Long? = null,
    val sealOnRebootForced: Boolean = false,
    val policyRequestsWhileLocked: Boolean? = null,
) {
    /** Sets [machine]'s idle timeout and screen-off flag. */
    fun applyTo(machine: AppLockMachine) {
        machine.idleTimeoutMinutes = idleTimeoutMinutes
        machine.lockOnScreenOff = lockOnScreenOff
    }

    /** Sets the process-wide [AppSeal]'s timeout and reboot flag. */
    fun applyToSeal() {
        AppSeal.sealTimeoutMs = sealTimeoutMs
        AppSeal.sealOnReboot = sealOnReboot
    }
}

private val Context.appLockSettingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "app_lock_settings"
)

/**
 * A copy of the seal timeout and seal on reboot in force (the user's values
 * tightened by the app lock policy, if any) in plain SharedPreferences, which
 * start-up reads synchronously, so the seal is set before any store reads a
 * record without waiting on the DataStore. [AppLockSettingsRepository] writes
 * it on each save of either value; start-up also refreshes it from the
 * settings in force in the background, which fills it for values saved before
 * it existed and follows each change of the policy. It never holds the user's
 * values alone while a policy tightens them, so a policy seal on reboot or a
 * shorter policy seal timeout applies at the next launch.
 *
 * @param prefs The SharedPreferences the copy is kept in.
 */
class AppSealStartupSettings(private val prefs: SharedPreferences) {
    /**
     * @param context The Android context whose private SharedPreferences hold the copy.
     */
    constructor(context: Context) : this(
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    )

    /**
     * The copied seal timeout and seal on reboot, or null when no copy is
     * written yet; then the defaults, both off, apply. A copy written before
     * the timeout was kept in milliseconds gives its whole hours.
     */
    fun read(): AppSealStartupValues? {
        if (!prefs.contains(KEY_SEAL_ON_REBOOT)) return null
        val timeoutMs = if (prefs.contains(KEY_SEAL_TIMEOUT_MS)) {
            prefs.getLong(KEY_SEAL_TIMEOUT_MS, 0L).takeIf { it > 0L }
        } else {
            AppLockSettingsData.coerceSealTimeout(prefs.getInt(KEY_SEAL_TIMEOUT_HOURS, 0))
                ?.let { TimeUnit.HOURS.toMillis(it.toLong()) }
        }
        return AppSealStartupValues(
            sealTimeoutMs = timeoutMs,
            sealOnReboot = prefs.getBoolean(KEY_SEAL_ON_REBOOT, false)
        )
    }

    /**
     * Copies the seal timeout and seal on reboot in force of [settings]. The
     * hour field an older version reads gets the timeout in whole hours,
     * rounded down and at least 1, the closest it can hold.
     */
    fun write(settings: EffectiveAppLockSettings) {
        val timeoutMs = settings.sealTimeoutMs?.takeIf { it > 0L }
        val hours = timeoutMs?.let {
            TimeUnit.MILLISECONDS.toHours(it).toInt()
                .coerceIn(1, AppLockSettingsData.MAX_SEAL_TIMEOUT_HOURS)
        }
        prefs.edit()
            .putLong(KEY_SEAL_TIMEOUT_MS, timeoutMs ?: 0L)
            .putInt(KEY_SEAL_TIMEOUT_HOURS, hours ?: 0)
            .putBoolean(KEY_SEAL_ON_REBOOT, settings.sealOnReboot)
            .apply()
    }

    companion object {
        /** The SharedPreferences file of the copy. */
        const val PREFS_NAME = "app_seal_startup"

        // 0 is off.
        private const val KEY_SEAL_TIMEOUT_MS = "seal_timeout_ms"
        private const val KEY_SEAL_TIMEOUT_HOURS = "seal_timeout_hours"
        private const val KEY_SEAL_ON_REBOOT = "seal_on_reboot"
    }
}

/**
 * The seal values start-up reads from [AppSealStartupSettings].
 *
 * @property sealTimeoutMs Milliseconds without use before the app seals, or null for never.
 * @property sealOnReboot Whether the app starts sealed at every process start,
 *   after a reboot or not.
 */
data class AppSealStartupValues(
    val sealTimeoutMs: Long?,
    val sealOnReboot: Boolean
) {
    /** Sets the process-wide [AppSeal]'s timeout and reboot flag. */
    fun applyToSeal() {
        AppSeal.sealTimeoutMs = sealTimeoutMs
        AppSeal.sealOnReboot = sealOnReboot
    }

    /**
     * Applies these values and starts the seal at launch with [keyring] and
     * the device's [bootCount], as `Application.onCreate` does.
     *
     * @return false when there is no keyring on disk.
     */
    fun resumeAtLaunch(keyring: AppSealKeyring, bootCount: Int): Boolean {
        applyToSeal()
        return AppSeal.resumeAtLaunch(keyring, bootCount, sealOnReboot)
    }
}

/**
 * Stores the [AppLockSettingsData] in a Preferences DataStore. The idle
 * timeout is clamped to 1..60 on write and on read. Every change goes through
 * [AuditLogger.editAuditedSetting]. Each save of the seal timeout or seal on
 * reboot also writes both, as in force under the policy, to [startupCopy].
 *
 * A policy ([policyFlow]) tightens the settings in force
 * ([effectiveSettingsFlow]) without rewriting the stored user values.
 *
 * @param dataStore The DataStore the settings are persisted in.
 * @param startupCopy The synchronous copy of the seal settings, or null for none.
 * @param policyFlow The app lock policy in force, null for none; no policy by
 *   default here, the policy store's through the context constructor.
 */
class AppLockSettingsRepository internal constructor(
    private val dataStore: DataStore<Preferences>,
    private val startupCopy: AppSealStartupSettings? = null,
    private val policyFlow: Flow<AppLockPolicy?> = flowOf(null)
) {
    /**
     * The app's repository, tightened by the security officer policy in force
     * ([AppLockPolicySource.policies]).
     *
     * @param context The Android context used to access DataStore and the policy store.
     */
    constructor(context: Context) : this(
        context.applicationContext.appLockSettingsDataStore,
        AppSealStartupSettings(context),
        AppLockPolicySource.policies(context)
    )

    /** The settings, emitted now and on every change. */
    val settingsFlow: Flow<AppLockSettingsData> = dataStore.data.map { preferences ->
        mapPreferencesToSettings(preferences)
    }

    /** The current settings. */
    suspend fun getSettings(): AppLockSettingsData = settingsFlow.first()

    /** The settings in force under the policy, emitted now and on every change of either. */
    val effectiveSettingsFlow: Flow<EffectiveAppLockSettings> =
        combine(settingsFlow, policyFlow) { settings, policy -> settings.effective(policy) }

    /** The current settings in force. */
    suspend fun getEffectiveSettings(): EffectiveAppLockSettings = effectiveSettingsFlow.first()

    /**
     * Stores the idle timeout, clamped to 1..60 minutes.
     *
     * @param minutes The timeout in minutes.
     */
    suspend fun updateIdleTimeout(minutes: Int) {
        val clamped = AppLockMachine.coerceIdleTimeout(minutes)
        setAudited(SETTING_IDLE_TIMEOUT, { it.idleTimeoutMinutes.toString() }, clamped.toString()) {
            it[KEY_IDLE_TIMEOUT_MINUTES] = clamped
        }
    }

    /**
     * Stores whether the screen turning off locks the app. Turning it off is
     * refused, and nothing is written, while the policy forces it on.
     *
     * @param enabled True to lock on screen off.
     * @return false when the write was refused.
     */
    suspend fun updateLockOnScreenOff(enabled: Boolean): Boolean {
        if (!enabled && policyFlow.first()?.lockOnScreenOff == true) return false
        setAudited(SETTING_LOCK_ON_SCREEN_OFF, { it.lockOnScreenOff.toString() }, enabled.toString()) {
            it[KEY_LOCK_ON_SCREEN_OFF] = enabled
        }
        return true
    }

    /**
     * Stores the seal timeout, clamped to 1..24 hours; null or 0 turns it off.
     *
     * @param hours The timeout in hours, or null for off.
     */
    suspend fun updateSealTimeout(hours: Int?) {
        val clamped = AppLockSettingsData.coerceSealTimeout(hours)
        setAudited(SETTING_SEAL_TIMEOUT, { it.sealTimeoutHours.toString() }, clamped.toString()) {
            it[KEY_SEAL_TIMEOUT_HOURS] = clamped ?: 0
        }
        startupCopy?.write(getEffectiveSettings())
    }

    /**
     * Stores whether the app starts sealed at every process start, after a
     * reboot or not.
     *
     * @param enabled True to start sealed.
     */
    suspend fun updateSealOnReboot(enabled: Boolean) {
        setAudited(SETTING_SEAL_ON_REBOOT, { it.sealOnReboot.toString() }, enabled.toString()) {
            it[KEY_SEAL_ON_REBOOT] = enabled
        }
        startupCopy?.write(getEffectiveSettings())
    }

    private suspend fun setAudited(
        settingName: String,
        current: (AppLockSettingsData) -> String,
        newValue: String,
        write: (MutablePreferences) -> Unit
    ) {
        AuditLogger.editAuditedSetting(dataStore, settingName) { preferences ->
            val oldValue = current(mapPreferencesToSettings(preferences))
            write(preferences)
            if (oldValue == newValue) null else AuditLogger.SettingChange(oldValue, newValue)
        }
    }

    private fun mapPreferencesToSettings(preferences: Preferences): AppLockSettingsData {
        val defaults = AppLockSettingsData()
        return AppLockSettingsData(
            idleTimeoutMinutes = AppLockMachine.coerceIdleTimeout(
                preferences[KEY_IDLE_TIMEOUT_MINUTES] ?: defaults.idleTimeoutMinutes
            ),
            lockOnScreenOff = preferences[KEY_LOCK_ON_SCREEN_OFF] ?: defaults.lockOnScreenOff,
            sealTimeoutHours = AppLockSettingsData.coerceSealTimeout(preferences[KEY_SEAL_TIMEOUT_HOURS]),
            sealOnReboot = preferences[KEY_SEAL_ON_REBOOT] ?: defaults.sealOnReboot
        )
    }

    companion object {
        /** The audit setting name of the idle timeout. */
        const val SETTING_IDLE_TIMEOUT = "appLockIdleTimeoutMinutes"

        /** The audit setting name of the screen-off switch. */
        const val SETTING_LOCK_ON_SCREEN_OFF = "appLockOnScreenOff"

        private val KEY_IDLE_TIMEOUT_MINUTES = intPreferencesKey("idle_timeout_minutes")
        private val KEY_LOCK_ON_SCREEN_OFF = booleanPreferencesKey("lock_on_screen_off")

        /** The audit setting name of the seal timeout. */
        const val SETTING_SEAL_TIMEOUT = "appSealTimeoutHours"

        /** The audit setting name of the seal on reboot switch. */
        const val SETTING_SEAL_ON_REBOOT = "appSealOnReboot"

        // 0 is off.
        private val KEY_SEAL_TIMEOUT_HOURS = intPreferencesKey("seal_timeout_hours")
        private val KEY_SEAL_ON_REBOOT = booleanPreferencesKey("seal_on_reboot")
    }
}
