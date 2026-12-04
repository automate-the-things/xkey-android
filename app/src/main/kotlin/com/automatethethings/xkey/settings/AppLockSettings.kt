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
package com.automatethethings.xkey.settings

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.lock.AppLockMachine
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

/**
 * The app lock settings.
 *
 * @property idleTimeoutMinutes Minutes without a touch before the app locks, 1 to 60.
 * @property lockOnScreenOff Whether the screen turning off locks the app.
 */
data class AppLockSettingsData(
    val idleTimeoutMinutes: Int = AppLockMachine.DEFAULT_IDLE_TIMEOUT_MINUTES,
    val lockOnScreenOff: Boolean = true
) {
    /** Sets [machine]'s idle timeout and screen-off flag from these settings. */
    fun applyTo(machine: AppLockMachine) {
        machine.idleTimeoutMinutes = idleTimeoutMinutes
        machine.lockOnScreenOff = lockOnScreenOff
    }
}

private val Context.appLockSettingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "app_lock_settings"
)

/**
 * Stores the [AppLockSettingsData] in a Preferences DataStore. The idle
 * timeout is clamped to 1..60 on write and on read. Every change goes through
 * [AuditLogger.editAuditedSetting].
 *
 * @param dataStore The DataStore the settings are persisted in.
 */
class AppLockSettingsRepository internal constructor(
    private val dataStore: DataStore<Preferences>
) {
    /**
     * @param context The Android context used to access DataStore.
     */
    constructor(context: Context) : this(context.applicationContext.appLockSettingsDataStore)

    /** The settings, emitted now and on every change. */
    val settingsFlow: Flow<AppLockSettingsData> = dataStore.data.map { preferences ->
        mapPreferencesToSettings(preferences)
    }

    /** The current settings. */
    suspend fun getSettings(): AppLockSettingsData = settingsFlow.first()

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
     * Stores whether the screen turning off locks the app.
     *
     * @param enabled True to lock on screen off.
     */
    suspend fun updateLockOnScreenOff(enabled: Boolean) {
        setAudited(SETTING_LOCK_ON_SCREEN_OFF, { it.lockOnScreenOff.toString() }, enabled.toString()) {
            it[KEY_LOCK_ON_SCREEN_OFF] = enabled
        }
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
            lockOnScreenOff = preferences[KEY_LOCK_ON_SCREEN_OFF] ?: defaults.lockOnScreenOff
        )
    }

    companion object {
        /** The audit setting name of the idle timeout. */
        const val SETTING_IDLE_TIMEOUT = "appLockIdleTimeoutMinutes"

        /** The audit setting name of the screen-off switch. */
        const val SETTING_LOCK_ON_SCREEN_OFF = "appLockOnScreenOff"

        private val KEY_IDLE_TIMEOUT_MINUTES = intPreferencesKey("idle_timeout_minutes")
        private val KEY_LOCK_ON_SCREEN_OFF = booleanPreferencesKey("lock_on_screen_off")
    }
}
