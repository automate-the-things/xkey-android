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
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.automatethethings.xkey.audit.AuditLogger
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

/**
 * The second check of the password vaults: what the user has to show before a
 * vault opens, on top of the vault's own factor.
 *
 * @property stored The value the setting and the check's state are stored with.
 */
enum class VaultCheckMode(val stored: String) {
    OFF("off"),

    /** The device's PIN, pattern or password. */
    DEVICE_CREDENTIAL("device_credential"),

    /** A Class 3 biometric, and nothing else. */
    BIOMETRIC("biometric");

    companion object {
        /** The kind offered when the check is turned on for the first time: the more secure of the two. */
        val DEFAULT_KIND = DEVICE_CREDENTIAL

        /** The mode stored as [value], or null for any other text. */
        fun of(value: String): VaultCheckMode? = entries.find { it.stored == value }
    }
}

private val Context.vaultSettingsDataStore: DataStore<Preferences> by preferencesDataStore(name = "vault_settings")

/**
 * The user's choices for the password vaults.
 *
 * This is the choice and no more. Whether the check is in force is told by the
 * check's own state, which the vaults follow.
 */
class VaultSettingsRepository(context: Context) {

    private val dataStore: DataStore<Preferences> = context.vaultSettingsDataStore

    /**
     * The second check the user chose; off until they turned it on. A stored
     * value this version does not know reads as the default kind, never as off.
     */
    val secondCheckFlow: Flow<VaultCheckMode> = dataStore.data.map { preferences ->
        preferences[KEY_SECOND_CHECK]?.let { VaultCheckMode.of(it) ?: VaultCheckMode.DEFAULT_KIND } ?: VaultCheckMode.OFF
    }

    suspend fun secondCheck(): VaultCheckMode = secondCheckFlow.first()

    /**
     * Has [apply] bring [mode] in force, then records the change and stores
     * the choice. If [apply] throws, a cancelled prompt included, the choice
     * stays as it was and nothing is recorded.
     */
    suspend fun setSecondCheck(mode: VaultCheckMode, apply: suspend (VaultCheckMode) -> Unit) {
        apply(mode)
        // The change is made: a caller that is gone must not lose its record.
        withContext(NonCancellable) {
            AuditLogger.logVaultCheckChange(mode)
            dataStore.edit { it[KEY_SECOND_CHECK] = mode.stored }
        }
    }

    private companion object {
        val KEY_SECOND_CHECK = stringPreferencesKey("second_check")
    }
}
