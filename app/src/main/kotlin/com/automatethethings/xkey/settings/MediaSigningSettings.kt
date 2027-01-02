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
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.automatethethings.xkey.audit.AuditLogger
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

data class MediaSigningSettingsData(
    val autoSignEnabled: Boolean = false,
    val signingKeyId: String? = null,
    val signPhotos: Boolean = true,
    val signVideos: Boolean = true
)

private val Context.mediaSigningSettingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "media_signing_settings"
)

/** @param dataStore The store holding the settings. */
class MediaSigningSettingsRepository internal constructor(private val dataStore: DataStore<Preferences>) {

    /** @param context The Android context used to access the app's own store. */
    constructor(context: Context) : this(context.mediaSigningSettingsDataStore)

    val settingsFlow: Flow<MediaSigningSettingsData> = dataStore.data.map { preferences ->
        mapPreferencesToSettings(preferences)
    }

    suspend fun getSettings(): MediaSigningSettingsData = settingsFlow.first()

    suspend fun updateSettings(settings: MediaSigningSettingsData) {
        dataStore.edit { preferences ->
            preferences[KEY_AUTO_SIGN_ENABLED] = settings.autoSignEnabled
            settings.signingKeyId?.let { preferences[KEY_SIGNING_KEY_ID] = it }
                ?: preferences.remove(KEY_SIGNING_KEY_ID)
            preferences.switchType(KEY_SIGN_PHOTOS, KEY_PHOTOS_ON_SINCE, settings.signPhotos)
            preferences.switchType(KEY_SIGN_VIDEOS, KEY_VIDEOS_ON_SINCE, settings.signVideos)
            if (!settings.autoSignEnabled) preferences.removeProgress()
        }
    }

    /** Turning auto-signing off also ends a pause ([pause]). */
    suspend fun setAutoSignEnabled(enabled: Boolean) {
        AuditLogger.editAuditedSetting(dataStore, "mediaAutoSign") { preferences ->
            val oldValue = mapPreferencesToSettings(preferences).autoSignEnabled
            preferences[KEY_AUTO_SIGN_ENABLED] = enabled
            if (!enabled) preferences.removeProgress()
            AuditLogger.SettingChange(oldValue.toString(), enabled.toString())
        }
    }

    suspend fun setSigningKeyId(keyId: String?) {
        dataStore.edit { preferences ->
            keyId?.let { preferences[KEY_SIGNING_KEY_ID] = it }
                ?: preferences.remove(KEY_SIGNING_KEY_ID)
        }
    }

    /** Photos made while they were switched off stay unsigned ([photosOnSince]). */
    suspend fun setSignPhotos(enabled: Boolean) {
        dataStore.edit { it.switchType(KEY_SIGN_PHOTOS, KEY_PHOTOS_ON_SINCE, enabled) }
    }

    /** Videos made while they were switched off stay unsigned ([videosOnSince]). */
    suspend fun setSignVideos(enabled: Boolean) {
        dataStore.edit { it.switchType(KEY_SIGN_VIDEOS, KEY_VIDEOS_ON_SINCE, enabled) }
    }

    /**
     * When photos were last switched on after they had been off, in epoch
     * milliseconds: a photo added before then must not be signed later. Null
     * when they were never off since auto-signing was switched on.
     */
    suspend fun photosOnSince(): Long? = dataStore.data.first()[KEY_PHOTOS_ON_SINCE]

    /** [photosOnSince] for videos. */
    suspend fun videosOnSince(): Long? = dataStore.data.first()[KEY_VIDEOS_ON_SINCE]

    /**
     * When auto-signing was paused by the system, in epoch milliseconds: every
     * capture added since then may be unsigned. Null when it is not paused.
     */
    suspend fun pausedSince(): Long? = pausedSinceFlow.first()

    /** [pausedSince] and its changes. */
    val pausedSinceFlow: Flow<Long?> = dataStore.data.map { it[KEY_PAUSED_SINCE] }

    /** The time [setSignedUpTo] recorded, if there is one. */
    suspend fun signedUpTo(): Long? = dataStore.data.first()[KEY_SIGNED_UP_TO]

    /**
     * Records that auto-signing is paused since [sinceMillis]; without one,
     * since the time [setSignedUpTo] recorded, or now. An earlier pause that
     * was not caught up yet keeps its time. The user's setting stays as it is.
     *
     * @return False, with nothing recorded, when auto-signing is switched off.
     */
    suspend fun pause(sinceMillis: Long?): Boolean {
        var paused = false
        dataStore.edit { preferences ->
            paused = preferences[KEY_AUTO_SIGN_ENABLED] ?: false
            if (paused) {
                val since = sinceMillis ?: preferences[KEY_SIGNED_UP_TO] ?: System.currentTimeMillis()
                preferences[KEY_PAUSED_SINCE] = minOf(since, preferences[KEY_PAUSED_SINCE] ?: since)
            }
        }
        return paused
    }

    /** Ends the pause that began at [sinceMillis], unless an earlier one replaced it. */
    suspend fun clearPause(sinceMillis: Long) {
        dataStore.edit { preferences ->
            if (preferences[KEY_PAUSED_SINCE] == sinceMillis) preferences.remove(KEY_PAUSED_SINCE)
        }
    }

    /**
     * Records that every capture added before [millis] was handled, for a
     * [pause] after the process was killed. The time never moves back, and
     * nothing is recorded while auto-signing is switched off.
     */
    suspend fun setSignedUpTo(millis: Long) {
        dataStore.edit { preferences ->
            if (preferences[KEY_AUTO_SIGN_ENABLED] == true) {
                preferences[KEY_SIGNED_UP_TO] = maxOf(millis, preferences[KEY_SIGNED_UP_TO] ?: millis)
            }
        }
    }

    /**
     * Stores the switch [key] of one type. Switched on after it was off, the
     * type gets its own time [onSince]; the common times stay, because the
     * other type may still have missed captures before it.
     */
    private fun MutablePreferences.switchType(
        key: Preferences.Key<Boolean>,
        onSince: Preferences.Key<Long>,
        enabled: Boolean
    ) {
        if (enabled && this[key] == false) this[onSince] = System.currentTimeMillis()
        this[key] = enabled
    }

    /**
     * Forgets the pause, the signed-up-to time and the times of the types;
     * captures made while switched off are not signed.
     */
    private fun MutablePreferences.removeProgress() {
        remove(KEY_PAUSED_SINCE)
        remove(KEY_SIGNED_UP_TO)
        remove(KEY_PHOTOS_ON_SINCE)
        remove(KEY_VIDEOS_ON_SINCE)
    }

    private fun mapPreferencesToSettings(preferences: Preferences): MediaSigningSettingsData {
        return MediaSigningSettingsData(
            autoSignEnabled = preferences[KEY_AUTO_SIGN_ENABLED] ?: false,
            signingKeyId = preferences[KEY_SIGNING_KEY_ID],
            signPhotos = preferences[KEY_SIGN_PHOTOS] ?: true,
            signVideos = preferences[KEY_SIGN_VIDEOS] ?: true
        )
    }

    private companion object {
        val KEY_AUTO_SIGN_ENABLED = booleanPreferencesKey("auto_sign_enabled")
        val KEY_SIGNING_KEY_ID = stringPreferencesKey("signing_key_id")
        val KEY_SIGN_PHOTOS = booleanPreferencesKey("sign_photos")
        val KEY_SIGN_VIDEOS = booleanPreferencesKey("sign_videos")
        val KEY_PAUSED_SINCE = longPreferencesKey("paused_since")
        val KEY_SIGNED_UP_TO = longPreferencesKey("signed_up_to")
        val KEY_PHOTOS_ON_SINCE = longPreferencesKey("photos_on_since")
        val KEY_VIDEOS_ON_SINCE = longPreferencesKey("videos_on_since")
    }
}
