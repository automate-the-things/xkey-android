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
package com.automatethethings.xkey.usb

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.policy.PhonePolicy
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map

/**
 * Settings data for HSM connectivity transports.
 *
 * @property nativeUsbEnabled Whether native USB accessory mode is enabled (default: off).
 * @property tcpHsmEnabled Whether the TCP pairing server (loopback :8444, for
 *   ADB-forwarded / emulator connections) is enabled (default: off).
 */
data class UsbHsmSettingsData(
    val nativeUsbEnabled: Boolean = false,
    val tcpHsmEnabled: Boolean = false
)

/**
 * Extension property for the USB HSM settings DataStore.
 */
private val Context.usbHsmSettingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "usb_hsm_settings"
)

/**
 * Repository for persisting and retrieving USB connectivity settings.
 *
 * Uses Jetpack DataStore for persistence, following the same pattern as
 * [com.automatethethings.xkey.settings.BiometricSettingsRepository]. The
 * enterprise policy's transport fields overlay what it reports and refuse a
 * write that turns on a transport the policy forces off.
 *
 * @param dataStore The DataStore holding the settings.
 * @param policy The enterprise policy in force.
 */
class UsbHsmSettingsRepository internal constructor(
    private val dataStore: DataStore<Preferences>,
    policy: Flow<EffectivePolicy> = flowOf(EffectivePolicy.None)
) {
    /**
     * @param context The Android context used to access DataStore and the
     *   process's enterprise policy store.
     */
    constructor(context: Context) : this(context.usbHsmSettingsDataStore, policyOf(context))

    /** The enterprise policy in force, as given to the constructor. */
    private val policyFlow: Flow<EffectivePolicy> = policy.distinctUntilChanged()

    /**
     * Whether the enterprise policy lets BLE advertise: false when the policy
     * sets `phone_allow_ble` to false or cannot be read. BLE has no user
     * switch, so this is the policy alone.
     */
    val bleAllowed: Flow<Boolean> =
        policyFlow.map { allows(it, PhonePolicy::phoneAllowBle) }.distinctUntilChanged()

    /**
     * Flow of USB settings that emits whenever settings or the enterprise
     * policy change.
     *
     * A transport the policy forces off reads as off, whatever the user's
     * stored switch says; the stored value is left as it is, so lifting the
     * policy brings the user's choice back.
     *
     * Collectors receive the current value immediately upon subscription
     * and subsequent updates as they occur.
     */
    val settingsFlow: Flow<UsbHsmSettingsData> = combine(dataStore.data, policyFlow) { preferences, current ->
        UsbHsmSettingsData(
            nativeUsbEnabled = (preferences[KEY_NATIVE_USB_ENABLED] ?: false) &&
                allows(current, PhonePolicy::phoneAllowNativeUsb),
            tcpHsmEnabled = (preferences[KEY_TCP_HSM_ENABLED] ?: false) &&
                allows(current, PhonePolicy::phoneAllowTcpTransport)
        )
    }

    /**
     * Get the current USB settings, with the enterprise policy applied.
     *
     * @return The current [UsbHsmSettingsData].
     */
    suspend fun getSettings(): UsbHsmSettingsData {
        return settingsFlow.first()
    }

    /**
     * Enable or disable native USB accessory mode.
     *
     * A change is audited as setting `nativeUsb`; writing the stored value is not.
     *
     * @param enabled True to enable native USB, false to disable.
     * @throws PolicyLockedException when [enabled] is true and the enterprise
     *   policy forces native USB off; nothing is stored.
     */
    suspend fun setNativeUsbEnabled(enabled: Boolean) {
        if (enabled) refuseIfLocked(PhonePolicy::phoneAllowNativeUsb, FIELD_NATIVE_USB, AUDIT_NATIVE_USB)
        setAudited(KEY_NATIVE_USB_ENABLED, AUDIT_NATIVE_USB, enabled)
    }

    /**
     * Enable or disable the TCP pairing server (loopback :8444).
     *
     * A change is audited as setting `tcpPairing`; writing the stored value is not.
     *
     * @param enabled True to enable the TCP server, false to disable.
     * @throws PolicyLockedException when [enabled] is true and the enterprise
     *   policy forces the TCP transport off; nothing is stored.
     */
    suspend fun setTcpHsmEnabled(enabled: Boolean) {
        if (enabled) refuseIfLocked(PhonePolicy::phoneAllowTcpTransport, FIELD_TCP_TRANSPORT, AUDIT_TCP_PAIRING)
        setAudited(KEY_TCP_HSM_ENABLED, AUDIT_TCP_PAIRING, enabled)
    }

    /**
     * Throws [PolicyLockedException], after logging the denial as
     * [operation], when the policy in force does not allow [allowed]
     * ([field] names it in the reason). Turning a transport off is never
     * refused, so callers check only a write that turns one on.
     */
    private suspend fun refuseIfLocked(allowed: (PhonePolicy) -> Boolean?, field: String, operation: String) {
        val current = policyFlow.first()
        if (allows(current, allowed)) return
        val reason = if (current is EffectivePolicy.Unreadable) {
            "enterprise policy unreadable: $field treated as false"
        } else {
            "enterprise policy sets $field to false"
        }
        AuditLogger.logPolicyDenied(reason = reason, operation = operation)
        throw PolicyLockedException(field, reason)
    }

    /**
     * Stores [enabled] under [key] and, when it differs from the stored value,
     * records the change: either toggle opens a path to the pairing responder.
     * The write and its entry go through [AuditLogger.editAuditedSetting], so a
     * caller cancelled after the commit still leaves the entry.
     */
    private suspend fun setAudited(key: Preferences.Key<Boolean>, settingName: String, enabled: Boolean) {
        AuditLogger.editAuditedSetting(dataStore, settingName) { preferences ->
            val oldValue = preferences[key] ?: false
            preferences[key] = enabled
            if (oldValue == enabled) {
                null
            } else {
                AuditLogger.SettingChange(oldValue.toString(), enabled.toString())
            }
        }
    }

    private companion object {
        const val TAG = "UsbHsmSettings"
        val KEY_NATIVE_USB_ENABLED = booleanPreferencesKey("native_usb_enabled")
        val KEY_TCP_HSM_ENABLED = booleanPreferencesKey("tcp_hsm_enabled")
        const val AUDIT_NATIVE_USB = "nativeUsb"
        const val AUDIT_TCP_PAIRING = "tcpPairing"
        const val FIELD_NATIVE_USB = "phone_allow_native_usb"
        const val FIELD_TCP_TRANSPORT = "phone_allow_tcp_transport"

        /**
         * Whether [policy] leaves a transport to the user: no policy or a
         * field that is true or unset does; a field set to false does not,
         * and neither does a policy that cannot be read (fail closed).
         */
        fun allows(policy: EffectivePolicy, field: (PhonePolicy) -> Boolean?): Boolean = when (policy) {
            EffectivePolicy.None -> true
            EffectivePolicy.Unreadable -> false
            is EffectivePolicy.Applied -> field(policy.policy.phone) != false
        }

        /**
         * The process's enterprise policy, taken from
         * [EnterprisePolicyStoreHolder] when first collected. A store that
         * cannot be built (no Keystore) reads as [EffectivePolicy.Unreadable],
         * so every transport fails closed.
         */
        fun policyOf(context: Context): Flow<EffectivePolicy> = flow {
            val store = try {
                EnterprisePolicyStoreHolder.get(context)
            } catch (e: Exception) {
                Log.e(TAG, "Enterprise policy store unavailable; transports fail closed", e)
                null
            }
            if (store == null) emit(EffectivePolicy.Unreadable) else emitAll(store.effectivePolicy)
        }
    }
}
