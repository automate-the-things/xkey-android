// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ble

import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import kotlinx.coroutines.CancellationException

/**
 * Enforces [TrustedComputingSettingsData.trustNewDevices]: with trusted
 * computing enabled and the setting off, a first-time pairing is refused
 * before the user is prompted, so nothing is added to the paired-device store
 * and no enrollment ceremony starts.
 *
 * Every transport asks the paired-device store first and prompts only for a
 * desktop it does not know, so a prompt is always a first-time pairing:
 * [guarding] puts [refuses] in front of the prompt for the TCP and USB
 * transports, and `GattServer` asks [refuses] itself before its prompt so its
 * own refusal answer and audit row are not doubled. `BleClient`, the
 * connection this phone opens, asks [refuses] before it writes anything to a
 * desktop that is not in the paired-device store.
 *
 * @param settings Reads the current trusted computing settings; a read that
 *   fails refuses (fail closed), since the setting cannot be checked.
 */
class NewDevicePairingGate(
    private val settings: suspend () -> TrustedComputingSettingsData
) {
    /**
     * Whether a first-time pairing with [deviceId] named [deviceName] is
     * refused. A refusal writes one pairing-denied audit row.
     */
    suspend fun refuses(deviceId: String, deviceName: String): Boolean {
        val current = try {
            settings()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Trusted computing settings unreadable; refusing a first-time pairing", e)
            null
        }
        val reason = when {
            current == null -> TrustedComputingPolicy.REASON_SETTINGS_UNREADABLE
            TrustedComputingPolicy.refusesNewDevice(current) -> TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED
            else -> return false
        }
        Log.w(TAG, "First-time pairing from \"$deviceName\" refused: $reason")
        AuditLogger.logPairingDenied(deviceId = deviceId, deviceName = deviceName, reason = reason)
        return true
    }

    /** [prompt], asked only when [refuses] lets the first-time pairing through. */
    fun guarding(prompt: PairingConfirmationCallback): PairingConfirmationCallback =
        object : PairingConfirmationCallback {
            override suspend fun onPairingConfirmationRequired(
                deviceName: String,
                publicKeyFingerprint: String
            ): Boolean = !refuses(publicKeyFingerprint, deviceName) &&
                prompt.onPairingConfirmationRequired(deviceName, publicKeyFingerprint)

            override suspend fun onPairingConfirmationRequired(
                deviceName: String,
                publicKeyFingerprint: String,
                shortAuthString: String
            ): Boolean = !refuses(publicKeyFingerprint, deviceName) &&
                prompt.onPairingConfirmationRequired(deviceName, publicKeyFingerprint, shortAuthString)
        }

    private companion object {
        const val TAG = "NewDevicePairingGate"
    }
}
