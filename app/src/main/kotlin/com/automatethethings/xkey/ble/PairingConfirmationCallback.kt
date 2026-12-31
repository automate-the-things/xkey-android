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
package com.automatethethings.xkey.ble

/**
 * No screen could show the pairing question, so nobody was asked. Whoever
 * asked refuses the pairing; [MESSAGE] is what the desktop is told.
 */
class PairingPromptUnavailableException : Exception(MESSAGE) {
    companion object {
        const val MESSAGE = "Nobody could be asked about this pairing: unlock the phone and open xKey, then try again"
    }
}

/**
 * Callback interface for handling pairing confirmation requests.
 *
 * When a new device attempts to pair, this callback is invoked to allow
 * the user to confirm or reject the pairing request.
 *
 * Both forms throw [PairingPromptUnavailableException] when no screen can
 * show the question. A caller refuses the pairing then, as after a no.
 */
interface PairingConfirmationCallback {
    /**
     * Called when a pairing confirmation is required for an unknown device.
     *
     * @param deviceName The name of the device requesting pairing
     * @param publicKeyFingerprint A short fingerprint of the device's public key for verification
     * @return true if the user confirms the pairing, false if rejected
     * @throws PairingPromptUnavailableException if no screen can show the question
     */
    suspend fun onPairingConfirmationRequired(
        deviceName: String,
        publicKeyFingerprint: String
    ): Boolean

    /**
     * Called instead when the session can show the pairing SAS — the
     * `NNNN-NNNN-NNNN` code the desktop prints during `xkey device pair`
     * (`AttestTranscript.shortAuthString`). The user should approve only if the
     * two match.
     *
     * Defaults to the two-argument form, so an implementation that cannot show
     * the code still decides; the UI overrides this one.
     *
     * @param shortAuthString The SAS derived from this session's channel binding
     * @throws PairingPromptUnavailableException if no screen can show the question
     */
    suspend fun onPairingConfirmationRequired(
        deviceName: String,
        publicKeyFingerprint: String,
        shortAuthString: String
    ): Boolean = onPairingConfirmationRequired(deviceName, publicKeyFingerprint)
}
