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
package com.automatethethings.xkey.settings

/**
 * What the three policy settings of [TrustedComputingSettingsData] refuse,
 * decided in one place. With trusted computing disabled none of them refuses
 * anything, whatever its value.
 *
 * - [TrustedComputingSettingsData.trustNewDevices] off: a first-time pairing
 *   is refused before the pairing prompt ([refusesNewDevice]).
 * - [TrustedComputingSettingsData.requireTrustedIDevID] or
 *   [TrustedComputingSettingsData.requireFullAttestation] on: a desktop is
 *   onboarded only once the enrollment ceremony has completed for it
 *   ([isOnboarded]); until then its key use and key attestation are refused
 *   ([onboardingRefusal]), and a ceremony that fails or cannot run refuses
 *   the pairing ([requiresOnboarding]).
 */
object TrustedComputingPolicy {

    /**
     * The IDevID trust level the enrollment ceremony records on a desktop's
     * paired record once every step, EK verification included, has passed.
     */
    const val ONBOARDED_TRUST_LEVEL = "full-attestation"

    /** Audit reason of a first-time pairing refused by [refusesNewDevice]. */
    const val REASON_NEW_DEVICES_NOT_TRUSTED = "new_devices_not_trusted"

    /** Audit reason of a first-time pairing refused because the settings could not be read. */
    const val REASON_SETTINGS_UNREADABLE = "trusted_computing_settings_unreadable"

    /** Whether a first-time pairing, with a desktop not already paired, is refused. */
    fun refusesNewDevice(settings: TrustedComputingSettingsData): Boolean =
        settings.enabled && !settings.trustNewDevices

    /** Whether a desktop must complete the enrollment ceremony before it is trusted. */
    fun requiresOnboarding(settings: TrustedComputingSettingsData): Boolean =
        settings.isDeviceVerificationActive

    /** Whether [device] holds an IDevID certificate from a completed enrollment ceremony. */
    fun isOnboarded(device: PairedDeviceData?): Boolean =
        device?.idevidCertificateDER != null && device.idevidTrustLevel == ONBOARDED_TRUST_LEVEL

    /** The name of [TrustedComputingSettingsData.requireTrustedIDevID], as its audit rows carry it. */
    const val SETTING_REQUIRE_TRUSTED_IDEVID = "requireTrustedIDevID"

    /** The name of [TrustedComputingSettingsData.requireFullAttestation], as its audit rows carry it. */
    const val SETTING_REQUIRE_FULL_ATTESTATION = "requireFullAttestation"

    /**
     * The setting that refuses [device] (null when it is not paired), by
     * name, or null when none does.
     */
    fun onboardingRefusal(settings: TrustedComputingSettingsData, device: PairedDeviceData?): String? = when {
        !settings.enabled || isOnboarded(device) -> null
        settings.requireTrustedIDevID -> SETTING_REQUIRE_TRUSTED_IDEVID
        settings.requireFullAttestation -> SETTING_REQUIRE_FULL_ATTESTATION
        else -> null
    }
}
