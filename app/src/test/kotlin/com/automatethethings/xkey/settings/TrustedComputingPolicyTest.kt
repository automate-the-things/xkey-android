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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * What each policy setting of [TrustedComputingSettingsData] refuses and
 * allows, and that none of them refuses anything with trusted computing off.
 */
class TrustedComputingPolicyTest {

    private companion object {
        val ENABLED = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE
        )

        /** A desktop whose enrollment ceremony completed. */
        val ONBOARDED = PairedDeviceData(
            publicKeyHex = "a1b2",
            deviceName = "desk",
            pairedAt = 1L,
            idevidCertificateDER = byteArrayOf(1),
            idevidTrustLevel = TrustedComputingPolicy.ONBOARDED_TRUST_LEVEL
        )

        /** A desktop paired but never enrolled. */
        val PAIRED_ONLY = PairedDeviceData(publicKeyHex = "a1b2", deviceName = "desk", pairedAt = 1L)
    }

    // trustNewDevices

    @Test
    fun `trustNewDevices off refuses a first-time pairing`() {
        assertTrue(TrustedComputingPolicy.refusesNewDevice(ENABLED.copy(trustNewDevices = false)))
    }

    @Test
    fun `trustNewDevices on allows a first-time pairing`() {
        assertFalse(TrustedComputingPolicy.refusesNewDevice(ENABLED.copy(trustNewDevices = true)))
    }

    // requireTrustedIDevID

    @Test
    fun `requireTrustedIDevID refuses a desktop without a trusted IDevID`() {
        val settings = ENABLED.copy(requireTrustedIDevID = true)
        assertTrue(TrustedComputingPolicy.requiresOnboarding(settings))
        assertEquals(
            TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID,
            TrustedComputingPolicy.onboardingRefusal(settings, PAIRED_ONLY)
        )
        assertEquals(
            TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID,
            TrustedComputingPolicy.onboardingRefusal(settings, device = null)
        )
    }

    @Test
    fun `requireTrustedIDevID refuses an IDevID the ceremony did not verify`() {
        val settings = ENABLED.copy(requireTrustedIDevID = true)
        val unverified = ONBOARDED.copy(idevidTrustLevel = "untrusted")
        assertEquals(
            TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID,
            TrustedComputingPolicy.onboardingRefusal(settings, unverified)
        )
    }

    @Test
    fun `requireTrustedIDevID allows a desktop whose ceremony completed`() {
        assertNull(TrustedComputingPolicy.onboardingRefusal(ENABLED.copy(requireTrustedIDevID = true), ONBOARDED))
    }

    // requireFullAttestation

    @Test
    fun `requireFullAttestation refuses a desktop not yet onboarded`() {
        val settings = ENABLED.copy(requireFullAttestation = true)
        assertTrue(TrustedComputingPolicy.requiresOnboarding(settings))
        assertEquals(
            TrustedComputingPolicy.SETTING_REQUIRE_FULL_ATTESTATION,
            TrustedComputingPolicy.onboardingRefusal(settings, PAIRED_ONLY)
        )
    }

    @Test
    fun `requireFullAttestation allows a desktop whose ceremony completed`() {
        assertNull(TrustedComputingPolicy.onboardingRefusal(ENABLED.copy(requireFullAttestation = true), ONBOARDED))
    }

    // Neither requirement, or trusted computing disabled

    @Test
    fun `with no requirement a desktop that never enrolled is allowed`() {
        assertFalse(TrustedComputingPolicy.requiresOnboarding(ENABLED))
        assertNull(TrustedComputingPolicy.onboardingRefusal(ENABLED, PAIRED_ONLY))
    }

    @Test
    fun `with trusted computing disabled all three settings are ignored`() {
        val disabled = TrustedComputingSettingsData(
            enabled = false,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            requireTrustedIDevID = true,
            requireFullAttestation = true,
            trustNewDevices = false
        )
        assertFalse(TrustedComputingPolicy.refusesNewDevice(disabled))
        assertFalse(TrustedComputingPolicy.requiresOnboarding(disabled))
        assertNull(TrustedComputingPolicy.onboardingRefusal(disabled, PAIRED_ONLY))
        assertNull(TrustedComputingPolicy.onboardingRefusal(disabled, device = null))
    }
}
