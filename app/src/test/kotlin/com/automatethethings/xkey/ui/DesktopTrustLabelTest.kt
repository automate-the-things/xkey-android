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
package com.automatethethings.xkey.ui

import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import org.junit.Assert.assertEquals
import org.junit.Test

/** Only a completed ceremony with a certificate in date and no rejected check since reads as verified by this phone. */
class DesktopTrustLabelTest {

    private companion object {
        const val NOW = 1_800_000_000_000L
        val CEREMONY = TrustedComputingPolicy.ONBOARDED_TRUST_LEVEL
    }

    private fun desktop(
        trustLevel: String? = CEREMONY,
        certificate: ByteArray? = byteArrayOf(0x30),
        notAfter: Long? = NOW + 1
    ) = PairedDeviceData(
        publicKeyHex = "c0ffee00",
        deviceName = "desk",
        pairedAt = 0,
        idevidCertificateDER = certificate,
        idevidTrustLevel = trustLevel,
        idevidNotAfter = notAfter
    )

    private fun assertLabel(expected: DesktopTrustLabel, device: PairedDeviceData) =
        assertEquals("trust level ${device.idevidTrustLevel}", expected, desktopTrustLabel(device, NOW))

    @Test
    fun `a completed ceremony with a certificate in date is verified by this phone`() =
        assertLabel(DesktopTrustLabel.VERIFIED_BY_THIS_PHONE, desktop())

    @Test
    fun `the certificate is in date up to and including its expiry`() {
        assertLabel(DesktopTrustLabel.VERIFIED_BY_THIS_PHONE, desktop(notAfter = NOW))
        assertLabel(DesktopTrustLabel.CERTIFICATE_EXPIRED, desktop(notAfter = NOW - 1))
    }

    @Test
    fun `a certificate without an expiry counts as expired`() =
        assertLabel(DesktopTrustLabel.CERTIFICATE_EXPIRED, desktop(notAfter = null))

    @Test
    fun `a desktop without a certificate is not verified`() {
        assertLabel(DesktopTrustLabel.NOT_VERIFIED, desktop(trustLevel = null, certificate = null, notAfter = null))
        assertLabel(DesktopTrustLabel.NOT_VERIFIED, desktop(certificate = null))
    }

    @Test
    fun `a certificate with any other trust level is not verified, in date or not`() {
        for (level in listOf(null, "", "android-ca", "external-ca", "untrusted", "attested", CEREMONY.uppercase())) {
            assertLabel(DesktopTrustLabel.NOT_VERIFIED, desktop(trustLevel = level))
            assertLabel(DesktopTrustLabel.NOT_VERIFIED, desktop(trustLevel = level, notAfter = NOW - 1))
        }
    }

    @Test
    fun `a desktop whose last check was rejected is not verified, its certificate in date or not`() {
        for (notAfter in listOf(NOW + 1, NOW - 1, null)) {
            assertLabel(
                DesktopTrustLabel.NOT_VERIFIED,
                desktop(notAfter = notAfter).copy(lastRejectedCheckTime = NOW - 1, lastRejectedCheckReason = "quote")
            )
        }
    }
}
