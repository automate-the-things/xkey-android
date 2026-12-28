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

import android.app.Application
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * [PairedDeviceRepository.updateDeviceAttestation] and
 * [PairedDeviceRepository.clearDeviceAttestation] write only while the pairing
 * they were called for is the current one.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PairedDeviceCheckGuardTest {

    private companion object {
        val KEY = "0a".repeat(32)
        val OTHER = "0b".repeat(32)
        const val AT = 1_700_000_100_000L
        const val REJECTED_AT = 1_700_000_200_000L
        const val REASON = "quote omits PCRs [4]"
    }

    private val paired = PairedDeviceRepository(InMemorySharedPreferences()).apply {
        addDevice(publicKeyHex = KEY, deviceName = "desk")
        addDevice(publicKeyHex = OTHER, deviceName = "other")
    }

    private fun pairing() = paired.pairingGeneration(KEY)!!

    private fun pairAgain() {
        paired.removeDevice(KEY)
        paired.addDevice(publicKeyHex = KEY, deviceName = "desk")
    }

    @Test
    fun `a check is recorded with the values of a verified quote and nothing else changes`() {
        paired.updateDeviceFingerprint(KEY, "fp")
        val before = paired.getDevice(KEY)!!
        val other = paired.getDevice(OTHER)

        assertTrue(paired.updateDeviceAttestation(KEY, pairing(), AT))

        assertEquals(
            before.copy(
                lastAttestationTime = AT,
                securityLevel = "tpm",
                attestationVersion = PairedDeviceData.CURRENT_ATTESTATION_VERSION
            ),
            paired.getDevice(KEY)
        )
        assertEquals(other, paired.getDevice(OTHER))
    }

    @Test
    fun `a rejected check takes the place of the recorded one and nothing else changes`() {
        val before = paired.getDevice(KEY)!!
        paired.updateDeviceAttestation(KEY, pairing(), AT)

        assertTrue(paired.clearDeviceAttestation(KEY, pairing(), REASON, REJECTED_AT))

        assertEquals(
            before.copy(lastRejectedCheckTime = REJECTED_AT, lastRejectedCheckReason = REASON),
            paired.getDevice(KEY)
        )
    }

    @Test
    fun `the stored reason of a rejected check has a limited length`() {
        val limit = PairedDeviceData.REJECTED_REASON_LIMIT

        paired.clearDeviceAttestation(KEY, pairing(), "x".repeat(limit) + "the rest", REJECTED_AT)

        assertEquals("x".repeat(limit), paired.getDevice(KEY)!!.lastRejectedCheckReason)
    }

    private fun assertNoRejection() {
        val stored = paired.getDevice(KEY)!!
        assertFalse(stored.hasRejectedCheck)
        assertNull(stored.lastRejectedCheckReason)
        assertEquals(AT, stored.lastAttestationTime)
    }

    @Test
    fun `a later verified check ends a rejection`() {
        paired.clearDeviceAttestation(KEY, pairing(), REASON, REJECTED_AT)
        assertTrue(paired.getDevice(KEY)!!.hasRejectedCheck)

        paired.updateDeviceAttestation(KEY, pairing(), AT)

        assertNoRejection()
    }

    /** Only the ceremony's own verified quote ends it, not a certificate alone. */
    @Test
    fun `a later ceremony ends a rejection`() {
        fun storeCertificate(quoteVerifiedAt: Long?) = paired.updateDeviceIDevID(
            publicKeyHex = KEY,
            certificateDER = byteArrayOf(0x30, 0x00),
            certificateChain = null,
            trustLevel = "external-ca",
            subjectDN = "CN=desk",
            notAfter = AT,
            quoteVerifiedAt = quoteVerifiedAt
        )
        paired.clearDeviceAttestation(KEY, pairing(), REASON, REJECTED_AT)

        storeCertificate(quoteVerifiedAt = null)
        assertEquals(REASON, paired.getDevice(KEY)!!.lastRejectedCheckReason)
        assertTrue(paired.getDevice(KEY)!!.hasRejectedCheck)

        storeCertificate(quoteVerifiedAt = AT)
        assertNoRejection()
    }

    @Test
    fun `a check for an earlier pairing is not recorded`() {
        val earlier = pairing()
        pairAgain()

        assertFalse(paired.updateDeviceAttestation(KEY, earlier, AT))

        assertNull(paired.getDevice(KEY)!!.lastAttestationTime)
    }

    @Test
    fun `a rejected quote of an earlier pairing leaves the check of the current one`() {
        val earlier = pairing()
        pairAgain()
        paired.updateDeviceAttestation(KEY, pairing(), AT)

        assertFalse(paired.clearDeviceAttestation(KEY, earlier, REASON))

        assertNoRejection()
    }

    @Test
    fun `nothing is written for a desktop that is no longer paired`() {
        val earlier = pairing()
        paired.removeDevice(KEY)

        assertFalse(paired.updateDeviceAttestation(KEY, earlier, AT))
        assertFalse(paired.clearDeviceAttestation(KEY, earlier, REASON))

        assertNull(paired.getDevice(KEY))
    }
}
