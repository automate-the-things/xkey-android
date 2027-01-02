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
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.security.SecureRandom
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * trustNewDevices on the connection this phone opens: with trusted computing
 * on and the setting off, [BleClient.connect] to a desktop that is not in the
 * paired-device store is refused through [NewDevicePairingGate] before
 * anything is written (the identity message carries this phone's static
 * key), with one pairing-denied audit row. A paired desktop, the setting on,
 * and trusted computing off connect as before.
 */
class BleClientNewDevicePairingTest {

    private companion object {
        val NEW_DEVICES_REFUSED = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            trustNewDevices = false
        )
    }

    private var harness: BleClientHarness? = null

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mockkObject(AuditLogger)
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just Runs
    }

    @After
    fun tearDown() {
        harness?.close()
        harness = null
        releaseMocks()
    }

    private fun harness(settings: TrustedComputingSettingsData): BleClientHarness =
        BleClientHarness().also {
            it.trustedComputing = settings
            harness = it
        }

    private fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun assertRefusedBeforeAnythingIsSent(h: BleClientHarness, expectedRemoteKey: ByteArray?) {
        try {
            runBlocking { h.client.connect(h.address, randomKey(), expectedRemoteKey) }
            fail("a first-time pairing must be refused while new devices are not trusted")
        } catch (e: BleClientException) {
            assertTrue(e.message!!, e.message!!.contains("not trusted"))
        }
        assertNull("the identity message carries the phone's static key", h.receivedIdentity)
        assertEquals("nothing may be written to a refused desktop", 0, h.writeCount)
        assertNull("no connection is dialled", h.probe.gattConnection)
        assertEquals(ClientConnectionState.Disconnected, h.client.connectionState.value)
    }

    @Test
    fun `trustNewDevices off refuses an unpinned first-time pairing before anything is sent`() {
        val h = harness(NEW_DEVICES_REFUSED)

        assertRefusedBeforeAnythingIsSent(h, expectedRemoteKey = null)

        verify(exactly = 1) {
            AuditLogger.logPairingDenied(h.address, h.deviceName, TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED)
        }
    }

    @Test
    fun `trustNewDevices off refuses a pinned desktop that is not in the paired-device store`() {
        val h = harness(NEW_DEVICES_REFUSED)
        val desktopKey = h.responder.getStaticPublicKey()!!

        assertRefusedBeforeAnythingIsSent(h, expectedRemoteKey = desktopKey)

        verify(exactly = 1) {
            AuditLogger.logPairingDenied(
                hex(desktopKey).take(16),
                h.deviceName,
                TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED
            )
        }
    }

    @Test
    fun `trustNewDevices off still connects a desktop in the paired-device store`() {
        val h = harness(NEW_DEVICES_REFUSED)
        val desktopKey = h.responder.getStaticPublicKey()!!
        h.pairedDesktops += hex(desktopKey)

        assertTrue(runBlocking { h.client.connect(h.address, randomKey(), desktopKey) })
        assertTrue(h.client.isConnected())
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }

    @Test
    fun `trustNewDevices on lets a first-time pairing connect`() {
        val h = harness(NEW_DEVICES_REFUSED.copy(trustNewDevices = true))

        assertTrue(runBlocking { h.client.connect(h.address, randomKey()) })
        assertTrue(h.client.isConnected())
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }

    @Test
    fun `trusted computing disabled ignores trustNewDevices off`() {
        val h = harness(NEW_DEVICES_REFUSED.copy(enabled = false))

        assertTrue(runBlocking { h.client.connect(h.address, randomKey()) })
        assertTrue(h.client.isConnected())
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }
}
