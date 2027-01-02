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
import com.automatethethings.xkey.testing.WatchedDispatcher
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * trustNewDevices on a session the *phone* opens: [BleClient] puts a
 * connection to a desktop not in the paired-device store to its
 * [NewDevicePairingGate] before anything is sent. A refusal fails the
 * connection with no prompt shown; a connection to a desktop already paired
 * (its key pinned and in the store) never asks the gate.
 */
class BleClientNewDeviceGateTest {

    private var harness: BleClientHarness? = null
    private val clientWork = WatchedDispatcher()

    /** How many times the gate read the settings, so a test can see it was not asked. */
    private val gateReads = AtomicInteger()

    private val refusing = NewDevicePairingGate {
        gateReads.incrementAndGet()
        TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            trustNewDevices = false
        )
    }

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

    private fun harness(confirmation: CountingConfirmation): BleClientHarness = BleClientHarness(
        pairingConfirmation = confirmation,
        dispatcher = clientWork,
        newDevicePairingGate = refusing
    ).also { harness = it }

    @Test
    fun anUnpinnedConnectionTheGateRefusesFailsWithNoPrompt(): Unit = runBlocking {
        val confirmation = CountingConfirmation()
        val h = harness(confirmation)

        try {
            h.client.connect(h.address, randomKey())
            fail("a first-time pairing the gate refuses must fail the connection")
        } catch (e: BleClientException) {
            assertTrue(e.message, e.message!!.contains("First-time pairing refused"))
        }

        clientWork.awaitIdle("the refused session's work ends")
        assertEquals("the gate is asked once", 1, gateReads.get())
        assertEquals("the user is never prompted", 0, confirmation.asked.get())
        assertFalse(h.client.isConnected())
        assertEquals(null, h.client.getRemoteStaticKey())
        verify(exactly = 1) {
            AuditLogger.logPairingDenied(any(), h.deviceName, TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED)
        }
    }

    @Test
    fun aPinnedConnectionNeverAsksTheGate(): Unit = runBlocking {
        val confirmation = CountingConfirmation()
        val h = harness(confirmation)
        val desktopKey = h.responder.getStaticPublicKey()!!
        h.pairedDesktops += desktopKey.joinToString("") { "%02x".format(it) }

        assertTrue(h.client.connect(h.address, randomKey(), desktopKey))

        assertEquals("a desktop already paired is not put to the gate", 0, gateReads.get())
        assertEquals("the pinned session still shows its SAS", 1, confirmation.asked.get())
        assertTrue(h.client.isConnected())
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }

    /** Confirms every SAS and counts the prompts. */
    private class CountingConfirmation : PairingConfirmationCallback {
        val asked = AtomicInteger()

        override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String): Boolean {
            throw AssertionError("a phone-initiated session must show the SAS")
        }

        override suspend fun onPairingConfirmationRequired(
            deviceName: String,
            publicKeyFingerprint: String,
            shortAuthString: String
        ): Boolean {
            asked.incrementAndGet()
            return true
        }
    }

    private fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
}
