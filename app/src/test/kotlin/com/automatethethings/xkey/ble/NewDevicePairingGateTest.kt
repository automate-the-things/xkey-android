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
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The trustNewDevices check in front of the pairing prompt: a refused
 * first-time pairing never reaches the prompt and is audited once; an allowed
 * one is the prompt's to decide; trusted computing off ignores the setting.
 */
class NewDevicePairingGateTest {

    private companion object {
        const val PEER = "a1b2c3d4"
        const val NAME = "desk"
        val ENABLED = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE
        )
    }

    /** The prompt behind the gate; records each time it is asked. */
    private class Prompt(private val answer: Boolean) : PairingConfirmationCallback {
        var asked = 0
        var askedWithSas = 0

        override suspend fun onPairingConfirmationRequired(deviceName: String, publicKeyFingerprint: String): Boolean {
            asked++
            return answer
        }

        override suspend fun onPairingConfirmationRequired(
            deviceName: String,
            publicKeyFingerprint: String,
            shortAuthString: String
        ): Boolean {
            askedWithSas++
            return answer
        }
    }

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any(), any()) } returns 0
        mockkObject(AuditLogger)
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just Runs
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    private fun gate(settings: TrustedComputingSettingsData) = NewDevicePairingGate { settings }

    @Test
    fun `trustNewDevices off refuses a first-time pairing before the prompt`() {
        val prompt = Prompt(answer = true)
        val guarded = gate(ENABLED.copy(trustNewDevices = false)).guarding(prompt)

        assertFalse(runBlocking { guarded.onPairingConfirmationRequired(NAME, PEER) })
        assertFalse(runBlocking { guarded.onPairingConfirmationRequired(NAME, PEER, "1234-5678-9012") })

        assertEquals(0, prompt.asked)
        assertEquals(0, prompt.askedWithSas)
        verify(exactly = 2) {
            AuditLogger.logPairingDenied(PEER, NAME, TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED)
        }
    }

    @Test
    fun `trustNewDevices on leaves a first-time pairing to the prompt`() {
        val accepting = Prompt(answer = true)
        val guarded = gate(ENABLED.copy(trustNewDevices = true)).guarding(accepting)

        assertTrue(runBlocking { guarded.onPairingConfirmationRequired(NAME, PEER, "1234-5678-9012") })
        assertEquals(1, accepting.askedWithSas)

        val declining = Prompt(answer = false)
        assertFalse(runBlocking { gate(ENABLED).guarding(declining).onPairingConfirmationRequired(NAME, PEER) })
        assertEquals(1, declining.asked)
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }

    @Test
    fun `with trusted computing disabled trustNewDevices off is ignored`() {
        val prompt = Prompt(answer = true)
        val disabled = TrustedComputingSettingsData(enabled = false, trustNewDevices = false)

        assertFalse(runBlocking { gate(disabled).refuses(PEER, NAME) })
        assertTrue(runBlocking { gate(disabled).guarding(prompt).onPairingConfirmationRequired(NAME, PEER) })
        assertEquals(1, prompt.asked)
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }

    @Test
    fun `unreadable settings refuse a first-time pairing`() {
        val prompt = Prompt(answer = true)
        val unreadable = NewDevicePairingGate { throw IllegalStateException("datastore corrupt") }

        assertFalse(runBlocking { unreadable.guarding(prompt).onPairingConfirmationRequired(NAME, PEER) })
        assertEquals(0, prompt.asked)
        verify(exactly = 1) {
            AuditLogger.logPairingDenied(PEER, NAME, TrustedComputingPolicy.REASON_SETTINGS_UNREADABLE)
        }
    }
}
