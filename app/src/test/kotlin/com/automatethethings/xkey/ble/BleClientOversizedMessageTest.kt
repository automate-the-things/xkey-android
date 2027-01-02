// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ble

import android.util.Log
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.SessionBindingProvider
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.transport.MessageTooLargeException
import io.mockk.every
import io.mockk.mockkStatic
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * [BleClient] never encrypts a message its peer could not put together: a
 * request over the limit fails at once, an answer over it is replaced by an
 * INTERNAL_ERROR for the same request, and the connection goes on after
 * either. The harness's desktop is a real Noise responder, so a message that
 * was encrypted and not sent would show: the next one would not decrypt.
 */
class BleClientOversizedMessageTest {

    private companion object {
        /** 1000 fragments of 20 bytes, less the 16-byte encryption tag. */
        const val LARGEST_PLAINTEXT = 19_984

        val PING = """{"jsonrpc":"2.0","id":2,"method":"remote.ping"}""".toByteArray()
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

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
    }

    @After
    fun tearDown() {
        harness?.close()
        harness = null
    }

    @Test
    fun anOversizedRequestFailsAtOnceAndTheConnectionGoesOn(): Unit = runBlocking {
        val h = connected()
        val writesBefore = h.writeCount

        try {
            h.client.sendRequest(ByteArray(LARGEST_PLAINTEXT + 1) { 'a'.code.toByte() })
            fail("expected the request to be refused as too large")
        } catch (e: BleClientException) {
            assertTrue("cause of $e is ${e.cause}", e.cause is MessageTooLargeException)
        }
        assertEquals("no fragment may be written", writesBefore, h.writeCount)

        assertStillAnswered(h)
    }

    @Test
    fun anOversizedAnswerIsReplacedByAnErrorAndTheConnectionGoesOn(): Unit = runBlocking {
        val h = connected()

        h.desktopSends(
            ("""{"jsonrpc":"2.0","id":51,"generation":510,""" +
                """"method":"${MethodNames.LOCAL_ATTEST_DEVICE}","params":{"purpose":"pair"}}""").toByteArray()
        )

        val answer = JSONObject(String(h.awaitResponses(1).single(), Charsets.UTF_8))
        assertEquals(51, answer.getInt("id"))
        assertEquals(510, answer.getInt("generation"))
        val error = answer.getJSONObject("error")
        assertEquals(ErrorCodes.INTERNAL_ERROR, error.getInt("code"))
        assertEquals("Response does not fit one frame", error.getString("message"))

        assertStillAnswered(h)
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /** A client on the smallest usable MTU, 20 bytes a fragment, whose handler answers one byte too many. */
    private suspend fun connected(): BleClientHarness {
        val h = BleClientHarness(mtu = 30, inboundRequests = OversizedHandler()).also { harness = it }
        h.connect()
        return h
    }

    private suspend fun assertStillAnswered(h: BleClientHarness) {
        val reply = JSONObject(String(h.client.sendRequest(PING), Charsets.UTF_8))
        assertTrue(reply.getJSONObject("result").getBoolean("ok"))
        assertEquals(String(PING), String(h.receivedRequests.single()))
    }

    private class OversizedHandler : PhoneInitiatedRequestHandler {
        override suspend fun handle(
            request: ByteArray,
            binding: SessionBindingProvider,
            peerPublicKeyHex: String?
        ): ByteArray = ByteArray(LARGEST_PLAINTEXT + 1) { 'a'.code.toByte() }
    }
}
