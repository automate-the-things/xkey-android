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

import android.app.Application
import com.automatethethings.xkey.R
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.protocol.AttestationHelper.AttestationResult
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.SessionBinding
import com.automatethethings.xkey.protocol.SessionBindingProvider
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.ConnectedDesktop
import com.automatethethings.xkey.remote.ScriptedMessageSender
import com.automatethethings.xkey.remote.TEST_PEER_KEY_HEX
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

/**
 * [XKeyGattService.requestDeviceAttestation], the check of a desktop that is
 * already connected: an answer that repeats the phone's nonce shows only that
 * the desktop answered, so it stores nothing and nothing calls it a check.
 *
 * The service is built without `create()`. The connected desktop is a
 * [ScriptedMessageSender] on a mocked [TcpHsmServer]; the paired-device store
 * is a real one.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DesktopCheckServiceTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var service: XKeyGattService
    private lateinit var sender: ScriptedMessageSender
    private lateinit var paired: PairedDeviceRepository

    @Before
    fun setUp() {
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } returns noEnterprisePolicy()
        service = Robolectric.buildService(XKeyGattService::class.java).get()

        val router = BidirectionalMessageRouter(mockk<RequestHandler>())
        sender = ScriptedMessageSender(router).apply { confirmedPeer = TEST_PEER_KEY_HEX }
        put("tcpHsmServer", mockk<TcpHsmServer> {
            every { connectedDesktop(any()) } returns ConnectedDesktop(TEST_PEER_KEY_HEX, sender, router)
            every { confirmedPeerKeyHex() } returns TEST_PEER_KEY_HEX
        })
        put("requestHandler", mockk<RequestHandler> {
            every { getConnectedDevicePublicKeyHex() } returns TEST_PEER_KEY_HEX
        })
        paired = PairedDeviceRepository(InMemorySharedPreferences())
        put("pairedDeviceRepository", paired)
        paired.addDevice(publicKeyHex = TEST_PEER_KEY_HEX, deviceName = "desk")
    }

    private fun put(field: String, value: Any) =
        XKeyGattService::class.java.getDeclaredField(field).apply { isAccessible = true }.set(service, value)

    private fun stored(): PairedDeviceData = paired.getDevice(TEST_PEER_KEY_HEX)!!

    /** The desktop repeats the nonce and reports a verified boot state about itself. */
    private fun answerWithTheNonce() = sender.replyWith { request ->
        val nonce = request.params!!.getString("nonce")
        """{"id":${request.id},"result":{"nonce":"$nonce","format":"tpm2","securityLevel":"tpm",""" +
            """"bootStateVerified":true,"bootHashHex":"deadbeef"}}"""
    }

    @Test
    fun `an answer that echoes the nonce is not verified and stores nothing`() = runBlocking {
        answerWithTheNonce()
        val before = stored()

        val result = service.requestDeviceAttestation(TEST_PEER_KEY_HEX)

        assertEquals(MethodNames.REMOTE_ATTEST_DEVICE, sender.lastRequest.method)
        assertEquals(AttestationResult.NotVerified(R.string.desktop_trust_answered_not_verified), result)
        assertEquals("the paired desktop's record is as it was", before, stored())
    }

    @Test
    fun `an answer that echoes the nonce leaves an earlier check as it was`() = runBlocking {
        paired.updateDeviceAttestation(TEST_PEER_KEY_HEX, "00", "tpm", bootStateVerified = false)
        answerWithTheNonce()
        val before = stored()

        service.requestDeviceAttestation(TEST_PEER_KEY_HEX)

        assertEquals(before, stored())
    }

    /** The same store behind the real request handler: the setting that asks for a recent check still refuses. */
    @Test
    fun `after such an answer a request that needs a recent check is refused`() = runBlocking {
        paired.updateDeviceSettings(
            TEST_PEER_KEY_HEX, requireAttestationForKeyUse = true, requireAttestationForKeyAttestation = false,
            attestationGracePeriodMinutes = 60
        )
        val handler = RequestHandler(
            context = RuntimeEnvironment.getApplication(),
            keystoreManager = mockk(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = paired,
            pinManager = mockk(relaxed = true),
            trustedComputingSettings = { TrustedComputingSettingsData() }
        )
        val binding = SessionBindingProvider { SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0)) }
        val request = """{"id":1,"method":"${MethodNames.LOCAL_GET_PUBLIC_KEY}","params":{"keyId":"k","format":"der"}}"""
        answerWithTheNonce()

        service.requestDeviceAttestation(TEST_PEER_KEY_HEX)

        val response = withContext(RequestHandler.servedConnection(binding, TEST_PEER_KEY_HEX, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray()), Charsets.UTF_8))
        }
        assertEquals(
            "response: $response",
            ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response.getJSONObject("error").getInt("code")
        )
    }

    @Test
    fun `no log line calls the answer verified, successful or completed`() = runBlocking {
        answerWithTheNonce()
        ShadowLog.clear()

        service.requestDeviceAttestation(TEST_PEER_KEY_HEX)

        val lines = ShadowLog.getLogs().mapNotNull { it.msg }
        assertTrue("the answer is logged; logged: $lines", lines.any { "tpm2" in it })
        assertEquals(
            emptyList<String>(),
            lines.filter { Regex("verified|succe|complete", RegexOption.IGNORE_CASE).containsMatchIn(it) }
        )
    }

    @Test
    fun `an answer with another nonce is a failure and stores nothing`() = runBlocking {
        val other = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 0x5A })
        sender.succeedWith("""{"nonce":"$other","format":"tpm2","securityLevel":"tpm"}""")
        val before = stored()

        assertTrue(service.requestDeviceAttestation(TEST_PEER_KEY_HEX) is AttestationResult.Failure)
        assertEquals(before, stored())
    }

    @Test
    fun `a desktop that refuses is a failure and stores nothing`() = runBlocking {
        sender.failWith(ErrorCodes.METHOD_NOT_FOUND, "method not supported")
        val before = stored()

        val result = service.requestDeviceAttestation(TEST_PEER_KEY_HEX)

        assertTrue("result: $result", (result as AttestationResult.Failure).reason.contains("method not supported"))
        assertEquals(before, stored())
    }

    @Test
    fun `a desktop that is not the connected one is a failure and is asked nothing`() = runBlocking {
        assertTrue(service.requestDeviceAttestation("ab".repeat(32)) is AttestationResult.Failure)
        assertTrue(sender.sent.isEmpty())
    }

    @Test
    fun `a cancelled request is passed on, not reported as a failure`() = runBlocking {
        sender.replyWith { throw CancellationException("the screen was left") }

        val thrown = runCatching { service.requestDeviceAttestation(TEST_PEER_KEY_HEX) }.exceptionOrNull()

        assertTrue("thrown: $thrown", thrown is CancellationException)
    }
}
