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
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * [XKeyGattService.requestDeviceAttestation], the check of a desktop that is
 * already connected: only a quote that verifies under the key its enrollment
 * proved is recorded, and the setting that asks for a recent check follows it.
 *
 * The service is built without `create()`. The connected desktop is a
 * [ScriptedMessageSender] on a mocked [TcpHsmServer]; the stores are real ones.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DesktopCheckServiceTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var service: XKeyGattService
    private lateinit var sender: ScriptedMessageSender
    private val desktop = EnrolledDesktop(TEST_PEER_KEY_HEX)

    @Before
    fun setUp() {
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } returns noEnterprisePolicy()
        service = Robolectric.buildService(XKeyGattService::class.java).get()

        val router = BidirectionalMessageRouter(mockk<RequestHandler>())
        sender = ScriptedMessageSender(router).apply { confirmedPeer = TEST_PEER_KEY_HEX }
        put("tcpHsmServer", mockk<TcpHsmServer> {
            every { connectedDesktop(any()) } returns ConnectedDesktop(TEST_PEER_KEY_HEX, sender, router)
            every { confirmedPeerKeyHex() } answers { sender.confirmedPeer }
        })
        put("requestHandler", mockk<RequestHandler> {
            every { getConnectedDevicePublicKeyHex() } returns TEST_PEER_KEY_HEX
        })
        put("pairedDeviceRepository", desktop.paired)
        put("enrolledDeviceRepository", desktop.enrolled)
    }

    private fun put(field: String, value: Any) =
        XKeyGattService::class.java.getDeclaredField(field).apply { isAccessible = true }.set(service, value)

    /** The desktop answers a request's params with what [result] makes of them. */
    private fun answerWith(result: (JSONObject) -> JSONObject) = sender.replyWith { request ->
        """{"id":${request.id},"result":${result(request.params!!)}}"""
    }

    private suspend fun check() = service.requestDeviceAttestation(TEST_PEER_KEY_HEX)

    @Test
    fun `a quote that verifies under the enrolled key is recorded`() = runBlocking {
        desktop.enroll()
        answerWith { desktop.quoteFor(it) }

        val result = check()

        assertEquals(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, sender.sent.single().method)
        assertTrue("result: $result", result is AttestationResult.Verified)
        assertEquals((result as AttestationResult.Verified).verifiedAt, desktop.stored.lastAttestationTime)
        assertEquals("tpm", desktop.stored.securityLevel)
    }

    @Test
    fun `an answer that is not a valid quote is not verified and removes an earlier check`() = runBlocking {
        desktop.enroll()
        EnrolledDesktop.REJECTED.forEach { (what, case) ->
            desktop.recordCheck()
            answerWith { case.second(desktop, it) }

            val result = check()

            assertTrue("$what: $result", result is AttestationResult.NotVerified)
            assertTrue("$what: $result", (result as AttestationResult.NotVerified).detail!!.contains(case.first))
            assertNull(what, desktop.stored.lastAttestationTime)
        }
    }

    @Test(timeout = 20_000)
    fun `a result that is not an object is not verified and removes the earlier check`() = runBlocking {
        desktop.enroll()
        for (result in listOf("\"text\"", "[1]")) {
            desktop.recordCheck()
            sender.succeedWith(result)

            val outcome = check()

            assertEquals(
                "$result: $outcome",
                R.string.desktop_check_quote_rejected,
                (outcome as? AttestationResult.NotVerified)?.reasonRes
            )
            assertNull(result, desktop.stored.lastAttestationTime)
        }
    }

    /** The error is an answer about the request, whatever its form, and not a quote. */
    @Test(timeout = 20_000)
    fun `a malformed error is a failure and leaves an earlier check as it was`() = runBlocking {
        desktop.enroll()
        desktop.recordCheck()
        val before = desktop.stored
        sender.replyWith { request -> """{"id":${request.id},"error":"broken"}""" }

        assertTrue(check() is AttestationResult.Failure)
        assertEquals(before, desktop.stored)
    }

    @Test
    fun `a desktop that never enrolled is not verified and is asked nothing`() = runBlocking {
        val before = desktop.stored

        assertEquals(AttestationResult.NotVerified(R.string.desktop_check_not_enrolled), check())
        assertTrue(sender.sent.isEmpty())
        assertEquals(before, desktop.stored)
    }

    @Test
    fun `a server that is configured is the authority also with trusted computing switched off`() = runBlocking {
        desktop.enroll()
        desktop.recordCheck()
        val before = desktop.stored
        val settings = TrustedComputingSettingsRepository(service)
        val earlier = settings.getSettings()
        settings.updateSettings(
            earlier.copy(
                enabled = false,
                caSource = CertificateAuthoritySource.XKMS,
                xkmsEndpoint = "https://xkms.example.com"
            )
        )
        try {
            assertEquals(AttestationResult.NotVerified(R.string.desktop_check_server_configured), check())
            assertTrue(sender.sent.isEmpty())
            assertEquals(before, desktop.stored)
        } finally {
            settings.updateSettings(earlier)
        }
    }

    /** The same store behind the real request handler. */
    @Test
    fun `a request that needs a recent check is served after a verified one and refused after a rejected one`() =
        runBlocking {
            desktop.enroll()
            desktop.paired.updateDeviceSettings(
                TEST_PEER_KEY_HEX, requireAttestationForKeyUse = true, requireAttestationForKeyAttestation = false,
                attestationGracePeriodMinutes = 60
            )
            val handler = RequestHandler(
                context = RuntimeEnvironment.getApplication(),
                keystoreManager = mockk(relaxed = true),
                biometricLauncher = null,
                sessionAuthManager = null,
                pairedDeviceRepository = desktop.paired,
                pinManager = mockk(relaxed = true),
                trustedComputingSettings = { TrustedComputingSettingsData() }
            )
            suspend fun errorCode(): Int? {
                val binding =
                    SessionBindingProvider { SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0)) }
                val request =
                    """{"id":1,"method":"${MethodNames.LOCAL_GET_PUBLIC_KEY}","params":{"keyId":"k","format":"der"}}"""
                val served = RequestHandler.servedConnection(binding, TEST_PEER_KEY_HEX, "test:connection")
                val response = withContext(served) {
                    JSONObject(String(handler.handleRawRequest(request.toByteArray()), Charsets.UTF_8))
                }
                return response.optJSONObject("error")?.getInt("code")
            }
            assertEquals("before any check", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, errorCode())

            answerWith { desktop.quoteFor(it) }
            check()
            assertNotEquals("after a verified check", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, errorCode())

            answerWith { desktop.quoteFor(it, from = EnrolledDesktop.otherTpm) }
            check()
            assertEquals("after a rejected quote", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, errorCode())
        }

    @Test
    fun `a desktop that refuses is a failure and leaves an earlier check as it was`() = runBlocking {
        desktop.enroll()
        desktop.recordCheck()
        sender.failWith(ErrorCodes.METHOD_NOT_FOUND, "method not supported")
        val before = desktop.stored

        val result = check()

        assertTrue("result: $result", (result as AttestationResult.Failure).reason.contains("method not supported"))
        assertEquals(before, desktop.stored)
    }

    /** The request goes only to the connection the desktop is confirmed on. */
    @Test
    fun `a desktop whose connection is no longer confirmed is a failure and is asked nothing`() = runBlocking {
        desktop.enroll()
        desktop.recordCheck()
        val before = desktop.stored
        sender.confirmedPeer = null

        assertTrue(check() is AttestationResult.Failure)
        assertTrue(sender.sent.isEmpty())
        assertEquals(before, desktop.stored)
    }

    @Test
    fun `a desktop that is not the connected one is a failure and is asked nothing`() = runBlocking {
        assertTrue(service.requestDeviceAttestation("ab".repeat(32)) is AttestationResult.Failure)
        assertTrue(sender.sent.isEmpty())
    }

    @Test
    fun `a cancelled request is passed on, not reported as a failure`() = runBlocking {
        desktop.enroll()
        sender.replyWith { throw CancellationException("the screen was left") }

        val thrown = runCatching { check() }.exceptionOrNull()

        assertTrue("thrown: $thrown", thrown is CancellationException)
    }

    /** What the general catch sees when the wrapping happens before the check itself. */
    @Test
    fun `a wrapped cancellation gives no result`() = runBlocking {
        val results = mutableListOf<AttestationResult>()

        launch {
            val job = this
            put("tcpHsmServer", mockk<TcpHsmServer> {
                every { connectedDesktop(any()) } answers {
                    job.cancel()
                    throw IllegalStateException("wrapped", CancellationException("the screen was left"))
                }
            })
            results += check()
        }.join()

        assertEquals(emptyList<AttestationResult>(), results)
    }
}
