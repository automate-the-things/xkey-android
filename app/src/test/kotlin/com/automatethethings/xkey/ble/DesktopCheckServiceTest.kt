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
package com.automatethethings.xkey.ble

import android.app.Application
import com.automatethethings.xkey.R
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.enterprise.appliedPolicy
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.enterprise.policyOf
import com.automatethethings.xkey.policy.PhonePolicy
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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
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
 * It and the operations of that desktop wait for one check. Also
 * [XKeyGattService.observeDesktopConnections], the check when a desktop connects.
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
    private lateinit var handler: RequestHandler
    private lateinit var router: BidirectionalMessageRouter
    private lateinit var sender: ScriptedMessageSender
    private val desktop = EnrolledDesktop(TEST_PEER_KEY_HEX)

    @Before
    fun setUp() {
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } returns noEnterprisePolicy()
        service = Robolectric.buildService(XKeyGattService::class.java).get()

        handler = RequestHandler(
            context = RuntimeEnvironment.getApplication(),
            keystoreManager = mockk(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = desktop.paired,
            pinManager = mockk(relaxed = true),
            trustedComputingSettings = { TrustedComputingSettingsData() }
        )
        handler.setConnectedDevicePublicKeyHex(TEST_PEER_KEY_HEX)
        router = BidirectionalMessageRouter(handler)
        sender = ScriptedMessageSender(router).apply { confirmedPeer = TEST_PEER_KEY_HEX }
        put("tcpHsmServer", mockk<TcpHsmServer> {
            every { connectedDesktop(any()) } returns ConnectedDesktop(TEST_PEER_KEY_HEX, sender, router)
            every { confirmedPeerKeyHex() } answers { sender.confirmedPeer }
        })
        put("requestHandler", handler)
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

    @Test
    fun `a desktop whose PCR bank the policy does not allow is not verified and is asked nothing`() = runBlocking {
        every { enterprisePolicyFlow(any()) } returns
            policyOf(appliedPolicy(PhonePolicy(allowedPcrBanks = setOf("sha384"))))
        desktop.enroll()
        desktop.recordCheck()
        answerWith { desktop.quoteFor(it) }

        val result = check()

        val detail = "quote bank sha256 is not allowed by the policy (allowed: sha384)"
        assertEquals(AttestationResult.NotVerified(R.string.desktop_check_quote_rejected, detail), result)
        assertTrue("nothing is asked", sender.sent.isEmpty())
        assertNull("no check is left", desktop.stored.lastAttestationTime)
        assertEquals(detail, desktop.stored.lastRejectedCheckReason)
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
            assertEquals("before any check", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, errorCode())

            answerWith { desktop.quoteFor(it) }
            check()
            assertNotEquals("after a verified check", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, errorCode())

            answerWith { desktop.quoteFor(it, from = EnrolledDesktop.otherTpm) }
            check()
            assertEquals("after a rejected quote", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, errorCode())
        }

    /** An operation the desktop asks for on a connection that can make [check]. Returns its error's code. */
    private suspend fun errorCode(check: (suspend () -> AttestationResult)? = null): Int? {
        val binding =
            SessionBindingProvider { SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0)) }
        val request =
            """{"id":1,"method":"${MethodNames.LOCAL_GET_PUBLIC_KEY}","params":{"keyId":"k","format":"der"}}"""
        val served =
            RequestHandler.servedConnection(binding, TEST_PEER_KEY_HEX, "test:connection", checkDesktop = check)
        val response = withContext(served) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray()), Charsets.UTF_8))
        }
        return response.optJSONObject("error")?.getInt("code")
    }

    private fun requireCheckForKeyUse(freshCheck: Boolean) = desktop.paired.updateDeviceSettings(
        TEST_PEER_KEY_HEX, requireAttestationForKeyUse = true, requireAttestationForKeyAttestation = false,
        attestationGracePeriodMinutes = 60, freshCheckForEveryOperation = freshCheck
    )

    /** Lets the others run until [condition] holds; the test's own time limit ends one that never does. */
    private suspend fun until(condition: () -> Boolean) {
        while (!condition()) yield()
    }

    @Test(timeout = 20_000)
    fun `a check that runs for an operation is the button's too`() = runBlocking {
        desktop.enroll()
        requireCheckForKeyUse(freshCheck = false)
        val outcome = CompletableDeferred<AttestationResult>()
        val operation = async { errorCode(outcome::await) }
        until { handler.desktopCheckWaitersForTest(TEST_PEER_KEY_HEX) == 1 }

        val button = async { check() }
        until { handler.desktopCheckWaitersForTest(TEST_PEER_KEY_HEX) == 2 }
        outcome.complete(AttestationResult.Verified(7L))

        assertEquals(AttestationResult.Verified(7L), button.await())
        assertNotEquals(ErrorCodes.DEVICE_ATTESTATION_REQUIRED, operation.await())
        assertTrue("the button asks nothing itself", sender.sent.isEmpty())
    }

    @Test(timeout = 20_000)
    fun `an operation waits for the check the button started`() = runBlocking {
        desktop.enroll()
        requireCheckForKeyUse(freshCheck = false)
        sender.neverReply()
        val button = async { check() }
        until { sender.sent.size == 1 }
        var ownChecks = 0
        val operation = async {
            errorCode {
                ownChecks++
                AttestationResult.Failure("not joined")
            }
        }
        until { handler.desktopCheckWaitersForTest(TEST_PEER_KEY_HEX) == 2 }

        val request = sender.sent.single()
        val quote = desktop.quoteFor(request.params!!)
        router.processMessage("""{"id":${request.id},"result":$quote}""".toByteArray())

        assertTrue(button.await() is AttestationResult.Verified)
        assertNotEquals(ErrorCodes.DEVICE_ATTESTATION_REQUIRED, operation.await())
        assertEquals(0, ownChecks)
    }

    @Test(timeout = 20_000)
    fun `with a fresh check at every operation the button makes its own`() = runBlocking {
        desktop.enroll()
        requireCheckForKeyUse(freshCheck = true)
        val outcome = CompletableDeferred<AttestationResult>()
        var started = false
        val operation = async {
            errorCode {
                started = true
                outcome.await()
            }
        }
        until { started }
        answerWith { desktop.quoteFor(it) }

        assertTrue(check() is AttestationResult.Verified)
        assertEquals("the button asks itself", 1, sender.sent.size)
        assertFalse("the operation still waits for its own", operation.isCompleted)

        outcome.complete(AttestationResult.NotVerified(1))
        assertEquals(ErrorCodes.DEVICE_ATTESTATION_REQUIRED, operation.await())
    }

    private fun refreshDesktopSession(of: XKeyGattService) {
        XKeyGattService::class.java.getDeclaredMethod("refreshDesktopSession").apply { isAccessible = true }.invoke(of)
    }

    @Test(timeout = 20_000)
    fun `a published session with a stale check is asked once by the service's observer`() = runBlocking {
        desktop.enroll()
        desktop.recordCheck()
        answerWith { desktop.quoteFor(it) }
        // The desktop asked is the session's own, not the one the request handler names.
        handler.setConnectedDevicePublicKeyHex("ab".repeat(32))
        val observer = service.observeDesktopConnections(this)

        refreshDesktopSession(service)
        until { desktop.stored.hasCheckWithinAcceptedAge() }
        refreshDesktopSession(service)
        until { handler.desktopCheckWaitersForTest(TEST_PEER_KEY_HEX) == 0 }

        assertEquals(MethodNames.REMOTE_GET_ATTESTATION_QUOTE, sender.sent.single().method)
        assertTrue("the observer goes on", observer.isActive)
        observer.cancelAndJoin()
    }

    /** The service's own start and stop, on a phone whose Bluetooth side is mocked. */
    @Test(timeout = 60_000)
    fun `the service observes the sessions from its start to its clean-up`() {
        desktop.enroll()
        desktop.recordCheck()
        answerWith { desktop.quoteFor(it) }
        val fixture = AdvertisingServiceFixture()
        try {
            fixture.prepareComponents()
            fixture.call("initializeComponents")
            fun connect() {
                sender.connection = Any()
                fixture.setField("requestHandler", handler)
                fixture.setField("pairedDeviceRepository", desktop.paired)
                fixture.setField("enrolledDeviceRepository", desktop.enrolled)
                // Last, since any connection state publishes the session from here on.
                fixture.setField("gattServer", fixture.gatt)
                refreshDesktopSession(fixture.service)
            }
            every { fixture.gatt.connectionState } returns MutableStateFlow(ConnectionState.Disconnected)
            every { fixture.gatt.confirmedPeerKeyHex() } answers { sender.confirmedPeer }
            every { fixture.gatt.connectedDesktop(any()) } returns ConnectedDesktop(TEST_PEER_KEY_HEX, sender, router)

            connect()
            fixture.await("the desktop was checked") { desktop.stored.hasCheckWithinAcceptedAge() }
            assertEquals(1, sender.sent.size)

            fixture.call("cleanupComponents")
            fixture.settle()
            desktop.recordCheck()
            connect()
            fixture.settle()

            assertNotNull("a session is published", fixture.service.desktopSession.value)
            assertEquals("and nobody follows it", 1, sender.sent.size)
        } finally {
            fixture.getField<BiometricActivityLauncher?>("biometricLauncher")?.unregister()
            fixture.close()
        }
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
