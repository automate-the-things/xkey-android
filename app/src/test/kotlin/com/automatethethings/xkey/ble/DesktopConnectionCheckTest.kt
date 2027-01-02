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
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.protocol.AttestationHelper
import com.automatethethings.xkey.protocol.AttestationHelper.AttestationResult
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.SessionBinding
import com.automatethethings.xkey.protocol.SessionBindingProvider
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.ConnectedDesktop
import com.automatethethings.xkey.remote.DesktopPeerSession
import com.automatethethings.xkey.remote.DesktopSessions
import com.automatethethings.xkey.remote.DesktopTransport
import com.automatethethings.xkey.remote.RemoteKeyClient
import com.automatethethings.xkey.remote.ScriptedMessageSender
import com.automatethethings.xkey.remote.TEST_PEER_KEY_HEX
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

/**
 * [DesktopConnectionCheck]: a paired desktop whose recorded check is too old is
 * checked once when it connects.
 *
 * The check, the stores, the request handler and the published session are the
 * real ones; only the two transports are [ScriptedMessageSender]s, so whatever
 * a desktop is asked is counted there. The observer runs on the test's own
 * thread: once it has read a session ([sessionsRead]), it has either finished
 * with it or waits for a check, which [checks] then counts.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DesktopConnectionCheckTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val desktop = EnrolledDesktop(TEST_PEER_KEY_HEX)
    private lateinit var handler: RequestHandler
    private lateinit var ble: Link
    private lateinit var tcp: Link

    /** One transport: its router, the desktop behind it, and its place among the live ones. */
    private inner class Link {
        val router = BidirectionalMessageRouter(handler)
        val sender = ScriptedMessageSender(router)

        val transport get() =
            DesktopTransport(ConnectedDesktop(TEST_PEER_KEY_HEX, sender, router), true, sender.confirmedPeer)

        /** A new connection, with the desktop confirmed on it. */
        fun connect() {
            sender.connection = Any()
            sender.confirmedPeer = TEST_PEER_KEY_HEX
        }

        fun answerWithQuote(from: com.automatethethings.xkey.crypto.SoftwareTpm = desktop.tpm) =
            sender.replyWith { """{"id":${it.id},"result":${desktop.quoteFor(it.params!!, from)}}""" }

        /** Answers the last request now, with a quote that verifies. */
        suspend fun answerLate() {
            val request = sender.lastRequest
            router.processMessage(
                """{"id":${request.id},"result":${desktop.quoteFor(request.params!!)}}""".toByteArray()
            )
        }
    }

    private var live: List<Link> = emptyList()
    private var sessions = newSessions()
    private val tracker = DesktopSessionTracker { sessions.client() }

    private var server = false
    private val helper = AttestationHelper({ desktop.paired }, { desktop.enrolled }, { server }, { PhonePolicy.PCR_BANKS })
    private var ask: suspend (DesktopPeerSession) -> AttestationResult = { session ->
        val requester = EnrollmentRequester { method, params -> session.client.requestResult(method, params) }
        helper.checkDesktop(session.peerPublicKeyHex, requester)
    }
    private var lookup: (String) -> DeviceLookup = { desktop.paired.lookupDevice(it) }

    private var sessionsRead = 0
    private var checks = 0
    private val check = DesktopConnectionCheck(
        published = tracker.session,
        currentSession = { sessions.session().also { sessionsRead++ } },
        lookup = { lookup(it) },
        checkNow = { device, check ->
            checks++
            handler.checkDesktopNow(device, check)
        },
        ask = { ask(it) }
    )

    @Before
    fun setUp() {
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(any()) } returns noEnterprisePolicy()
        handler = RequestHandler(
            context = RuntimeEnvironment.getApplication(),
            keystoreManager = mockk(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = desktop.paired,
            pinManager = mockk(relaxed = true),
            trustedComputingSettings = { TrustedComputingSettingsData() }
        )
        ble = Link()
        tcp = Link()
    }

    /** Runs [test] with the observer started and no desktop connected. */
    private fun observing(test: suspend CoroutineScope.() -> Unit) = runBlocking {
        val observer = launch { check.run() }
        test()
        assertTrue("the observer still runs", observer.isActive)
        observer.cancelAndJoin()
    }

    private fun newSessions() = DesktopSessions { live.map { it.transport } }

    /** Makes [links] the live transports, in the service's order, and publishes the active one. */
    private fun publish(vararg links: Link) {
        live = links.toList()
        tracker.refresh()
    }

    /** Connects [link] alone and waits until the observer has looked at its session. */
    private suspend fun connect(link: Link) {
        link.connect()
        publishAndAwait(link)
    }

    private suspend fun publishAndAwait(vararg links: Link) {
        val before = sessionsRead
        publish(*links)
        until { sessionsRead > before }
    }

    private suspend fun awaitFinished(link: Link) = until { check.hasFinishedWith(link.sender.connection) }

    /** Lets the others run until [condition] holds; the test's own time limit ends one that never does. */
    private suspend fun until(condition: () -> Boolean) {
        while (!condition()) yield()
    }

    private fun waiters() = handler.desktopCheckWaitersForTest(TEST_PEER_KEY_HEX)

    private fun methodsSent(link: Link) = link.sender.sent.map { it.method }

    /** What the observer logged; a check's line is written before its connection is finished with. */
    private fun logged() = ShadowLog.getLogsForTag("DesktopConnectionCheck").map { it.msg }

    private fun enrolledWithStaleCheck() {
        desktop.enroll()
        desktop.recordCheck()
        assertFalse("the recorded check is too old", desktop.stored.hasCheckWithinAcceptedAge())
    }

    @Test(timeout = 20_000)
    fun `a connected desktop with a stale check is asked once`() = observing {
        enrolledWithStaleCheck()
        tcp.answerWithQuote()

        connect(tcp)
        awaitFinished(tcp)

        assertEquals(listOf(MethodNames.REMOTE_GET_ATTESTATION_QUOTE), methodsSent(tcp))
        assertTrue("the verified answer is recorded", desktop.stored.hasCheckWithinAcceptedAge())
        assertEquals("tpm", desktop.stored.securityLevel)
        assertEquals(listOf("The check of the connected desktop: verified"), logged())
    }

    @Test(timeout = 20_000)
    fun `a desktop enrolled with no check yet is asked once`() = observing {
        desktop.enroll()
        tcp.answerWithQuote()

        connect(tcp)
        awaitFinished(tcp)

        assertEquals(1, tcp.sender.sent.size)
        assertTrue(desktop.stored.hasCheckWithinAcceptedAge())
    }

    @Test(timeout = 20_000)
    fun `a connected desktop with a recent check is asked nothing`() = observing {
        desktop.enroll()
        desktop.recordCheck(recordedCheckDate(minutes = 1))
        val before = desktop.stored

        connect(tcp)

        assertTrue("nothing was due", check.hasFinishedWith(tcp.sender.connection))
        assertEquals(0, checks)
        assertTrue(tcp.sender.sent.isEmpty())
        assertEquals(before, desktop.stored)
    }

    @Test(timeout = 20_000)
    fun `a desktop with no completed ceremony is asked nothing`() = observing {
        val before = desktop.stored

        connect(tcp)
        awaitFinished(tcp)

        assertTrue(tcp.sender.sent.isEmpty())
        assertEquals(before, desktop.stored)
    }

    @Test(timeout = 20_000)
    fun `with a server configured nothing is asked`() = observing {
        enrolledWithStaleCheck()
        server = true
        val before = desktop.stored

        connect(tcp)
        awaitFinished(tcp)

        assertTrue(tcp.sender.sent.isEmpty())
        assertEquals(before, desktop.stored)
    }

    @Test(timeout = 20_000)
    fun `a peer that is not paired or not confirmed is asked nothing`() = observing {
        enrolledWithStaleCheck()
        tcp.connect()
        tcp.sender.confirmedPeer = null
        publishAndAwait(tcp)
        assertFalse("nothing is known of the connection yet", check.hasFinishedWith(tcp.sender.connection))

        desktop.paired.removeDevice(TEST_PEER_KEY_HEX)
        connect(tcp)

        assertEquals(0, checks)
        assertTrue(tcp.sender.sent.isEmpty())
    }

    @Test(timeout = 20_000)
    fun `a rejected quote removes the recorded check and keeps the connection`() = observing {
        enrolledWithStaleCheck()
        tcp.answerWithQuote(from = EnrolledDesktop.otherTpm)

        connect(tcp)
        val client = tracker.session.value
        awaitFinished(tcp)

        assertNull(desktop.stored.lastAttestationTime)
        assertTrue(desktop.stored.hasRejectedCheck)
        assertNotNull("the reason is stored", desktop.stored.lastRejectedCheckReason)
        tracker.refresh()
        assertNotNull(client)
        assertSame("the session is still the published one", client, tracker.session.value)
        tcp.sender.succeedWith("""{"served":true}""")
        assertTrue(client!!.requestResult("remote.test", JSONObject()).getBoolean("served"))
    }

    @Test(timeout = 20_000)
    fun `no answer and an error leave the recorded check as it was`() = observing {
        enrolledWithStaleCheck()
        val before = desktop.stored
        tcp.sender.failWith(ErrorCodes.METHOD_NOT_FOUND, "method not supported")
        connect(tcp)
        awaitFinished(tcp)

        tcp.sender.replyWith { throw java.io.IOException("the link is dead") }
        connect(tcp)
        awaitFinished(tcp)

        assertEquals("each connection is asked once", 2, tcp.sender.sent.size)
        assertEquals(before, desktop.stored)
    }

    @Test(timeout = 20_000)
    fun `a connection that ends cancels its check`() = observing {
        enrolledWithStaleCheck()
        val before = desktop.stored
        connect(tcp)
        until { tcp.sender.sent.size == 1 }
        assertEquals(1, waiters())

        publish()
        until { waiters() == 0 }
        tcp.answerLate()

        assertFalse("a cancelled check is no outcome", check.hasFinishedWith(tcp.sender.connection))
        assertEquals("a late answer is not recorded", before, desktop.stored)
    }

    @Test(timeout = 20_000)
    fun `no second check runs while the connection stays`() = observing {
        val answers = mapOf<String, () -> Unit>(
            "a verified one" to { tcp.answerWithQuote() },
            "a rejected one" to { tcp.answerWithQuote(from = EnrolledDesktop.otherTpm) },
            "an error" to { tcp.sender.failWith(ErrorCodes.INTERNAL_ERROR, "no") }
        )
        answers.forEach { (what, answer) ->
            enrolledWithStaleCheck()
            answer()
            tcp.sender.sent.clear()
            connect(tcp)
            awaitFinished(tcp)
            desktop.recordCheck()

            // A state change with nothing new, then the same connection published once more.
            tracker.refresh()
            sessions = newSessions()
            publishAndAwait(tcp)

            assertEquals("after $what", 1, tcp.sender.sent.size)
            assertEquals("after $what", 0, waiters())
        }
        assertEquals(answers.size, checks)
    }

    @Test(timeout = 20_000)
    fun `a connection that becomes active again is not asked again`() = observing {
        enrolledWithStaleCheck()
        tcp.answerWithQuote()
        connect(tcp)
        awaitFinished(tcp)
        val first = tracker.session.value
        val connection = sessions.session()!!.connection

        ble.connect()
        publishAndAwait(ble, tcp)
        assertTrue("the check of a moment ago is enough", check.hasFinishedWith(ble.sender.connection))
        desktop.recordCheck()
        assertFalse(desktop.stored.hasCheckWithinAcceptedAge())
        // The client is held weakly, so a transport served again can have a new one.
        sessions = newSessions()
        publishAndAwait(tcp)

        assertNotSame(first, tracker.session.value)
        assertSame(connection, sessions.session()!!.connection)
        assertEquals(1, checks)
        assertEquals(1, tcp.sender.sent.size)
        assertTrue(ble.sender.sent.isEmpty())

        // A new connection of the same transport is another one.
        connect(tcp)
        awaitFinished(tcp)
        assertEquals(2, tcp.sender.sent.size)
    }

    @Test(timeout = 20_000)
    fun `a check cancelled by another transport is made when its connection is active again`() = observing {
        enrolledWithStaleCheck()
        connect(tcp)
        until { tcp.sender.sent.size == 1 }

        ble.sender.failWith(ErrorCodes.METHOD_NOT_FOUND, "method not supported")
        ble.connect()
        publish(ble, tcp)
        awaitFinished(ble)
        assertEquals(1, ble.sender.sent.size)
        assertFalse(check.hasFinishedWith(tcp.sender.connection))

        tcp.answerWithQuote()
        publish(tcp)
        awaitFinished(tcp)

        assertEquals(2, tcp.sender.sent.size)
        assertTrue(desktop.stored.hasCheckWithinAcceptedAge())
    }

    /** An operation of the desktop that needs a check, on a connection that can make [ownCheck]. */
    private suspend fun operationErrorCode(ownCheck: suspend () -> AttestationResult): Int? {
        val binding =
            SessionBindingProvider { SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0)) }
        val request =
            """{"id":1,"method":"${MethodNames.LOCAL_GET_PUBLIC_KEY}","params":{"keyId":"k","format":"der"}}"""
        val served =
            RequestHandler.servedConnection(binding, TEST_PEER_KEY_HEX, "test:connection", checkDesktop = ownCheck)
        val response = withContext(served) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray()), Charsets.UTF_8))
        }
        return response.optJSONObject("error")?.getInt("code")
    }

    private fun requireCheckForKeyUse() = desktop.paired.updateDeviceSettings(
        TEST_PEER_KEY_HEX, requireAttestationForKeyUse = true, requireAttestationForKeyAttestation = false,
        attestationGracePeriodMinutes = 60
    )

    @Test(timeout = 20_000)
    fun `an operation waits for the check of its connection`() = observing {
        enrolledWithStaleCheck()
        requireCheckForKeyUse()
        // Each round has its own connection; the first check verifies, the second is rejected.
        for (verifies in listOf(true, false)) {
            desktop.recordCheck()
            tcp.sender.sent.clear()
            tcp.sender.neverReply()
            connect(tcp)
            until { tcp.sender.sent.size == 1 }
            val session = sessions.session()!!
            val operation = async { operationErrorCode { ask(session) } }
            until { waiters() == 2 }

            if (verifies) tcp.answerLate() else tcp.router.processMessage(
                """{"id":${tcp.sender.lastRequest.id},"result":{}}""".toByteArray()
            )

            val refused = operation.await() == ErrorCodes.DEVICE_ATTESTATION_REQUIRED
            awaitFinished(tcp)
            assertEquals("refused, verifies: $verifies", !verifies, refused)
            assertEquals("one request for both", 1, tcp.sender.sent.size)
        }
    }

    @Test(timeout = 20_000)
    fun `another transport that takes over does not end the check an operation waits for`() = observing {
        enrolledWithStaleCheck()
        requireCheckForKeyUse()
        connect(tcp)
        until { tcp.sender.sent.size == 1 }
        val operation = async { operationErrorCode { AttestationResult.Failure("not joined") } }
        until { waiters() == 2 }

        publish()
        until { waiters() == 1 }
        tcp.answerLate()

        assertNotEquals(ErrorCodes.DEVICE_ATTESTATION_REQUIRED, operation.await())
        assertTrue(desktop.stored.hasCheckWithinAcceptedAge())
    }

    /** An operation's check can be recorded between the read of the record and the start of this one. */
    @Test(timeout = 20_000)
    fun `a check recorded a moment ago is not made again`() = observing {
        enrolledWithStaleCheck()
        lookup = { peer ->
            desktop.paired.lookupDevice(peer).also {
                if (checks == 0) desktop.recordCheck(recordedCheckDate(minutes = 0))
            }
        }

        connect(tcp)
        awaitFinished(tcp)

        assertEquals(1, checks)
        assertTrue(tcp.sender.sent.isEmpty())
        assertEquals(
            listOf("The check of the connected desktop: not needed, a recent one is recorded"),
            logged()
        )
    }

    @Test(timeout = 20_000)
    fun `a check that fails in any way does not end the observer`() = observing {
        enrolledWithStaleCheck()
        val realAsk = ask
        val thrown = listOf(
            IllegalStateException("broken"),
            CancellationException("the check's own"),
            IllegalStateException("wrapped", CancellationException("the check's own"))
        )
        for (failure in thrown) {
            ask = { throw failure }
            connect(tcp)
            awaitFinished(tcp)
        }

        // A record that cannot be read decides nothing for the connection.
        val realLookup = lookup
        for (broken in listOf<(String) -> DeviceLookup>(
            { DeviceLookup.Unreadable(IllegalStateException("broken")) },
            { throw IllegalStateException("broken") }
        )) {
            lookup = broken
            connect(tcp)
            assertFalse(check.hasFinishedWith(tcp.sender.connection))
        }

        lookup = realLookup
        ask = realAsk
        tcp.answerWithQuote()
        connect(tcp)
        awaitFinished(tcp)

        assertEquals("only the last connection was asked", 1, tcp.sender.sent.size)
        assertTrue(desktop.stored.hasCheckWithinAcceptedAge())
    }
}
