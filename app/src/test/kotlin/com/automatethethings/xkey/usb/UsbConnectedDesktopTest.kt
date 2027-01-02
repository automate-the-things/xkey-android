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
package com.automatethethings.xkey.usb

import android.content.Context
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import com.automatethethings.xkey.oath.OathCredentialEntity
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.SharePermission
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.remote.DesktopKeyShare
import com.automatethethings.xkey.remote.SessionSender
import com.automatethethings.xkey.remote.SharePermissionLedger
import com.automatethethings.xkey.remote.ShareSession
import com.automatethethings.xkey.remote.stubAndroidLog
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import com.automatethethings.xkey.transport.StreamSessionHarness
import com.automatethethings.xkey.ui.DesktopOathLinks
import com.automatethethings.xkey.ui.OathDesktopActions
import io.mockk.every
import io.mockk.mockk
import com.automatethethings.xkey.testing.ThreadWait
import com.automatethethings.xkey.testing.releaseMocks
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * A USB accessory is a desktop for the `remote.*` clients only while its
 * session is [UsbAccessoryState.Connected]: the server object outlives the
 * handshake, a refused open and the end of a session.
 */
class UsbConnectedDesktopTest {

    // The desktop peer's reads have no deadline of their own: withHarness
    // closes the harness's sockets once its hang guard passes, so a server
    // that never answers fails its own test on the test thread, and tearDown
    // releases the mocks on the thread that made them. No timeout rule: it
    // would run setUp and tearDown on a worker thread, and a worker stuck past
    // its deadline would keep its static mocks active.

    private lateinit var server: UsbAccessoryServer
    private lateinit var router: BidirectionalMessageRouter
    private var secretReads = 0

    @Before
    fun setUp() {
        stubAndroidLog()
        router = BidirectionalMessageRouter(mockk<RequestHandler>())
        server = UsbAccessoryServer(
            requestHandler = mockk(relaxed = true),
            messageRouter = router,
            // No system broadcasts in a JVM test: the attach watches nothing.
            detachWatcher = mockk<AccessoryDetachWatcher>(relaxed = true),
        )
    }

    @After
    fun tearDown() {
        try {
            server.disconnect()
        } finally {
            releaseMocks()
        }
    }

    /**
     * Runs [block] with a harness whose sockets close once
     * [ThreadWait.HANG_GUARD_MILLIS] has passed: a desktop read whose frame
     * never comes then ends with an IOException on this thread instead of
     * blocking it for good.
     */
    private suspend fun <T> withHarness(block: suspend CoroutineScope.(StreamSessionHarness) -> T): T {
        val harness = StreamSessionHarness()
        val guard = Executors.newSingleThreadScheduledExecutor()
        try {
            guard.schedule({ harness.close() }, ThreadWait.HANG_GUARD_MILLIS, TimeUnit.MILLISECONDS)
            return coroutineScope { block(harness) }
        } finally {
            guard.shutdownNow()
            guard.awaitTermination(ThreadWait.HANG_GUARD_MILLIS, TimeUnit.MILLISECONDS)
            harness.close()
        }
    }

    private fun actions() = OathDesktopActions(
        desktop = { server.connectedDesktop(router) },
        links = object : DesktopOathLinks {
            override fun get(peerKeyHex: String, oathId: String): String? = "desk-7"
            override fun put(peerKeyHex: String, oathId: String, desktopId: String) = Unit
        },
        secretOf = { _ -> secretReads++; ByteArray(10) }
    )

    private fun entity() = OathCredentialEntity(
        oathId = "GitHub:alice",
        oathType = "TOTP",
        algorithm = "SHA1",
        digits = 6,
        periodSeconds = 30,
        counter = 0,
        issuer = "GitHub",
        accountName = "alice",
        secretEncrypted = ByteArray(4),
        createdAt = 0L
    )

    private fun assertNoDesktop() = runTest {
        assertNull(server.connectedDesktop(router))
        val a = actions()
        assertFalse(a.isConnected())
        assertTrue(a.menuEntries(entity()).isEmpty())
        assertEquals(OathDesktopActions.Outcome.NotConnected, a.copyToDesktop(entity()))
        assertEquals(0, secretReads)
    }

    @Test
    fun `a disconnected server is no desktop`() {
        assertEquals(UsbAccessoryState.Disconnected, server.state.value)
        assertNoDesktop()
    }

    @Test
    fun `a refused accessory is no desktop`() {
        val usbManager = mockk<UsbManager>()
        val context = mockk<Context>()
        val accessory = mockk<UsbAccessory>(relaxed = true)
        every { context.getSystemService(Context.USB_SERVICE) } returns usbManager
        every { usbManager.openAccessory(accessory) } returns null

        server.connect(context, accessory)

        assertTrue(server.state.value is UsbAccessoryState.Error)
        assertNoDesktop()
    }

    @Test
    fun `an ended session is no desktop`() {
        server.disconnect()
        assertNoDesktop()
    }

    @Test
    fun `only a connected session with an authenticated peer is a desktop`() {
        for (state in listOf(
            UsbAccessoryState.Disconnected,
            UsbAccessoryState.Handshaking,
            UsbAccessoryState.Error("Failed to open USB accessory")
        )) {
            assertNull(state.toString(), server.connectedDesktop(state, PEER to bound, router))
        }
        assertNull(server.connectedDesktop(UsbAccessoryState.Connected("acc"), null, router))
        assertNull(server.connectedDesktop(UsbAccessoryState.Connected("acc"), PEER to bound, null))

        val desktop = server.connectedDesktop(UsbAccessoryState.Connected("acc"), PEER to bound, router)
        assertNotNull(desktop)
        assertEquals(PEER, desktop!!.peerKeyHex)
        assertTrue("the sender is the session's, never the server", desktop.sender === bound)
        assertTrue(desktop.router === router)
    }

    /**
     * The USB desktop is built from the stream session's bound sender: once
     * desktop A's connection is replaced by paired desktop B's, a send
     * captured for A fails and B receives nothing.
     */
    @Test
    fun `a send captured for desktop A fails once B replaces it and B receives nothing`() = runBlocking {
        withHarness { harness ->
            val a = harness.connectPaired()
            val captured = server.connectedDesktop(UsbAccessoryState.Connected("acc"), harness.pairing.boundSender(), router)
            assertEquals(a.publicKeyHex, captured!!.peerKeyHex)

            val b = harness.connectPaired()
            assertEquals(b.publicKeyHex, harness.pairing.boundSender()!!.first)
            // A is still paired: only the connection binding refuses its send.
            assertTrue(
                "A stays paired",
                harness.repo.getAllDevices().any { it.publicKeyHex == a.publicKeyHex },
            )

            try {
                captured.sender.sendEncryptedMessage(REQUEST)
                fail("a send captured for A must not go out once B replaced it")
            } catch (e: IOException) {
                // A's connection is no longer the session's.
            }
            b.assertNoFrame()
        }
    }

    /**
     * The service builds a share session from a fresh desktop lookup each
     * time and re-reads it on every [ShareSession.isCurrent]: lookups on one
     * live connection share one sender, so the session stays current until
     * another connection replaces it.
     */
    @Test
    fun `repeated lookups on one live connection give one share session`() = runBlocking {
        withHarness { harness ->
            fun desktop() = server.connectedDesktop(UsbAccessoryState.Connected("acc"), harness.pairing.boundSender(), router)
            fun shareSession(): ShareSession? = desktop()?.let { d ->
                ShareSession.of(listOf(ShareSession.Transport(d.sender, d.router))) { it.sameAs(shareSession()) }
            }
            harness.connectPaired()

            assertTrue("one connection, one sender", desktop()!!.sender === desktop()!!.sender)
            val first = shareSession()!!
            assertTrue("a second lookup is the same session", first.sameAs(shareSession()))
            assertTrue("the session stays current on an unchanged connection", first.isCurrent())

            harness.connectPaired()
            assertFalse("another connection is another session", first.isCurrent())
        }
    }

    /**
     * A key shared as the service shares it: the share session comes from one
     * desktop lookup, and every send re-checks it against a fresh lookup on
     * the same live connection. The `remote.sharePublicKey` request reaches
     * the desktop and its answer completes the share.
     */
    @Test
    fun `a key shared over one live connection reaches the desktop across lookups`() = runBlocking {
        withHarness { harness ->
            fun shareSession(): ShareSession? =
                server.connectedDesktop(UsbAccessoryState.Connected("acc"), harness.pairing.boundSender(), router)
                    ?.let { d -> ShareSession.of(listOf(ShareSession.Transport(d.sender, d.router))) { it.sameAs(shareSession()) } }
            val desktop = harness.connectPaired()
            val session = shareSession()!!
            assertEquals(desktop.publicKeyHex, session.peerPublicKeyHex)

            val key = KeyEntity(
                keyId = "k", keyType = "signing", algorithm = "EC", label = "label", keySizeBits = 256,
                sharingPolicy = SharingPolicyType.ALL_PEERS, source = "local"
            )
            val permission = SharePermission(
                mockk<KeySharingPolicyDao>(relaxed = true),
                harness.repo,
                com.automatethethings.xkey.storage.FakeKeyPolicyTables().store()
            )
            val outcome = async {
                DesktopKeyShare(session, 10_000).send(
                    SharePermissionLedger.baselineForTest(key.keyId), key, null, PEM, null, permission
                ) { key }
            }

            val request = withContext(Dispatchers.IO) { desktop.readEncrypted() }
            assertEquals(MethodNames.REMOTE_SHARE_PUBLIC_KEY, request.getString("method"))
            assertEquals("k", request.getJSONObject("params").getString("key_id"))
            router.processMessage(
                """{"jsonrpc":"2.0","id":${request.getLong("id")},"result":{"accepted":true,"import_id":"desk-k","backend":"software"}}"""
                    .toByteArray()
            )

            val sent = withTimeout(ThreadWait.HANG_GUARD_MILLIS) { outcome.await() }
            assertTrue(sent.toString(), sent is DesktopKeyShare.Outcome.Sent)
        }
    }

    private val bound = object : SessionSender {
        override suspend fun sendEncryptedMessage(data: ByteArray) = Unit
    }

    private companion object {
        const val PEER = "aa01"
        const val PEM = "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n"
        val REQUEST = """{"jsonrpc":"2.0","id":9,"method":"remote.oathAdd","params":{}}""".toByteArray()
    }
}
