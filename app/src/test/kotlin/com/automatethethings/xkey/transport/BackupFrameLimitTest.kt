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
package com.automatethethings.xkey.transport

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.ble.NoiseSession
import com.automatethethings.xkey.ble.NoiseTestKeyStore
import com.automatethethings.xkey.enterprise.withNoEnterprisePolicy
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.tcp.TcpHsmState
import com.automatethethings.xkey.tcp.stopAndAwaitStopped
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.io.Closeable
import java.io.File
import java.io.FilterInputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.Executors
import kotlin.random.Random
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A backup whose restore reply only just fits one encrypted frame is stored
 * and read back unchanged, through the real request handler and a real
 * encrypted session, and the connection serves the next request after it.
 */
class BackupFrameLimitTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var phone: FrameLimitPhone

    @Before
    fun setUp() {
        phone = FrameLimitPhone(tmp.root)
    }

    @After
    fun tearDown() {
        phone.close()
    }

    @Test
    fun `a backup just under the frame limit comes back unchanged over TCP`() =
        assertLargeBackupComesBack(phone.connectOverTcp())

    @Test
    fun `a backup just under the frame limit comes back unchanged over a USB stream`() =
        assertLargeBackupComesBack(phone.connectOverUsb())

    private fun assertLargeBackupComesBack(desktop: FrameLimitDesktop) {
        // What a restore reply carries besides the data, from a real small one.
        val small = Random(1).nextBytes(300)
        val overhead = backUpAndRestore(desktop, small).plaintextSize - encodedSize(small)
        val data = Random(2).nextBytes(largestDataSize(overhead))

        val restored = backUpAndRestore(desktop, data)

        assertTrue(
            "the restore reply is ${restored.plaintextSize} bytes, not just under the limit",
            restored.plaintextSize in 65_000..FRAME_PLAINTEXT_LIMIT
        )
        desktop.assertAnswersPing()
    }

    /** Stores [data], reads it back by its id and checks every byte; returns the restore reply. */
    private fun backUpAndRestore(desktop: FrameLimitDesktop, data: ByteArray): FrameLimitReply {
        val created = desktop.call(
            MethodNames.LOCAL_CREATE_BACKUP,
            JSONObject()
                .put("backup_data", Base64.getEncoder().encodeToString(data))
                .put("label", "large")
        ).result
        assertTrue(created.getBoolean("success"))
        val id = created.getString("backup_id")

        val restored = desktop.call(MethodNames.LOCAL_RESTORE_BACKUP, JSONObject().put("backup_id", id))

        assertEquals(id, restored.result.getString("backup_id"))
        assertArrayEquals(data, Base64.getDecoder().decode(restored.result.getString("backup_data")))
        return restored
    }

    /** The size of [data] as the JSON writer puts it in a reply, escapes included. */
    private fun encodedSize(data: ByteArray): Int =
        JSONObject.quote(Base64.getEncoder().encodeToString(data)).length

    /** The most data of [Random] seed 2 whose reply stays a few bytes under the limit. */
    private fun largestDataSize(overhead: Int): Int {
        // The margin covers created_at, which is shorter on a whole second.
        val room = FRAME_PLAINTEXT_LIMIT - overhead - 16
        var size = room / 4 * 3
        while (encodedSize(Random(2).nextBytes(size)) > room) size -= 3
        return size
    }
}

/** The most plaintext one encrypted frame carries: 65535 bytes less the 16-byte tag. */
internal const val FRAME_PLAINTEXT_LIMIT = 65_519

private const val TIMEOUT_MS = 10_000L

/** A reply as the desktop decrypted it. */
internal class FrameLimitReply(val plaintextSize: Int, val result: JSONObject)

/** A paired desktop that measures the plaintext of each reply. */
internal class FrameLimitDesktop(private val peer: DesktopPeer) {

    private var lastId = 0L

    /** Sends one request in one frame; the reply must answer it and carry a result. */
    fun call(method: String, params: JSONObject = JSONObject()): FrameLimitReply {
        val id = ++lastId
        val request = JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", id)
            .put("method", method)
            .put("params", params)
        peer.send(peer.noise.encrypt(request.toString().toByteArray()))
        val plaintext = peer.noise.decrypt(peer.read())
        val reply = JSONObject(String(plaintext, Charsets.UTF_8))
        assertFalse("$method was answered with ${reply.opt("error")}", reply.has("error"))
        assertEquals(id, reply.getLong("id"))
        return FrameLimitReply(plaintext.size, reply.getJSONObject("result"))
    }

    /** The connection still serves an ordinary request. */
    fun assertAnswersPing() {
        assertTrue(call(MethodNames.PING).result.getBoolean("pong"))
    }
}

/**
 * The phone's side of a frame limit test: a real [RequestHandler] whose stores
 * are under [root], reached over a real encrypted session. The one place these
 * tests build a session. Made on the test thread, in a class with the
 * [ReleaseMocks] rule.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal class FrameLimitPhone(root: File) : Closeable {

    val context: Context
    private val handler: RequestHandler
    private val pairedDevices = PairedDeviceRepository(InMemorySharedPreferences())
    private val mainThread = Executors.newSingleThreadExecutor()
    private val connections = ServedConnections()
    private val desktops = mutableListOf<DesktopPeer>()
    private var tcpServer: TcpHsmServer? = null

    init {
        NoiseTestKeyStore.install()
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>(), any()) } returns 0
        every { Log.i(any(), any<String>(), any()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)
        Dispatchers.setMain(mainThread.asCoroutineDispatcher())

        context = mockk(relaxed = true)
        every { context.filesDir } returns root
        every { context.applicationContext } returns context
        every { context.getDir(any(), any()) } answers { File(root, firstArg<String>()).apply { mkdirs() } }
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        handler = RequestHandler(
            context = context,
            keystoreManager = mockk(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).withNoEnterprisePolicy()
        // The app lock starts locked, and locked it refuses these requests.
        unlockAppLockForTest()
    }

    /** A paired desktop on a [TcpHsmServer] listening on loopback. */
    fun connectOverTcp(): FrameLimitDesktop = runBlocking {
        val server = TcpHsmServer(requestHandler = handler, pairedDeviceRepository = pairedDevices)
        tcpServer = server
        val port = ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { it.localPort }
        server.start(context, port)
        withTimeout(TIMEOUT_MS) { server.state.first { it is TcpHsmState.Listening } }
        val peer = pairedPeer(port)
        peer.handshake()
        withTimeout(TIMEOUT_MS) { server.state.first { it is TcpHsmState.Connected } }
        FrameLimitDesktop(peer)
    }

    /**
     * A paired desktop on a [StreamPairingSession] labelled USB, whose input
     * returns a frame in pieces, as USB bulk transfers do. The accessory
     * file descriptor itself needs a device and is not part of this.
     */
    fun connectOverUsb(): FrameLimitDesktop = runBlocking {
        val session = StreamPairingSession(
            requestHandler = handler,
            messageRouter = null,
            pairingCallback = null,
            pairedDeviceRepository = pairedDevices,
            transportLabel = "USB"
        )
        connections.track(session)
        val connected = CompletableDeferred<Unit>()
        val peer = ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { listener ->
            pairedPeer(listener.localPort).also {
                val accepted = connections.track(listener.accept())
                connections.scope.launch {
                    accepted.use {
                        runCatching {
                            session.serve(
                                input = BulkTransferInput(accepted.getInputStream()),
                                output = accepted.getOutputStream(),
                                noiseSession = NoiseSession().also { it.loadStaticKey(context) },
                                connectionId = "usb:desktop",
                                isActive = { !accepted.isClosed },
                                onConnected = { connected.complete(Unit) }
                            )
                        }
                    }
                }
            }
        }
        peer.handshake()
        withTimeout(TIMEOUT_MS) { connected.await() }
        FrameLimitDesktop(peer)
    }

    private fun pairedPeer(port: Int): DesktopPeer {
        val socket = Socket(InetAddress.getLoopbackAddress(), port).apply { soTimeout = TIMEOUT_MS.toInt() }
        return DesktopPeer(socket).also {
            desktops += it
            pairedDevices.addDevice(it.publicKeyHex, "desktop")
        }
    }

    /** Ends every session and waits for it, so none still runs when the mocks are released. */
    override fun close() {
        desktops.forEach { it.close() }
        connections.end()
        tcpServer?.stopAndAwaitStopped(TIMEOUT_MS)
        Dispatchers.resetMain()
        mainThread.shutdownNow()
    }
}

/** Returns at most one USB bulk transfer, 16384 bytes, per read. */
private class BulkTransferInput(input: InputStream) : FilterInputStream(input) {
    override fun read(b: ByteArray, off: Int, len: Int): Int = super.read(b, off, minOf(len, MAX_TRANSFER))

    private companion object {
        const val MAX_TRANSFER = 16_384
    }
}
