// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * This phone against the openssl command line of a computer, over loopback ports
 * that adb carries (peer/run-tcp.sh, which has the same port numbers). The peer's
 * key is made for one start of the script and is known by [peerSpkiHash].
 */
class PartB(
    private val out: Recorder, private val repeats: Int, private val peerSpkiHash: ByteArray,
    private val status: (String) -> Unit
) {
    private val keys = KeyRuns(out)

    /** One port that the script connects to again and again until this end is done. */
    fun server() = ServerSocket(SERVER_PORT, 1, LOOPBACK).use { listener ->
        listener.soTimeout = WAIT_MILLIS
        status("waiting")
        runs(client = false) { listener.accept() }
    }

    /** openssl reads one label per process, so the script has a server for each label on a port of its own. */
    fun client() {
        var next = 0
        status("running")
        runs(client = true) { Socket(LOOPBACK, CLIENT_PORT + next++ % LABELS) }
    }

    private fun runs(client: Boolean, open: () -> Socket) {
        KeySetting.ALL.forEach { setting ->
            keys.withKey(setting) { key ->
                keys.withCertificates(setting, key) { form, own ->
                    val fields = KeyRuns.fields(setting, key, form, own, client, "TCP through adb", "openssl")
                    out.repeats(fields, repeats, open) { socket, _, found ->
                        found["mtu_granted"] = ResultFile.NOT_APPLICABLE
                        socket.use {
                            it.soTimeout = SOCKET_MILLIS
                            val end = EngineEnd(Tls.engine(Tls.context(own, peerSpkiHash), client))
                            Connections.withPeer(
                                end, StreamCarrier(it), null, own, PlatformExporters, tell = false, found
                            )
                        }
                    }
                }
            }
        }
    }

    companion object {
        const val SERVER_PORT = 47_290
        const val CLIENT_PORT = 47_291
        val LABELS = 2 + Exporters.AUTHENTICATOR.size

        /** The IPv4 address, which adb uses; the platform's own loopback address can be the IPv6 one. */
        private val LOOPBACK = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        private const val WAIT_MILLIS = 60_000
        private const val SOCKET_MILLIS = 20_000
    }
}
