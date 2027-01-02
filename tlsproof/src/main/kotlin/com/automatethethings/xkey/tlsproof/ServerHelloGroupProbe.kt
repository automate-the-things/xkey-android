// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.security.MessageDigest

/**
 * Reads the key exchange group from the ServerHello, which TLS 1.3 sends
 * unencrypted (RFC 8446, sections 4.1.3 and 4.2.8), because no public Android
 * API names it.
 *
 * Fed with the bytes the server sends, in order and cut anywhere. It never
 * throws on what it is fed: a value it could not read stays null.
 */
class ServerHelloGroupProbe {

    /** The group of the ServerHello's key_share, or null when it was not read. */
    var group: Int? = null
        private set

    /** Whether the server took a pre-shared key, which is a resumed session; null when no ServerHello was read. */
    var resumed: Boolean? = null
        private set

    /** Whether the server first asked for another group (HelloRetryRequest). */
    var helloRetry = false
        private set

    private var records = ByteArray(0)
    private var messages = ByteArray(0)
    private var done = false

    fun feed(bytes: ByteArray) {
        if (done) return
        records += bytes
        while (!done && records.size >= RECORD_HEADER) {
            val end = RECORD_HEADER + u16(records, 3)
            if (records.size < end) return
            when (records[0].toInt()) {
                HANDSHAKE -> messages += records.copyOfRange(RECORD_HEADER, end)
                CHANGE_CIPHER_SPEC -> Unit
                // Encrypted, an alert or no TLS: no ServerHello follows.
                else -> done = true
            }
            records = records.copyOfRange(end, records.size)
            readMessages()
        }
    }

    private fun readMessages() {
        while (!done && messages.size >= MESSAGE_HEADER) {
            val length = ((messages[1].toInt() and 0xFF) shl 16) or u16(messages, 2)
            if (messages[0].toInt() != SERVER_HELLO || length > MAX_MESSAGE) {
                done = true
                return
            }
            val end = MESSAGE_HEADER + length
            if (messages.size < end) return
            readServerHello(messages.copyOfRange(MESSAGE_HEADER, end))
            messages = messages.copyOfRange(end, messages.size)
        }
    }

    private fun readServerHello(body: ByteArray) {
        val extensions = extensions(body)
        if (extensions == null) {
            done = true
            return
        }
        if (body.copyOfRange(2, 34).contentEquals(RETRY_RANDOM)) {
            helloRetry = true
            return
        }
        done = true
        resumed = extensions.any { it.first == PRE_SHARED_KEY }
        val share = extensions.singleOrNull { it.first == KEY_SHARE }?.second ?: return
        if (share.size > 4 && u16(share, 2) == share.size - 4) group = u16(share, 0)
    }

    /** The extensions as type and content, or null when a length in the message is wrong. */
    private fun extensions(body: ByteArray): List<Pair<Int, ByteArray>>? {
        if (body.size < 35) return null
        // legacy_version, random, session id, cipher suite, compression, then the extensions' length
        val start = 35 + (body[34].toInt() and 0xFF) + 3
        if (body.size < start + 2 || start + 2 + u16(body, start) != body.size) return null
        val found = mutableListOf<Pair<Int, ByteArray>>()
        var at = start + 2
        while (at < body.size) {
            if (at + 4 > body.size) return null
            val end = at + 4 + u16(body, at + 2)
            if (end > body.size) return null
            found += u16(body, at) to body.copyOfRange(at + 4, end)
            at = end
        }
        return found
    }

    private fun u16(bytes: ByteArray, at: Int) =
        ((bytes[at].toInt() and 0xFF) shl 8) or (bytes[at + 1].toInt() and 0xFF)

    companion object {
        private const val RECORD_HEADER = 5
        private const val MESSAGE_HEADER = 4
        private const val CHANGE_CIPHER_SPEC = 20
        private const val HANDSHAKE = 22
        private const val SERVER_HELLO = 2
        private const val PRE_SHARED_KEY = 41
        private const val KEY_SHARE = 51

        /** Far above a ServerHello with a hybrid key share (about 1.2 kB). */
        private const val MAX_MESSAGE = 16_384

        /** The random value that makes a ServerHello a HelloRetryRequest (RFC 8446, section 4.1.3). */
        private val RETRY_RANDOM: ByteArray =
            MessageDigest.getInstance("SHA-256").digest("HelloRetryRequest".toByteArray())

        /** Names of the IANA registry "TLS Supported Groups". */
        private val NAMES = mapOf(
            0x0017 to "secp256r1", 0x0018 to "secp384r1", 0x0019 to "secp521r1",
            0x001D to "x25519", 0x001E to "x448",
            0x11EB to "SecP256r1MLKEM768", 0x11EC to "X25519MLKEM768", 0x11ED to "SecP384r1MLKEM1024",
            0x6399 to "X25519Kyber768Draft00",
        )

        /** The group's registered name, or its number for one this table does not hold. */
        fun groupName(id: Int): String = NAMES[id] ?: "0x%04X".format(id)
    }
}
