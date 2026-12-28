package com.automatethethings.xkey.enterprise

import java.util.Base64

/** Reads the security officer key values a managed configuration carries. */
object SoKeyPin {
    private const val PIN_BYTES = 32

    /**
     * The largest SO key SPKI DER that a managed configuration carries and
     * the store keeps. A composite key's is 2070 bytes, a P-256 key's 91.
     */
    const val MAX_KEY_BYTES = 4096

    /**
     * Reads `so_key_pin`: 64 hex digits of any case, surrounding whitespace
     * trimmed, as the 32-byte SHA-256 of the SO key's SPKI. Anything else is
     * null, so the caller refuses it instead of skipping the pin.
     */
    fun parse(value: String): ByteArray? {
        val hex = value.trim()
        if (hex.length != PIN_BYTES * 2) return null
        val out = ByteArray(PIN_BYTES)
        for (i in 0 until PIN_BYTES) {
            val hi = Character.digit(hex[2 * i], 16)
            val lo = Character.digit(hex[2 * i + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    /**
     * Reads `so_key`: the SO key's SPKI DER in standard base64 (RFC 4648,
     * padded), surrounding whitespace trimmed, non-empty and at most
     * [MAX_KEY_BYTES]. Anything else is null. The key's type is checked when
     * the policy is verified, not here.
     */
    fun parseKey(value: String): ByteArray? {
        val text = value.trim()
        if (text.isEmpty()) return null
        val der = try {
            Base64.getDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            return null
        }
        return der.takeIf { it.isNotEmpty() && it.size <= MAX_KEY_BYTES }
    }
}
