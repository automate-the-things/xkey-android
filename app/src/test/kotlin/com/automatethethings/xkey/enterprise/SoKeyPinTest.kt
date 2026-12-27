package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SoKeyPinTest {
    private val bytes = ByteArray(32) { (it * 7 + 0xA0).toByte() }
    private val lower = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun `upper, lower and mixed case hex give the same 32 bytes`() {
        val mixed = lower.mapIndexed { i, c -> if (i % 2 == 0) c.uppercaseChar() else c }.joinToString("")
        assertArrayEquals(bytes, SoKeyPin.parse(lower))
        assertArrayEquals(bytes, SoKeyPin.parse(lower.uppercase()))
        assertArrayEquals(bytes, SoKeyPin.parse(mixed))
    }

    @Test
    fun `surrounding whitespace is trimmed`() {
        assertArrayEquals(bytes, SoKeyPin.parse("  \n$lower\t "))
    }

    @Test
    fun `anything but 64 hex digits is null`() {
        assertNull(SoKeyPin.parse(lower.dropLast(1)))
        assertNull(SoKeyPin.parse(lower + "0"))
        assertNull(SoKeyPin.parse(lower.dropLast(1) + "g"))
        assertNull(SoKeyPin.parse(Base64.getEncoder().encodeToString(bytes)))
        assertNull(SoKeyPin.parse(""))
        assertNull(SoKeyPin.parse(lower.substring(0, 32) + " " + lower.substring(33)))
    }

    @Test
    fun `parseKey reads a P-256 SPKI in standard base64`() {
        val der = spki(p256())
        assertArrayEquals(der, SoKeyPin.parseKey(Base64.getEncoder().encodeToString(der)))
        assertArrayEquals(der, SoKeyPin.parseKey(" " + Base64.getEncoder().encodeToString(der) + "\n"))
    }

    @Test
    fun `parseKey refuses empty, non-base64 and oversized values`() {
        assertNull(SoKeyPin.parseKey(""))
        assertNull(SoKeyPin.parseKey("   "))
        assertNull(SoKeyPin.parseKey("not base64!"))
        assertNull(SoKeyPin.parseKey(Base64.getEncoder().encodeToString(ByteArray(SoKeyPin.MAX_KEY_BYTES + 1))))
    }

    @Test
    fun `parseKey reads a composite key and any value up to 4096 bytes`() {
        val composite = spki(PolicyTestSigner.composite())
        assertArrayEquals(composite, SoKeyPin.parseKey(Base64.getEncoder().encodeToString(composite)))

        val longest = ByteArray(4096) { 1 }
        assertArrayEquals(longest, SoKeyPin.parseKey(Base64.getEncoder().encodeToString(longest)))
        assertNull(SoKeyPin.parseKey(Base64.getEncoder().encodeToString(longest + 1)))
    }
}
