// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.policy

import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PolicyEnvelopeTest {

    private val sig = ByteArray(64) { (it * 7 + 3).toByte() }
    private val sigText = Base64.getUrlEncoder().withoutPadding().encodeToString(sig)
    private val kid = "0".repeat(64)

    private fun envelope(
        payload: String? = """{"policy_serial":7,"org_id":"example.org"}""",
        alg: String? = "\"ES256\"",
        kidValue: String? = "\"$kid\"",
        sigValue: String? = "\"$sigText\"",
        extra: String = "",
    ): ByteArray {
        val members = listOfNotNull(
            payload?.let { "\"payload\":$it" },
            alg?.let { "\"alg\":$it" },
            kidValue?.let { "\"kid\":$it" },
            sigValue?.let { "\"sig\":$it" },
        ) + listOf(extra).filter { it.isNotEmpty() }
        return members.joinToString(",", "{", "}").toByteArray(Charsets.UTF_8)
    }

    private fun assertRefused(bytes: ByteArray) {
        assertThrows(PolicyFormatException::class.java) { PolicyEnvelope.parse(bytes) }
    }

    @Test
    fun parsesFourMemberEnvelope() {
        val text = """
            { "sig": "$sigText", "kid": "$kid",
              "payload": { "org_id": "example.org", "policy_serial": 7 },
              "alg": "ES256" }
        """

        val parsed = PolicyEnvelope.parse(text.toByteArray(Charsets.UTF_8))

        assertEquals(
            JsonObject(mapOf("policy_serial" to JsonInteger(7), "org_id" to JsonString("example.org"))),
            parsed.payload,
        )
        assertEquals("ES256", parsed.alg)
        assertEquals(kid, parsed.kid)
        assertArrayEquals(sig, parsed.sig)
        assertEquals(
            """{"org_id":"example.org","policy_serial":7}""",
            String(parsed.signedBytes(), Charsets.UTF_8),
        )
        assertEquals(PolicyEnvelope.parse(envelope()), parsed)
        assertEquals(PolicyEnvelope.parse(envelope()).hashCode(), parsed.hashCode())
        assertNotEquals(PolicyEnvelope(parsed.payload, parsed.alg, parsed.kid, ByteArray(64)), parsed)
    }

    @Test
    fun refusesMissingOrExtraMember() {
        assertRefused(envelope(payload = null))
        assertRefused(envelope(alg = null))
        assertRefused(envelope(kidValue = null))
        assertRefused(envelope(sigValue = null))
        assertRefused(envelope(extra = "\"spki\":\"AAAA\""))
        assertRefused(envelope(extra = "\"x\":null"))
        assertRefused(envelope(extra = "\"alg\":\"ES256\""))
        assertRefused("{}".toByteArray(Charsets.UTF_8))
        assertRefused("[]".toByteArray(Charsets.UTF_8))
        assertRefused("\"ES256\"".toByteArray(Charsets.UTF_8))
        assertRefused(envelope(kidValue = "7"))
        assertRefused(envelope(kidValue = "null"))
        assertRefused(envelope(kidValue = "\"\""))
    }

    @Test
    fun refusesAlgOtherThanEs256() {
        assertRefused(envelope(alg = "\"none\""))
        assertRefused(envelope(alg = "\"ES384\""))
        assertRefused(envelope(alg = "\"HS256\""))
        assertRefused(envelope(alg = "\"es256\""))
        assertRefused(envelope(alg = "\"ES256 \""))
        assertRefused(envelope(alg = "256"))
        assertRefused(envelope(alg = "null"))
        assertRefused(envelope(alg = "[\"ES256\"]"))
    }

    @Test
    fun refusesPayloadThatIsNotObject() {
        assertRefused(envelope(payload = "[]"))
        assertRefused(envelope(payload = "\"{}\""))
        assertRefused(envelope(payload = "\"eyJwb2xpY3lfc2VyaWFsIjo3fQ\""))
        assertRefused(envelope(payload = "7"))
        assertRefused(envelope(payload = "null"))
        assertRefused(envelope(payload = "true"))
    }

    @Test
    fun refusesSigNotBase64Url() {
        val padded = Base64.getUrlEncoder().encodeToString(sig)
        assertEquals(true, padded.endsWith("=="))
        assertRefused(envelope(sigValue = "\"$padded\""))
        val standard = Base64.getEncoder().withoutPadding().encodeToString(ByteArray(64) { -1 })
        assertEquals(true, standard.contains('/'))
        assertRefused(envelope(sigValue = "\"$standard\""))
        assertRefused(envelope(sigValue = "\"${sigText.substring(0, 40)}+${sigText.substring(41)}\""))
        assertRefused(envelope(sigValue = "\"${sigText.substring(0, 40)} ${sigText.substring(40)}\""))
        assertRefused(envelope(sigValue = "\"${sigText.substring(0, 40)}\\n${sigText.substring(40)}\""))
        // 86 characters carry 516 bits for 512: the last character's spare bits must be zero.
        assertEquals('A', sigText.last())
        assertRefused(envelope(sigValue = "\"${sigText.dropLast(1)}B\""))
        assertRefused(envelope(sigValue = "\"A\""))
        assertRefused(envelope(sigValue = "\"\""))
        assertRefused(envelope(sigValue = "\"!!!!\""))
        assertRefused(envelope(sigValue = "64"))
        assertRefused(envelope(sigValue = "null"))
    }
}
