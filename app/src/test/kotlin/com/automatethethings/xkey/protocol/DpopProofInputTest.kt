// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.protocol

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * The DPoP proof check: the phone signs a DPoP key's signing input only when it
 * is an RFC 9449 proof header and payload for that key, with no claim that
 * could carry a refresh credential. Plain JVM: the test classpath has the real
 * org.json.
 */
class DpopProofInputTest {

    private val key = p256()
    private val x = coordinate(key, x = true)
    private val y = coordinate(key, x = false)

    @Test
    fun `a proof for a refresh request parses`() {
        val proof = DpopProofInput.parse(input(header(), payload()), NOW)

        assertEquals("POST", proof.htm)
        assertEquals(HTU, proof.htu)
        assertEquals(NOW, proof.iat)
        assertArrayEquals(x, proof.jwkX)
        assertArrayEquals(y, proof.jwkY)

        val again = DpopProofInput.parse(input(header(), payload()), NOW)
        assertEquals(proof, again)
        assertEquals(proof.hashCode(), again.hashCode())

        // The optional nonce and ath claims of RFC 9449 are accepted.
        val withNonce = payload().put("nonce", "eyJ7S_zG.eyJH0-Z.HX4w-7v").put("ath", "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
        assertEquals(HTU, DpopProofInput.parse(input(header(), withNonce), NOW).htu)
    }

    @Test
    fun `a wrong typ, a wrong alg, a non-P-256 jwk and a jwk with d are refused`() {
        assertRefused(input(header().put("typ", "jwt"), payload()))
        assertRefused(input(header().apply { remove("typ") }, payload()))
        assertRefused(input(header().put("alg", "RS256"), payload()))
        assertRefused(input(header().put("alg", "none"), payload()))
        assertRefused(input(header().apply { remove("alg") }, payload()))
        assertRefused(input(header(jwk().put("crv", "P-384")), payload()))
        assertRefused(input(header(jwk().put("kty", "RSA")), payload()))
        assertRefused(input(header(jwk().put("d", b64(ByteArray(32) { 7 }))), payload()))
        assertRefused(input(header(jwk().put("x", b64(x.copyOf(31)))), payload()))
        assertRefused(input(header(jwk().apply { remove("y") }), payload()))
        assertRefused(input(header().apply { remove("jwk") }, payload()))
        assertRefused(input(header().put("jwk", "not an object"), payload()))
        // A header member outside typ, alg and jwk could carry anything too.
        assertRefused(input(header().put("x5c", "MIIB"), payload()))
    }

    @Test
    fun `a claim outside the RFC 9449 set is refused`() {
        val credential = "rt-8f2c1b9e-secret-refresh-value"
        assertRefused(input(header(), payload().put("refresh_token", credential)), secrets = arrayOf(credential))
        assertRefused(input(header(), payload().put("exp", NOW + 60)))
        assertRefused(input(header(), payload().put("aud", "https://auth.example.com")))
        assertRefused(input(header(), payload().put("sub", "user@example.com")), secrets = arrayOf("user@example.com"))
    }

    @Test
    fun `a missing jti, htm, htu or iat is refused`() {
        for (claim in listOf("jti", "htm", "htu", "iat")) {
            assertRefused(input(header(), payload().apply { remove(claim) }))
        }
        // Present but of the wrong type or empty.
        assertRefused(input(header(), payload().put("jti", "")))
        assertRefused(input(header(), payload().put("jti", 42)))
        assertRefused(input(header(), payload().put("htm", "")))
        assertRefused(input(header(), payload().put("htm", "post me")))
        assertRefused(input(header(), payload().put("htu", 7)))
        assertRefused(input(header(), payload().put("nonce", 7)))
    }

    @Test
    fun `an http, query or fragment htu is refused`() {
        assertRefused(input(header(), payload().put("htu", "http://auth.example.com/oauth2/refresh")))
        assertRefused(input(header(), payload().put("htu", "$HTU?refresh_token=abc123")), secrets = arrayOf("abc123"))
        assertRefused(input(header(), payload().put("htu", "$HTU?")))
        assertRefused(input(header(), payload().put("htu", "$HTU#frag")))
        assertRefused(input(header(), payload().put("htu", "https://alice:pw@auth.example.com/oauth2/refresh")))
        assertRefused(input(header(), payload().put("htu", "https:///oauth2/refresh")))
        assertRefused(input(header(), payload().put("htu", "auth.example.com/oauth2/refresh")))
        assertRefused(input(header(), payload().put("htu", "https://auth.example.com/a b")))
    }

    @Test
    fun `an iat older or newer than 300 s is refused`() {
        assertRefused(input(header(), payload().put("iat", NOW - 301)))
        assertRefused(input(header(), payload().put("iat", NOW + 301)))
        assertRefused(input(header(), payload().put("iat", NOW.toString())))
        assertRefused(input(header(), payload().put("iat", NOW + 0.5)))

        assertEquals(NOW - 300, DpopProofInput.parse(input(header(), payload().put("iat", NOW - 300)), NOW).iat)
        assertEquals(NOW + 300, DpopProofInput.parse(input(header(), payload().put("iat", NOW + 300)), NOW).iat)
    }

    @Test
    fun `a signing input over 4 KiB, with no dot, two dots or bad base64url is refused`() {
        val big = input(header(), payload().put("jti", "j".repeat(3100)))
        assertTrue(big.size > 4096)
        assertRefused(big)

        val good = String(input(header(), payload()), Charsets.US_ASCII)
        val (h, p) = good.split('.')
        assertRefused((h + p).toByteArray(Charsets.US_ASCII))
        assertRefused("$h.$p.c2ln".toByteArray(Charsets.US_ASCII))
        assertRefused("$h.".toByteArray(Charsets.US_ASCII))
        assertRefused(".$p".toByteArray(Charsets.US_ASCII))
        assertRefused(ByteArray(0))

        // Padding, standard base64, whitespace and non-ASCII bytes.
        assertRefused("$h.$p=".toByteArray(Charsets.US_ASCII))
        assertRefused("$h.$p==".toByteArray(Charsets.US_ASCII))
        assertRefused("$h.${p.dropLast(1)}+".toByteArray(Charsets.US_ASCII))
        assertRefused("$h.${p.dropLast(1)}/".toByteArray(Charsets.US_ASCII))
        assertRefused("$h. $p".toByteArray(Charsets.US_ASCII))
        assertRefused("$h.$p".toByteArray(Charsets.US_ASCII) + byteArrayOf(0xC3.toByte(), 0xA9.toByte()))

        // Well-formed base64url that is not one JSON object.
        assertRefused("$h.${b64("[1,2]")}".toByteArray(Charsets.US_ASCII))
        assertRefused("$h.${b64("not json")}".toByteArray(Charsets.US_ASCII))
        assertRefused("$h.${b64(payload().toString() + "{}")}".toByteArray(Charsets.US_ASCII))
        assertRefused("${b64("\"dpop\"")}.$p".toByteArray(Charsets.US_ASCII))
    }

    @Test
    fun `a repeated key in the header, the payload or the jwk is refused`() {
        // Hand-written JSON: JSONObject cannot build a repeated key.
        val jwkText = """{"kty":"EC","crv":"P-256","x":"${b64(x)}","y":"${b64(y)}"}"""
        val headerText = """{"typ":"dpop+jwt","alg":"ES256","jwk":$jwkText}"""
        val payloadText = """{"jti":"$JTI","htm":"POST","htu":"$HTU","iat":$NOW}"""
        assertEquals(HTU, DpopProofInput.parse(raw(headerText, payloadText), NOW).htu)
        val spaced = """ { "jti" : "$JTI" , "htm":"POST","htu":"$HTU","iat":$NOW,"nonce":"a\"bé" } """
        assertEquals(HTU, DpopProofInput.parse(raw(headerText, spaced), NOW).htu)

        val other = "https://other.example.net/oauth2/refresh"
        val repeated = listOf(
            // Two htu in the payload: a verifier reading the last would see another URL.
            raw(headerText, payloadText.replace("}", ""","htu":"$other"}""")),
            // The same name spelled with an escape is the same key.
            raw(headerText, payloadText.replace("}", ""","htu":"$other"}""")),
            // Two alg in the header.
            raw(headerText.replaceFirst("{", """{"alg":"none","""), payloadText),
            // Two x in the jwk.
            raw(headerText.replace(jwkText, jwkText.replaceFirst("{", """{"x":"${b64(ByteArray(32))}",""")), payloadText),
            // A repeat inside an object nested in the jwk.
            raw(headerText.replace(jwkText, jwkText.replaceFirst("{", """{"ext":{"a":1,"a":2},""")), payloadText),
        )
        for (input in repeated) {
            assertRefused(input, secrets = arrayOf(other), contains = "repeated JSON key")
        }

        // Lenient forms org.json would read are not JSON here.
        assertRefused(raw(headerText, payloadText.replace("\"jti\"", "jti")), contains = "not JSON")
        assertRefused(raw(headerText, payloadText.replace("\"jti\"", "'jti'")), contains = "not JSON")
        assertRefused(raw(headerText, "/* c */$payloadText"), contains = "not JSON")
        assertRefused(raw(headerText, payloadText.replace(":\"POST\"", "=\"POST\"")), contains = "not JSON")
    }

    @Test
    fun `matchesPublicKey is true for the key's own DER and false for another P-256 key`() {
        val proof = DpopProofInput.parse(input(header(), payload()), NOW)

        assertTrue(proof.matchesPublicKey(key.public.encoded))
        assertFalse(proof.matchesPublicKey(p256().public.encoded))

        val p384 = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        assertFalse(proof.matchesPublicKey(p384.public.encoded))
        assertFalse(proof.matchesPublicKey(ByteArray(0)))
        assertFalse(proof.matchesPublicKey(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)))
    }

    private fun assertRefused(
        signingInput: ByteArray,
        now: Long = NOW,
        secrets: Array<String> = emptyArray(),
        contains: String? = null,
    ) {
        val e = assertThrows(ProtocolException::class.java) { DpopProofInput.parse(signingInput, now) }
        assertEquals(ErrorCodes.INVALID_PARAMS, e.errorCode)
        val message = requireNotNull(e.message)
        assertTrue(message, message.startsWith("DPoP proof"))
        if (contains != null) assertTrue(message, message.contains(contains))
        // The refusal names the check, never the claim values.
        for (value in listOf(JTI, HTU, "auth.example.com") + secrets) {
            assertFalse("message echoes a claim value: $message", message.contains(value))
        }
    }

    private fun jwk(): JSONObject = JSONObject()
        .put("kty", "EC")
        .put("crv", "P-256")
        .put("x", b64(x))
        .put("y", b64(y))

    private fun header(jwk: JSONObject = jwk()): JSONObject = JSONObject()
        .put("typ", "dpop+jwt")
        .put("alg", "ES256")
        .put("jwk", jwk)

    private fun payload(): JSONObject = JSONObject()
        .put("jti", JTI)
        .put("htm", "POST")
        .put("htu", HTU)
        .put("iat", NOW)

    private fun input(header: JSONObject, payload: JSONObject): ByteArray =
        "${b64(header.toString())}.${b64(payload.toString())}".toByteArray(Charsets.US_ASCII)

    private fun raw(header: String, payload: String): ByteArray =
        "${b64(header)}.${b64(payload)}".toByteArray(Charsets.US_ASCII)

    private fun b64(text: String): String = b64(text.toByteArray(Charsets.UTF_8))

    private fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private companion object {
        const val NOW = 1_562_262_616L
        const val JTI = "e1j3V_bKic8-LAEB"
        const val HTU = "https://auth.example.com/oauth2/refresh"

        fun p256(): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

        fun coordinate(key: KeyPair, x: Boolean): ByteArray {
            val point = (key.public as ECPublicKey).w
            val value: BigInteger = if (x) point.affineX else point.affineY
            val raw = value.toByteArray()
            // Fixed 32-byte big-endian, as in a JWK.
            return ByteArray(32).also { out ->
                val src = if (raw.size > 32) raw.copyOfRange(raw.size - 32, raw.size) else raw
                src.copyInto(out, 32 - src.size)
            }
        }
    }
}
