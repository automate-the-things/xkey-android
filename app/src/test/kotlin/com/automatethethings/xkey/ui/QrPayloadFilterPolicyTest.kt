// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for the [QrPayloadKind.POLICY] scanner kind: only a signed
 * policy envelope's outer form is accepted, and only for that kind.
 */
class QrPayloadFilterPolicyTest {

    private val envelope = String(sign(payload(4), p256()), Charsets.UTF_8)
    private val otpauth = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
    private val cosignRequest =
        """{"v":1,"hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","alg":"SHA-256","from":"a1b2"}"""
    private val cosignResponse = """{"v":1,"sig":"QUJD","fp":"f5e6","name":"Bob","alg":"ES256"}"""

    @Test
    fun `the POLICY extra names the policy kind`() {
        assertEquals(QrPayloadKind.POLICY, QrPayloadKind.fromExtra("POLICY"))
        assertEquals(QrPayloadKind.POLICY, QrPayloadKind.fromExtra(QrPayloadKind.POLICY.name))
    }

    @Test
    fun `an envelope is accepted for POLICY, also with surrounding whitespace`() {
        assertTrue(QrPayloadFilter.accepts(envelope, QrPayloadKind.POLICY))
        assertTrue(QrPayloadFilter.accepts("\n $envelope \n", QrPayloadKind.POLICY))
    }

    @Test
    fun `an envelope is refused for OTPAUTH and COSIGN`() {
        assertFalse(QrPayloadFilter.accepts(envelope, QrPayloadKind.OTPAUTH))
        assertFalse(QrPayloadFilter.accepts(envelope, QrPayloadKind.COSIGN))
    }

    @Test
    fun `an otpauth URI and a co-sign JSON are refused for POLICY`() {
        assertFalse(QrPayloadFilter.accepts(otpauth, QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts(cosignRequest, QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts(cosignResponse, QrPayloadKind.POLICY))
    }

    @Test
    fun `an object missing any envelope member, or not JSON, is refused for POLICY`() {
        val full = mapOf("payload" to "{}", "alg" to "\"ES256\"", "kid" to "\"ab\"", "sig" to "\"QUJD\"")
        for (missing in full.keys) {
            val partial = full.filterKeys { it != missing }.entries.joinToString(",", "{", "}") { (k, v) -> "\"$k\":$v" }
            assertFalse("without $missing", QrPayloadFilter.accepts(partial, QrPayloadKind.POLICY))
        }
        assertFalse(QrPayloadFilter.accepts("{not json", QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts("[$envelope]", QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts("", QrPayloadKind.POLICY))
    }
}
