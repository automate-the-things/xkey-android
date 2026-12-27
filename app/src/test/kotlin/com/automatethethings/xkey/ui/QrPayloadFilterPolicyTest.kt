package com.automatethethings.xkey.ui

import com.automatethethings.xkey.enterprise.PolicyTestSigner
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for the [QrPayloadKind.POLICY] scanner kind: only a signed
 * policy file's outer form is accepted, and only for that kind.
 */
class QrPayloadFilterPolicyTest {

    private val key = p256()
    private val policyFile = String(sign(payload(4), key), Charsets.US_ASCII)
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
    fun `a policy file is accepted for POLICY`() {
        assertTrue(QrPayloadFilter.accepts(policyFile, QrPayloadKind.POLICY))
        assertTrue(QrPayloadFilter.accepts("$policyFile\n", QrPayloadKind.POLICY))
        assertTrue(QrPayloadFilter.accepts("$policyFile\r\n", QrPayloadKind.POLICY))

        for (other in listOf(" $policyFile", "\n$policyFile", "$policyFile ", "$policyFile\n\n", "\n $policyFile \n")) {
            assertFalse(QrPayloadFilter.accepts(other, QrPayloadKind.POLICY))
        }
    }

    @Test
    fun `an envelope is refused for POLICY`() {
        val envelope = String(PolicyTestSigner.envelope(payload(4), key), Charsets.UTF_8)

        assertFalse(QrPayloadFilter.accepts(envelope, QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts("$envelope\n", QrPayloadKind.POLICY))
    }

    @Test
    fun `a policy file is refused for OTPAUTH and COSIGN`() {
        assertFalse(QrPayloadFilter.accepts(policyFile, QrPayloadKind.OTPAUTH))
        assertFalse(QrPayloadFilter.accepts(policyFile, QrPayloadKind.COSIGN))
    }

    @Test
    fun `an otpauth URI and a co-sign JSON are refused for POLICY`() {
        assertFalse(QrPayloadFilter.accepts(otpauth, QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts(cosignRequest, QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts(cosignResponse, QrPayloadKind.POLICY))
    }

    @Test
    fun `a file missing any segment, or no policy file, is refused for POLICY`() {
        val segments = policyFile.split('.')
        for (missing in segments.indices) {
            val without = segments.filterIndexed { at, _ -> at != missing }.joinToString(".")
            val empty = segments.mapIndexed { at, segment -> if (at == missing) "" else segment }.joinToString(".")
            assertFalse("without segment $missing", QrPayloadFilter.accepts(without, QrPayloadKind.POLICY))
            assertFalse("segment $missing empty", QrPayloadFilter.accepts(empty, QrPayloadKind.POLICY))
        }
        assertFalse(QrPayloadFilter.accepts("not a policy", QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts("{not json", QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts("[$policyFile]", QrPayloadKind.POLICY))
        assertFalse(QrPayloadFilter.accepts("", QrPayloadKind.POLICY))
    }
}
