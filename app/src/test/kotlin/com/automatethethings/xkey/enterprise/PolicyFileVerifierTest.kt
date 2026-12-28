package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.PolicySignatureClass
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicyFileVerifierTest {

    private val now = Instant.parse("2026-06-01T00:00:00Z")
    private val soKey = p256()
    private val nextKey = p256()
    private val otherKey = p256()
    private val soPin = PinnedKey(spki(soKey))
    private val compositeKey by lazy { PolicyTestSigner.composite() }
    private val compositePin by lazy { PinnedKey(spki(compositeKey)) }

    private fun verify(
        bytes: ByteArray,
        pin: PinnedKey? = soPin,
        managedPin: ByteArray? = null,
        offeredKey: ByteArray? = null,
        storedSerial: Long? = null,
        storedOrgId: String? = null,
        requiredClass: PolicySignatureClass? = null,
        at: Instant = now,
    ): VerifyResult =
        PolicyFileVerifier.verify(bytes, pin, managedPin, offeredKey, storedSerial, storedOrgId, requiredClass, at)

    private fun refusal(result: VerifyResult): RefusalReason? = (result as? VerifyResult.Refused)?.reason

    private fun accepted(result: VerifyResult): VerifyResult.Accepted {
        assertTrue("expected accepted, got $result", result is VerifyResult.Accepted)
        return result as VerifyResult.Accepted
    }

    @Test
    fun `a file signed by the pinned key is accepted`() {
        val bytes = sign(payload(7, extra = "\"phone_allow_tcp_transport\":false"), soKey)

        val result = accepted(verify(bytes))

        assertEquals(7L, result.policy.policySerial)
        assertEquals("example.org", result.policy.orgId)
        assertEquals(false, result.policy.phone.phoneAllowTcpTransport)
        assertEquals(soPin, result.key)
        assertNull(result.rotatedTo)
    }

    @Test
    fun `a changed payload is refused BAD_SIGNATURE`() {
        // The same JSON laid out in another way is another file.
        for (changed in listOf(payload(8), payload(7).replace(",", ", "), payload(7) + "\n")) {
            val bytes = PolicyTestSigner.tampered(changed, signedPayload = payload(7), signer = soKey)

            assertEquals(changed, RefusalReason.BAD_SIGNATURE, refusal(verify(bytes)))
        }
    }

    @Test
    fun `a changed header is refused BAD_SIGNATURE`() {
        val rest = String(sign(payload(7), soKey), Charsets.US_ASCII).substringAfter('.')
        val signed = """{"alg":"ES256","kid":"${soPin.keyId}","typ":"xkey-policy+jws"}"""
        fun withHeader(header: String) = "${PolicyTestSigner.b64(header.toByteArray())}.$rest".toByteArray()
        accepted(verify(withHeader(signed)))

        // Every one says the same; only the bytes are not the signed ones.
        for (changed in listOf(
            signed.replace(",", ", "),
            "$signed ",
            """{"kid":"${soPin.keyId}","alg":"ES256","typ":"xkey-policy+jws"}""",
            signed.replace("ES256", "\\u0045S256"),
        )) {
            assertEquals(changed, RefusalReason.BAD_SIGNATURE, refusal(verify(withHeader(changed))))
        }
    }

    @Test
    fun `another typ is refused BAD_FORMAT`() {
        for (typ in listOf("JWT", "application/xkey-policy+jws", "XKEY-POLICY+JWS", "")) {
            assertEquals(typ, RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(7), soKey, typ = typ))))
        }
    }

    @Test
    fun `an extra header parameter is refused BAD_FORMAT`() {
        for (extra in listOf("\"crit\":[\"exp\"]", "\"b64\":false", "\"cty\":\"json\"", "\"x\":1")) {
            assertEquals(
                extra, RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(7), soKey, extraHeader = extra)))
            )
        }
    }

    @Test
    fun `the four-member envelope is refused BAD_FORMAT`() {
        val envelope = PolicyTestSigner.envelope(payload(7), soKey)

        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(envelope)))
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(envelope, pin = null, offeredKey = spki(soKey))))
    }

    @Test
    fun `another typ with another alg is BAD_FORMAT`() {
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(7), soKey, typ = "JWT", alg = "none"))))
    }

    @Test
    fun `a file that has not the form is a bad format before a key is chosen`() {
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify("a policy".toByteArray(), pin = null)))
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(7), soKey, typ = "JWT"), pin = null)))
        assertEquals(
            RefusalReason.BAD_FORMAT,
            refusal(verify(sign(payload(7), soKey, typ = "JWT"), managedPin = pinOf(otherKey)))
        )
    }

    @Test
    fun `a payload that is not a policy is BAD_SIGNATURE unsigned and BAD_FORMAT signed`() {
        // Were the payload read before the signature is checked, the first
        // would be a bad format too.
        for (text in listOf("not JSON", "{", "[]", "\"text\"", "null", "{}", "[".repeat(5000), payload(7) + "x")) {
            val unsigned = PolicyTestSigner.tampered(text, signedPayload = payload(7), signer = soKey)

            assertEquals(text.take(40), RefusalReason.BAD_SIGNATURE, refusal(verify(unsigned)))
            assertEquals(text.take(40), RefusalReason.BAD_FORMAT, refusal(verify(sign(text, soKey))))
        }
    }

    @Test
    fun `a payload that repeats a member is refused BAD_FORMAT`() {
        val bytes = sign(payload(7, extra = "\"policy_serial\":8"), soKey)

        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(bytes)))
    }

    @Test
    fun `a policy that names a signature class other than hybrid is refused BAD_FORMAT`() {
        for (value in listOf("\"classical\"", "\"composite\"", "\"Hybrid\"", "\"\"", "null", "1", "false", "[]")) {
            val policy = payload(7, extra = "\"policy_signature_class\":$value")

            assertEquals(value, RefusalReason.BAD_FORMAT, refusal(verify(sign(policy, soKey))))
            assertEquals(
                value,
                RefusalReason.BAD_SIGNATURE,
                refusal(verify(PolicyTestSigner.tampered(policy, signedPayload = payload(7), signer = soKey)))
            )
        }
    }

    @Test
    fun `a file signed by another key whose kid names the pin is a bad signature`() {
        val bytes = sign(payload(7), signer = otherKey, kidKey = soKey)

        assertEquals(RefusalReason.BAD_SIGNATURE, refusal(verify(bytes)))
    }

    @Test
    fun `a file signed by a key other than the pin is the wrong key`() {
        assertEquals(RefusalReason.WRONG_KEY, refusal(verify(sign(payload(7), otherKey))))
    }

    @Test
    fun `a kid that is not exactly the id of the key is the wrong key`() {
        for (kid in listOf(soPin.keyId.uppercase(), soPin.keyId.dropLast(1), "the key of the security officer")) {
            assertEquals(kid, RefusalReason.WRONG_KEY, refusal(verify(sign(payload(7), soKey, kid = kid))))
        }
    }

    @Test
    fun `another alg is refused BAD_ALG`() {
        for (alg in listOf("ES384", "HS256", "none", "es256", "")) {
            assertEquals(alg, RefusalReason.BAD_ALG, refusal(verify(sign(payload(7), soKey, alg = alg))))
        }
        for (json in listOf("256", "null", "[\"ES256\"]")) {
            assertEquals(json, RefusalReason.BAD_ALG, refusal(verify(sign(payload(7), soKey, algJson = json))))
        }
    }

    @Test
    fun `another alg is refused after the key is chosen and before the kid`() {
        val es384 = sign(payload(1), soKey, alg = "ES384")

        assertEquals(RefusalReason.NO_KEY, refusal(verify(es384, pin = null)))
        assertEquals(RefusalReason.PIN_MISMATCH, refusal(verify(es384, managedPin = pinOf(otherKey))))
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(sign(payload(1), otherKey, alg = "ES384"))))
    }

    @Test
    fun `a malformed file is a bad format`() {
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify("{\"payload\":".toByteArray())))
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(ByteArray(0))))
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify("[1,2]".toByteArray())))
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify("{\"alg\":\"ES256\"}".toByteArray())))
    }

    @Test
    fun `a signed payload the phone cannot read is a bad format`() {
        val noOrg = "{\"policy_version\":1,\"policy_serial\":7," +
            "\"not_before\":\"${PolicyTestSigner.NOT_BEFORE}\",\"expires\":\"${PolicyTestSigner.EXPIRES}\"}"

        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(noOrg, soKey))))
    }

    @Test
    fun `a signed payload whose app lock fields are refused is a bad format`() {
        val bytes = sign(payload(7, extra = "\"phone_max_idle_timeout\":\"2h\""), soKey)

        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(bytes)))
    }

    @Test
    fun `a first import with no offered key is refused`() {
        assertEquals(RefusalReason.NO_KEY, refusal(verify(sign(payload(1), soKey), pin = null)))
    }

    @Test
    fun `the first policy is accepted with the offered key`() {
        val result = accepted(verify(sign(payload(1), soKey), pin = null, offeredKey = spki(soKey)))

        assertEquals(soPin, result.key)
        assertNull(result.rotatedTo)
    }

    @Test
    fun `a first import whose kid does not name the offered key is the wrong key`() {
        val result = verify(sign(payload(1), soKey), pin = null, offeredKey = spki(otherKey))

        assertEquals(RefusalReason.WRONG_KEY, refusal(result))
    }

    @Test
    fun `a managed pin that differs from the offered key refuses the first import`() {
        val result = verify(sign(payload(1), soKey), pin = null, managedPin = pinOf(otherKey), offeredKey = spki(soKey))

        assertEquals(RefusalReason.PIN_MISMATCH, refusal(result))
    }

    @Test
    fun `a managed pin of the wrong length refuses the first import`() {
        val result = verify(
            sign(payload(1), soKey), pin = null, managedPin = pinOf(soKey).copyOf(31), offeredKey = spki(soKey)
        )

        assertEquals(RefusalReason.PIN_MISMATCH, refusal(result))
    }

    @Test
    fun `a managed pin that matches the offered key accepts the first import`() {
        val result = accepted(
            verify(sign(payload(1), soKey), pin = null, managedPin = pinOf(soKey), offeredKey = spki(soKey))
        )

        assertEquals(soPin, result.key)
    }

    @Test
    fun `with no managed pin a stored pin governs over an offered key`() {
        val result = accepted(verify(sign(payload(2), soKey), offeredKey = spki(otherKey)))

        assertEquals(soPin, result.key)
        assertEquals(RefusalReason.WRONG_KEY, refusal(verify(sign(payload(2), otherKey), offeredKey = spki(otherKey))))
    }

    @Test
    fun `a managed pin different from the stored pin wins`() {
        val result = accepted(
            verify(sign(payload(2), otherKey), managedPin = pinOf(otherKey), offeredKey = spki(otherKey))
        )

        assertEquals(PinnedKey(spki(otherKey)), result.key)
        assertEquals(
            RefusalReason.WRONG_KEY,
            refusal(verify(sign(payload(2), soKey), managedPin = pinOf(otherKey), offeredKey = spki(otherKey)))
        )
    }

    @Test
    fun `a managed pin different from the stored pin refuses without its key`() {
        assertEquals(
            RefusalReason.PIN_MISMATCH,
            refusal(verify(sign(payload(2), soKey), managedPin = pinOf(otherKey)))
        )
        assertEquals(
            RefusalReason.PIN_MISMATCH,
            refusal(verify(sign(payload(2), soKey), managedPin = pinOf(otherKey), offeredKey = spki(soKey)))
        )
    }

    @Test
    fun `a managed pin equal to the stored pin keeps it`() {
        val result = accepted(verify(sign(payload(2), soKey), managedPin = pinOf(soKey), offeredKey = spki(otherKey)))

        assertEquals(soPin, result.key)
    }

    @Test
    fun `an equal or lower serial is refused`() {
        assertEquals(RefusalReason.LOW_SERIAL, refusal(verify(sign(payload(5), soKey), storedSerial = 5)))
        assertEquals(RefusalReason.LOW_SERIAL, refusal(verify(sign(payload(4), soKey), storedSerial = 5)))
        assertEquals(4L, (verify(sign(payload(4), soKey), storedSerial = 5) as VerifyResult.Refused).serial)
        accepted(verify(sign(payload(6), soKey), storedSerial = 5))
    }

    @Test
    fun `a policy of another organization is refused`() {
        val other = sign(payload(6, orgId = "example.net"), soKey)

        assertEquals(
            VerifyResult.Refused(RefusalReason.WRONG_ORG, 6),
            verify(other, storedSerial = 5, storedOrgId = "example.org"),
        )
        accepted(verify(other, storedSerial = 5, storedOrgId = "example.net"))
    }

    @Test
    fun `the organization ids are compared as exact characters`() {
        // Another letter case, surrounding blanks, and the two Unicode forms of one accented letter.
        val pairs = listOf(
            "example.org" to "Example.org",
            "example.org" to "EXAMPLE.ORG",
            "example.org" to " example.org",
            "example.org" to "example.org ",
            "café" to "café",
        )
        for ((stored, delivered) in pairs) {
            val bytes = sign(payload(6, orgId = delivered), soKey)

            assertEquals(delivered, RefusalReason.WRONG_ORG, refusal(verify(bytes, storedSerial = 5, storedOrgId = stored)))
            accepted(verify(bytes, storedSerial = 5, storedOrgId = delivered))
        }
    }

    @Test
    fun `the organization is checked after the next key and before the serial and the times`() {
        val p384 = PolicyTestSigner.keyPair("secp384r1")
        val ended = "2026-05-01T00:00:00Z"
        val cases = listOf(
            sign(payload(5, orgId = "example.net"), soKey) to RefusalReason.WRONG_ORG,
            sign(payload(4, orgId = "example.net"), soKey) to RefusalReason.WRONG_ORG,
            sign(payload(6, expires = ended, orgId = "example.net"), soKey) to RefusalReason.WRONG_ORG,
            sign(payload(6, next = spki(p384), orgId = "example.net"), soKey) to RefusalReason.BAD_FORMAT,
            sign(payload(6, orgId = "example.net"), otherKey, kidKey = soKey) to RefusalReason.BAD_SIGNATURE,
            sign(payload(6, orgId = "example.net"), otherKey) to RefusalReason.WRONG_KEY,
        )
        for ((index, case) in cases.withIndex()) {
            val (bytes, reason) = case

            assertEquals("case $index", reason, refusal(verify(bytes, storedSerial = 5, storedOrgId = "example.org")))
        }
    }

    @Test
    fun `a first import takes any organization`() {
        val bytes = sign(payload(1, orgId = "example.net"), soKey)

        assertEquals("example.net", accepted(verify(bytes, pin = null, offeredKey = spki(soKey))).policy.orgId)
        accepted(verify(bytes, pin = null, managedPin = pinOf(soKey), offeredKey = spki(soKey)))
    }

    @Test
    fun `a rotation of the key must carry the stored organization`() {
        val other = sign(payload(6, next = spki(nextKey), orgId = "example.net"), soKey)
        val same = sign(payload(6, next = spki(nextKey)), soKey)

        assertEquals(RefusalReason.WRONG_ORG, refusal(verify(other, storedSerial = 5, storedOrgId = "example.org")))
        val newPin = accepted(verify(same, storedSerial = 5, storedOrgId = "example.org")).rotatedTo

        val after = sign(payload(7, orgId = "example.net"), nextKey)
        assertEquals(
            RefusalReason.WRONG_ORG,
            refusal(verify(after, pin = newPin, storedSerial = 6, storedOrgId = "example.org")),
        )
    }

    @Test
    fun `only a managed pin that replaces the stored key lifts the organization check`() {
        val replacing = sign(payload(6, orgId = "example.net"), otherKey)
        val result = accepted(
            verify(
                replacing,
                managedPin = pinOf(otherKey),
                offeredKey = spki(otherKey),
                storedSerial = 5,
                storedOrgId = "example.org",
            )
        )
        assertEquals("example.net", result.policy.orgId)
        assertEquals(soPin, result.replacedPin)

        // The managed pin names the stored key: whether or not a key is offered, the id is checked.
        val sameKey = sign(payload(6, orgId = "example.net"), soKey)
        for (offered in listOf(null, spki(soKey), spki(otherKey))) {
            val refused = verify(
                sameKey,
                managedPin = pinOf(soKey),
                offeredKey = offered,
                storedSerial = 5,
                storedOrgId = "example.org",
            )
            assertEquals(RefusalReason.WRONG_ORG, refusal(refused))
        }
    }

    @Test
    fun `a policy of another organization does not pass later`() {
        assertFalse(RefusalReason.WRONG_ORG.mayPassLater)
    }

    @Test
    fun `a not_before in the future is not yet valid`() {
        val bytes = sign(payload(7, notBefore = "2026-07-01T00:00:00Z"), soKey)

        assertEquals(RefusalReason.NOT_YET_VALID, refusal(verify(bytes)))
        accepted(verify(bytes, at = Instant.parse("2026-07-01T00:00:00Z")))
    }

    @Test
    fun `an expires in the past is expired`() {
        val bytes = sign(payload(7, expires = "2026-05-01T00:00:00Z"), soKey)

        assertEquals(RefusalReason.EXPIRED, refusal(verify(bytes)))
        assertEquals(
            RefusalReason.EXPIRED,
            refusal(verify(bytes, at = Instant.parse("2026-05-01T00:00:00Z")))
        )
    }

    @Test
    fun `a policy signed by the current key naming the next key rotates to it`() {
        val result = accepted(verify(sign(payload(2, next = spki(nextKey)), soKey)))

        assertEquals(soPin, result.key)
        assertEquals(PinnedKey(spki(nextKey)), result.rotatedTo)
    }

    @Test
    fun `a policy naming the signing key as the next key is no rotation`() {
        assertNull(accepted(verify(sign(payload(2, next = spki(soKey)), soKey))).rotatedTo)
    }

    @Test
    fun `a policy signed by the next key before the pin moves is the wrong key`() {
        assertEquals(RefusalReason.WRONG_KEY, refusal(verify(sign(payload(3), nextKey))))
    }

    @Test
    fun `after the pin moves a policy signed by the next key is accepted`() {
        val rotation = accepted(verify(sign(payload(2, next = spki(nextKey)), soKey)))
        val newPin = rotation.rotatedTo ?: rotation.key

        val result = accepted(verify(sign(payload(3), nextKey), pin = newPin, storedSerial = 2))

        assertEquals(newPin, result.key)
        assertEquals(RefusalReason.WRONG_KEY, refusal(verify(sign(payload(4), soKey), pin = newPin, storedSerial = 3)))
    }

    @Test
    fun `a next key that is neither P-256 nor composite is a bad format`() {
        val p384 = PolicyTestSigner.keyPair("secp384r1")
        val composite = spki(compositeKey)

        for (next in listOf(spki(p384), byteArrayOf(1, 2, 3), composite + 0, composite.copyOf(composite.size - 1))) {
            assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(2, next = next), soKey))))
            assertEquals(
                RefusalReason.BAD_FORMAT,
                refusal(verify(sign(payload(2, next = next), compositeKey), pin = compositePin)),
            )
        }
    }

    @Test
    fun `a file signed by a pinned composite key is accepted`() {
        val bytes = sign(payload(7, extra = "\"phone_allow_tcp_transport\":false"), compositeKey)

        val result = accepted(verify(bytes, pin = compositePin, storedSerial = 6, storedOrgId = "example.org"))

        assertEquals(7L, result.policy.policySerial)
        assertEquals(false, result.policy.phone.phoneAllowTcpTransport)
        assertEquals(compositePin, result.key)
        assertNull(result.rotatedTo)
    }

    @Test
    fun `a composite key is offered and pinned like a P-256 key`() {
        val bytes = sign(payload(1), compositeKey)

        assertEquals(compositePin, accepted(verify(bytes, pin = null, offeredKey = spki(compositeKey))).key)
        val managed = verify(bytes, pin = null, managedPin = pinOf(compositeKey), offeredKey = spki(compositeKey))
        assertEquals(compositePin, accepted(managed).key)
        assertEquals(
            RefusalReason.PIN_MISMATCH,
            refusal(verify(bytes, pin = null, managedPin = pinOf(soKey), offeredKey = spki(compositeKey))),
        )
        val other = PolicyTestSigner.composite()
        assertEquals(RefusalReason.WRONG_KEY, refusal(verify(sign(payload(1), other), pin = compositePin)))
        assertEquals(
            RefusalReason.BAD_SIGNATURE,
            refusal(verify(sign(payload(1), other, kidKey = compositeKey), pin = compositePin)),
        )
    }

    @Test
    fun `a composite file with either part altered is refused BAD_SIGNATURE`() {
        val otherSignature = PolicyTestSigner.signComposite(PolicyTestSigner.composite(), byteArrayOf(1))
        val split = PolicyTestSigner.ML_DSA_SIGNATURE_BYTES
        val changes = mapOf<String, (ByteArray) -> ByteArray>(
            "the ML-DSA part altered" to PolicyTestSigner::alterMlDsaPart,
            "the ECDSA part altered" to PolicyTestSigner::alterEcdsaPart,
            "another ML-DSA part" to { otherSignature.copyOf(split) + it.copyOfRange(split, it.size) },
            "another ECDSA part" to { it.copyOf(split) + otherSignature.copyOfRange(split, otherSignature.size) },
            "the ML-DSA part alone" to { it.copyOf(split) },
            "the ECDSA part alone" to { it.copyOfRange(split, it.size) },
        )
        for ((name, change) in changes) {
            val bytes = sign(payload(7), compositeKey, changeSignature = change)

            assertEquals(name, RefusalReason.BAD_SIGNATURE, refusal(verify(bytes, pin = compositePin)))
        }
        val tampered = PolicyTestSigner.tampered(payload(8), signedPayload = payload(7), signer = compositeKey)
        assertEquals(RefusalReason.BAD_SIGNATURE, refusal(verify(tampered, pin = compositePin)))
    }

    @Test
    fun `the key alone decides the algorithm`() {
        // Each file is a good one for its own key.
        accepted(verify(sign(payload(7), soKey)))
        accepted(verify(sign(payload(7), compositeKey), pin = compositePin))

        val es256 = sign(payload(7), soKey, kidKey = compositeKey)
        val composite = sign(payload(7), compositeKey, kidKey = soKey)
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(es256, pin = compositePin)))
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(composite)))
        // With the `alg` of the key and a signature of the other kind, the check itself refuses.
        assertEquals(
            RefusalReason.BAD_SIGNATURE,
            refusal(verify(sign(payload(7), soKey, kidKey = compositeKey, alg = "ML-DSA-65-ES384"), pin = compositePin)),
        )
        assertEquals(
            RefusalReason.BAD_SIGNATURE,
            refusal(verify(sign(payload(7), compositeKey, kidKey = soKey, alg = "ES256"))),
        )
        for (alg in listOf("ES384", "ML-DSA-65", "ML-DSA-87-ES384", "ml-dsa-65-es384", "none", "")) {
            val bytes = sign(payload(7), compositeKey, alg = alg)
            assertEquals(alg, RefusalReason.BAD_ALG, refusal(verify(bytes, pin = compositePin)))
        }
    }

    @Test
    fun `a plain P-384 key signs no accepted file`() {
        val pin = PinnedKey(spki(PolicyTestSigner.keyPair("secp384r1")))
        fun file(alg: String) = sign(payload(7), soKey, kid = pin.keyId, alg = alg)

        assertEquals(RefusalReason.BAD_SIGNATURE, refusal(verify(file("ES256"), pin = pin)))
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(file("ES384"), pin = pin)))
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(file("ML-DSA-65-ES384"), pin = pin)))
    }

    @Test
    fun `a signature class other than hybrid is a bad format under a composite key too`() {
        for (value in listOf("\"classical\"", "null")) {
            val bytes = sign(payload(7, extra = "\"policy_signature_class\":$value"), compositeKey)

            assertEquals(value, RefusalReason.BAD_FORMAT, refusal(verify(bytes, pin = compositePin)))
        }
    }

    @Test
    fun `a policy that requires hybrid is accepted whatever key signed it when nothing is required`() {
        // The requirement in the file counts for the files after it, never for itself.
        val policy = payload(7, extra = "\"policy_signature_class\":\"hybrid\"")

        for ((key, pin) in listOf(soKey to soPin, compositeKey to compositePin)) {
            val result = accepted(verify(sign(policy, key), pin = pin))

            assertEquals(PolicySignatureClass.HYBRID, result.policy.requiredSignatureClass)
        }
    }

    @Test
    fun `a required class refuses a key of the other class BAD_ALG and takes its own`() {
        val es256 = sign(payload(7), soKey)
        val composite = sign(payload(7), compositeKey)
        fun hybrid(bytes: ByteArray, pin: PinnedKey?, offered: ByteArray? = null, managed: ByteArray? = null) =
            verify(bytes, pin, managed, offered, requiredClass = PolicySignatureClass.HYBRID)

        assertEquals(RefusalReason.BAD_ALG, refusal(hybrid(es256, soPin)))
        assertEquals(RefusalReason.BAD_ALG, refusal(hybrid(es256, null, spki(soKey))))
        assertEquals(RefusalReason.BAD_ALG, refusal(hybrid(es256, null, spki(soKey), pinOf(soKey))))
        accepted(hybrid(composite, compositePin))
        accepted(hybrid(composite, null, spki(compositeKey)))
        accepted(hybrid(composite, soPin, spki(compositeKey), pinOf(compositeKey)))

        val classical = PolicySignatureClass.CLASSICAL
        accepted(verify(es256, requiredClass = classical))
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(composite, compositePin, requiredClass = classical)))
    }

    @Test
    fun `a required class refuses before the kid and the signature are checked`() {
        val hybrid = PolicySignatureClass.HYBRID
        val badSignature = PolicyTestSigner.tampered(payload(8), signedPayload = payload(7), signer = soKey)

        assertEquals(RefusalReason.BAD_ALG, refusal(verify(badSignature, requiredClass = hybrid)))
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(sign(payload(7), otherKey), requiredClass = hybrid)))
        // A key of no accepted type is of no class.
        val p384 = PolicyTestSigner.keyPair("secp384r1")
        val signed = sign(payload(7), soKey, kidKey = p384)
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(signed, PinnedKey(spki(p384)), requiredClass = hybrid)))
    }

    @Test
    fun `a policy that requires hybrid does not lower what the caller requires`() {
        val policy = payload(7, extra = "\"policy_signature_class\":\"hybrid\"")
        val hybrid = PolicySignatureClass.HYBRID

        assertEquals(RefusalReason.BAD_ALG, refusal(verify(sign(policy, soKey), requiredClass = hybrid)))
        accepted(verify(sign(policy, compositeKey), pin = compositePin, requiredClass = hybrid))
    }

    @Test
    fun `the pin moves from a P-256 key to a composite key and on to another key`() {
        val rotation = accepted(verify(sign(payload(2, next = spki(compositeKey)), soKey)))
        assertEquals(soPin, rotation.key)
        assertEquals(compositePin, rotation.rotatedTo)

        val afterwards = accepted(verify(sign(payload(3), compositeKey), pin = rotation.rotatedTo, storedSerial = 2))
        assertEquals(compositePin, afterwards.key)
        val old = sign(payload(3), soKey)
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(old, pin = rotation.rotatedTo, storedSerial = 2)))

        val further = PolicyTestSigner.composite()
        val toComposite = accepted(verify(sign(payload(4, next = spki(further)), compositeKey), pin = compositePin))
        assertEquals(PinnedKey(spki(further)), toComposite.rotatedTo)
        val toP256 = accepted(verify(sign(payload(4, next = spki(nextKey)), compositeKey), pin = compositePin))
        assertEquals(PinnedKey(spki(nextKey)), toP256.rotatedTo)
    }

    @Test
    fun `a next key whose point is not on P-256 is a bad format`() {
        val prefix = "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
        val zeroPoint = (prefix + "0".repeat(128)).chunked(2).map { it.toInt(16).toByte() }.toByteArray()

        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(2, next = zeroPoint), soKey))))
    }

    @Test
    fun `unknown and desktop-only payload fields are ignored`() {
        val extra = "\"some_future_field\":{\"a\":[1,2]},\"allowed_backends\":[\"tpm\"]," +
            "\"storage_type\":\"file\",\"phone_allow_ble\":true"
        val result = accepted(verify(sign(payload(7, extra = extra), soKey)))

        assertEquals(true, result.policy.phone.phoneAllowBle)
    }

    @Test
    fun `a signed payload with an unknown phone field is a bad format`() {
        val extra = "\"phone_allow_ble\":true,\"phone_future_restriction\":true"

        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(7, extra = extra), soKey))))
    }

    @Test
    fun `a pinned key compares by content and hides its bytes`() {
        val a = PinnedKey(spki(soKey))
        val b = PinnedKey(spki(soKey).copyOf())

        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertFalse(a == PinnedKey(spki(otherKey)))
        assertEquals("PinnedKey(keyId=${a.keyId})", a.toString())
    }
}
