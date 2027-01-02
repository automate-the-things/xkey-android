package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PolicyEnvelopeVerifierTest {

    private val now = Instant.parse("2026-06-01T00:00:00Z")
    private val soKey = p256()
    private val nextKey = p256()
    private val otherKey = p256()
    private val soPin = PinnedKey(spki(soKey))

    private fun verify(
        bytes: ByteArray,
        pin: PinnedKey? = soPin,
        managedPin: ByteArray? = null,
        offeredKey: ByteArray? = null,
        storedSerial: Long? = null,
        at: Instant = now,
        retired: Set<String> = emptySet(),
        named: NamedKey = NamedKey.None,
    ): VerifyResult =
        PolicyEnvelopeVerifier.verify(bytes, pin, managedPin, offeredKey, storedSerial, at, retired, named)

    private fun refusal(result: VerifyResult): RefusalReason? = (result as? VerifyResult.Refused)?.reason

    private fun accepted(result: VerifyResult): VerifyResult.Accepted {
        assertTrue("expected accepted, got $result", result is VerifyResult.Accepted)
        return result as VerifyResult.Accepted
    }

    @Test
    fun `a good envelope is accepted and parsed`() {
        val bytes = sign(payload(7, extra = "\"phone_allow_tcp_transport\":false"), soKey)

        val result = accepted(verify(bytes))

        assertEquals(7L, result.policy.policySerial)
        assertEquals("example.org", result.policy.orgId)
        assertEquals(false, result.policy.phone.phoneAllowTcpTransport)
        assertEquals(soPin, result.key)
        assertNull(result.rotatedTo)
    }

    @Test
    fun `a tampered payload is a bad signature`() {
        val bytes = PolicyTestSigner.tampered(payload(8), signedPayload = payload(7), signer = soKey)

        assertEquals(RefusalReason.BAD_SIGNATURE, refusal(verify(bytes)))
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
    fun `an alg other than ES256 is a bad alg`() {
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(sign(payload(7), soKey, alg = "ES384"))))
        assertEquals(RefusalReason.BAD_ALG, refusal(verify(sign(payload(7), soKey, alg = "none"))))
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
    fun `a first import's key must be the named one`() {
        val named = NamedKey.Key(pinOf(soKey))

        val result = accepted(verify(sign(payload(1), soKey), pin = null, offeredKey = spki(soKey), named = named))

        assertEquals(soPin, result.key)
        assertEquals(
            RefusalReason.PIN_MISMATCH,
            refusal(verify(sign(payload(1), otherKey), pin = null, offeredKey = spki(otherKey), named = named))
        )
    }

    @Test
    fun `a first key that is not the named one is refused before its signature is checked`() {
        val badSignature = PolicyTestSigner.tampered(payload(2), signedPayload = payload(1), signer = otherKey)

        val result = verify(badSignature, pin = null, offeredKey = spki(otherKey), named = NamedKey.Key(pinOf(soKey)))

        assertEquals(RefusalReason.PIN_MISMATCH, refusal(result))
    }

    @Test
    fun `a first import with no key is refused NO_KEY whether or not a key is named`() {
        for (named in listOf(NamedKey.None, NamedKey.Key(pinOf(soKey)))) {
            assertEquals(RefusalReason.NO_KEY, refusal(verify(sign(payload(1), soKey), pin = null, named = named)))
        }
    }

    @Test
    fun `an unusable name refuses every first import with its reason and no other policy`() {
        for (reason in listOf(RefusalReason.PIN_MISMATCH, RefusalReason.BAD_FORMAT, RefusalReason.STORE_UNREADABLE)) {
            val named = NamedKey.Unusable(reason)
            val bytes = sign(payload(1), soKey)

            assertEquals(reason, refusal(verify(bytes, pin = null, offeredKey = spki(soKey), named = named)))
            assertEquals("no key offered", reason, refusal(verify(bytes, pin = null, named = named)))
            assertEquals("a key pinned", soPin, accepted(verify(bytes, named = named)).key)
        }
    }

    @Test
    fun `with a stored pin another named key changes nothing`() {
        val named = NamedKey.Key(pinOf(otherKey))

        assertEquals(soPin, accepted(verify(sign(payload(2), soKey), named = named)).key)
        assertEquals(
            RefusalReason.WRONG_KEY,
            refusal(verify(sign(payload(2), otherKey), offeredKey = spki(otherKey), named = named))
        )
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
    fun `a managed key the phone has rotated away from is refused as retired`() {
        val newPin = PinnedKey(spki(nextKey))
        fun back(bytes: ByteArray) = verify(
            bytes,
            pin = newPin,
            managedPin = pinOf(soKey),
            offeredKey = spki(soKey),
            storedSerial = 2,
            retired = setOf(soPin.keyId),
        )
        val refused = VerifyResult.Refused(RefusalReason.RETIRED_KEY, serial = null, keyId = soPin.keyId)

        assertEquals(refused, back(sign(payload(3), soKey)))
        // The key is judged before the signature: a bad one changes nothing.
        assertEquals(refused, back(PolicyTestSigner.tampered(payload(3), signedPayload = payload(4), signer = soKey)))
    }

    @Test
    fun `a managed pin that names a retired key without bringing it is a pin mismatch`() {
        val result = verify(
            sign(payload(3), soKey),
            pin = PinnedKey(spki(nextKey)),
            managedPin = pinOf(soKey),
            retired = setOf(soPin.keyId),
        )

        assertEquals(VerifyResult.Refused(RefusalReason.PIN_MISMATCH), result)
    }

    @Test
    fun `a managed configuration that names a new key replaces the key after a rotation`() {
        val result = accepted(
            verify(
                sign(payload(3), otherKey),
                pin = PinnedKey(spki(nextKey)),
                managedPin = pinOf(otherKey),
                offeredKey = spki(otherKey),
                storedSerial = 2,
                retired = setOf(soPin.keyId),
            )
        )

        assertEquals(PinnedKey(spki(otherKey)), result.key)
        assertEquals(PinnedKey(spki(nextKey)), result.replacedPin)
        assertNull(result.rotatedTo)
    }

    @Test
    fun `a rotation that names a retired key is refused`() {
        val retired = PinnedKey(spki(otherKey)).keyId
        val rotation = payload(2, next = spki(otherKey))

        assertEquals(
            VerifyResult.Refused(RefusalReason.RETIRED_KEY, serial = 2, keyId = retired),
            verify(sign(rotation, soKey), retired = setOf(retired)),
        )
        // Only after the signature: an unsigned file does not reach the next key.
        assertEquals(
            RefusalReason.BAD_SIGNATURE,
            refusal(verify(PolicyTestSigner.tampered(rotation, payload(2), soKey), retired = setOf(retired))),
        )
    }

    @Test
    fun `a managed replacement whose policy names the replaced key is refused`() {
        val result = verify(
            sign(payload(2, next = spki(soKey)), otherKey),
            managedPin = pinOf(otherKey),
            offeredKey = spki(otherKey),
            storedSerial = 1,
        )

        assertEquals(VerifyResult.Refused(RefusalReason.RETIRED_KEY, serial = 2, keyId = soPin.keyId), result)
    }

    @Test
    fun `a next key that is not P-256 is a bad format`() {
        val p384 = PolicyTestSigner.keyPair("secp384r1")

        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(2, next = spki(p384)), soKey))))
        assertEquals(RefusalReason.BAD_FORMAT, refusal(verify(sign(payload(2, next = byteArrayOf(1, 2, 3)), soKey))))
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
