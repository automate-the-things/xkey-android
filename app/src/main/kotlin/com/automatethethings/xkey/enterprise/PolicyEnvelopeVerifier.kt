package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.CanonicalJson
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.JsonString
import com.automatethethings.xkey.policy.PolicyEnvelope
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.settings.AppLockPolicy
import java.security.MessageDigest
import java.time.Instant

/**
 * A security officer's signing key, as its SubjectPublicKeyInfo DER. Two
 * pinned keys are equal when their DER bytes are; [toString] shows only the
 * [keyId], never the key bytes.
 */
class PinnedKey(spkiDer: ByteArray) {
    /** The SubjectPublicKeyInfo DER of the key. */
    val spkiDer: ByteArray = spkiDer.copyOf()

    /** The lowercase hex SHA-256 of [spkiDer], the value of an envelope's `kid`. */
    val keyId: String = PolicySignature.keyId(this.spkiDer)

    override fun equals(other: Any?): Boolean = other is PinnedKey && spkiDer.contentEquals(other.spkiDer)

    override fun hashCode(): Int = spkiDer.contentHashCode()

    override fun toString(): String = "PinnedKey(keyId=$keyId)"
}

/** Why a policy was not applied. */
enum class RefusalReason {
    /**
     * Not a policy file, a payload the phone cannot read, a bad
     * `next_so_key_spki`, or a malformed `so_key` in the managed configuration.
     */
    BAD_FORMAT,

    /** The file's `alg` is not ES256. */
    BAD_ALG,

    /** The signature does not verify under the chosen key. */
    BAD_SIGNATURE,

    /** The file's `kid` does not name the pinned key, or the offered key on first import. */
    WRONG_KEY,

    /** A first import with no key offered by the carrier. */
    NO_KEY,

    /** The serial is not above the applied policy's serial. */
    LOW_SERIAL,

    /** `not_before` is still in the future. */
    NOT_YET_VALID,

    /** `expires` has passed. */
    EXPIRED,

    /**
     * The offered key's SHA-256 is not the managed pin, or a first import's key
     * is not the one the managed configuration names. Also a malformed
     * `so_key_pin`, and for a first import two values that name different keys.
     */
    PIN_MISMATCH,

    /** The signing key, or the next key the policy names, is one the phone has moved away from. */
    RETIRED_KEY,

    /**
     * The store holds a record it cannot open, so the pin and serial cannot be
     * checked, or the managed configuration cannot be read on a first import,
     * so the key it may name cannot be. Store only.
     */
    STORE_UNREADABLE,

    /** The store could not write the new record; the applied policy is unchanged. Store only. */
    STORE_WRITE_FAILED;

    /**
     * Whether the same policy bytes may be accepted later with nothing else
     * delivered: the time on the phone moves or is corrected, or a store fault
     * clears. A carrier that remembers what it handled must not remember such
     * a refusal. There is no `else`, so a new reason needs a decision here.
     */
    val mayPassLater: Boolean
        get() = when (this) {
            NOT_YET_VALID, EXPIRED, STORE_UNREADABLE, STORE_WRITE_FAILED -> true
            BAD_FORMAT, BAD_ALG, BAD_SIGNATURE, WRONG_KEY, NO_KEY, LOW_SERIAL, PIN_MISMATCH, RETIRED_KEY -> false
        }
}

/** The outcome of [PolicyEnvelopeVerifier.verify]. */
sealed interface VerifyResult {
    /**
     * The policy verified. [key] signed it; [rotatedTo] is the key the policy
     * names as the next signing key when that differs from [key], else null.
     * The pin to store after this policy is `rotatedTo ?: key`. [replacedPin]
     * is the stored pin when a managed pin replaced it with a different [key],
     * else null (no stored pin, or the stored pin already matched).
     */
    data class Accepted(
        val policy: PolicyPayload,
        val key: PinnedKey,
        val rotatedTo: PinnedKey?,
        val replacedPin: PinnedKey? = null,
    ) : VerifyResult

    /**
     * The policy was refused; [serial] is its `policy_serial` when the payload
     * was read that far. [keyId] is the retired key of a
     * [RefusalReason.RETIRED_KEY], null for every other reason.
     */
    data class Refused(
        val reason: RefusalReason,
        val serial: Long? = null,
        val keyId: String? = null,
    ) : VerifyResult
}

/**
 * Decides whether a signed policy file may be applied: the signing key, the
 * anti-rollback serial and the validity window, on top of the format checks
 * of [PolicyEnvelope], [PolicySignature] and [PolicyPayload].
 */
object PolicyEnvelopeVerifier {
    private const val PIN_BYTES = 32

    /**
     * Verifies [bytes], a policy file, and never throws.
     *
     * The signing key: a [managedPin], the 32-byte SHA-256 of the SO key's
     * SPKI from the managed configuration, is authoritative when present: the
     * key is the stored [pin] if it matches, else [offeredKey] (the SO key's
     * SPKI DER that the carrier brings, since the file names its signer only
     * by `kid`, a digest) if it matches, so a managed pin replaces a pin set by
     * first use; with neither matching the policy is refused. With no managed
     * pin and a stored [pin], the key is the pin and [offeredKey] is ignored,
     * because the pin moves only through a policy signed by the current key
     * (its `next_so_key_spki`). With neither (first import), the key is
     * [offeredKey].
     *
     * On a first import [namedKey], what the managed configuration names,
     * decides before all of this: a name that is not usable refuses, also with
     * no key offered, and a key other than the named one is refused
     * [RefusalReason.PIN_MISMATCH] before its signature is checked. With a
     * stored [pin] it is ignored.
     *
     * A key in [retiredKeyIds], the [PinnedKey.keyId] of every key the phone
     * has moved away from, does not come back: as the signing key it is refused
     * before the signature is checked, as the policy's next key after it. A
     * stored [pin] that this policy's managed pin replaces counts as retired
     * for the next key, because both moves are one step.
     *
     * Only after the signature verifies is the payload read, so an unsigned
     * file never reaches the payload parser. A payload whose app lock fields
     * [AppLockPolicy.from] refuses is refused as a whole. Then the serial must
     * be above [storedSerial], and [now] within `not_before` and `expires`.
     */
    fun verify(
        bytes: ByteArray,
        pin: PinnedKey?,
        managedPin: ByteArray?,
        offeredKey: ByteArray?,
        storedSerial: Long?,
        now: Instant,
        retiredKeyIds: Set<String>,
        namedKey: NamedKey,
    ): VerifyResult {
        val envelope = when (val parsed = parseEnvelope(bytes)) {
            is Parsed.Ok -> parsed.envelope
            is Parsed.Failed -> return VerifyResult.Refused(parsed.reason)
        }
        val firstKey = if (pin == null) namedKey else NamedKey.None
        if (firstKey is NamedKey.Unusable) return VerifyResult.Refused(firstKey.reason)

        val key = when {
            managedPin != null -> when {
                pin != null && matchesPin(managedPin, pin.spkiDer) -> pin
                offeredKey != null && matchesPin(managedPin, offeredKey) -> PinnedKey(offeredKey)
                pin == null && offeredKey == null -> return VerifyResult.Refused(RefusalReason.NO_KEY)
                else -> return VerifyResult.Refused(RefusalReason.PIN_MISMATCH)
            }
            pin != null -> pin
            offeredKey == null -> return VerifyResult.Refused(RefusalReason.NO_KEY)
            else -> PinnedKey(offeredKey)
        }
        if (firstKey is NamedKey.Key && !matchesPin(firstKey.keyId, key.spkiDer)) {
            return VerifyResult.Refused(RefusalReason.PIN_MISMATCH)
        }
        if (key.keyId in retiredKeyIds) return VerifyResult.Refused(RefusalReason.RETIRED_KEY, keyId = key.keyId)
        if (envelope.kid != key.keyId) return VerifyResult.Refused(RefusalReason.WRONG_KEY)
        if (!PolicySignature.verify(envelope, key.spkiDer)) return VerifyResult.Refused(RefusalReason.BAD_SIGNATURE)

        val policy = try {
            PolicyPayload.from(envelope.payload).also { AppLockPolicy.from(it.phone) }
        } catch (e: Exception) {
            return VerifyResult.Refused(RefusalReason.BAD_FORMAT)
        }
        val next = policy.nextSoKeySpki
        if (next != null && !PolicySignature.isP256Spki(next)) {
            return VerifyResult.Refused(RefusalReason.BAD_FORMAT, policy.policySerial)
        }
        val replacedPin = pin?.takeIf { managedPin != null && it.keyId != key.keyId }
        val rotatedTo = next?.let(::PinnedKey)?.takeIf { it.keyId != key.keyId }
        if (rotatedTo != null && (rotatedTo.keyId in retiredKeyIds || rotatedTo.keyId == replacedPin?.keyId)) {
            return VerifyResult.Refused(RefusalReason.RETIRED_KEY, policy.policySerial, rotatedTo.keyId)
        }
        if (storedSerial != null && policy.policySerial <= storedSerial) {
            return VerifyResult.Refused(RefusalReason.LOW_SERIAL, policy.policySerial)
        }
        if (now.isBefore(policy.notBefore)) return VerifyResult.Refused(RefusalReason.NOT_YET_VALID, policy.policySerial)
        if (!now.isBefore(policy.expires)) return VerifyResult.Refused(RefusalReason.EXPIRED, policy.policySerial)

        return VerifyResult.Accepted(policy, key, rotatedTo, replacedPin)
    }

    private sealed interface Parsed {
        class Ok(val envelope: PolicyEnvelope) : Parsed
        class Failed(val reason: RefusalReason) : Parsed
    }

    /**
     * The envelope of [bytes]. A top-level `alg` other than ES256 is
     * [RefusalReason.BAD_ALG], told apart from any other form error.
     */
    private fun parseEnvelope(bytes: ByteArray): Parsed {
        val top = try {
            CanonicalJson.parse(bytes)
        } catch (e: Exception) {
            return Parsed.Failed(RefusalReason.BAD_FORMAT)
        }
        val alg = (top as? JsonObject)?.members?.get("alg")
        if (alg != null && (alg as? JsonString)?.value != PolicyEnvelope.ALG_ES256) {
            return Parsed.Failed(RefusalReason.BAD_ALG)
        }
        return try {
            Parsed.Ok(PolicyEnvelope.parse(bytes))
        } catch (e: Exception) {
            Parsed.Failed(RefusalReason.BAD_FORMAT)
        }
    }

    private fun matchesPin(managedPin: ByteArray, spkiDer: ByteArray): Boolean {
        if (managedPin.size != PIN_BYTES) return false
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
        return MessageDigest.isEqual(managedPin, digest)
    }
}
