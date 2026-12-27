package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.PolicyFile
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.policy.PolicySignatureClass
import com.automatethethings.xkey.policy.StrictJson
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

    /** The lowercase hex SHA-256 of [spkiDer], the value of a policy file's `kid`. */
    val keyId: String = PolicySignature.keyId(this.spkiDer)

    override fun equals(other: Any?): Boolean = other is PinnedKey && spkiDer.contentEquals(other.spkiDer)

    override fun hashCode(): Int = spkiDer.contentHashCode()

    override fun toString(): String = "PinnedKey(keyId=$keyId)"
}

/** Why a policy was not applied. */
enum class RefusalReason {
    /** Not a policy file, a payload the phone cannot read or enforce, or a bad `next_so_key_spki`. */
    BAD_FORMAT,

    /**
     * The file's `alg` is not the one algorithm the chosen key signs with, see
     * [PolicySignature.algOfKey], or the key is not of the required class.
     */
    BAD_ALG,

    /** The signature does not verify under the chosen key. */
    BAD_SIGNATURE,

    /** The file's `kid` does not name the pinned key, or the offered key on first import. */
    WRONG_KEY,

    /** A first import with no key offered by the carrier. */
    NO_KEY,

    /** The policy's `org_id` is not the one of the policy in force. */
    WRONG_ORG,

    /** The serial is not above the applied policy's serial. */
    LOW_SERIAL,

    /** `not_before` is still in the future. */
    NOT_YET_VALID,

    /** `expires` has passed. */
    EXPIRED,

    /** The offered key's SHA-256 is not the managed pin. */
    PIN_MISMATCH,

    /**
     * The store holds a record it cannot open, so the pin and serial cannot be
     * checked, or the managed configuration cannot be read, so the required
     * signature class is not known. Store only.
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
            BAD_FORMAT, BAD_ALG, BAD_SIGNATURE, WRONG_KEY, NO_KEY, WRONG_ORG, LOW_SERIAL, PIN_MISMATCH -> false
        }
}

/** The outcome of [PolicyFileVerifier.verify]. */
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

    /** The policy was refused; [serial] is its `policy_serial` when the payload was read that far. */
    data class Refused(val reason: RefusalReason, val serial: Long? = null) : VerifyResult
}

/**
 * Decides whether a signed policy file may be applied: the signing key, the
 * organization, the anti-rollback serial and the validity window, on top of
 * the format checks of [PolicyFile], [PolicySignature] and [PolicyPayload].
 */
object PolicyFileVerifier {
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
     * The chosen key alone decides the algorithm: ES256 for a P-256 key,
     * ML-DSA-65-ES384 for a composite key of ML-DSA-65 and P-384. The file's
     * `alg` must be that one, but never chooses a check. Then `kid` must name
     * that key and the signature, both parts of a composite one, must verify
     * over the file's bytes as delivered. The key a policy names as the next
     * one may be of either type, whichever type signed the policy.
     *
     * [requiredClass] is the signature class the caller requires, null for
     * none. A chosen key of another class is refused [RefusalReason.BAD_ALG]
     * before the signature is checked. The requirement comes only from the
     * caller and never from the payload being checked: the
     * [PolicyPayload.requiredSignatureClass] of an accepted policy counts for
     * the files after it.
     *
     * Only after the signature verifies is the payload read as JSON, so an
     * unsigned file never reaches the JSON reader with its payload. A payload
     * whose app lock fields [AppLockPolicy.from] refuses is refused as a
     * whole. Then `org_id` must be [storedOrgId], the serial above
     * [storedSerial], and [now] within `not_before` and `expires`.
     *
     * [storedOrgId], the `org_id` of the policy in force or null when none is
     * stored, is pinned together with the key. The two are compared as exact
     * characters. A policy that names a next key must carry it too. Only a
     * [managedPin] that replaces the stored [pin] with another key lifts the
     * check: the id of the policy that comes with that key is the next one.
     */
    fun verify(
        bytes: ByteArray,
        pin: PinnedKey?,
        managedPin: ByteArray?,
        offeredKey: ByteArray?,
        storedSerial: Long?,
        storedOrgId: String?,
        requiredClass: PolicySignatureClass?,
        now: Instant,
    ): VerifyResult {
        val file = try {
            PolicyFile.read(bytes)
        } catch (e: Exception) {
            return VerifyResult.Refused(RefusalReason.BAD_FORMAT)
        }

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
        if (requiredClass != null && PolicySignature.classOfKey(key.spkiDer) != requiredClass) {
            return VerifyResult.Refused(RefusalReason.BAD_ALG)
        }
        // A key of no accepted type accepts no algorithm at all: its file is
        // held to ES256 here and fails the signature check below.
        val acceptedAlg = PolicySignature.algOfKey(key.spkiDer) ?: PolicyFile.ALG_ES256
        if (file.alg != acceptedAlg) return VerifyResult.Refused(RefusalReason.BAD_ALG)
        if (file.kid != key.keyId) return VerifyResult.Refused(RefusalReason.WRONG_KEY)
        if (!PolicySignature.verify(file.signedBytes(), file.signature, key.spkiDer)) {
            return VerifyResult.Refused(RefusalReason.BAD_SIGNATURE)
        }

        val policy = try {
            val payload = StrictJson.parse(file.payload) as? JsonObject
                ?: return VerifyResult.Refused(RefusalReason.BAD_FORMAT)
            PolicyPayload.from(payload).also { AppLockPolicy.from(it.phone) }
        } catch (e: Exception) {
            return VerifyResult.Refused(RefusalReason.BAD_FORMAT)
        }
        val next = policy.nextSoKeySpki
        if (next != null && PolicySignature.algOfKey(next) == null) {
            return VerifyResult.Refused(RefusalReason.BAD_FORMAT, policy.policySerial)
        }
        val replacedPin = pin?.takeIf { managedPin != null && it.keyId != key.keyId }
        if (storedOrgId != null && replacedPin == null && policy.orgId != storedOrgId) {
            return VerifyResult.Refused(RefusalReason.WRONG_ORG, policy.policySerial)
        }
        if (storedSerial != null && policy.policySerial <= storedSerial) {
            return VerifyResult.Refused(RefusalReason.LOW_SERIAL, policy.policySerial)
        }
        if (now.isBefore(policy.notBefore)) return VerifyResult.Refused(RefusalReason.NOT_YET_VALID, policy.policySerial)
        if (!now.isBefore(policy.expires)) return VerifyResult.Refused(RefusalReason.EXPIRED, policy.policySerial)

        val rotatedTo = next?.let(::PinnedKey)?.takeIf { it.keyId != key.keyId }
        return VerifyResult.Accepted(policy, key, rotatedTo, replacedPin)
    }

    private fun matchesPin(managedPin: ByteArray, spkiDer: ByteArray): Boolean {
        if (managedPin.size != PIN_BYTES) return false
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
        return MessageDigest.isEqual(managedPin, digest)
    }
}
