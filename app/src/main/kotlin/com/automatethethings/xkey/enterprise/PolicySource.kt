// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import kotlinx.coroutines.flow.Flow

/** The carrier a policy arrived through. */
enum class PolicySourceKind {
    /** The managed configuration an MDM sets for the app. */
    MANAGED_CONFIGURATION,

    /** A policy file the user imported. */
    USER_IMPORT,

    /** A policy a paired desktop pushed. */
    DESKTOP_PUSH,
}

/**
 * One policy delivered by a carrier: the signed policy file [bytes], the
 * managed pin [managedPin] (the raw 32-byte SHA-256 of the SO key's SPKI) when
 * the carrier has one, and [offeredKey], the SO key's SPKI DER the carrier
 * offers for a first import, since the file names its signer only by digest.
 */
class PolicyDelivery(bytes: ByteArray, managedPin: ByteArray? = null, offeredKey: ByteArray? = null) {
    val bytes: ByteArray = bytes.copyOf()
    val managedPin: ByteArray? = managedPin?.copyOf()
    val offeredKey: ByteArray? = offeredKey?.copyOf()

    override fun equals(other: Any?): Boolean =
        other is PolicyDelivery &&
            bytes.contentEquals(other.bytes) &&
            managedPin.contentEquals(other.managedPin) &&
            offeredKey.contentEquals(other.offeredKey)

    override fun hashCode(): Int {
        var result = bytes.contentHashCode()
        result = 31 * result + (managedPin?.contentHashCode() ?: 0)
        result = 31 * result + (offeredKey?.contentHashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "PolicyDelivery(bytes=${bytes.size}, managedPin=${managedPin != null}, offeredKey=${offeredKey != null})"
}

/**
 * A carrier of security officer policies. Each delivery goes through
 * [PolicyIntake.submitPolicy] to the policy store with this source's [kind];
 * the store decides whether it applies.
 */
interface PolicySource {
    val kind: PolicySourceKind

    /** The policies this carrier delivers, as they arrive. */
    fun deliveries(): Flow<PolicyDelivery>
}
