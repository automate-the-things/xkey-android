// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

/**
 * Where a carrier gets the security officer's public key (SubjectPublicKeyInfo
 * DER) that the store may pin on a first import. It takes no input from the
 * user: a carrier never passes a key the user typed, pasted or picked.
 *
 * The only source built is [StoredPinTrustAnchor]. Other sources for a first
 * user import (the key delivered at enrolment by the key management server, a
 * key file the user picks, or a fingerprint the user confirms on screen
 * against the admin console) are not implemented, pending a decision.
 */
interface TrustAnchorSource {
    /** The key to offer the store for a delivery from [kind], or null for none. */
    suspend fun anchorFor(kind: PolicySourceKind): ByteArray?
}

/**
 * The key already pinned in the store. The store verifies every policy
 * against its own stored pin and does not hand the pinned key out, so this
 * source offers nothing: with a pin the store needs no offered key, and with
 * no pin a user import is refused [RefusalReason.NO_KEY].
 */
object StoredPinTrustAnchor : TrustAnchorSource {
    override suspend fun anchorFor(kind: PolicySourceKind): ByteArray? = null
}
