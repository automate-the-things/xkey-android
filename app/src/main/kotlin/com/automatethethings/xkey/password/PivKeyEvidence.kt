/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.password

import java.security.cert.X509Certificate
import org.bouncycastle.asn1.ASN1OctetString

/**
 * Reads a PIV slot's attestation certificate, as Yubico documents it
 * (developers.yubico.com, "PIV attestation"): the card's own key signs a
 * certificate for the slot's key, and extensions of it say how the key was made.
 *
 * Nothing here says who made the card. [KeyUseEvidence] checks the certificate's
 * chain before it asks these questions.
 */
internal object PivKeyEvidence {

    /** The slot's PIN policy and touch policy, one byte each. */
    const val POLICY_EXTENSION = "1.3.6.1.4.1.41482.3.8"

    private const val POLICY_BYTES = 2
    private const val PIN_POLICY_ONCE: Byte = 0x02
    private const val PIN_POLICY_ALWAYS: Byte = 0x03

    /**
     * Whether [slot] attests [factor]'s key. Both are read by
     * [VaultKeySeal.parsePublicKey], so one key has one encoding.
     */
    fun attests(slot: X509Certificate, factor: VaultKeySeal.FactorKey): Boolean {
        val attested = try {
            VaultKeySeal.parsePublicKey(certificate = slot.encoded)
        } catch (e: VaultCredentialInvalidException) {
            return false // a key that no factor can have
        }
        return attested.encoded.contentEquals(factor.encoded)
    }

    /**
     * Whether the card asks its PIN before [slot]'s key is used: the PIN policy
     * is `once` or `always`. A policy that is absent, has another length or
     * another value says nothing, so the answer is no.
     */
    fun needsPin(slot: X509Certificate): Boolean {
        val value = slot.getExtensionValue(POLICY_EXTENSION) ?: return false
        val policy = ASN1OctetString.getInstance(value).octets
        return policy.size == POLICY_BYTES && (policy[0] == PIN_POLICY_ONCE || policy[0] == PIN_POLICY_ALWAYS)
    }
}
