// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.password

import com.automatethethings.xkey.password.KeyUseEvidence.Answer
import com.automatethethings.xkey.password.KeyUseEvidence.Evidence
import com.automatethethings.xkey.password.KeyUseEvidence.NotVerified
import com.automatethethings.xkey.password.KeyUseEvidence.Reason
import com.automatethethings.xkey.password.KeyUseEvidence.Verified
import com.automatethethings.xkey.password.MakerCertificates.Issued
import java.security.KeyPair
import java.security.KeyPairGenerator
import org.bouncycastle.asn1.DEROctetString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for [PivKeyEvidence]: the PIN policy and the key of a slot's
 * attestation certificate, asked directly and through [KeyUseEvidence].
 */
class PivKeyEvidenceTest {

    private val root = MakerCertificates.authority()
    private val card = MakerCertificates.authority("CN=Example PIV Attestation", issuer = root)

    /** The attestation of [pair]'s slot; [policy] is the policy extension's value, null for none. */
    private fun slot(policy: ByteArray?, pair: KeyPair, issuer: Issued = card) = MakerCertificates.issue(
        subject = "CN=Example PIV Attestation 9a",
        issuer = issuer,
        pair = pair,
        extensions = listOfNotNull(policy?.let { MakerCertificates.extension(PivKeyEvidence.POLICY_EXTENSION, it) })
    )

    private fun factor(pair: KeyPair) = VaultKeySeal.parsePublicKey(publicKey = pair.public.encoded)

    private fun check(slot: Issued, factor: VaultKeySeal.FactorKey, card: Issued = this.card): Answer =
        KeyUseEvidence.check(
            Evidence(KeyUseEvidence.FORMAT_PIV, slot.der, listOf(card.der)), factor, listOf(root.certificate)
        )

    @Test
    fun `PIN policy once and always pass, never, absent and unreadable do not`() {
        fun assertNeedsPin(message: String, expected: Boolean, policy: ByteArray?) {
            val pair = MakerCertificates.ecKeyPair()
            val slot = slot(policy, pair)
            assertEquals(message, expected, PivKeyEvidence.needsPin(slot.certificate))
            assertEquals(message, expected, (check(slot, factor(pair)) as Verified).needsPin)
        }

        assertNeedsPin("once", true, byteArrayOf(2, 1))
        assertNeedsPin("always", true, byteArrayOf(3, 1))
        assertNeedsPin("always, with touch", true, byteArrayOf(3, 2))

        assertNeedsPin("never", false, byteArrayOf(1, 1))
        assertNeedsPin("never, with touch", false, byteArrayOf(1, 3))
        assertNeedsPin("absent", false, null)
        assertNeedsPin("no bytes", false, byteArrayOf())
        assertNeedsPin("one byte", false, byteArrayOf(2))
        assertNeedsPin("three bytes", false, byteArrayOf(2, 1, 0))
        assertNeedsPin("zero", false, byteArrayOf(0, 2))
        assertNeedsPin("a value of no known policy", false, byteArrayOf(4, 1))
        assertNeedsPin("wrapped twice", false, DEROctetString(byteArrayOf(2, 1)).encoded)
    }

    @Test
    fun `a policy in the card's certificate says nothing of the slot`() {
        val policy = MakerCertificates.extension(PivKeyEvidence.POLICY_EXTENSION, byteArrayOf(2, 1))
        val marked = MakerCertificates.authority("CN=Example Marked Card", issuer = root, extensions = listOf(policy))
        val pair = MakerCertificates.ecKeyPair()
        assertFalse((check(slot(null, pair, marked), factor(pair), marked) as Verified).needsPin)
        assertFalse((check(slot(byteArrayOf(1, 1), pair, marked), factor(pair), marked) as Verified).needsPin)
    }

    @Test
    fun `an attestation of another key does not pass`() {
        val pairs = listOf(
            MakerCertificates.ecKeyPair() to MakerCertificates.ecKeyPair(),
            MakerCertificates.ecKeyPair("secp384r1") to MakerCertificates.ecKeyPair("secp384r1"),
            MakerCertificates.rsaKeyPair() to MakerCertificates.rsaKeyPair()
        )
        for ((attested, other) in pairs) {
            val message = attested.public.algorithm
            val slot = slot(byteArrayOf(2, 1), attested)
            assertTrue(message, PivKeyEvidence.attests(slot.certificate, factor(attested)))
            assertTrue(message, check(slot, factor(attested)) is Verified)
            assertFalse(message, PivKeyEvidence.attests(slot.certificate, factor(other)))
            assertEquals(message, NotVerified(Reason.NOT_VERIFIED), check(slot, factor(other)))
        }
    }

    @Test
    fun `an attestation of a key no factor can have does not pass`() {
        val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val slot = slot(byteArrayOf(2, 1), pair)
        val factor = factor(MakerCertificates.ecKeyPair())
        assertFalse(PivKeyEvidence.attests(slot.certificate, factor))
        assertEquals(NotVerified(Reason.NOT_VERIFIED), check(slot, factor))
    }
}
