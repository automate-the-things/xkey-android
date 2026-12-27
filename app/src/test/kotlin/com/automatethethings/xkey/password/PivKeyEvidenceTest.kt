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

import java.security.KeyPair
import org.bouncycastle.asn1.DEROctetString
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Unit tests for [PivKeyEvidence]: the PIN policy and the key of a slot's attestation certificate. */
class PivKeyEvidenceTest {

    private val card = MakerCertificates.authority("CN=Example PIV Attestation")

    /** The attestation of [pair]'s slot; [policy] is the policy extension's value, null for none. */
    private fun slot(policy: ByteArray?, pair: KeyPair = MakerCertificates.ecKeyPair()) = MakerCertificates.issue(
        subject = "CN=Example PIV Attestation 9a",
        issuer = card,
        pair = pair,
        extensions = listOfNotNull(policy?.let { MakerCertificates.extension(PivKeyEvidence.POLICY_EXTENSION, it) })
    )

    private fun factor(pair: KeyPair) = VaultKeySeal.parsePublicKey(publicKey = pair.public.encoded)

    @Test
    fun `PIN policy once and always pass, never, absent and unreadable do not`() {
        fun needsPin(policy: ByteArray?) = PivKeyEvidence.needsPin(slot(policy).certificate)

        assertTrue("once", needsPin(byteArrayOf(2, 1)))
        assertTrue("always", needsPin(byteArrayOf(3, 1)))
        assertTrue("always, with touch", needsPin(byteArrayOf(3, 2)))

        assertFalse("never", needsPin(byteArrayOf(1, 1)))
        assertFalse("never, with touch", needsPin(byteArrayOf(1, 3)))
        assertFalse("absent", needsPin(null))
        assertFalse("no bytes", needsPin(byteArrayOf()))
        assertFalse("one byte", needsPin(byteArrayOf(2)))
        assertFalse("three bytes", needsPin(byteArrayOf(2, 1, 0)))
        assertFalse("zero", needsPin(byteArrayOf(0, 2)))
        assertFalse("a value of no known policy", needsPin(byteArrayOf(4, 1)))
        assertFalse("wrapped twice", needsPin(DEROctetString(byteArrayOf(2, 1)).encoded))
    }

    @Test
    fun `an attestation of another key does not pass`() {
        val pairs = listOf(
            MakerCertificates.ecKeyPair() to MakerCertificates.ecKeyPair(),
            MakerCertificates.ecKeyPair("secp384r1") to MakerCertificates.ecKeyPair("secp384r1"),
            MakerCertificates.rsaKeyPair() to MakerCertificates.rsaKeyPair()
        )
        for ((attested, other) in pairs) {
            val slot = slot(byteArrayOf(2, 1), attested).certificate
            assertTrue(attested.public.algorithm, PivKeyEvidence.attests(slot, factor(attested)))
            assertFalse(attested.public.algorithm, PivKeyEvidence.attests(slot, factor(other)))
        }
    }

    @Test
    fun `an attestation of a key no factor can have does not pass`() {
        val slot = slot(byteArrayOf(2, 1), MakerCertificates.ecKeyPair("secp256k1Unsupported".take(0) + "secp521r1"))
        assertFalse(PivKeyEvidence.attests(slot.certificate, factor(MakerCertificates.ecKeyPair())))
    }
}
