// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2027 Jeremy Hahn
 * Copyright (c) 2027 Automate The Things, LLC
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
package com.automatethethings.xkey.ca

import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.SoftwareTpm
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** The certificates [AndroidCA] issues for a TPM's two keys, put to a verifier's check of the pair. */
class TcgIdentityPairTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var authority: InMemoryAuthority
    private val tpm = SoftwareTpm()

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.i(any(), any()) } returns 0
        mockkStatic(Base64::class)
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }
        mockkObject(AuditLogger)
        every { AuditLogger.logCertificateIssued(any(), any(), any()) } returns Unit
        authority = InMemoryAuthority(mockk())
    }

    private fun issue(key: PublicKey, profile: CertificateProfile): X509Certificate {
        val der = runBlocking { authority.ca.issueForPublicKey(key, X500Name("CN=desk"), profile) }.certificate
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private fun idevidOf(tpm: SoftwareTpm) =
        issue(tpm.idevidKeys.public, CertificateProfile.TcgIDevID(TcgDeviceIdentityName(tpm.ekCertificate)))

    private fun iakOf(tpm: SoftwareTpm) =
        issue(tpm.iakKeys.public, CertificateProfile.TcgIAK(TcgDeviceIdentityName(tpm.ekCertificate)))

    private fun check(idevid: X509Certificate, iak: X509Certificate, by: InMemoryAuthority = authority) =
        TcgIdentityPair.check(idevid, iak, by.intermediate, by.root)

    private fun assertRefused(reason: String, check: () -> Unit) =
        assertEquals(reason, assertThrows(NotOneTpmException::class.java) { check() }.message)

    @Test
    fun `the pair of one TPM is accepted`() = check(idevid = idevidOf(tpm), iak = iakOf(tpm))

    @Test
    fun `the pair with exchanged policies is refused`() {
        val name = TcgDeviceIdentityName(tpm.ekCertificate)
        val idevid = issue(tpm.idevidKeys.public, CertificateProfile.TcgIAK(name))
        val iak = issue(tpm.iakKeys.public, CertificateProfile.TcgIDevID(name))

        assertRefused("the IDevID certificate lacks the IDevID policy") { check(idevid, iak) }
        // One of the two alone is enough.
        assertRefused("the IDevID certificate lacks the IDevID policy") { check(idevid, iakOf(tpm)) }
        assertRefused("the IAK certificate lacks the IAK policy") { check(idevidOf(tpm), iak) }
    }

    @Test
    fun `a pair of two TPMs is refused`() {
        val other = SoftwareTpm()

        assertRefused("the two certificates name different TPMs") { check(idevidOf(tpm), iakOf(other)) }
        assertRefused("the two certificates name different TPMs") { check(idevidOf(other), iakOf(tpm)) }
    }

    @Test
    fun `a pair without a TPM's name is refused`() {
        val plain = issue(tpm.idevidKeys.public, CertificateProfile.IDevID())

        assertRefused("the IDevID certificate has no extension 2.5.29.32") { check(plain, iakOf(tpm)) }
    }

    @Test
    fun `a pair another authority issued is refused`() {
        val other = InMemoryAuthority(mockk())

        val refused = assertThrows(NotOneTpmException::class.java) {
            check(idevidOf(tpm), iakOf(tpm), by = other)
        }
        assertEquals(
            "the IDevID certificate does not chain to the issuing CA",
            refused.message!!.substringBefore(":")
        )
    }
}
