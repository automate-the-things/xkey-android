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
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

/**
 * The stored certificates of `tcg-identity-pair`, on which go-xkms's own check
 * was run (its README has the result), and what [AndroidCA] issues today for
 * the same TPM. A change of the form fails here: the stored files then have to
 * be made again and put to go-xkms's check again.
 */
class TcgIdentityPairVectorTest {

    private companion object {
        /** The instant of the README. The certificates expire; a check at it does not. */
        val CHECKED_AT: Date = Date.from(Instant.parse("2027-01-02T00:00:00Z"))

        const val SUBJECT_ALT_NAME = "2.5.29.17"
        const val CERTIFICATE_POLICIES = "2.5.29.32"
        const val KEY_USAGE = "2.5.29.15"
        const val EXTENDED_KEY_USAGE = "2.5.29.37"
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val ldevid = stored("ldevid.pem")
    private val lak = stored("lak.pem")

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
    }

    private fun certificate(bytes: ByteArray) = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate

    private fun stored(name: String): X509Certificate {
        val file = requireNotNull(javaClass.getResourceAsStream("/tcg-identity-pair/$name")) { "$name is missing" }
        return certificate(file.use { it.readBytes() })
    }

    private fun check(identity: X509Certificate, attestation: X509Certificate) = TcgIdentityPair.check(
        identity, attestation, stored("intermediate.pem"), stored("root.pem"), at = CHECKED_AT
    )

    private fun assertRefused(reason: String, identity: X509Certificate, attestation: X509Certificate) = assertEquals(
        reason, assertThrows(NotOneTpmException::class.java) { check(identity, attestation) }.message
    )

    @Test
    fun `the stored pair is accepted`() = check(ldevid, lak)

    @Test
    fun `the stored certificates with exchanged policies are refused`() {
        val ldevidExchanged = stored("ldevid-exchanged.pem")
        val lakExchanged = stored("lak-exchanged.pem")
        assertEquals("the same key", ldevid.publicKey, ldevidExchanged.publicKey)
        assertEquals("the same key", lak.publicKey, lakExchanged.publicKey)

        assertRefused("the IDevID certificate lacks the IDevID policy", ldevidExchanged, lakExchanged)
        // One of the two alone is enough.
        assertRefused("the IDevID certificate lacks the IDevID policy", ldevidExchanged, lak)
        assertRefused("the IAK certificate lacks the IAK policy", ldevid, lakExchanged)
    }

    @Test
    fun `the certificates issued now have the form of the stored ones`() {
        val name = TcgDeviceIdentityName(stored("ek.pem"))
        val authority = InMemoryAuthority(mockk())

        listOf(
            Triple("LDevID", ldevid, CertificateProfile.TcgIDevID(name)),
            Triple("LAK", lak, CertificateProfile.TcgIAK(name))
        ).forEach { (role, stored, profile) ->
            val issued = certificate(
                runBlocking {
                    authority.ca.issueForPublicKey(stored.publicKey, X500Name("CN=desk"), profile)
                }.certificate
            )

            for (oid in listOf(SUBJECT_ALT_NAME, CERTIFICATE_POLICIES, KEY_USAGE)) {
                assertNotNull("$role: $oid", stored.getExtensionValue(oid))
            }
            for (oid in listOf(SUBJECT_ALT_NAME, CERTIFICATE_POLICIES, KEY_USAGE, EXTENDED_KEY_USAGE)) {
                assertArrayEquals("$role: $oid", stored.getExtensionValue(oid), issued.getExtensionValue(oid))
            }
            assertEquals("$role: critical", stored.criticalExtensionOIDs, issued.criticalExtensionOIDs)
        }
        assertNotNull("the LDevID is for client authentication", ldevid.getExtensionValue(EXTENDED_KEY_USAGE))
        assertNull("the LAK has no extended key usage", lak.getExtensionValue(EXTENDED_KEY_USAGE))
    }
}
