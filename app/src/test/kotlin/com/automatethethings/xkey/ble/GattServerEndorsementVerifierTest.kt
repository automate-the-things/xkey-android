// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ble

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.TcgCsrIDevID
import com.automatethethings.xkey.crypto.TpmTestStructures
import com.automatethethings.xkey.protocol.RemoteGetTCGCSRIDevIDResult
import com.automatethethings.xkey.truststore.IDevIDVerifier
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import com.automatethethings.xkey.truststore.VerificationResult
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import io.mockk.slot
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.verify
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * TPM enrollment trusts an EK certificate only when `IDevIDVerifier` reports
 * it `Trusted`.
 *
 * `TcgEnrollmentCeremony.verifyEndorsementKey` is driven directly with a
 * parsed TCG-CSR-IDEVID that carries a CA-issued EK certificate, as the
 * enrollment ceremony hands it over after `remote.getTCGCSRIDevID`. A real
 * trust store decides each outcome from the roots it holds; only a store that
 * throws is a stand-in.
 */
class GattServerEndorsementVerifierTest {

    private companion object {
        const val DEVICE_KEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        const val DEVICE_NAME = "Endorsement Probe"
        const val UNTRUSTED_ENDORSEMENT = "untrusted-endorsement"
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tempFolder = TemporaryFolder()

    /** Issued by root A. */
    private val ekDer: ByteArray = TestCertificates.der(TestCertificates.LEAF_A_PEM)
    private val detail = slot<String>()
    private val refusalCase = slot<String>()

    @Before
    fun setUp() {
        NoiseTestKeyStore.install()
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>(), any()) } returns 0
        every { Log.i(any(), any<String>(), any()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mockkObject(AuditLogger)
        every {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = any(),
                deviceName = any(),
                refusalCase = capture(refusalCase),
                detail = capture(detail)
            )
        } just runs
    }

    @Test
    fun `a store with no trust anchors refuses the EK certificate`() = runBlocking {
        val store = trustStore()
        assertEquals(VerificationResult.NoTrustAnchors, store.verifyIDevIDChain(listOf(ekDer)))

        assertRefused(server(store))
    }

    @Test
    fun `a chain check that throws refuses rather than escaping`() = runBlocking {
        val store = mockk<TrustStoreRepository>()
        coEvery { store.verifyIDevIDChain(any()) } throws IllegalStateException("store offline")

        assertRefused(server(store))
    }

    @Test
    fun `no verifier wired refuses the EK certificate`() = runBlocking {
        assertRefused(server(null))
    }

    @Test
    fun `a chain that does not reach a trusted root refuses the EK certificate`() = runBlocking {
        // The store holds a root that anchors, but not the one that issued the EK certificate.
        val store = trustStore(TestCertificates.ROOT_CA_B_ANDROID_PEM)
        val verdict = store.verifyIDevIDChain(listOf(ekDer))
        assertTrue("expected Invalid but was $verdict", verdict is VerificationResult.Invalid)

        assertRefused(server(store))
    }

    @Test
    fun `a self-signed chain verdict refuses the EK certificate`() = runBlocking {
        // The store even holds the self-signed certificate itself.
        val selfSigned = TestCertificates.der(TestCertificates.ROOT_CA_A_PEM)
        val store = trustStore(TestCertificates.ROOT_CA_A_PEM)
        assertEquals(VerificationResult.SelfSigned, store.verifyIDevIDChain(listOf(selfSigned)))

        assertRefused(server(store), selfSigned)
    }

    @Test
    fun `a trusted EK certificate lets enrollment continue`() = runBlocking {
        val cert = verifyEndorsementKey(server(trustStore(TestCertificates.ROOT_CA_A_PEM)))

        assertArrayEquals(ekDer, cert.encoded)
        verify(exactly = 0) { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) }
    }

    // -----------------------------------------------------------------
    // Harness
    // -----------------------------------------------------------------

    /** A real trust store holding [roots] and nothing else. */
    private suspend fun trustStore(vararg roots: String): TrustStoreRepository {
        val context = mockk<Context>()
        every { context.getDir("trust_store", Context.MODE_PRIVATE) } returns tempFolder.newFolder("trust_store")
        return TrustStoreRepository(context, mockk()).also { store ->
            roots.forEach { store.importInternalCACertificate(TestCertificates.cert(it), "root") }
        }
    }

    private suspend fun assertRefused(server: TcgEnrollmentCeremony, ekDer: ByteArray = this.ekDer) {
        try {
            verifyEndorsementKey(server, ekDer)
            fail("enrollment continued with an EK certificate IDevIDVerifier does not trust")
        } catch (e: Exception) {
            assertTrue(
                "expected an untrusted-endorsement refusal, got ${e::class.java.name}: ${e.message}",
                e.message?.startsWith("$UNTRUSTED_ENDORSEMENT:") == true
            )
        }
        assertEquals(UNTRUSTED_ENDORSEMENT, refusalCase.captured)
        assertTrue("the refusal names its reason", detail.captured.isNotBlank())
        val ekBase64 = Base64.getEncoder().encodeToString(ekDer)
        val ekHex = ekDer.joinToString("") { "%02x".format(it) }
        assertFalse(
            "the refusal must not carry certificate bytes",
            detail.captured.contains(ekBase64.substring(0, 40)) ||
                detail.captured.contains(ekHex.substring(0, 40))
        )
    }

    private fun server(store: TrustStoreRepository?): TcgEnrollmentCeremony = TcgEnrollmentCeremony(
        requester = { method, _ -> error("no request expected, got $method") },
        ca = mockk(relaxed = true),
        enrolledRepo = mockk(relaxed = true),
        pairedRepo = null,
        idevidVerifier = store?.let { IDevIDVerifier(it) },
        isCurrent = { true },
        xkmsServerConfigured = { false },
        daysToIssueFor = { error("nothing is issued here") },
        allowedPcrBanks = { error("no quote is asked for here") }
    )

    private fun enrollmentPackage(ekDer: ByteArray): Pair<TcgCsrIDevID, RemoteGetTCGCSRIDevIDResult> {
        val iakPub = TpmTestStructures.eccPublicArea(
            TpmTestStructures.generateEcKeyPair().public as ECPublicKey,
            TpmTestStructures.IAK_ATTRIBUTES
        )
        val idevidPub = TpmTestStructures.eccPublicArea(
            TpmTestStructures.generateEcKeyPair().public as ECPublicKey,
            TpmTestStructures.IDEVID_ATTRIBUTES
        )
        val contents = TpmTestStructures.csrContents(
            ekCert = ekDer,
            attestPub = iakPub,
            signingPub = idevidPub
        )
        val packed = TpmTestStructures.packCsr(contents, ByteArray(64))
        val csr = TcgCsrIDevID.parse(packed)
        return csr to RemoteGetTCGCSRIDevIDResult(
            csr = packed,
            ekCert = ekDer,
            iakPublicKey = iakPub,
            idevidPublicKey = idevidPub
        )
    }

    /** Runs the ceremony's `verifyEndorsementKey` over a fresh package. */
    private suspend fun verifyEndorsementKey(
        ceremony: TcgEnrollmentCeremony,
        ekDer: ByteArray = this.ekDer
    ): X509Certificate {
        val (csr, result) = enrollmentPackage(ekDer)
        return ceremony.verifyEndorsementKey(csr, result, DEVICE_KEY, DEVICE_NAME)
    }
}
