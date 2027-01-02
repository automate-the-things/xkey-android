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
package com.automatethethings.xkey.transport

import com.automatethethings.xkey.crypto.SyncCodec
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.sync.SyncEngine
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.coEvery
import io.mockk.mockkConstructor
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.Date
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A trust store sync whose reply only just fits one encrypted frame stores
 * every certificate and returns it, through the real request handler and a
 * real encrypted session, and the connection serves the next request after it.
 */
class TrustStoreSyncFrameLimitTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var phone: FrameLimitPhone

    @Before
    fun setUp() {
        phone = FrameLimitPhone(tmp.root)
        // Only the sync time is stubbed: the certificate merge and gather run for real.
        mockkConstructor(SyncEngine::class)
        coEvery { anyConstructed<SyncEngine>().markSynced() } returns Unit
    }

    @After
    fun tearDown() {
        phone.close()
    }

    @Test
    fun `a sync just under the frame limit stores every certificate over TCP`() =
        assertLargeSyncIsStored(phone.connectOverTcp())

    @Test
    fun `a sync just under the frame limit stores every certificate over a USB stream`() =
        assertLargeSyncIsStored(phone.connectOverUsb())

    private fun assertLargeSyncIsStored(desktop: FrameLimitDesktop) {
        // What one stored certificate adds to a reply, from two real small ones.
        val first = Ca(0)
        val empty = desktop.sync(emptyList()).plaintextSize
        val perCertificate = desktop.sync(listOf(first)).plaintextSize - empty
        val sent = (1 until (TARGET_REPLY_SIZE - empty) / perCertificate).map { Ca(it) }
        assertEquals("the certificates are distinct", sent.size, sent.map { it.fingerprint }.toSet().size)

        val reply = desktop.sync(sent)

        assertTrue(
            "the sync reply is ${reply.plaintextSize} bytes, not just under the limit",
            reply.plaintextSize in 60_000..FRAME_PLAINTEXT_LIMIT
        )
        assertEquals(sent.size, reply.result.getInt("added"))
        assertEquals(0, reply.result.getInt("skipped"))
        assertStored(sent + first)
        assertReturned(sent + first, reply)

        val again = desktop.sync(sent)

        assertEquals(0, again.result.getInt("added"))
        assertEquals(sent.size, again.result.getInt("skipped"))
        assertStored(sent + first)
        desktop.assertAnswersPing()
    }

    private fun FrameLimitDesktop.sync(certificates: List<Ca>): FrameLimitReply {
        val entries = JSONArray()
        certificates.forEach {
            entries.put(JSONObject().put("pem", SyncCodec.derToPem(it.der)).put("fingerprint", it.fingerprint))
        }
        return call(MethodNames.LOCAL_SYNC_TRUST_STORE, JSONObject().put("certificates", entries))
    }

    /** The store holds exactly [expected], each unchanged and marked as synced. */
    private fun assertStored(expected: List<Ca>) = runBlocking {
        val store = TrustStoreRepository(phone.context)
        assertEquals(
            expected.associate { it.fingerprint to SOURCE_SYNC },
            store.getAllCertificates().associate { it.fingerprint to it.source }
        )
        for (ca in expected) assertArrayEquals(ca.der, store.getCertificateDER(ca.fingerprint))
    }

    /** [reply] lists exactly [expected], each unchanged and marked as synced. */
    private fun assertReturned(expected: List<Ca>, reply: FrameLimitReply) {
        val remote = reply.result.getJSONArray("remote")
        val returned = (0 until remote.length()).map { remote.getJSONObject(it) }
        assertEquals(expected.size, returned.size)
        val byFingerprint = returned.associateBy { it.getString("fingerprint") }
        for (ca in expected) {
            val entry = byFingerprint.getValue(ca.fingerprint)
            assertEquals(SOURCE_SYNC, entry.getString("source"))
            assertArrayEquals(ca.der, SyncCodec.pemToDer(entry.getString("pem")))
        }
    }

    /** A certificate authority the test root issued; [index] makes it distinct. */
    private class Ca(index: Int) {
        val der: ByteArray = JcaX509v3CertificateBuilder(
            X500Name("CN=Frame Limit Root"),
            BigInteger.valueOf(1_000L + index),
            Date(NOW - 60_000),
            Date(NOW + 3_600_000),
            X500Name("CN=Frame Limit CA ${1_000 + index}"),
            caKey.public
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(rootKey.private))
            .encoded

        val fingerprint: String =
            MessageDigest.getInstance("SHA-256").digest(der).joinToString("") { "%02x".format(it) }
    }

    private companion object {
        /**
         * The reply size the count aims at. An ECDSA signature varies by a
         * few bytes, so the reply does too; the margin to the limit covers it.
         */
        const val TARGET_REPLY_SIZE = 64_000

        /** The source a synced certificate is stored and returned with. */
        const val SOURCE_SYNC = "sync"

        val NOW =System.currentTimeMillis()

        // Generated once for the class: the subject and serial make each certificate distinct.
        val rootKey = ecKey()
        val caKey = ecKey()

        fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
    }
}
