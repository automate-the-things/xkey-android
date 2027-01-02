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
package com.automatethethings.xkey.truststore

import android.content.Context
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.ReleaseMocks
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Unit tests for the deletion paths the certificate screens call: a
 * certificate the trust store could not remove keeps its database row and
 * the caller learns of the failure.
 */
class TrustStoreDeletionTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private lateinit var context: Context
    private lateinit var repository: TrustStoreRepository

    private val fingerprintA = TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM)
    private val fingerprintB = TestCertificates.fingerprint(TestCertificates.LEAF_B_PEM)
    private val rootA = TestCertificates.fingerprint(TestCertificates.ROOT_CA_A_PEM)

    private val auditDao = mockk<AuditLogDao>(relaxed = true)
    private val logged = mutableListOf<AuditLogEntity>()

    @Suppress("UNCHECKED_CAST")
    private fun <T> auditHolder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name).apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        coEvery { auditDao.insert(any()) } answers {
            logged += firstArg<AuditLogEntity>()
            logged.size.toLong()
        }
        auditHolder<AuditLogDao>("daoRef").set(auditDao)
        auditHolder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        val storeDir = tempFolder.newFolder("trust_store")
        context = mockk()
        every { context.getDir("trust_store", Context.MODE_PRIVATE) } returns storeDir
        repository = TrustStoreRepository(context, mockk())
    }

    @After
    fun tearDown() {
        auditHolder<AuditLogDao>("daoRef").set(null)
        auditHolder<CoroutineScope>("scopeRef").set(null)
    }

    /** A repository whose file deleter refuses the DER file of [fingerprint]. */
    private fun refusingToDelete(fingerprint: String) =
        TrustStoreRepository(context, mockk(), fileDeleter = { file: File ->
            if (file.name == "$fingerprint.der") false else file.delete()
        })

    @Test
    fun `removeTrustedCertificate keeps the row of a certificate it could not remove`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        val deletedRows = mutableListOf<String>()

        val removed = removeTrustedCertificate(refusingToDelete(fingerprintA), fingerprintA) {
            deletedRows += fingerprintA
        }

        assertFalse(removed)
        assertTrue(deletedRows.isEmpty())
        assertTrue(repository.hasCertificate(fingerprintA))
    }

    @Test
    fun `removeTrustedCertificate keeps the row while a file no metadata row names is left`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_B_PEM))
        File(context.getDir("trust_store", Context.MODE_PRIVATE), "$fingerprintA.der")
            .writeBytes(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        val deletedRows = mutableListOf<String>()

        val removed = removeTrustedCertificate(refusingToDelete(fingerprintA), fingerprintA) {
            deletedRows += fingerprintA
        }

        assertFalse(removed)
        assertTrue(deletedRows.isEmpty())
        assertFalse("the file alone makes no trusted certificate", repository.hasCertificate(fingerprintA))

        assertTrue(removeTrustedCertificate(repository, fingerprintA) { deletedRows += fingerprintA })
        assertEquals(listOf(fingerprintA), deletedRows)
        assertFalse(repository.hasCertificateFile(fingerprintA))
    }

    @Test
    fun `removeTrustedCertificate deletes the row once the certificate is gone`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        val deletedRows = mutableListOf<String>()

        val removed = removeTrustedCertificate(repository, fingerprintA) { deletedRows += fingerprintA }

        assertTrue(removed)
        assertEquals(listOf(fingerprintA), deletedRows)
        assertFalse(repository.hasCertificate(fingerprintA))
    }

    @Test
    fun `removeTrustedCertificate deletes the row of a certificate not in the trust store`() = runTest {
        val deletedRows = mutableListOf<String>()

        val removed = removeTrustedCertificate(repository, fingerprintA) { deletedRows += fingerprintA }

        assertTrue(removed)
        assertEquals(listOf(fingerprintA), deletedRows)
    }

    /** The one entry of a deletion of leaf A: successful, or failed with [error]. */
    private fun assertOneDeletion(error: String?) {
        assertEquals(listOf(AuditOperationType.CERTIFICATE_DELETED), logged.map { it.operationType })
        val entry = logged.single()
        assertEquals(error == null, entry.success)
        assertEquals(error, entry.errorMessage)
        val details = JSONObject(entry.details!!)
        assertEquals("0a1b", details.getString("serialNumber"))
        assertEquals("CN=leaf a", details.getString("subjectDN"))
        assertEquals(2, details.length())
    }

    private suspend fun deleteLeafA(from: TrustStoreRepository, deleteRow: suspend () -> Int): Boolean =
        recordCertificateDeletion("0a1b", "CN=leaf a", deleteRow) { removeTrustedCertificate(from, fingerprintA, it) }

    @Test
    fun `deleting an issued certificate writes one entry once its row is gone`() = runTest {
        var loggedBeforeRow = -1

        assertTrue(deleteLeafA(repository) { 1.also { loggedBeforeRow = logged.size } })

        assertEquals(0, loggedBeforeRow)
        assertOneDeletion(null)
    }

    @Test
    fun `deleting a certificate whose row is already gone writes no entry`() = runTest {
        assertTrue(deleteLeafA(repository) { 1 })
        assertTrue(deleteLeafA(repository) { 0 })

        assertOneDeletion(null)
    }

    @Test
    fun `a deletion cancelled while its row goes is a successful deletion`() = runTest {
        val rowDeletionStarted = CompletableDeferred<Unit>()
        val rowDeleted = CompletableDeferred<Unit>()
        val job = launch {
            deleteLeafA(repository) {
                rowDeletionStarted.complete(Unit)
                rowDeleted.await()
                1
            }
        }
        rowDeletionStarted.await()

        job.cancel()
        rowDeleted.complete(Unit)
        job.join()

        assertTrue(job.isCancelled)
        assertOneDeletion(null)
    }

    @Test
    fun `a certificate the trust store keeps writes one failed deletion`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        logged.clear()

        assertFalse(deleteLeafA(refusingToDelete(fingerprintA)) { error("row must stay") })

        // The trust store writes its own entry for the refusal, as before.
        val trustStoreEntry = logged.removeAt(0)
        assertEquals(AuditOperationType.TRUST_STORE_DELETE, trustStoreEntry.operationType)
        assertFalse(trustStoreEntry.success)
        assertOneDeletion("the certificate was not removed from the trust store")
    }

    @Test
    fun `a row that cannot be deleted writes one failed deletion and is passed on`() = runTest {
        val refused = IOException("secret detail")

        val thrown = runCatching { deleteLeafA(repository) { throw refused } }.exceptionOrNull()

        assertSame(refused, thrown)
        assertOneDeletion("IOException")
    }

    @Test
    fun `a failed row deletion the caller turns into an outcome is still a failed deletion`() = runTest {
        val outcome = recordCertificateDeletion("0a1b", "CN=leaf a", { throw IOException("secret detail") }) { row ->
            runCatching { row() }
            "record left"
        }

        assertEquals("record left", outcome)
        assertOneDeletion("IOException")
    }

    @Test
    fun `a cancelled deletion writes one failed deletion and is passed on`() = runTest {
        val cancelled = CancellationException("closed")

        val thrown = runCatching { deleteLeafA(repository) { throw cancelled } }.exceptionOrNull()

        assertSame(cancelled, thrown)
        assertOneDeletion("cancelled")
    }

    @Test
    fun `a certificate is deleted when its audit entry cannot be written`() = runTest {
        mockkStatic(Log::class)
        every { Log.e(any(), any(), any()) } returns 0
        var attempts = 0
        coEvery { auditDao.insert(any()) } answers {
            attempts++
            throw IllegalStateException("audit log unavailable")
        }

        assertTrue(deleteLeafA(repository) { 1 })

        assertEquals(1, attempts)
    }

    @Test
    fun `clearTrustStore keeps the rows of certificates it could not remove`() = runTest {
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_B_PEM))
        val deletedRows = mutableListOf<String>()

        val result = clearTrustStore(refusingToDelete(fingerprintB)) { deletedRows += it }

        assertFalse(result.complete)
        assertEquals(listOf(fingerprintA), deletedRows)
        assertTrue(repository.hasCertificate(fingerprintB))
    }

    /**
     * A repository whose metadata writes all fail, and whose file deleter
     * refuses the DER file of [refused] (when given).
     */
    private fun failingMetadataWrites(refused: String? = null) =
        TrustStoreRepository(
            context,
            mockk(),
            fileDeleter = { file: File -> if (file.name == "$refused.der") false else file.delete() },
            fileWriter = { _, _ -> throw IOException("disk full") }
        )

    private suspend fun leafAVerifies(): Boolean =
        repository.verifyIDevIDChain(listOf(TestCertificates.der(TestCertificates.LEAF_A_PEM))) is
            VerificationResult.Valid

    @Test
    fun `removeTrustedCertificate keeps a CA whose metadata rewrite fails trusted for chain verification`() = runTest {
        repository.importInternalCACertificate(TestCertificates.cert(TestCertificates.ROOT_CA_A_PEM), "root A")
        assertTrue(leafAVerifies())
        val deletedRows = mutableListOf<String>()

        val removed = removeTrustedCertificate(failingMetadataWrites(), rootA) { deletedRows += rootA }

        // Reported trusted, row kept: chain verification must agree.
        assertFalse(removed)
        assertTrue(deletedRows.isEmpty())
        assertNotNull(repository.getCertificate(rootA))
        assertTrue(repository.hasCertificate(rootA))
        assertTrue("a CA reported trusted must still anchor its chains", leafAVerifies())
    }

    @Test
    fun `clearTrustStore keeps CAs whose metadata rewrite fails trusted for chain verification`() = runTest {
        repository.importInternalCACertificate(TestCertificates.cert(TestCertificates.ROOT_CA_A_PEM), "root A")
        repository.importCertificate(TestCertificates.der(TestCertificates.LEAF_B_PEM))
        val deletedRows = mutableListOf<String>()

        val result = clearTrustStore(failingMetadataWrites(refused = fingerprintB)) { deletedRows += it }

        assertFalse(result.complete)
        assertTrue(rootA in result.failed)
        assertFalse(rootA in result.removed)
        assertTrue(deletedRows.isEmpty())
        assertNotNull(repository.getCertificate(rootA))
        assertTrue(repository.hasCertificate(rootA))
        assertTrue("a CA reported trusted must still anchor its chains", leafAVerifies())
    }
}
