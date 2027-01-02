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

package com.automatethethings.xkey.ui

import android.app.Activity
import android.content.Intent
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.ca.CertificateDao
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController

/** The screens that delete a trusted certificate and then its record, when one of the two fails. */
@RunWith(RobolectricTestRunner::class)
class TrustCertificateWriteFailureTest : WriteFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    /** Two certificates, each trusted and with a record; the serial number is the name. */
    private var pems = mapOf("a" to TestCertificates.LEAF_A_PEM, "b" to TestCertificates.LEAF_B_PEM)
    private val trustStore = TrustStoreRepository(context)

    @Before
    fun setUpCertificates() {
        // The SnackbarManager outlives each test: forget a Snackbar an earlier
        // one left behind, or this test's messages would queue behind it.
        DesktopKeysTestService.resetSnackbars()
        val certificates = database.certificateDao()
        every { database.certificateDao() } returns object : CertificateDao by certificates {
            override suspend fun deleteBySerial(serialNumber: String) =
                write("delete") { certificates.deleteBySerial(serialNumber) }

            override suspend fun deleteByFingerprint(fingerprint: String) =
                write("delete") { certificates.deleteByFingerprint(fingerprint) }
        }
        runBlocking {
            for ((name, pem) in pems) {
                trustStore.importCertificate(TestCertificates.der(pem))
                real.certificateDao().insert(
                    CertificateEntity(
                        serialNumber = name, subjectDN = "CN=$name", issuerDN = "CN=$name", notBefore = 0,
                        notAfter = System.currentTimeMillis() + 3_600_000, profile = "tls-server",
                        fingerprint = TestCertificates.fingerprint(pem), certificatePEM = ""
                    )
                )
            }
        }
    }

    @After
    fun clearTrust() {
        runBlocking { trustStore.clearAll() }
    }

    /** Every audit entry written once [captureAuditLog] was called, in order. */
    private val logged = CopyOnWriteArrayList<AuditLogEntity>()

    @Suppress("UNCHECKED_CAST")
    private fun <T> auditHolder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name).apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    private fun captureAuditLog() {
        val auditDao = mockk<AuditLogDao>(relaxed = true)
        coEvery { auditDao.insert(any()) } answers {
            logged += firstArg<AuditLogEntity>()
            logged.size.toLong()
        }
        auditHolder<AuditLogDao>("daoRef").set(auditDao)
        auditHolder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
    }

    @After
    fun releaseAuditLog() {
        auditHolder<AuditLogDao>("daoRef").set(null)
        auditHolder<CoroutineScope>("scopeRef").set(null)
    }

    /**
     * The `CERTIFICATE_DELETED` entries are one for each of [expected], a
     * name with the error its entry carries, or null for a successful one;
     * the trust store wrote [trustStore] entries of its own.
     */
    private fun assertDeletionsLogged(vararg expected: Pair<String, String?>, trustStore: Int) {
        val deletions = logged.filter { it.operationType == AuditOperationType.CERTIFICATE_DELETED }
        assertEquals(
            expected.toSet(),
            deletions.map { JSONObject(it.details!!).getString("serialNumber") to it.errorMessage }.toSet()
        )
        assertEquals("one entry for each row", expected.size, deletions.size)
        for (entry in deletions) {
            assertEquals(entry.errorMessage == null, entry.success)
            val details = JSONObject(entry.details!!)
            assertEquals("CN=${details.getString("serialNumber")}", details.getString("subjectDN"))
        }
        assertEquals(
            "trust store entries", trustStore,
            logged.count { it.operationType == AuditOperationType.TRUST_STORE_DELETE }
        )
    }

    private fun record(name: String) = runBlocking { real.certificateDao().getBySerial(name) }

    private fun trusted(name: String) =
        runBlocking { trustStore.hasCertificate(TestCertificates.fingerprint(pems.getValue(name))) }

    /** The names of the certificates that are trusted, and of those with a record. */
    private fun assertLeft(trusted: Set<String>, records: Set<String>) {
        assertEquals("trusted", trusted, pems.keys.filter { trusted(it) }.toSet())
        assertEquals("records", records, pems.keys.filter { record(it) != null }.toSet())
    }

    /** Opens the trust store screen; [delete] deletes its files. */
    private fun openTrustStore(delete: (java.io.File) -> Boolean = { it.delete() }): ActivityController<*> {
        val controller = open(TrustStoreActivity::class.java)
        TrustStoreActivity::class.java.getDeclaredField("trustStoreRepository")
            .apply { isAccessible = true }
            .set(controller.get(), TrustStoreRepository(context, fileDeleter = delete))
        awaitText(controller, "device-a.xkey.test")
        return controller
    }

    private fun deleteInTrustStore(controller: ActivityController<*>) {
        val fingerprint = TestCertificates.fingerprint(pems.getValue("a"))
        call(controller.get(), "confirmDelete", runBlocking { trustStore.getCertificate(fingerprint)!! })
        confirm()
    }

    /** Opens the screen [type], waits until it shows the certificate `a`, and deletes that. */
    private fun deleteOn(type: Class<out Activity>): ActivityController<*> {
        val intent = Intent(context, type).putExtra(CertificateDetailActivity.EXTRA_SERIAL_NUMBER, "a")
        val controller = open(type, intent)
        await("the certificate is shown") { "a" in shownTexts(controller) }
        call(controller.get(), "deleteCertificate", record("a")!!)
        return controller
    }

    private fun assertRecordLeft(controller: ActivityController<*>) {
        awaitText(controller, text(R.string.trust_record_not_deleted))
        assertLeft(trusted = setOf("b"), records = setOf("a", "b"))
        assertNotShown(controller, text(R.string.trust_store_deleted), text(R.string.cert_delete_success))
        assertFalse("the screen stays open", controller.get().isFinishing)
        assertLoggedByClassName(controller)
    }

    @Test
    fun `the trust store screen says that only the record is left and lists again`() {
        val controller = openTrustStore()
        failingWrites = setOf("delete")

        deleteInTrustStore(controller)

        assertRecordLeft(controller)
        await("the certificate is no longer listed") {
            shownTexts(controller).none { "device-a.xkey.test" in it }
        }
    }

    @Test
    fun `the certificate detail screen says that only the record is left and stays open`() {
        failingWrites = setOf("delete")
        assertRecordLeft(deleteOn(CertificateDetailActivity::class.java))
    }

    @Test
    fun `the certificates screen says that only the record is left and a second delete removes it`() {
        failingWrites = setOf("delete#1")
        val controller = deleteOn(CertificateManagementActivity::class.java)
        assertRecordLeft(controller)

        call(controller.get(), "deleteCertificate", record("a")!!)

        awaitText(controller, text(R.string.cert_delete_success))
        assertLeft(trusted = setOf("b"), records = setOf("b"))
    }

    @Test
    fun `a trust store that fails says nothing about trust and lists again`() {
        val controller = openTrustStore { throw IllegalStateException(SECRET) }

        deleteInTrustStore(controller)

        awaitText(controller, text(R.string.cert_delete_failed))
        assertEquals("no record is deleted", 0, callsOf("delete"))
        assertNotShown(controller, text(R.string.trust_store_deleted), "still trusted", "no longer trusted")
        assertLoggedByClassName(controller)
    }

    @Test
    fun `clearing goes on after a record that cannot be deleted and says that records are left`() {
        val controller = openTrustStore()
        failingWrites = setOf("delete#1")

        call(controller.get(), "confirmClearAll")
        confirm()

        awaitText(controller, text(R.string.trust_records_not_deleted))
        assertEquals("every record is tried", 2, callsOf("delete"))
        assertEquals("one record is left", 1, pems.keys.count { record(it) != null })
        assertEquals("nothing is trusted", emptyList<String>(), pems.keys.filter { trusted(it) })
        assertNotShown(controller, text(R.string.trust_store_cleared))
        assertLoggedByClassName(controller)
        await("the list is loaded again") { shownTexts(controller).none { "device-a.xkey.test" in it } }
    }

    @Test
    fun `deleting on the trust store screen writes one deletion for the row`() {
        val controller = openTrustStore()
        captureAuditLog()

        deleteInTrustStore(controller)

        awaitText(controller, text(R.string.trust_store_deleted))
        assertLeft(trusted = setOf("b"), records = setOf("b"))
        assertDeletionsLogged("a" to null, trustStore = 1)
    }

    @Test
    fun `deleting a certificate without a row writes only the trust store entry`() {
        runBlocking { real.certificateDao().deleteBySerial("a") }
        val controller = openTrustStore()
        captureAuditLog()

        deleteInTrustStore(controller)

        awaitText(controller, text(R.string.trust_store_deleted))
        assertLeft(trusted = setOf("b"), records = setOf("b"))
        assertDeletionsLogged(trustStore = 1)
    }

    @Test
    fun `a row that cannot be deleted writes one failed deletion`() {
        val controller = openTrustStore()
        captureAuditLog()
        failingWrites = setOf("delete")

        deleteInTrustStore(controller)

        assertRecordLeft(controller)
        assertDeletionsLogged("a" to "IllegalStateException", trustStore = 1)
        assertFalse("the entry holds the exception's message", logged.any { SECRET in it.toString() })
    }

    @Test
    fun `a certificate that stays trusted writes only the failed trust store entry`() {
        val controller = openTrustStore { false }
        captureAuditLog()

        deleteInTrustStore(controller)

        awaitText(controller, "still trusted")
        assertLeft(trusted = setOf("a", "b"), records = setOf("a", "b"))
        assertDeletionsLogged(trustStore = 1)
        assertFalse(logged.single().success)
    }

    @Test
    fun `clearing writes one deletion for each row and none for a certificate without one`() {
        pems = pems + ("c" to TestCertificates.ROOT_CA_A_PEM)
        runBlocking { trustStore.importInternalCACertificate(TestCertificates.cert(pems.getValue("c")), "c") }
        val controller = openTrustStore()
        captureAuditLog()

        call(controller.get(), "confirmClearAll")
        confirm()

        awaitText(controller, text(R.string.trust_store_cleared))
        assertLeft(trusted = emptySet(), records = emptySet())
        assertDeletionsLogged("a" to null, "b" to null, trustStore = 3)
    }

    @Test
    fun `a clear that throws names the trust store and not one certificate`() {
        val controller = openTrustStore { throw IOException(SECRET) }

        call(controller.get(), "confirmClearAll")
        confirm()

        awaitText(controller, text(R.string.trust_store_clear_failed))
        assertLeft(trusted = setOf("a", "b"), records = setOf("a", "b"))
        assertNotShown(controller, text(R.string.cert_delete_failed), text(R.string.trust_store_cleared))
    }

    @Test
    fun `clearing names certificates still trusted and records left in one message`() {
        val kept = TestCertificates.fingerprint(pems.getValue("b"))
        val controller = openTrustStore { if (it.name == "$kept.der") false else it.delete() }
        failingWrites = setOf("delete")

        call(controller.get(), "confirmClearAll")
        confirm()

        awaitText(controller, text(R.string.trust_records_not_deleted))
        val message = shownTexts(controller).single { text(R.string.trust_records_not_deleted) in it }
        val trust = "Trust store only partly cleared: 1 certificate could not be removed and is still trusted"
        assertEquals("the text on trust is in it: $message", true, trust in message)
        assertLeft(trusted = setOf("b"), records = setOf("a", "b"))
        assertNotShown(controller, text(R.string.trust_store_cleared))
        assertLoggedByClassName(controller)
    }

    @Test
    fun `clearing counts two certificates that are still trusted`() {
        val controller = openTrustStore { false }

        call(controller.get(), "confirmClearAll")
        confirm()

        awaitText(
            controller,
            "Trust store only partly cleared: 2 certificates could not be removed and are still trusted"
        )
        assertLeft(trusted = setOf("a", "b"), records = setOf("a", "b"))
        assertNotShown(controller, text(R.string.trust_store_cleared), text(R.string.trust_records_not_deleted))
    }
}
