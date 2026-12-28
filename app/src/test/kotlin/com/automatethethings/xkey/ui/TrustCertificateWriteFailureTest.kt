/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.app.Activity
import android.content.Intent
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.CertificateDao
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.every
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController

/** The screens that delete a trusted certificate and then its record, when one of the two fails. */
@RunWith(RobolectricTestRunner::class)
class TrustCertificateWriteFailureTest : WriteFailureTestBase() {

    /** Two certificates, each trusted and with a record; the serial number is the name. */
    private val pems = mapOf("a" to TestCertificates.LEAF_A_PEM, "b" to TestCertificates.LEAF_B_PEM)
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
    fun `clearing names certificates still trusted and records left in one message`() {
        val kept = TestCertificates.fingerprint(pems.getValue("b"))
        val controller = openTrustStore { if (it.name == "$kept.der") false else it.delete() }
        failingWrites = setOf("delete")

        call(controller.get(), "confirmClearAll")
        confirm()

        awaitText(controller, text(R.string.trust_records_not_deleted))
        val message = shownTexts(controller).single { text(R.string.trust_records_not_deleted) in it }
        assertEquals("the text on trust is in it: $message", true, "1 certificate(s) could not be removed" in message)
        assertLeft(trusted = setOf("b"), records = setOf("a", "b"))
        assertNotShown(controller, text(R.string.trust_store_cleared))
        assertLoggedByClassName(controller)
    }
}
