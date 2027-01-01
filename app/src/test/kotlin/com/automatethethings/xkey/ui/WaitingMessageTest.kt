/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ui

import android.os.Looper
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.CertificateDao
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.collectGarbage
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.every
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController

/**
 * A message of a screen that waits behind another one is shown after a garbage
 * collection. The library's SnackbarManager holds it only by a weak reference;
 * the screen's [HeldMessages] keeps it.
 */
@RunWith(RobolectricTestRunner::class)
class WaitingMessageTest : WriteFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val looper get() = shadowOf(Looper.getMainLooper())

    /** True while the SnackbarManager has a message in line behind the one on the screen. */
    private fun messageWaits(): Boolean {
        val manager = Class.forName("com.google.android.material.snackbar.SnackbarManager")
        val instance = manager.getDeclaredMethod("getInstance").apply { isAccessible = true }.invoke(null)
        return manager.getDeclaredField("nextSnackbar").apply { isAccessible = true }.get(instance) != null
    }

    /**
     * Waits until a message waits behind [first], which is on the screen, and
     * collects garbage before each step of the looper until its turn has come.
     * One step at a time, because [first] is on its way out from the moment
     * the other message waits.
     */
    private fun collectGarbageWhileAMessageWaitsBehind(first: String, controller: ActivityController<*>) {
        val deadline = System.nanoTime() + 60_000_000_000
        while (!messageWaits()) {
            assertTrue("a message waits behind \"$first\"", System.nanoTime() < deadline)
            // Only work that is due: the clock must not reach the end of the first message.
            if (looper.isIdle) Thread.sleep(10) else looper.runOneTask()
        }
        assertTrue("\"$first\" is still on the screen", shownTexts(controller).any { first in it })
        var steps = 0
        while (messageWaits() && steps++ < 200) {
            collectGarbage()
            looper.runOneTask()
        }
        assertFalse("the turn of the waiting message has come", messageWaits())
    }

    @Test
    fun `the certificates screen shows that a certificate is deleted after the message of the delete before it`() {
        val certificates = database.certificateDao()
        every { database.certificateDao() } returns object : CertificateDao by certificates {
            override suspend fun deleteBySerial(serialNumber: String) =
                write("delete") { certificates.deleteBySerial(serialNumber) }
        }
        val certificate = CertificateEntity(
            serialNumber = "a", subjectDN = "CN=a", issuerDN = "CN=a", notBefore = 0,
            notAfter = System.currentTimeMillis() + 3_600_000, profile = "tls-server",
            fingerprint = TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM), certificatePEM = ""
        )
        runBlocking { real.certificateDao().insert(certificate) }
        failingWrites = setOf("delete#1")
        val trustStore = TrustStoreRepository(context)
        try {
            runBlocking { trustStore.importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM)) }
            val controller = open(CertificateManagementActivity::class.java)
            await("the certificate is shown") { "a" in shownTexts(controller) }
            call(controller.get(), "deleteCertificate", certificate)
            val first = text(R.string.trust_record_not_deleted)
            awaitText(controller, first)

            call(controller.get(), "deleteCertificate", certificate)
            collectGarbageWhileAMessageWaitsBehind(first, controller)

            awaitText(controller, text(R.string.cert_delete_success))
        } finally {
            runBlocking { trustStore.clearAll() }
        }
    }
}
