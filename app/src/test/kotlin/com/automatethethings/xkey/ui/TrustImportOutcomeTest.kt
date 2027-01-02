// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ui

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.truststore.CABundleFetcher
import com.automatethethings.xkey.truststore.CABundleResult
import com.automatethethings.xkey.truststore.MALFORMED_CERTIFICATE
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.coEvery
import io.mockk.mockk
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** What an import of a bundle tells the user, for every way a certificate can be left out. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TrustImportOutcomeTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val caFetcher = mockk<CABundleFetcher>()
    private val repository = TrustStoreRepository(context, caFetcher)

    private val good = TestCertificates.der(TestCertificates.LEAF_A_PEM)
    private val other = TestCertificates.der(TestCertificates.LEAF_B_PEM)
    private val root = TestCertificates.der(TestCertificates.ROOT_CA_A_PEM)
    private val otherRoot = TestCertificates.der(TestCertificates.ROOT_CA_B_ANDROID_PEM)

    private fun importMessage(
        vararg certificates: ByteArray,
        store: TrustStoreRepository = repository,
        suffix: String = "",
        malformed: Int = 0
    ): String = runBlocking {
        context.importOutcomeMessage(store.importAll(certificates.toList(), "bundle", malformed), suffix)
    }

    private fun urlMessage(
        vararg pems: String,
        store: TrustStoreRepository = repository,
        malformed: Int = 0
    ): String = runBlocking {
        coEvery { caFetcher.fetchBundle(any()) } returns
            CABundleResult(ByteArray(0), pems.map { TestCertificates.cert(it) }, null, malformed)
        context.importOutcomeMessage(store.importFromURL("https://ca.example.com").toOutcome())
    }

    private fun fullDisk() =
        TrustStoreRepository(context, caFetcher, fileWriter = { _, _ -> throw IOException("disk full") })

    @Test
    fun `a bundle of only self-signed roots says they were rejected`() {
        assertEquals(
            context.getString(R.string.trust_store_import_rejected, 2),
            importMessage(root, otherRoot)
        )
    }

    @Test
    fun `a bundle with one self-signed root says what was imported and what was rejected`() {
        assertEquals(
            context.getString(R.string.trust_store_import_partial_rejected, 1, 1),
            importMessage(good, root, suffix = " via test")
        )
    }

    @Test
    fun `a bundle that is stored in full names the count and the suffix`() {
        assertEquals(
            context.getString(R.string.trust_store_import_success, 2) + " via test",
            importMessage(good, other, suffix = " via test")
        )
    }

    @Test
    fun `a bundle of only duplicates says that all are imported already`() {
        importMessage(good, other)

        assertEquals(context.getString(R.string.trust_store_import_all_exist), importMessage(good, other))
    }

    @Test
    fun `one duplicate and one unreadable certificate do not say that all are imported already`() {
        importMessage(good)

        val outcome = runBlocking { repository.importAll(listOf(good, byteArrayOf(1, 2, 3)), "bundle") }

        assertEquals(listOf(0, 1, 0, 1), listOf(outcome.imported, outcome.skipped, outcome.rejected, outcome.errors.size))
        assertEquals(
            context.getString(R.string.trust_store_import_failed, outcome.errors.single()),
            context.importOutcomeMessage(outcome)
        )
    }

    @Test
    fun `one duplicate and one certificate that cannot be stored say why it failed`() {
        importMessage(good)

        assertEquals(
            context.getString(R.string.trust_store_import_failed, "disk full"),
            importMessage(good, other, store = fullDisk())
        )
    }

    @Test
    fun `one duplicate and one malformed block do not say that all are imported already`() {
        importMessage(good)

        assertEquals(
            context.getString(R.string.trust_store_import_failed, MALFORMED_CERTIFICATE),
            importMessage(good, malformed = 1)
        )
    }

    @Test
    fun `a self-signed root and a certificate that cannot be stored are both named`() {
        val both = context.getString(R.string.trust_store_import_rejected_and_failed, 1, 1, "disk full")

        assertEquals(both, importMessage(root, other, store = fullDisk()))
        assertEquals(both, importMessage(other, root, store = fullDisk()))
    }

    @Test
    fun `an import with a rejection and failures names every number and the first failure`() = assertEquals(
        context.getString(R.string.trust_store_import_partial_rejected_and_failed, 1, 1, 2, MALFORMED_CERTIFICATE),
        importMessage(good, root, malformed = 2)
    )

    @Test
    fun `a URL bundle of only self-signed roots says they were rejected`() {
        assertEquals(
            context.getString(R.string.trust_store_import_rejected, 2),
            urlMessage(TestCertificates.ROOT_CA_A_PEM, TestCertificates.ROOT_CA_B_ANDROID_PEM)
        )
    }

    @Test
    fun `a URL bundle with one self-signed root says what was imported and what was rejected`() {
        assertEquals(
            context.getString(R.string.trust_store_import_partial_rejected, 1, 1),
            urlMessage(TestCertificates.LEAF_A_PEM, TestCertificates.ROOT_CA_A_PEM)
        )
    }

    @Test
    fun `a URL bundle of only duplicates says that all are imported already`() {
        importMessage(good)

        assertEquals(context.getString(R.string.trust_store_import_all_exist), urlMessage(TestCertificates.LEAF_A_PEM))
    }

    @Test
    fun `a URL bundle with a duplicate and a malformed block does not say that all are imported already`() {
        importMessage(good)

        assertEquals(
            context.getString(R.string.trust_store_import_failed, MALFORMED_CERTIFICATE),
            urlMessage(TestCertificates.LEAF_A_PEM, malformed = 1)
        )
    }

    @Test
    fun `a URL bundle with a self-signed root and a storage error names both`() = assertEquals(
        context.getString(
            R.string.trust_store_import_rejected_and_failed,
            1,
            1,
            "Failed to store certificate: disk full"
        ),
        urlMessage(TestCertificates.ROOT_CA_A_PEM, TestCertificates.LEAF_B_PEM, store = fullDisk())
    )

    @Test
    fun `a URL bundle with an import, a rejection and a malformed block names all three`() = assertEquals(
        context.getString(R.string.trust_store_import_partial_rejected_and_failed, 1, 1, 1, MALFORMED_CERTIFICATE),
        urlMessage(TestCertificates.LEAF_A_PEM, TestCertificates.ROOT_CA_A_PEM, malformed = 1)
    )

    @Test
    fun `a cancelled import is not counted as a failed certificate`() {
        val cancelled = mockk<TrustStoreRepository>()
        coEvery { cancelled.importCertificate(any(), any()) } throws CancellationException("screen closed")

        val result = runCatching { runBlocking { cancelled.importAll(listOf(good), "bundle") } }

        assertTrue("got $result", result.exceptionOrNull() is CancellationException)
    }
}
