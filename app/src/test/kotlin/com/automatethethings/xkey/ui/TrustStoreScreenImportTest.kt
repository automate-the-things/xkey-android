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
package com.automatethethings.xkey.ui

import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.net.Uri
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.bootstrap.BootstrapClient
import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.truststore.CABundleFetcher
import com.automatethethings.xkey.truststore.CABundleResult
import com.automatethethings.xkey.truststore.MALFORMED_CERTIFICATE
import com.automatethethings.xkey.truststore.MALFORMED_CERTIFICATE_PEM
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.coEvery
import io.mockk.mockkConstructor
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import com.automatethethings.xkey.bootstrap.CABundleResult as BootstrapResult

/**
 * The three imports of the trust store screen, each with a bundle of one
 * certificate already stored and one malformed block: the user is told about
 * the block, not that everything is imported already.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TrustStoreScreenImportTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val stored = TestCertificates.LEAF_A_PEM
    private val malformedMessage = context.getString(R.string.trust_store_import_failed, MALFORMED_CERTIFICATE)

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        runBlocking { TrustStoreRepository(context).importCertificate(TestCertificates.der(stored)) }
    }

    @After
    fun tearDown() {
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun shownTexts(activity: Activity): List<String> =
        views(activity.window.decorView).filterIsInstance<TextView>()
            .filter { it.isShown }
            .map { it.text.toString() }
            .toList()

    /** Presses the import option [title], completes it with [import] and waits for [message]. */
    private fun assertImportShows(message: String, title: Int, import: (TrustStoreActivity) -> Unit) {
        ActivityScenario.launch(TrustStoreActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val label = views(activity.window.decorView)
                    .first { it is TextView && it.text.toString() == context.getString(title) }
                generateSequence(label) { it.parent as? View }.first { it.hasOnClickListeners() }.performClick()
                import(activity)

                val shown = MainLooperWait.holds { message in shownTexts(activity) }
                assertTrue("\"$message\" is not shown, but ${shownTexts(activity)}", shown)
            }
        }
    }

    /** Types [url] in the first field of the open dialog and presses its positive button. */
    private fun confirmDialog(url: String) {
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        views(dialog.window!!.decorView).filterIsInstance<EditText>().first().setText(url)
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
    }

    private fun assertFileImportShows(message: String, content: String) =
        assertImportShows(message, R.string.trust_store_import_file_title) { activity ->
            val uri = Uri.parse("content://com.example.files/bundle.pem")
            shadowOf(context.contentResolver).registerInputStream(uri, content.byteInputStream())
            val picker = shadowOf(activity).nextStartedActivityForResult.intent
            shadowOf(activity).receiveResult(picker, Activity.RESULT_OK, Intent().setData(uri))
        }

    @Test
    fun `a file with a stored certificate and a malformed block reports the block`() =
        assertFileImportShows(malformedMessage, stored + MALFORMED_CERTIFICATE_PEM)

    @Test
    fun `a file cut off in its second certificate reports it`() =
        assertFileImportShows(malformedMessage, stored + TestCertificates.LEAF_B_PEM.take(200))

    @Test
    fun `a file of stored certificates says that all are imported already`() =
        assertFileImportShows(context.getString(R.string.trust_store_import_all_exist), stored)

    @Test
    fun `a file of only malformed blocks has no certificate`() = assertFileImportShows(
        context.getString(R.string.trust_store_no_certificates_in_file),
        MALFORMED_CERTIFICATE_PEM
    )

    @Test
    fun `a URL bundle with a stored certificate and a malformed block reports the block`() {
        mockkConstructor(CABundleFetcher::class)
        coEvery { anyConstructed<CABundleFetcher>().fetchBundle(any()) } returns
            CABundleResult(ByteArray(0), listOf(TestCertificates.cert(stored)), null, malformed = 1)

        assertImportShows(malformedMessage, R.string.trust_store_import_url_title) {
            confirmDialog("https://ca.example.com")
        }
    }

    @Test
    fun `a bootstrap bundle with a stored certificate and a malformed block reports the block`() {
        mockkConstructor(BootstrapClient::class)
        coEvery { anyConstructed<BootstrapClient>().fetchWithMethod(any()) } returns BootstrapResult(
            ByteArray(0),
            listOf(TestCertificates.der(stored)),
            BootstrapMethod.DANE,
            malformed = 1
        )

        assertImportShows(malformedMessage, R.string.trust_store_import_bootstrap_title) {
            confirmDialog("https://kms.example.com")
        }
    }
}
