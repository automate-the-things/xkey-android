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
import androidx.lifecycle.Lifecycle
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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.io.IOException
import com.automatethethings.xkey.bootstrap.CABundleResult as BootstrapResult

/**
 * The three imports of the trust store screen, each with a bundle of one
 * certificate already stored and one malformed block: the user is told about
 * the block, not that everything is imported already. Also what the screen does
 * when it cannot save which certificates the system has installed.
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

    /** Presses the import option [title]. */
    private fun pressImport(activity: Activity, title: Int) {
        val label = views(activity.window.decorView)
            .first { it is TextView && it.text.toString() == context.getString(title) }
        generateSequence(label) { it.parent as? View }.first { it.hasOnClickListeners() }.performClick()
    }

    private fun assertComesUp(activity: Activity, message: String) {
        val shown = MainLooperWait.holds { message in shownTexts(activity) }
        assertTrue("\"$message\" is not shown, but ${shownTexts(activity)}", shown)
    }

    /** Presses the import option [title], completes it with [import] and waits for [message]. */
    private fun assertImportShows(message: String, title: Int, import: (TrustStoreActivity) -> Unit) {
        ActivityScenario.launch(TrustStoreActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                pressImport(activity, title)
                import(activity)
                assertComesUp(activity, message)
            }
        }
    }

    /** Types [url] in the first field of the open dialog and presses its positive button. */
    private fun confirmDialog(url: String) {
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        views(dialog.window!!.decorView).filterIsInstance<EditText>().first().setText(url)
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
    }

    /** Answers the open file picker with a file of [content]. */
    private fun pickFile(activity: Activity, content: String) {
        val uri = Uri.parse("content://com.example.files/bundle.pem")
        shadowOf(context.contentResolver).registerInputStream(uri, content.byteInputStream())
        val picker = shadowOf(activity).nextStartedActivityForResult.intent
        shadowOf(activity).receiveResult(picker, Activity.RESULT_OK, Intent().setData(uri))
    }

    private fun assertFileImportShows(message: String, content: String) =
        assertImportShows(message, R.string.trust_store_import_file_title) { pickFile(it, content) }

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

    private val statusNotSaved = context.getString(R.string.cert_system_status_not_saved)

    /** Waits until the screen shows the stored certificate and, when [told], that its status was not saved. */
    private fun assertListed(activity: Activity, told: Boolean) {
        val listed = MainLooperWait.holds {
            val texts = shownTexts(activity)
            texts.any { TestCertificates.LEAF_A_CN.removePrefix("CN=") in it } && (statusNotSaved in texts) == told
        }
        assertTrue("told=$told, but the screen shows ${shownTexts(activity)}", listed)
        assertFalse(activity.isFinishing)
    }

    @Test
    fun `a status that cannot be saved leaves the certificates listed and is told`() {
        mockkConstructor(TrustStoreRepository::class)
        coEvery { anyConstructed<TrustStoreRepository>().refreshSystemInstallStatus() } throws
            IOException("disk full")

        ActivityScenario.launch(TrustStoreActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertListed(activity, told = true)
                assertTrue(shownTexts(activity).none { "disk full" in it })
            }
        }
    }

    @Test
    fun `a status that cannot be saved after the system installer is told`() {
        val certificates = runBlocking { TrustStoreRepository(context).getAllCertificates() }
        mockkConstructor(TrustStoreRepository::class)
        coEvery { anyConstructed<TrustStoreRepository>().refreshSystemInstallStatus() } returns Unit

        ActivityScenario.launch(TrustStoreActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                assertListed(activity, told = false)
                val row = views(activity.window.decorView).filterIsInstance<TextView>()
                    .first { TestCertificates.LEAF_A_CN.removePrefix("CN=") in it.text }
                generateSequence<View>(row) { it.parent as? View }.first { it.hasOnClickListeners() }.performClick()
                views(ShadowDialog.getLatestDialog().window!!.decorView).filterIsInstance<TextView>()
                    .first { it.text.toString() == context.getString(R.string.install_to_system) }
                    .performClick()
                var installer: Intent? = null
                assertTrue(
                    "the system installer was not started",
                    MainLooperWait.holds {
                        installer = installer ?: shadowOf(activity).nextStartedActivityForResult?.intent
                        installer != null
                    }
                )
                // The load that follows the installer refreshes the status once, and that fails.
                val calls = mutableListOf<String>()
                coEvery { anyConstructed<TrustStoreRepository>().refreshSystemInstallStatus() } coAnswers {
                    calls += "refresh"
                    throw IOException("disk full")
                }
                coEvery { anyConstructed<TrustStoreRepository>().getAllCertificates() } coAnswers {
                    calls += "list"
                    certificates
                }

                shadowOf(activity).receiveResult(installer, Activity.RESULT_OK, null)

                assertTrue("the certificates were not loaded", MainLooperWait.holds { "list" in calls })
                assertEquals(listOf("refresh", "list"), calls)
                assertListed(activity, told = true)
            }
        }
    }

    @Test
    fun `a status that cannot be saved does not replace an import result that waits`() {
        mockkConstructor(TrustStoreRepository::class)
        coEvery { anyConstructed<TrustStoreRepository>().refreshSystemInstallStatus() } returns Unit
        val firstResult = context.getString(R.string.trust_store_import_all_exist)

        ActivityScenario.launch(TrustStoreActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                pressImport(activity, R.string.trust_store_import_file_title)
                pickFile(activity, stored)
                assertComesUp(activity, firstResult)

                var shownAtFailure: List<String>? = null
                coEvery { anyConstructed<TrustStoreRepository>().refreshSystemInstallStatus() } coAnswers {
                    shownAtFailure = shownAtFailure ?: shownTexts(activity)
                    throw IOException("disk full")
                }
                pressImport(activity, R.string.trust_store_import_file_title)
                pickFile(activity, stored + MALFORMED_CERTIFICATE_PEM)

                assertComesUp(activity, malformedMessage)
                assertFalse(statusNotSaved in shownTexts(activity))
                // The status failed while the second result waited behind the first.
                val texts = shownAtFailure.orEmpty()
                assertTrue("$texts", firstResult in texts && malformedMessage !in texts)
            }

            // The next load tells it.
            scenario.moveToState(Lifecycle.State.STARTED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            scenario.onActivity { assertListed(it, told = true) }
        }
    }
}
