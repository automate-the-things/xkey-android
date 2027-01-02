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

import android.app.Application
import android.content.Context
import android.content.DialogInterface
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.RadioButton
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.bootstrap.DnsTlsStubServer
import com.automatethethings.xkey.bootstrap.DnsWire
import com.automatethethings.xkey.bootstrap.TestPki
import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SSLSocketFactory

/**
 * The bootstrap dialog of the trust store screen asks the DNS server stored in
 * Settings, never a stored bootstrap server, and stores nothing itself.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TrustStoreBootstrapDialogTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val repository by lazy { BootstrapSettingsRepository(context) }

    /** The names asked, in order. Every query is answered with no records, so a bootstrap fails at once. */
    private val queries = CopyOnWriteArrayList<String>()
    private val dnsIdentity = TestPki.selfSigned(DNS_NAME, dnsNames = listOf(DNS_NAME))
    private val stub = DnsTlsStubServer(dnsIdentity, respond = { query ->
        queries += DnsWire.queriedName(query)
        DnsWire.replyTo(query, emptyList())
    })
    private val stubEntry = "127.0.0.1:${stub.port}#$DNS_NAME"

    /** The stored bootstrap server: nothing may connect to it. */
    private val storedServer = ServerSocket(0, 1, InetAddress.getLoopbackAddress())

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @Before
    fun setUp() {
        // The app trusts what the platform trusts, which here is the stub's certificate.
        mockkStatic(SSLSocketFactory::class)
        every { SSLSocketFactory.getDefault() } returns DnsTlsStubServer.trusting(dnsIdentity.certificate)
        // The phone has a network, and its Private DNS names no server.
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        shadowOf(connectivity).setLinkProperties(connectivity.activeNetwork, LinkProperties())
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        runBlocking { repository.clearSettings() }
    }

    @After
    fun tearDown() {
        stub.close()
        storedServer.close()
        runBlocking { repository.clearSettings() }
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun shownTexts(activity: TrustStoreActivity): List<String> =
        views(activity.window.decorView).filterIsInstance<TextView>()
            .filter { it.isShown }
            .map { it.text.toString() }
            .toList()

    /** Stores a server, a key and a pin for every method, and the stub as the DNS server. */
    private fun storeServers(): BootstrapSettingsData {
        val address = "127.0.0.1:${storedServer.localPort}"
        val settings = BootstrapSettingsData(
            perMethodTimeoutSeconds = 30,
            daneServerUrl = "https://$address",
            daneRequireDnssec = false,
            noiseEnabled = true,
            noiseServerAddr = address,
            noiseServerStaticKey = "c".repeat(64),
            spkiEnabled = true,
            spkiServerUrl = "https://$address",
            spkiPinSha256 = "d".repeat(64),
            directEnabled = true,
            directServerUrl = "https://$address",
            dnsServers = listOf(stubEntry)
        )
        assertTrue(runBlocking { repository.updateSettings(settings) })
        assertEquals(settings, runBlocking { repository.getSettings() })
        return settings
    }

    /** Bootstraps from [url] with [method] through the dialog and waits until the screen shows a text with [message]. */
    private fun bootstrap(url: String, method: BootstrapMethod, message: String) {
        ActivityScenario.launch(TrustStoreActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val title = context.getString(R.string.trust_store_import_bootstrap_title)
                val label = views(activity.window.decorView).first { it is TextView && it.text.toString() == title }
                generateSequence(label) { it.parent as? View }.first { it.hasOnClickListeners() }.performClick()

                val dialog = ShadowDialog.getLatestDialog() as AlertDialog
                val fields = views(dialog.window!!.decorView)
                fields.filterIsInstance<EditText>().first().setText(url)
                fields.filterIsInstance<RadioButton>().single { it.text.toString() == method.displayName }.isChecked = true
                dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()

                val shown = MainLooperWait.holds { shownTexts(activity).any { message in it } }
                assertTrue("\"$message\" is not shown, but ${shownTexts(activity)}", shown)
                val progress = TrustStoreActivity::class.java.getDeclaredField("bootstrapProgress")
                    .apply { isAccessible = true }
                    .get(activity) as ProgressBar
                assertEquals("the progress bar is hidden again", View.GONE, progress.visibility)
            }
        }
    }

    private fun assertStoredServerNotContacted() {
        storedServer.soTimeout = 1
        assertThrows(SocketTimeoutException::class.java) { storedServer.accept().close() }
    }

    @Test
    fun `a DANE bootstrap asks the stored DNS server`() {
        runBlocking { repository.updateNameLookupSettings(dnsServers = listOf(stubEntry)) }
        bootstrap("https://kms.example.com", BootstrapMethod.DANE, "Failed to fetch CA bundle")
        assertEquals("_443._tcp.kms.example.com.", queries.firstOrNull())
    }

    @Test
    fun `a failed bootstrap uses no stored server and leaves the stored settings unchanged`() {
        val stored = storeServers()
        bootstrap("https://kms.example.com", BootstrapMethod.DANE, "Failed to fetch CA bundle")
        assertEquals(setOf("_443._tcp.kms.example.com."), queries.toSet())
        assertStoredServerNotContacted()
        assertEquals(stored, runBlocking { repository.getSettings() })
    }

    @Test
    fun `a URL without an http or https host is refused for every method, with servers stored`() {
        val stored = storeServers()
        for (method in BootstrapMethod.entries) {
            bootstrap("ftp://kms.example.com", method, context.getString(R.string.bootstrap_ca_url_refused))
        }
        assertEquals(emptyList<String>(), queries.toList())
        assertStoredServerNotContacted()
        assertEquals(stored, runBlocking { repository.getSettings() })
    }

    private companion object {
        const val DNS_NAME = "dns.example.test"
    }
}
