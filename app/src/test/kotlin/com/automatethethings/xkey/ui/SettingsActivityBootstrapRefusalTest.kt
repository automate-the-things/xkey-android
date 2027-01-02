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

import android.app.Application
import android.content.Context
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CompoundButton
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import androidx.lifecycle.lifecycleScope
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.bootstrap.BootstrapClient
import com.automatethethings.xkey.bootstrap.BootstrapFailedException
import com.automatethethings.xkey.bootstrap.CABundleResult
import com.automatethethings.xkey.bootstrap.DANEException
import com.automatethethings.xkey.bootstrap.MethodAttemptError
import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import com.automatethethings.xkey.settings.NameLookupChoice
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.ScreenWork
import com.automatethethings.xkey.truststore.MALFORMED_CERTIFICATE
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import io.mockk.coEvery
import io.mockk.mockkConstructor
import kotlinx.coroutines.job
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

/**
 * A SPKI pin or Noise static key that is not 64 hex characters, and DNS servers
 * that cannot be read, are refused by the repository; the settings screen must
 * tell the user and keep the old value.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SettingsActivityBootstrapRefusalTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val repository by lazy { BootstrapSettingsRepository(context) }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        runBlocking { repository.clearSettings() }
    }

    @After
    fun tearDown() {
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun idleMainLooper() {
        shadowOf(Looper.getMainLooper()).idle()
    }

    /** Idles the main looper until [condition] holds, while the settings load on their own threads. */
    private fun waitUntil(condition: () -> Boolean): Boolean = MainLooperWait.holds(condition)

    private fun isInitializing(activity: SettingsActivity): Boolean =
        SettingsActivity::class.java.getDeclaredField("isInitializing")
            .apply { isAccessible = true }
            .getBoolean(activity)

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun editTextWithLabel(activity: SettingsActivity, label: String): EditText =
        views(activity.window.decorView).filterIsInstance<EditText>()
            .single { it.contentDescription?.toString() == label }

    private fun shownTexts(activity: SettingsActivity): List<String> =
        views(activity.window.decorView).filterIsInstance<TextView>()
            .filter { it.isShown }
            .map { it.text.toString() }
            .toList()

    /** Types [text] in the field labelled [label], fires its focus-lost listener and reports whether [message] is shown. */
    private fun enter(
        scenario: ActivityScenario<SettingsActivity>,
        label: String,
        text: String,
        message: String,
        settled: (BootstrapSettingsData) -> Boolean,
    ): Boolean {
        var shown = false
        scenario.onActivity { activity ->
            assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
            val edit = editTextWithLabel(activity, label)
            edit.setText(text)
            // The focus loss launches the save; its message, if any, is shown
            // before the save's coroutine ends, so wait for that end.
            val screenJob = activity.lifecycleScope.coroutineContext.job
            val running = screenJob.children.toSet()
            edit.onFocusChangeListener.onFocusChange(edit, false)
            val saves = screenJob.children.filter { it !in running }.toList()
            waitUntil { message in shownTexts(activity) || settled(runBlocking { repository.getSettings() }) }
            MainLooperWait.until("the save never finished") { saves.all { it.isCompleted } }
            idleMainLooper()
            shown = message in shownTexts(activity)
            assertEquals("the typed text stays in the field", text, editTextWithLabel(activity, label).text.toString())
        }
        return shown
    }

    @Test
    fun `a refused SPKI pin shows a message and stores nothing`() {
        val message = context.getString(R.string.bootstrap_spki_pin_refused)
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            val shown = enter(scenario, context.getString(R.string.bootstrap_spki_pin_label), "xyz", message) { false }
            assertTrue("no refusal message shown", shown)
            assertEquals("", runBlocking { repository.getSettings() }.spkiPinSha256)
        }
    }

    @Test
    fun `a refused Noise static key shows a message and stores nothing`() {
        val message = context.getString(R.string.bootstrap_noise_key_refused)
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            val shown = enter(scenario, context.getString(R.string.bootstrap_noise_static_key), "xyz", message) { false }
            assertTrue("no refusal message shown", shown)
            assertEquals("", runBlocking { repository.getSettings() }.noiseServerStaticKey)
        }
    }

    @Test
    fun `the SPKI refusal says the stored server URL and pin are unchanged`() {
        val message = context.getString(R.string.bootstrap_spki_pin_refused)
        assertTrue(message, message.contains("stored server URL and pin are unchanged"))
    }

    @Test
    fun `the Noise refusal says the stored server address and key are unchanged`() {
        val message = context.getString(R.string.bootstrap_noise_key_refused)
        assertTrue(message, message.contains("stored server address and key are unchanged"))
    }

    @Test
    fun `refused DNS servers show a message and store nothing`() {
        val message = context.getString(R.string.bootstrap_dns_servers_refused)
        val label = context.getString(R.string.bootstrap_dns_servers_label)
        runBlocking { repository.updateNameLookupSettings(dnsServers = listOf("192.0.2.1")) }
        listOf(
            "dns.example.test",
            "192.0.2.2, 192.0.2.3:0",
            "192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5"
        ).forEach { typed ->
            ScreenWork.onScreen<SettingsActivity> { scenario ->
                assertTrue("no refusal message shown for $typed", enter(scenario, label, typed, message) { false })
                assertEquals(listOf("192.0.2.1"), runBlocking { repository.getSettings() }.dnsServers)
            }
        }
    }

    @Test
    fun `DNS servers separated by commas and line breaks are stored in their order`() {
        val message = context.getString(R.string.bootstrap_dns_servers_refused)
        val servers = listOf("192.0.2.1#dns.example.test", "[2001:db8::1]:8853", "192.0.2.2")
        val typed = "${servers[0]} , ${servers[1]}\n${servers[2]}\n"
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            val refused = enter(scenario, context.getString(R.string.bootstrap_dns_servers_label), typed, message) {
                it.dnsServers == servers
            }
            assertFalse("a refusal is shown", refused)
            assertEquals(servers, runBlocking { repository.getSettings() }.dnsServers)
        }
    }

    @Test
    fun `the name lookup shown is the stored one and a choice is stored`() {
        val tls = context.getString(R.string.bootstrap_name_lookup_tls_desc)
        val plain = context.getString(R.string.bootstrap_name_lookup_plain_desc)
        val phone = context.getString(R.string.bootstrap_name_lookup_phone_desc)
        val proxy = context.getString(R.string.bootstrap_name_lookup_proxy_desc)
        runBlocking {
            repository.updateSettings(
                BootstrapSettingsData(
                    autoBootstrapEnabled = true,
                    nameLookup = NameLookupChoice.PLAIN,
                    dnsServers = listOf("192.0.2.1", "192.0.2.2")
                )
            )
        }
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
                idleMainLooper()
                val servers = editTextWithLabel(activity, context.getString(R.string.bootstrap_dns_servers_label))
                val choice = views(activity.window.decorView).filterIsInstance<Spinner>()
                    .single { it.contentDescription == context.getString(R.string.bootstrap_name_lookup_label) }
                assertEquals("192.0.2.1\n192.0.2.2", servers.text.toString())
                assertEquals(
                    listOf(
                        R.string.bootstrap_name_lookup_tls,
                        R.string.bootstrap_name_lookup_plain,
                        R.string.bootstrap_name_lookup_phone
                    ).map(context::getString),
                    (0 until choice.count).map { choice.getItemAtPosition(it) }
                )
                assertEquals(1, choice.selectedItemPosition)
                assertTrue("$plain $proxy" in shownTexts(activity))

                fun choose(position: Int, stored: NameLookupChoice, text: String) {
                    choice.setSelection(position)
                    assertTrue(
                        "$stored is not stored",
                        waitUntil { runBlocking { repository.getSettings() }.nameLookup == stored }
                    )
                    assertTrue("$text $proxy" in shownTexts(activity))
                    assertEquals("the servers are shown", stored != NameLookupChoice.PHONE, servers.isShown)
                }
                choose(2, NameLookupChoice.PHONE, phone)
                choose(0, NameLookupChoice.TLS, tls)
                choose(1, NameLookupChoice.PLAIN, plain)
            }
            assertEquals(listOf("192.0.2.1", "192.0.2.2"), runBlocking { repository.getSettings() }.dnsServers)
        }
    }

    private fun nameLookupChoice(activity: SettingsActivity): Spinner =
        views(activity.window.decorView).filterIsInstance<Spinner>()
            .single { it.contentDescription == context.getString(R.string.bootstrap_name_lookup_label) }

    /** Checks that the name lookup is shown and that of the other bootstrap settings only the switch is. */
    private fun assertOnlyTheNameLookupIsShown(activity: SettingsActivity) {
        assertTrue("the choice is hidden", nameLookupChoice(activity).isShown)
        assertTrue(
            "the DNS servers are hidden",
            editTextWithLabel(activity, context.getString(R.string.bootstrap_dns_servers_label)).isShown
        )
        assertTrue("the switch is hidden", field<View>(activity, "switchAutoBootstrap").isShown)
        listOf(
            "bootstrapMethodsContainer", "spinnerBootstrapTimeout", "checkboxDane", "checkboxNoise", "checkboxSpki",
            "checkboxDirect", "editTextDaneServerUrl", "editTextNoiseServerAddress", "editTextSpkiServerUrl",
            "editTextDirectServerUrl"
        ).forEach { assertFalse("$it is shown", field<View>(activity, it).isShown) }
        assertFalse("the start button is shown", runBootstrapNow(activity).isShown)
    }

    @Test
    fun `the name lookup is shown and can be changed while Auto-Bootstrap is off`() {
        val refused = context.getString(R.string.bootstrap_dns_servers_refused)
        val label = context.getString(R.string.bootstrap_dns_servers_label)
        runBlocking { repository.updateSettings(BootstrapSettingsData(autoBootstrapEnabled = false)) }
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
                idleMainLooper()
                assertOnlyTheNameLookupIsShown(activity)
                nameLookupChoice(activity).setSelection(NameLookupChoice.PLAIN.ordinal)
                assertTrue(
                    "the choice is not stored",
                    waitUntil { runBlocking { repository.getSettings() }.nameLookup == NameLookupChoice.PLAIN }
                )
            }
            val servers = listOf("192.0.2.1", "192.0.2.2")
            assertFalse(enter(scenario, label, servers.joinToString(), refused) { it.dnsServers == servers })
            assertTrue("no refusal message shown", enter(scenario, label, "dns.example.test", refused) { false })
            val stored = runBlocking { repository.getSettings() }
            assertEquals(servers, stored.dnsServers)
            assertFalse("Auto-Bootstrap was switched on", stored.autoBootstrapEnabled)
        }
    }

    @Test
    fun `the Auto-Bootstrap switch hides the other settings and not the name lookup`() {
        runBlocking { repository.updateSettings(BootstrapSettingsData(autoBootstrapEnabled = true)) }
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
                idleMainLooper()
                val switch = field<CompoundButton>(activity, "switchAutoBootstrap")
                assertTrue(field<View>(activity, "spinnerBootstrapTimeout").isShown)
                assertTrue(nameLookupChoice(activity).isShown)
                switch.isChecked = false
                assertOnlyTheNameLookupIsShown(activity)
                switch.isChecked = true
                assertTrue(field<View>(activity, "spinnerBootstrapTimeout").isShown)
                assertTrue(nameLookupChoice(activity).isShown)
            }
        }
    }

    @Test
    fun `the DANE section has no DNS server and no switch for DNS over TLS`() {
        runBlocking { repository.updateDaneSettings(enabled = true) }
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
                val section = field<LinearLayout>(activity, "daneConfigContainer")
                assertEquals(
                    listOf(field<EditText>(activity, "editTextDaneServerUrl")),
                    views(section).filterIsInstance<EditText>().toList()
                )
                assertEquals(
                    listOf(field<CompoundButton>(activity, "switchDaneDnssec")),
                    views(section).filterIsInstance<CompoundButton>().toList()
                )
            }
        }
    }

    @Test
    fun `the texts tell who learns the name of the server and where DANE does not run`() {
        val plain = context.getString(R.string.bootstrap_name_lookup_plain_desc)
        val phone = context.getString(R.string.bootstrap_name_lookup_phone_desc)
        assertTrue(plain, plain.contains("The network sees the name of the server"))
        assertTrue(phone, phone.contains("The phone decides which DNS server is asked and whether that is encrypted"))
        listOf(plain, phone).forEach { assertTrue(it, it.contains("DANE does not run")) }
        val proxy = context.getString(R.string.bootstrap_name_lookup_proxy_desc)
        assertTrue(proxy, proxy.contains("the proxy learns the name of the server"))
        assertTrue(proxy, proxy.contains("DANE still asks the DNS server for the server's own records"))
        assertTrue(proxy, proxy.contains("the DNS server learns the name too"))
    }

    private fun <T> field(activity: SettingsActivity, name: String): T =
        @Suppress("UNCHECKED_CAST")
        (SettingsActivity::class.java.getDeclaredField(name).apply { isAccessible = true }.get(activity) as T)

    @Test
    fun `Fetch CA Bundle with an ftp URL shows a message and changes no server`() {
        val message = context.getString(R.string.bootstrap_ca_url_refused)
        val trusted = TrustedComputingSettingsRepository(context)
        val endpointBefore = runBlocking { trusted.getSettings() }.xkmsEndpoint
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
                field<EditText>(activity, "editTextCAUrl").setText("ftp://new.example.com")
                val button = field<Button>(activity, "buttonFetchCA")
                button.performClick()
                assertTrue("no refusal message shown", waitUntil { message in shownTexts(activity) })
                assertTrue("the button is never re-enabled", waitUntil { button.isEnabled })
            }
            assertEquals(endpointBefore, runBlocking { trusted.getSettings() }.xkmsEndpoint)
            assertEquals(BootstrapSettingsData.DEFAULT, runBlocking { repository.getSettings() })
        }
    }

    /**
     * Serves [pems] and [malformed] blocks that do not parse as the fetched CA
     * bundle, imports it with the button [button] finds, and checks that the
     * screen shows [message].
     */
    private fun assertImportShows(
        message: String,
        button: (SettingsActivity) -> Button,
        vararg pems: String,
        malformed: Int = 0
    ) {
        mockkConstructor(BootstrapClient::class)
        coEvery { anyConstructed<BootstrapClient>().fetchCABundle() } returns
            CABundleResult(
                ByteArray(0),
                pems.map { TestCertificates.der(it) },
                BootstrapMethod.DIRECT,
                malformed = malformed
            )
        runBlocking { repository.updateDirectSettings(enabled = true, serverUrl = "https://kms.example.com") }
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
                field<EditText>(activity, "editTextCAUrl").setText("https://kms.example.com")
                val pressed = button(activity)
                pressed.performClick()
                val shown = waitUntil { message in shownTexts(activity) }
                assertTrue(
                    "\"$message\" is not shown, but ${shownTexts(activity).filter { "mport" in it || "ailed" in it }}",
                    shown
                )
                assertTrue("the button is never re-enabled", waitUntil { pressed.isEnabled })
            }
        }
    }

    private val runBootstrapNow = { activity: SettingsActivity ->
        views(activity.window.decorView).filterIsInstance<Button>().single { it.text.toString() == "Run Bootstrap Now" }
    }

    private val fetchCaBundle = { activity: SettingsActivity -> field<Button>(activity, "buttonFetchCA") }

    private fun storeAlready(pem: String) {
        runBlocking { TrustStoreRepository(context).importCertificate(TestCertificates.der(pem)) }
    }

    @Test
    fun `Run Bootstrap Now says that a bundle of only self-signed roots was rejected`() = assertImportShows(
        context.getString(R.string.trust_store_import_rejected, 2),
        runBootstrapNow,
        TestCertificates.ROOT_CA_A_PEM,
        TestCertificates.ROOT_CA_B_ANDROID_PEM
    )

    @Test
    fun `Fetch CA Bundle says that a bundle of only self-signed roots was rejected`() = assertImportShows(
        context.getString(R.string.trust_store_import_rejected, 2),
        fetchCaBundle,
        TestCertificates.ROOT_CA_A_PEM,
        TestCertificates.ROOT_CA_B_ANDROID_PEM
    )

    @Test
    fun `Run Bootstrap Now says that one certificate was imported and one rejected`() = assertImportShows(
        context.getString(R.string.trust_store_import_partial_rejected, 1, 1),
        runBootstrapNow,
        TestCertificates.LEAF_A_PEM,
        TestCertificates.ROOT_CA_A_PEM
    )

    @Test
    fun `Fetch CA Bundle says that one certificate was imported and one rejected`() = assertImportShows(
        context.getString(R.string.trust_store_import_partial_rejected, 1, 1),
        fetchCaBundle,
        TestCertificates.LEAF_A_PEM,
        TestCertificates.ROOT_CA_A_PEM
    )

    @Test
    fun `Run Bootstrap Now says that a bundle of duplicates is imported already`() {
        storeAlready(TestCertificates.LEAF_A_PEM)
        assertImportShows(
            context.getString(R.string.trust_store_import_all_exist),
            runBootstrapNow,
            TestCertificates.LEAF_A_PEM
        )
    }

    @Test
    fun `Fetch CA Bundle says that a bundle of duplicates is imported already`() {
        storeAlready(TestCertificates.LEAF_A_PEM)
        assertImportShows(
            context.getString(R.string.trust_store_import_all_exist),
            fetchCaBundle,
            TestCertificates.LEAF_A_PEM
        )
    }

    @Test
    fun `Run Bootstrap Now reports a malformed block beside a duplicate`() {
        storeAlready(TestCertificates.LEAF_A_PEM)
        assertImportShows(
            context.getString(R.string.trust_store_import_failed, MALFORMED_CERTIFICATE),
            runBootstrapNow,
            TestCertificates.LEAF_A_PEM,
            malformed = 1
        )
    }

    @Test
    fun `Fetch CA Bundle reports a malformed block beside a duplicate`() {
        storeAlready(TestCertificates.LEAF_A_PEM)
        assertImportShows(
            context.getString(R.string.trust_store_import_failed, MALFORMED_CERTIFICATE),
            fetchCaBundle,
            TestCertificates.LEAF_A_PEM,
            malformed = 1
        )
    }

    /**
     * Lets the download fail at its first method, DANE, and returns what the
     * screen or its dialog shows after the button [button] finds was pressed,
     * with the number of lines there is room for.
     */
    private fun shownFailure(lookupEndedDownload: Boolean, button: (SettingsActivity) -> Button): Pair<String, Int> {
        mockkConstructor(BootstrapClient::class)
        coEvery { anyConstructed<BootstrapClient>().fetchCABundle() } throws BootstrapFailedException(
            listOf(MethodAttemptError(BootstrapMethod.DANE, DANEException(LOOKUP_FAILURE))),
            lookupEndedDownload
        )
        runBlocking { repository.updateDirectSettings(enabled = true, serverUrl = "https://kms.example.com") }
        var shown: TextView? = null
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                assertTrue("settings never finished loading", waitUntil { !isInitializing(activity) })
                field<EditText>(activity, "editTextCAUrl").setText("https://kms.example.com")
                val pressed = button(activity)
                pressed.performClick()
                assertTrue("no failure is shown", waitUntil {
                    val roots = listOfNotNull(activity.window, ShadowDialog.getLatestDialog()?.window)
                    shown = roots.flatMap { views(it.decorView).toList() }.filterIsInstance<TextView>()
                        .firstOrNull { LOOKUP_FAILURE in it.text }
                    shown != null
                })
                assertTrue("the button is never re-enabled", waitUntil { pressed.isEnabled })
                ShadowDialog.getLatestDialog()?.dismiss()
            }
        }
        return shown!!.text.toString() to shown!!.maxLines
    }

    private fun assertSaysThatTheLookupStoppedTheDownload(button: (SettingsActivity) -> Button) {
        val (text, maxLines) = shownFailure(lookupEndedDownload = true, button)
        assertTrue(text, text.startsWith(context.getString(R.string.bootstrap_lookup_stopped) + "\n"))
        assertTrue(text, text.endsWith("${BootstrapMethod.DANE.displayName}: DANE bootstrap failed: $LOOKUP_FAILURE"))
        assertFalse(text, text.contains("methods failed"))
        assertTrue("room for $maxLines lines", maxLines >= 8)
    }

    @Test
    fun `Run Bootstrap Now says that a failed lookup stopped the download`() =
        assertSaysThatTheLookupStoppedTheDownload(runBootstrapNow)

    @Test
    fun `Fetch CA Bundle says that a failed lookup stopped the download`() =
        assertSaysThatTheLookupStoppedTheDownload(fetchCaBundle)

    @Test
    fun `the text for a stopped download says that the lookup failed and the download stopped`() {
        val text = context.getString(R.string.bootstrap_lookup_stopped)
        assertTrue(text, text.contains("lookup failed") && text.contains("download stopped"))
    }

    @Test
    fun `both buttons keep their text when every method was tried`() {
        val attempt = "${BootstrapMethod.DANE.displayName}: DANE bootstrap failed: $LOOKUP_FAILURE"
        assertEquals("Bootstrap failed: $attempt", shownFailure(lookupEndedDownload = false, runBootstrapNow).first)
        assertEquals(
            "All bootstrap methods failed:\n\n$attempt",
            shownFailure(lookupEndedDownload = false, fetchCaBundle).first
        )
    }

    @Test
    fun `a valid SPKI pin is saved and shows no message`() {
        val pin = "ab".repeat(32)
        val message = context.getString(R.string.bootstrap_spki_pin_refused)
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            val shown = enter(scenario, context.getString(R.string.bootstrap_spki_pin_label), pin, message) {
                it.spkiPinSha256 == pin
            }
            assertFalse("a refusal message was shown for a valid pin", shown)
            assertEquals(pin, runBlocking { repository.getSettings() }.spkiPinSha256)
        }
    }

    private companion object {
        const val LOOKUP_FAILURE = "TLSA lookup failed: DNS server dns.example.test gave no usable TLSA record"
    }
}
