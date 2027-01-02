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
import android.content.DialogInterface
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.RadioButton
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.bootstrap.DnsStubServer
import com.automatethethings.xkey.bootstrap.DnsWire
import com.automatethethings.xkey.settings.BootstrapMethod
import com.automatethethings.xkey.settings.BootstrapSettingsData
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import com.automatethethings.xkey.settings.NameLookupChoice
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.util.concurrent.CopyOnWriteArrayList

/**
 * The bootstrap dialog and the URL import of the trust store screen look the
 * server up as Settings say: here in clear text, at a DNS server on loopback.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TrustStoreNameLookupTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val repository by lazy { BootstrapSettingsRepository(context) }

    /** The names asked, in order. No name exists, so that no download goes past its lookup. */
    private val queries = CopyOnWriteArrayList<String>()
    private val stub = DnsStubServer { query, _ ->
        queries += DnsWire.queriedName(query)
        DnsWire.replyTo(query, emptyList(), flags = DnsWire.FLAGS_OK or DnsWire.RCODE_NAME_ERROR)
    }
    private val stored = BootstrapSettingsData(nameLookup = NameLookupChoice.PLAIN, dnsServers = listOf(stub.address))

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        runBlocking {
            repository.clearSettings()
            assertTrue(repository.updateSettings(stored))
        }
    }

    @After
    fun tearDown() {
        stub.close()
        runBlocking { repository.clearSettings() }
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    /**
     * Presses the row titled [row], confirms its dialog after [fill] and returns
     * the text with [message] that the screen then shows.
     */
    private fun confirm(row: Int, message: String, fill: (fields: Sequence<View>) -> Unit): TextView {
        var shown: TextView? = null
        ActivityScenario.launch(TrustStoreActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                fun texts() = views(activity.window.decorView).filterIsInstance<TextView>()
                val title = context.getString(row)
                val label = texts().first { it.text.toString() == title }
                generateSequence<View>(label) { it.parent as? View }.first { it.hasOnClickListeners() }.performClick()

                val dialog = ShadowDialog.getLatestDialog() as AlertDialog
                fill(views(dialog.window!!.decorView))
                dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()

                MainLooperWait.holds {
                    shown = texts().firstOrNull { it.isShown && message in it.text }
                    shown != null
                }
                assertTrue("\"$message\" is not shown, but ${texts().map { it.text }.toList()}", shown != null)
            }
        }
        return shown!!
    }

    private fun bootstrap(method: BootstrapMethod, message: String): TextView =
        confirm(R.string.trust_store_import_bootstrap_title, message) { fields ->
            fields.filterIsInstance<EditText>().first().setText("https://$HOST")
            fields.filterIsInstance<RadioButton>().single { it.text.toString() == method.displayName }.isChecked = true
        }

    private fun assertOnlyTheHostWasAsked() {
        assertEquals(setOf("$HOST."), queries.toSet())
        assertEquals(stored, runBlocking { repository.getSettings() })
    }

    @Test
    fun dialogUsesTheStoredLookupSettings() {
        bootstrap(BootstrapMethod.DIRECT, OTHER_SERVER_ADVICE)
        assertOnlyTheHostWasAsked()
    }

    @Test
    fun dialogRefusesDaneWithoutTheLookupOverTls() {
        val setting = context.getString(R.string.bootstrap_name_lookup_label)
        bootstrap(BootstrapMethod.DANE, "\"$setting\"")
        assertEquals(emptyList<String>(), queries.toList())
    }

    @Test
    fun urlImportUsesTheStoredLookupSettings() {
        val shown = confirm(R.string.trust_store_import_url_title, OTHER_SERVER_ADVICE) { fields ->
            val hint = context.getString(R.string.trust_store_url_hint)
            fields.filterIsInstance<EditText>().single { it.hint?.toString() == hint }.setText("https://$HOST/ca.pem")
        }
        assertOnlyTheHostWasAsked()
        assertTrue("room for ${shown.maxLines} lines", shown.maxLines >= 8)
    }

    @Test
    fun theMessagesNameTheSettingsAsTheScreenDoes() {
        assertEquals("Name lookup", context.getString(R.string.bootstrap_name_lookup_label))
        assertEquals("DNS servers", context.getString(R.string.bootstrap_dns_servers_label))
    }

    private companion object {
        const val HOST = "ca.example.test"
        const val OTHER_SERVER_ADVICE = "Another DNS server or the phone's resolver can be chosen in Settings"
    }
}
