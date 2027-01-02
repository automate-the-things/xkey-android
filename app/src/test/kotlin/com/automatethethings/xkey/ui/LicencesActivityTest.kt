// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import android.app.Activity
import android.app.Application
import android.net.ConnectivityManager
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.view.ViewCompat
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ScreenWork
import java.io.File
import java.io.IOException
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.URI
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/** The Licences screen shows the notices packed in the app, whole and offline. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class LicencesActivityTest {

    private val app: Application = RuntimeEnvironment.getApplication()
    private val controllers = mutableListOf<ActivityController<out Activity>>()

    @After
    fun tearDown() {
        controllers.forEach {
            it.pause().stop().destroy()
            ScreenWork.awaitEnd(it.get())
        }
    }

    @Test
    fun `every part of the notices is shown with its text`() {
        val expected = committedParts()
        val screen = open()

        assertEquals("parts in the list", expected.size, screen.listView.adapter!!.itemCount)
        expected.forEachIndexed { position, part ->
            val row = row(screen, position)
            val header = row.getChildAt(0) as ViewGroup
            val body = row.getChildAt(1) as TextView
            assertEquals(part.name, (header.getChildAt(0) as TextView).text.toString())
            assertEquals("${part.name} before the tap", View.GONE, body.visibility)

            header.performClick()

            assertEquals("${part.name} after the tap", View.VISIBLE, body.visibility)
            val shown = body.text.toString()
            part.lines.forEach { assertTrue("${part.name}: no line \"$it\"", it in shown.lines()) }
            assertTrue("${part.name}: no text", part.texts.isNotEmpty())
            part.texts.forEach { assertTrue("${part.name}: a text is not whole", it.trimEnd('\n') in shown) }

            header.performClick()
            assertEquals("${part.name} after the second tap", View.GONE, body.visibility)
        }
    }

    @Test
    fun `the screen needs no network`() {
        shadowOf(app.getSystemService(ConnectivityManager::class.java)).setActiveNetworkInfo(null)
        // Java asks the selector before it opens any connection, a plain socket included.
        val asked = CopyOnWriteArrayList<URI>()
        val before = ProxySelector.getDefault()
        ProxySelector.setDefault(object : ProxySelector() {
            override fun select(uri: URI): List<Proxy> {
                asked += uri
                throw IllegalArgumentException("no network in this test: $uri")
            }

            override fun connectFailed(uri: URI, address: SocketAddress, failure: IOException) = Unit
        })
        try {
            val screen = open()
            val row = row(screen, 0)
            row.getChildAt(0).performClick()

            assertTrue((row.getChildAt(1) as TextView).text.isNotEmpty())
            assertEquals("connections asked for", emptyList<URI>(), asked)
        } finally {
            ProxySelector.setDefault(before)
        }
    }

    @Test
    fun `a file that cannot be read shows a message`() {
        val controller = controller()
        controller.get().openNotices = { throw IOException("unreadable") }
        controller.setup()
        val screen = controller.get()

        MainLooperWait.until("the message is not shown") {
            screen.statusView.text == app.getString(R.string.licences_unreadable)
        }
        assertEquals(View.VISIBLE, screen.statusView.visibility)
        assertNull(screen.listView.adapter)
    }

    @Test
    fun `a file with a part that lacks its text is refused`() {
        val entry = "## a:b 1\n\n- Project: https://example.com\n"
        val text = "\n# Licence texts\n\n## Text 1: MIT\n\n~~~~text\nwords\n~~~~\n"
        fun read(file: String) = ThirdPartyNotices.read(file.byteInputStream())

        assertEquals("words\n", read("$entry- Licence: MIT, text 1\n$text").single().texts.single().text)
        for ((why, file) in mapOf(
            "an unknown number" to "$entry- Licence: MIT, text 2\n$text",
            "no licence" to entry + text,
            "no text under the heading" to "$entry- Licence: MIT, text 1\n\n## Text 1: MIT\n",
            "a notice file without its text" to "$entry- Licence: MIT, text 1\n- Notice file: NOTICE\n$text",
            "a text cut short" to "$entry- Licence: MIT, text 1\n" + text.removeSuffix("~~~~\n"),
            "no part" to text,
        )) {
            assertThrows(why, IOException::class.java) { read(file) }
        }

        // The file the licence check's test reads as well (scripts/licence-check-test.sh).
        val unclosed = File("src/test/resources/licences/unclosed-text.md").readText()
        assertThrows("a last text that is not closed", IOException::class.java) { read(unclosed) }
        assertEquals(2, read("$unclosed~~~~\n").single().texts.single().text.lines().count { it.isNotEmpty() })
    }

    @Test
    fun `an opened part stays open when the screen is built again`() {
        val first = controller().setup()
        awaitList(first.get())
        row(first.get(), 1).getChildAt(0).performClick()
        val state = Bundle()
        first.saveInstanceState(state)

        val second = controller().setup(state)
        awaitList(second.get())

        assertEquals(View.VISIBLE, row(second.get(), 1).getChildAt(1).visibility)
        assertEquals(View.GONE, row(second.get(), 0).getChildAt(1).visibility)
    }

    @Test
    fun `the screen reader hears whether the text of a part is shown`() {
        val header = row(open(), 0).getChildAt(0)
        assertTrue(header.isClickable)
        assertEquals(app.getString(R.string.licences_state_hidden), ViewCompat.getStateDescription(header))

        header.performClick()

        assertEquals(app.getString(R.string.licences_state_shown), ViewCompat.getStateDescription(header))
    }

    @Test
    fun `the settings open the screen`() {
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java).allowMainThreadQueries().build()
        )
        val controller = Robolectric.buildActivity(SettingsActivity::class.java)
        try {
            val settings = controller.setup().get()
            val button = findText(settings.window.decorView, app.getString(R.string.licences_open_button))
            assertNotNull("no button for the licences", button)

            button!!.performClick()

            assertEquals(
                LicencesActivity::class.java.name,
                shadowOf(settings).nextStartedActivity.component?.className,
            )
            assertFalse(settings.isFinishing)
        } finally {
            controller.pause().stop().destroy()
            ScreenWork.awaitEnd(controller.get())
            XKeyDatabase.closeAndClear()
            FakeAndroidKeyStore.clear()
        }
    }

    // --- helpers -----------------------------------------------------------

    private class CommittedPart(val name: String, val lines: List<String>, val texts: List<String>)

    /**
     * The parts of the committed file, read apart from the app's own reader:
     * each text is cut out first and a mark with its number left in its place.
     */
    private fun committedParts(): List<CommittedPart> {
        val texts = mutableListOf<String>()
        val marked = Regex("(?ms)^~~~~text\n(.*?)^~~~~$").replace(NOTICES.readText()) {
            texts += it.groupValues[1]
            "@${texts.lastIndex}"
        }
        val (entries, licences) = marked.split("\n# Licence texts\n").also { assertEquals(2, it.size) }
        fun marks(of: String) = Regex("(?m)^@(\\d+)$").findAll(of).map { texts[it.groupValues[1].toInt()] }.toList()
        val licenceTexts = marks(licences)
        val parts = entries.split(Regex("(?m)^## ")).drop(1).map { entry ->
            val numbers = Regex("(?m)^- Licence: .*, text (\\d+)$").findAll(entry).map { it.groupValues[1].toInt() }
            CommittedPart(
                name = entry.lineSequence().first(),
                lines = entry.lines().filter { it.startsWith("- Project: ") || it.startsWith("- Copyright ") }
                    .map { it.removePrefix("- ") },
                texts = marks(entry) + numbers.map { licenceTexts[it - 1] },
            )
        }
        assertTrue("no part in $NOTICES", parts.isNotEmpty())
        return parts
    }

    private fun controller() = Robolectric.buildActivity(LicencesActivity::class.java).also { controllers += it }

    private fun open(): LicencesActivity = controller().setup().get().also(::awaitList)

    private fun awaitList(screen: LicencesActivity) =
        MainLooperWait.until("the list is not shown") { screen.listView.adapter != null }

    /** The row of the part at [position], scrolled to if need be. */
    private fun row(screen: LicencesActivity, position: Int): ViewGroup {
        screen.listView.scrollToPosition(position)
        MainLooperWait.until("row $position is not shown") {
            screen.listView.findViewHolderForAdapterPosition(position) != null
        }
        return screen.listView.findViewHolderForAdapterPosition(position)!!.itemView as ViewGroup
    }

    private fun findText(view: View, text: String): View? {
        if (view is TextView && view.text?.toString() == text) return view
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) findText(view.getChildAt(i), text)?.let { return it }
        }
        return null
    }

    private companion object {
        val NOTICES = File("src/main/res/raw/third_party_notices.md")
    }
}
