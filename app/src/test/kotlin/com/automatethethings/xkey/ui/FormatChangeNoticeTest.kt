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
import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.graphics.Bitmap
import android.net.Uri
import android.os.Looper
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.TextView
import androidx.appcompat.view.ContextThemeWrapper
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.SignatureEntry
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/**
 * The notice about the file formats a later version stops reading: what it says, and that the
 * three screens show it until the user dismisses it on one of them.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class FormatChangeNoticeTest {

    private lateinit var app: Application
    private val controllers = mutableListOf<ActivityController<out Activity>>()

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
    }

    @After
    fun tearDown() {
        controllers.forEach { runCatching { it.pause().stop().destroy() } }
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    // --- the texts -----------------------------------------------------------

    @Test
    fun itSaysToDecryptEncryptedFilesBeforeTheUpdate() {
        val text = shownTexts().single { ".xkeyenc" in it }

        assertTrue(text, "a later version of the app will not open .xkeyenc files made by this version" in text)
        assertTrue(text, "Decrypt them before you update." in text)
    }

    @Test
    fun itSaysToSignPhotosAndSignatureFilesAgainAfterTheUpdate() {
        val text = shownTexts().single { ".xkeysig" in it }

        assertTrue(
            text,
            "a later version of the app will not check photos and .xkeysig files signed by this version" in text
        )
        assertTrue(text, "Sign them again after the update." in text)
    }

    // --- the flag ------------------------------------------------------------

    @Test
    fun itStaysWhenTheDismissalCannotBeStored() {
        val preferences = FailingPreferences(
            app.getSharedPreferences(FormatChangeNotice.PREFS_NAME, Context.MODE_PRIVATE)
        )
        val content = FrameLayout(themed())
        FormatChangeNotice(themed(), preferences).showIn(content)

        dismissButton(content)!!.performClick()

        assertNotNull("the card stays", dismissButton(content))
        assertNotNull("a new instance shows it", FormatChangeNotice(themed(), preferences).createCard())
    }

    // --- the screens ---------------------------------------------------------

    @Test
    fun theFileOperationScreenShowsItUntilDismissed() = shownUntilDismissed(::openFileOperation)

    @Test
    fun thePhotoViewerShowsItUntilDismissed() = shownUntilDismissed(::openViewer)

    @Test
    fun settingsShowsItUntilDismissed() = shownUntilDismissed(::openSettings)

    @Test
    fun aScreenThatWasOpenDropsItWhenUsedAgain() {
        val settings = openSettings()
        awaitNotice(settings)
        settings.windowFocusChanged(false)
        val viewer = openViewer()
        awaitNotice(viewer)
        dismissButton(root(viewer))!!.performClick()

        settings.windowFocusChanged(true)

        MainLooperWait.until("the open Settings screen drops the notice") {
            dismissButton(root(settings)) == null
        }
    }

    @Test
    @Config(qualifiers = "w320dp-h240dp-land")
    fun thePhotoViewerKeepsItsResultFreeOnASmallScreen() {
        val viewer = openViewer()
        awaitNotice(viewer)
        val area = viewer.get().findViewById<View>(R.id.formatChangeNoticeArea)
        val overlay = viewer.get().findViewById<View>(R.id.verificationOverlay)
        val result = viewer.get().findViewById<View>(R.id.textNoSignatures)
        MainLooperWait.until("the result is shown") { result.isShown && result.height > 0 }

        MainLooperWait.until("the notice ends above the result") {
            area.height > 0 && area.bottom <= overlay.top
        }
        assertTrue("the notice scrolls to its button", area.canScrollVertically(1))
    }

    @Test
    @Config(qualifiers = "w320dp-h240dp-land")
    fun manySignersLeaveTheNoticeRoomOnASmallScreen() {
        signedBy(MANY_SIGNERS)
        val viewer = openViewer()
        awaitNotice(viewer)
        val area = viewer.get().findViewById<View>(R.id.formatChangeNoticeArea)
        val overlay = viewer.get().findViewById<View>(R.id.verificationOverlay)
        awaitSigners(viewer, MANY_SIGNERS)

        val button = dismissButton(root(viewer))!!
        MainLooperWait.until("the notice has room for its button above the results") {
            area.height >= button.height && button.height > 0 && area.bottom <= overlay.top
        }
        assertTrue("the results scroll", overlay.canScrollVertically(1))

        button.performClick()

        MainLooperWait.until("the results take the room of the dismissed notice") { overlay.top == 0 }
        assertTrue("the results still scroll", overlay.canScrollVertically(1))
    }

    @Test
    @Config(qualifiers = "w320dp-h240dp-land")
    fun theResultsTakeATouchOnlyWhenTheyScroll() {
        val unsigned = openViewer()
        awaitNotice(unsigned)
        dismissButton(root(unsigned))!!.performClick()
        val result = unsigned.get().findViewById<View>(R.id.textNoSignatures)
        val overlay = unsigned.get().findViewById<View>(R.id.verificationOverlay)
        MainLooperWait.until("the result fits") {
            result.isShown && result.height > 0 && !overlay.canScrollVertically(1)
        }
        assertFalse("a touch goes on to the media", touch(unsigned))

        signedBy(MANY_SIGNERS)
        val signed = openViewer()
        awaitSigners(signed, MANY_SIGNERS)
        assertTrue("a touch scrolls the results", touch(signed))
    }

    // --- the listener --------------------------------------------------------

    @Test
    fun aDismissedNoticeNoLongerListensToItsWindow() {
        val preferences = CountingPreferences(
            app.getSharedPreferences(FormatChangeNotice.PREFS_NAME, Context.MODE_PRIVATE)
        )
        val screen = Robolectric.buildActivity(Activity::class.java).also { controllers += it }.setup()
        val content = FrameLayout(themed())
        screen.get().setContentView(content)
        FormatChangeNotice(themed(), preferences).showIn(content)
        MainLooperWait.until("the notice is laid out") { dismissButton(content)!!.height > 0 }
        assertTrue("a shown notice reads the flag", readsOnFocus(screen, preferences) > 0)

        dismissButton(content)!!.performClick()

        assertNull("dismissed", dismissButton(content))
        assertEquals("reads of the removed notice", 0, readsOnFocus(screen, preferences))
    }

    /** How often [preferences] are read when the window of [screen] gets the focus back. */
    private fun readsOnFocus(screen: ActivityController<out Activity>, preferences: CountingPreferences): Int {
        screen.windowFocusChanged(false)
        shadowOf(Looper.getMainLooper()).idle()
        val before = preferences.reads
        screen.windowFocusChanged(true)
        shadowOf(Looper.getMainLooper()).idle()
        return preferences.reads - before
    }

    /** Puts a sidecar with [count] signers, whom the phone does not know, beside [photo]. */
    private fun signedBy(count: Int) {
        val signatures = (1..count).map {
            SignatureEntry(
                keyFingerprint = "%064x".format(it),
                signerName = "Signer $it",
                algorithm = "ES256",
                value = "AA==",
                timestamp = "2026-12-28T00:00:00Z"
            )
        }
        File(app.cacheDir, "photo.png.xkeysig")
            .writeText(ContentAuthenticityData(contentHash = "00", signatures = signatures).toJsonString())
    }

    private fun awaitSigners(viewer: ActivityController<out Activity>, count: Int) {
        val list = viewer.get().findViewById<ViewGroup>(R.id.signerListContainer)
        MainLooperWait.until("the signers are laid out") {
            list.childCount >= count && list.getChildAt(0).height > 0
        }
    }

    /** Whether the results of [viewer] take a finger put down on them. */
    private fun touch(viewer: ActivityController<out Activity>): Boolean {
        val event = MotionEvent.obtain(0L, 0L, MotionEvent.ACTION_DOWN, 1f, 1f, 0)
        return try {
            viewer.get().findViewById<View>(R.id.verificationOverlay).dispatchTouchEvent(event)
        } finally {
            event.recycle()
        }
    }

    /** Shown at the top of the screen; dismissed there, it is gone from all three, also when opened anew. */
    private fun shownUntilDismissed(open: () -> ActivityController<out Activity>) {
        awaitNotice(open())
        val again = open()
        awaitNotice(again)

        dismissButton(root(again))!!.performClick()

        assertNull("dismissed", dismissButton(root(again)))
        for (screen in listOf(::openFileOperation, ::openViewer, ::openSettings)) {
            val opened = screen()
            assertTrue("the screen has content", texts(root(opened)).isNotEmpty())
            assertFalse(
                "${opened.get().javaClass.simpleName} opened after the dismissal",
                app.getString(R.string.format_change_notice_title) in texts(root(opened))
            )
        }
    }

    private fun awaitNotice(controller: ActivityController<out Activity>) =
        MainLooperWait.until("${controller.get().javaClass.simpleName} shows the notice") {
            dismissButton(root(controller))?.isShown == true
        }

    private fun openFileOperation() = open(
        FileOperationActivity::class.java,
        Intent(app, FileOperationActivity::class.java)
            .setAction(Intent.ACTION_SEND)
            .putExtra(Intent.EXTRA_STREAM, photo())
    )

    private fun openViewer() = open(
        VerifiedMediaViewerActivity::class.java,
        Intent(app, VerifiedMediaViewerActivity::class.java).setDataAndType(photo(), "image/png")
    )

    private fun openSettings() =
        open(SettingsActivity::class.java, Intent(app, SettingsActivity::class.java))

    private fun <A : Activity> open(type: Class<A>, intent: Intent): ActivityController<A> =
        Robolectric.buildActivity(type, intent).also { controllers += it }.setup()

    /** An unsigned photo. */
    private fun photo(): Uri {
        val file = File(app.cacheDir, "photo.png")
        file.outputStream().use {
            Bitmap.createBitmap(4, 4, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, it)
        }
        return Uri.fromFile(file)
    }

    private fun themed(): Context = ContextThemeWrapper(app, R.style.Theme_xKey)

    private fun shownTexts(): List<String> = texts(FormatChangeNotice(themed()).createCard()!!)

    private fun root(controller: ActivityController<out Activity>): View =
        controller.get().window.decorView

    private fun dismissButton(root: View): TextView? =
        textViews(root).firstOrNull { it.text.toString() == app.getString(R.string.format_change_notice_dismiss) }

    private fun texts(root: View): List<String> = textViews(root).map { it.text.toString() }

    private fun textViews(view: View): List<TextView> = when (view) {
        is TextView -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { textViews(view.getChildAt(it)) }
        else -> emptyList()
    }

    /** Preferences that count the reads of a flag. */
    private class CountingPreferences(private val real: SharedPreferences) : SharedPreferences by real {
        var reads = 0
            private set

        override fun getBoolean(key: String?, defValue: Boolean): Boolean {
            reads++
            return real.getBoolean(key, defValue)
        }
    }

    /** Preferences whose write to disk fails after the value reached the memory, as Android's does. */
    private class FailingPreferences(private val real: SharedPreferences) : SharedPreferences by real {
        override fun edit(): SharedPreferences.Editor = FailingEditor(real.edit())
    }

    private class FailingEditor(private val real: SharedPreferences.Editor) : SharedPreferences.Editor by real {
        override fun putBoolean(key: String?, value: Boolean) = apply { real.putBoolean(key, value) }
        override fun remove(key: String?) = apply { real.remove(key) }
        override fun commit(): Boolean {
            real.commit()
            return false
        }
    }

    private companion object {
        /** More signers than a small screen has room for. */
        const val MANY_SIGNERS = 40
    }
}
