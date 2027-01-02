// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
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
import android.content.Intent
import android.content.SharedPreferences
import android.graphics.Bitmap
import android.graphics.Rect
import android.net.Uri
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.TextView
import androidx.appcompat.view.ContextThemeWrapper
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ScreenWork
import com.automatethethings.xkey.testing.runEach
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
        runEach(
            buildList<() -> Unit> {
                controllers.forEach { screen -> add { screen.pause().stop().destroy() } }
                // Settings stores its bootstrap timeout once it has loaded.
                controllers.forEach { screen -> add { ScreenWork.awaitEnd(screen.get()) } }
                add { XKeyDatabase.closeAndClear() }
                add { FakeAndroidKeyStore.clear() }
            }
        )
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
    fun aCardThatLeftItsWindowNoLongerListensToIt() {
        val preferences = CountingPreferences(
            app.getSharedPreferences(FormatChangeNotice.PREFS_NAME, Context.MODE_PRIVATE)
        )
        val content = FrameLayout(themed())
        val window = Robolectric.buildActivity(Activity::class.java).also { controllers += it }.setup()
        window.get().setContentView(content)
        FormatChangeNotice(themed(), preferences).showIn(content)
        MainLooperWait.until("the card is attached") { content.getChildAt(0)?.isAttachedToWindow == true }
        val card = content.getChildAt(0)
        fun readsOnFocus(): Int {
            val before = preferences.reads
            window.windowFocusChanged(false)
            window.windowFocusChanged(true)
            return preferences.reads - before
        }
        assertEquals("reads while the card is shown", 1, readsOnFocus())

        content.removeView(card)
        assertEquals("reads after the card left", 0, readsOnFocus())

        content.addView(card)
        assertEquals("reads after the card came back", 1, readsOnFocus())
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
        assertEquals("the panel is at the bottom", viewer.layoutRoot().height, overlay.bottom)
        assertFalse("the panel is as high as its content", overlay.scrolls())
    }

    @Test
    @Config(qualifiers = "w320dp-h240dp-land")
    fun aLongSignerListLeavesTheNoticeAUsableHeight() {
        val viewer = openViewer()
        awaitNotice(viewer)
        val area = viewer.get().findViewById<ViewGroup>(R.id.formatChangeNoticeArea)
        val overlay = viewer.get().findViewById<View>(R.id.verificationOverlay)
        val rows = listManySigners(viewer)

        awaitHalfForTheNotice(viewer)
        val button = dismissButton(area)!!
        area.scrollTo(0, area.getChildAt(0).height)
        assertTrue("the whole button is in view", button.isWhollyVisible())
        assertEveryRowIsReached(overlay, rows)

        // A resized window: the notice's part follows the height.
        val root = viewer.layoutRoot()
        root.layoutParams = root.layoutParams.apply { height = root.height * 3 / 4 }
        awaitHalfForTheNotice(viewer)
        root.layoutParams = root.layoutParams.apply { height = ViewGroup.LayoutParams.MATCH_PARENT }
        awaitHalfForTheNotice(viewer)

        button.performClick()

        MainLooperWait.until("the panel has the whole height") { overlay.height == root.height }
        assertEveryRowIsReached(overlay, rows)
    }

    @Test
    @Config(qualifiers = "w320dp-h240dp-land")
    fun aLongSignerListHasTheWholeHeightWhenTheNoticeWasDismissedBefore() {
        app.getSharedPreferences(FormatChangeNotice.PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(FormatChangeNotice.KEY_DISMISSED, true).commit()
        val viewer = openViewer()
        val rows = listManySigners(viewer)
        val overlay = viewer.get().findViewById<View>(R.id.verificationOverlay)

        MainLooperWait.until("the panel has the whole height") { overlay.height == viewer.layoutRoot().height }

        assertEveryRowIsReached(overlay, rows)
    }

    @Test
    fun aTouchOnAShortResultReachesThePlayerBelow() {
        val viewer = openViewer()
        awaitNotice(viewer)
        val overlay = viewer.get().findViewById<View>(R.id.verificationOverlay)
        val touches = mutableListOf<Pair<Int, Float>>()
        viewer.get().findViewById<View>(R.id.playerView).apply {
            visibility = View.VISIBLE
            setOnTouchListener { _, event -> touches.add(event.action to event.y) }
        }
        MainLooperWait.until("the result is laid out") { overlay.height > 0 && !overlay.isLayoutRequested }
        val y = overlay.top + 1f

        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val event = MotionEvent.obtain(0, 0, action, 1f, y, 0)
            viewer.layoutRoot().dispatchTouchEvent(event)
            event.recycle()
        }

        assertEquals(listOf(MotionEvent.ACTION_DOWN to y, MotionEvent.ACTION_UP to y), touches)
    }

    private fun ActivityController<out Activity>.layoutRoot(): View =
        get().findViewById<ViewGroup>(android.R.id.content).getChildAt(0)

    /** Waits for the result of the unsigned photo, then puts more plain rows in the signer list than fit. */
    private fun listManySigners(viewer: ActivityController<out Activity>): List<View> {
        val none = viewer.get().findViewById<View>(R.id.textNoSignatures)
        val list = viewer.get().findViewById<ViewGroup>(R.id.signerListContainer)
        MainLooperWait.until("the result is shown") { none.isShown }
        none.visibility = View.GONE
        list.visibility = View.VISIBLE
        return (1..40).map { number ->
            TextView(viewer.get()).apply { text = "Signer $number" }.also { list.addView(it) }
        }
    }

    private fun awaitHalfForTheNotice(viewer: ActivityController<out Activity>) {
        val root = viewer.layoutRoot()
        val area = root.findViewById<View>(R.id.formatChangeNoticeArea)
        val overlay = root.findViewById<View>(R.id.verificationOverlay)
        MainLooperWait.until("the notice has the upper half, the results the lower one") {
            !root.isLayoutRequested && area.height == root.height / 2 &&
                area.bottom <= overlay.top && overlay.bottom == root.height
        }
    }

    private fun assertEveryRowIsReached(panel: View, rows: List<View>) = rows.forEach { row ->
        val place = Rect(0, 0, row.width, row.height)
        (panel as ViewGroup).offsetDescendantRectToMyCoords(row, place)
        panel.scrollTo(0, place.top)
        assertTrue("${(row as TextView).text} is in view", row.isWhollyVisible())
    }

    private fun View.isWhollyVisible(): Boolean {
        val visible = Rect()
        return height > 0 && getGlobalVisibleRect(visible) && visible.height() == height
    }

    private fun View.scrolls(): Boolean = canScrollVertically(1) || canScrollVertically(-1)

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

    /** Preferences that count how often the notice reads its flag. */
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
}
