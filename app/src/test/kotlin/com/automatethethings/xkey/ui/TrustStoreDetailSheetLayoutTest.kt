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

import android.app.Application
import android.content.Context
import android.graphics.Rect
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.coordinatorlayout.widget.CoordinatorLayout
import androidx.core.widget.NestedScrollView
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.truststore.TestCertificates
import com.automatethethings.xkey.truststore.TrustStoreRepository
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/**
 * The last buttons of the certificate detail sheet, Install and Delete, can
 * be reached on a small screen and with a large font.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class, qualifiers = "w320dp-h480dp")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class TrustStoreDetailSheetLayoutTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private var controller: ActivityController<TrustStoreActivity>? = null

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        runBlocking {
            TrustStoreRepository(context).importCertificate(TestCertificates.der(TestCertificates.LEAF_A_PEM))
        }
    }

    @After
    fun tearDown() {
        ShadowDialog.getLatestDialog()?.dismiss()
        controller?.pause()?.stop()?.destroy()
        runBlocking {
            TrustStoreRepository(context).deleteCertificate(TestCertificates.fingerprint(TestCertificates.LEAF_A_PEM))
        }
        RuntimeEnvironment.setFontScale(1.0f)
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    @Test
    fun `the buttons are reachable on a small screen`() {
        assertButtonsReachable()
    }

    @Test
    fun `the buttons are reachable on a small screen with a large font`() {
        RuntimeEnvironment.setFontScale(1.5f)
        assertButtonsReachable()
    }

    @Test
    @Config(qualifiers = "w411dp-h891dp")
    fun `the buttons are reachable on an ordinary phone`() {
        assertButtonsReachable()
    }

    @Test
    fun `the copied message is shown in the sheet`() {
        val sheet = openSheet()
        views(decor(sheet))
            .single { it.contentDescription == context.getString(R.string.trust_store_copy_fingerprint) }
            .performClick()

        MainLooperWait.until("the message is in the sheet's window") {
            views(decor(sheet)).any { it is TextView && it.isShown && it.text.toString() == "Fingerprint copied" }
        }
        val message = views(decor(sheet)).single { it is TextView && it.text.toString() == "Fingerprint copied" }
        val parents = generateSequence(message.parent) { it.parent }.toList()
        assertTrue("the message does not scroll with the content", parents.none { it is NestedScrollView })
        assertTrue("the message is placed by the sheet's coordinator", parents.any { it is CoordinatorLayout })
    }

    private fun views(root: View): List<View> =
        listOf(root) + ((root as? ViewGroup)?.let { group ->
            (0 until group.childCount).flatMap { views(group.getChildAt(it)) }
        } ?: emptyList())

    private fun decor(sheet: BottomSheetDialog): View = sheet.window!!.decorView

    /** Opens the detail sheet by a tap on the certificate's row. */
    private fun openSheet(): BottomSheetDialog {
        val activity = Robolectric.buildActivity(TrustStoreActivity::class.java)
            .also { controller = it }
            .setup()
            .get()
        fun name() = views(activity.window.decorView)
            .firstOrNull { it is TextView && "device-a.xkey.test" in it.text }
        MainLooperWait.until("the certificate is listed") { name() != null }
        val row = generateSequence(name()) { it.parent as? View }.first { it.hasOnClickListeners() }
        assertTrue(row.performClick())
        return ShadowDialog.getLatestDialog() as BottomSheetDialog
    }

    /** Lays the sheet's window out at the size of the screen. */
    private fun layOut(sheet: BottomSheetDialog) {
        val metrics = sheet.context.resources.displayMetrics
        val decor = decor(sheet)
        decor.measure(
            View.MeasureSpec.makeMeasureSpec(metrics.widthPixels, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(metrics.heightPixels, View.MeasureSpec.EXACTLY)
        )
        decor.layout(0, 0, decor.measuredWidth, decor.measuredHeight)
    }

    private fun bounds(view: View): Rect {
        val at = IntArray(2).also { view.getLocationInWindow(it) }
        return Rect(at[0], at[1], at[0] + view.width, at[1] + view.height)
    }

    private fun assertButtonsReachable() {
        val sheet = openSheet()
        layOut(sheet)
        // As a user does it: pull the sheet up, then scroll what scrolls to its end.
        sheet.behavior.state = BottomSheetBehavior.STATE_EXPANDED
        MainLooperWait.until("the sheet is pulled up") {
            sheet.behavior.state == BottomSheetBehavior.STATE_EXPANDED
        }
        layOut(sheet)
        val frame = sheet.findViewById<View>(com.google.android.material.R.id.design_bottom_sheet)!!
        views(frame).filterIsInstance<NestedScrollView>().forEach { it.scrollTo(0, Int.MAX_VALUE / 2) }

        val visible = bounds(frame)
        assertTrue("the sheet is on the screen", visible.intersect(bounds(decor(sheet))))
        for (label in listOf(R.string.install_to_system, R.string.trust_store_delete)) {
            val text = context.getString(label)
            val button = views(frame).single { it is TextView && it.text.toString() == text }
            val where = bounds(button)
            assertTrue("\"$text\" at $where lies outside the visible sheet $visible", visible.contains(where))

            // Not squeezed into the room that was left, either.
            val height = button.height
            button.measure(
                View.MeasureSpec.makeMeasureSpec(button.width, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED)
            )
            assertEquals("the height of \"$text\"", button.measuredHeight, height)
        }
    }
}
