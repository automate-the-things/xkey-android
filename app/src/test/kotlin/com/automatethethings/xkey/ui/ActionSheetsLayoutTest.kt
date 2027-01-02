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
import android.content.Intent
import android.graphics.Rect
import android.view.View
import android.widget.TextView
import androidx.core.widget.NestedScrollView
import com.automatethethings.xkey.R
import com.automatethethings.xkey.testing.MainLooperWait
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/** The last button of each action sheet can be reached on a small screen with a large font. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ActionSheetsLayoutTest : WriteFailureTestBase() {

    @After
    fun resetFont() {
        ShadowDialog.getLatestDialog()?.dismiss()
        RuntimeEnvironment.setFontScale(1.0f)
    }

    private fun keySheet(action: String): BottomSheetDialog {
        store()
        val key = runBlocking { real.keyDao().getByKeyId("key-1")!! }
        val intent = Intent(context, KeyDetailActivity::class.java).putExtra(KeyDetailActivity.EXTRA_KEY_ID, key.keyId)
        // A label as long as a site and an account name make it.
        val named = key.copy(label = "accounts.example.com (firstname.lastname@example.com)")
        return sheet(open(KeyDetailActivity::class.java, intent).get(), action, named)
    }

    private fun sheet(screen: Activity, action: String, vararg args: Any): BottomSheetDialog {
        call(screen, action, *args)
        return ShadowDialog.getLatestDialog() as BottomSheetDialog
    }

    private fun assertDeleteReachable() =
        assertLastButtonReachable(R.string.key_delete_confirm) { keySheet("showDeleteBottomSheet") }

    private fun assertAttestationReachable() =
        assertLastButtonReachable(R.string.button_ok) { keySheet("performRemoteAttestation") }

    private fun assertImportReachable() = assertLastButtonReachable(R.string.contact_import_paste) {
        sheet(open(ContactManagementActivity::class.java).get(), "showImportBottomSheet")
    }

    @Test
    @Config(qualifiers = "w320dp-h480dp")
    fun `the key delete sheet on a small screen`() = withLargeFont { assertDeleteReachable() }

    @Test
    @Config(qualifiers = "w411dp-h891dp")
    fun `the key delete sheet on an ordinary phone`() = assertDeleteReachable()

    @Test
    @Config(qualifiers = "w320dp-h480dp")
    fun `the attestation sheet on a small screen`() = withLargeFont { assertAttestationReachable() }

    @Test
    @Config(qualifiers = "w411dp-h891dp")
    fun `the attestation sheet on an ordinary phone`() = assertAttestationReachable()

    @Test
    @Config(qualifiers = "w320dp-h480dp")
    fun `the contact import sheet on a small screen`() = withLargeFont { assertImportReachable() }

    @Test
    @Config(qualifiers = "w411dp-h891dp")
    fun `the contact import sheet on an ordinary phone`() = assertImportReachable()

    private fun withLargeFont(test: () -> Unit) {
        RuntimeEnvironment.setFontScale(1.5f)
        test()
    }

    private fun exactly(size: Int) = View.MeasureSpec.makeMeasureSpec(size, View.MeasureSpec.EXACTLY)

    /** Lays the sheet's window out at the size of the screen. */
    private fun layOut(sheet: BottomSheetDialog) {
        val metrics = sheet.context.resources.displayMetrics
        sheet.window!!.decorView.run {
            measure(exactly(metrics.widthPixels), exactly(metrics.heightPixels))
            layout(0, 0, measuredWidth, measuredHeight)
        }
    }

    private fun bounds(view: View): Rect {
        val at = IntArray(2).also { view.getLocationInWindow(it) }
        return Rect(at[0], at[1], at[0] + view.width, at[1] + view.height)
    }

    private fun assertLastButtonReachable(label: Int, open: () -> BottomSheetDialog) {
        val sheet = open()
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
        assertTrue("the sheet is on the screen", visible.intersect(bounds(sheet.window!!.decorView)))
        val name = text(label)
        val words = views(frame).single { it is TextView && it.text.toString() == name }
        val button = generateSequence(words) { it.parent as? View }.first { it.hasOnClickListeners() }
        val where = bounds(button)
        assertTrue("\"$name\" at $where lies outside the visible sheet $visible", visible.contains(where))

        // Not squeezed into the room that was left, either.
        val height = button.height
        button.measure(exactly(button.width), View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED))
        assertEquals("the height of \"$name\"", button.measuredHeight, height)
    }
}
