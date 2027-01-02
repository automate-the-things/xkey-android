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
import android.content.Intent
import android.net.Uri
import android.widget.Button
import android.widget.RadioButton
import android.widget.Spinner
import android.widget.TextView
import androidx.core.content.ContextCompat
import com.automatethethings.xkey.R
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.SignatureEntry
import com.automatethethings.xkey.media.XmpMetadataHelper
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkObject
import kotlinx.coroutines.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Verify on the file screen when the signature of the file cannot be read: the
 * screen says that the signatures could not be checked, and still asks for the
 * signature file.
 */
@RunWith(RobolectricTestRunner::class)
class VerifyReadFailureTest : VerifyTestBase() {

    /** This class mocks an object of its own, beside those of the base class. */
    @get:Rule
    val releaseOwnMocks = ReleaseMocks()

    private val checkFailed get() = text(R.string.verified_viewer_check_failed)
    private val file = Uri.parse("content://com.example.files/1")
    private val sidecar = Uri.parse("content://com.example.files/2")

    private fun processButton(controller: ActivityController<*>): Button =
        views(controller.get().window.decorView).filterIsInstance<Button>().single {
            it.text.toString() in setOf(text(R.string.file_operation_process), text(R.string.file_operation_processing))
        }

    /** Opens the screen on the file and presses Process for Verify. */
    private fun verify(): ActivityController<*> {
        shadowOf(context.contentResolver).registerInputStreamSupplier(file) { media.inputStream() }
        val controller = open(
            FileOperationActivity::class.java,
            Intent(context, FileOperationActivity::class.java)
                .setAction(Intent.ACTION_SEND)
                .putExtra(Intent.EXTRA_STREAM, file)
        )
        val all = views(controller.get().window.decorView)
        // The end of the screen's own load hides the result card.
        await("the screen's own load ends") { all.filterIsInstance<Spinner>().all { it.adapter != null } }
        all.filterIsInstance<RadioButton>().single { it.text.toString() == text(R.string.file_operation_verify) }
            .performClick()
        processButton(controller).performClick()
        return controller
    }

    private fun failRead() {
        mockkObject(XmpMetadataHelper)
        every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } throws IllegalStateException(SECRET)
    }

    private fun pickerRequest(controller: ActivityController<*>): Intent {
        val shadow = shadowOf(controller.get())
        await("the signature file is asked for") {
            shadow.peekNextStartedActivity()?.action == Intent.ACTION_OPEN_DOCUMENT
        }
        return shadow.nextStartedActivity
    }

    /** The read of the file fails, then the user picks a signature file with [signatures]. */
    override fun check(signatures: List<SignatureEntry>, text: String, hash: String): ActivityController<*> {
        failRead()
        val stored = ContentAuthenticityData(contentHash = hash, signatures = signatures).toJsonString()
        shadowOf(context.contentResolver).registerInputStreamSupplier(sidecar) { stored.byteInputStream() }
        val controller = verify()
        val request = pickerRequest(controller)
        shadowOf(controller.get()).receiveResult(request, Activity.RESULT_OK, Intent().setData(sidecar))
        awaitText(controller, text)
        return controller
    }

    @Test
    fun `a failed read is shown as an error and the signature file is asked for`() {
        failRead()

        val controller = verify()
        val request = pickerRequest(controller)

        val result = views(controller.get().window.decorView).filterIsInstance<TextView>()
            .single { it.text.toString() == checkFailed }
        assertTrue("the result card is shown", result.isShown)
        assertEquals(ContextCompat.getColor(context, R.color.security_danger), result.currentTextColor)
        assertFalse("Process waits for the picker", processButton(controller).isEnabled)
        assertEquals("the audit log", emptyList<Boolean>(), logged.toList())
        assertLoggedByClassName(controller)

        shadowOf(controller.get()).receiveResult(request, Activity.RESULT_CANCELED, null)
        shadowOf(controller.get().mainLooper).idle()

        assertTrue("Process is enabled", processButton(controller).isEnabled)
        assertTrue("the message stays", holds(controller, checkFailed))
    }

    @Test
    fun `a signature file picked after a failed read is verified`() {
        val signer = newKeyPair()
        storeContact(signer, "signer-1")

        val controller = check(listOf(entry(signer)), text(R.string.file_operation_verify_success))

        assertFalse(holds(controller, checkFailed))
        assertEquals("the audit log", listOf(true), logged.toList())
    }

    @Test
    fun `a file without a signature only asks for the signature file`() {
        val controller = verify()

        pickerRequest(controller)

        assertFalse(holds(controller, checkFailed))
    }

    @Test
    fun `a cancelled read shows no result and asks for nothing`() {
        val asked = AtomicBoolean()
        mockkObject(XmpMetadataHelper)
        every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } answers {
            asked.set(true)
            throw CancellationException(SECRET)
        }

        val controller = verify()
        await("the read starts") { asked.get() }

        val silent = MainLooperWait.holds {
            shownTexts(controller).none { it == checkFailed || SECRET in it } &&
                shadowOf(controller.get()).peekNextStartedActivity() == null
        }
        assertTrue("a cancelled read shows a result", silent)
        assertNothingEscaped()
    }
}
