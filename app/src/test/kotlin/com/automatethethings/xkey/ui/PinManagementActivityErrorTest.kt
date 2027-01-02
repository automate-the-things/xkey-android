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

import android.app.Application
import android.content.DialogInterface
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import com.automatethethings.xkey.R
import com.automatethethings.xkey.pin.ApprovedDerivationException
import com.automatethethings.xkey.pin.Argon2MemoryException
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.mockk
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog

/**
 * A heap that cannot hold the Argon2id matrix fails a PIN set, change or
 * reset with [Argon2MemoryException]. The PIN screen reports it as a failed
 * operation and stays open instead of crashing the app. The same holds for
 * the PBKDF2 of the platform, which fails with [ApprovedDerivationException].
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PinManagementActivityErrorTest {

    @After
    fun tearDown() = releaseMocks()

    @Test
    fun `set SO PIN reports a heap failure`() = assertHeapFailureReported("showSetSoPinDialog")

    @Test
    fun `set user PIN reports a heap failure`() = assertHeapFailureReported("showSetUserPinDialog")

    @Test
    fun `change SO PIN reports a heap failure`() = assertHeapFailureReported("showChangeSoPinDialog")

    @Test
    fun `change user PIN reports a heap failure`() = assertHeapFailureReported("showChangeUserPinDialog")

    @Test
    fun `reset lockout reports a heap failure`() = assertHeapFailureReported("showResetLockoutDialog")

    @Test
    fun `set SO PIN reports a failure of the platform's PBKDF2`() = assertPbkdf2FailureReported("showSetSoPinDialog")

    @Test
    fun `set user PIN reports a failure of the platform's PBKDF2`() = assertPbkdf2FailureReported("showSetUserPinDialog")

    @Test
    fun `change SO PIN reports a failure of the platform's PBKDF2`() =
        assertPbkdf2FailureReported("showChangeSoPinDialog")

    @Test
    fun `change user PIN reports a failure of the platform's PBKDF2`() =
        assertPbkdf2FailureReported("showChangeUserPinDialog")

    @Test
    fun `reset lockout reports a failure of the platform's PBKDF2`() =
        assertPbkdf2FailureReported("showResetLockoutDialog")

    private fun assertHeapFailureReported(opener: String) = assertFailureReported(
        opener, Argon2MemoryException("Argon2id PIN hash: test heap", OutOfMemoryError("test heap"))
    )

    private fun assertPbkdf2FailureReported(opener: String) =
        assertFailureReported(opener, ApprovedDerivationException("PBKDF2 PIN hash: example"))

    private fun assertFailureReported(opener: String, failure: Exception) {
        val activity = Robolectric.buildActivity(PinManagementActivity::class.java).create().get()
        val pinManager = mockk<PinManager>()
        coEvery { pinManager.setSOPIN(any(), any()) } throws failure
        coEvery { pinManager.setUserPIN(any(), any()) } throws failure
        coEvery { pinManager.changeSOPIN(any(), any()) } throws failure
        coEvery { pinManager.changeUserPIN(any(), any()) } throws failure
        coEvery { pinManager.resetLockout(any()) } throws failure
        PinManagementActivity::class.java.getDeclaredField("pinManager")
            .apply { isAccessible = true }
            .set(activity, pinManager)

        PinManagementActivity::class.java.getDeclaredMethod(opener)
            .apply { isAccessible = true }
            .invoke(activity)
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()

        val expected = activity.getString(R.string.pin_error_operation_failed)
        assertTrue("$opener: '$expected' not shown", shows(activity.window.decorView, expected))
        assertFalse("$opener: the PIN screen closed", activity.isFinishing)
    }

    private fun shows(view: View, text: String): Boolean = when (view) {
        is TextView -> view.text?.toString() == text
        is ViewGroup -> (0 until view.childCount).any { shows(view.getChildAt(it), text) }
        else -> false
    }
}
