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
import android.content.DialogInterface
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import com.automatethethings.xkey.R
import com.automatethethings.xkey.pin.ApprovedDerivationException
import com.automatethethings.xkey.pin.Argon2MemoryException
import com.automatethethings.xkey.pin.FakeLockoutClock
import com.automatethethings.xkey.pin.PinLockedException
import com.automatethethings.xkey.pin.PinLockout
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.pin.PinType
import com.automatethethings.xkey.pin.PinWithoutRecordException
import com.automatethethings.xkey.settings.PinSettingsData
import com.automatethethings.xkey.settings.PinSettingsRepository
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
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
 *
 * A PIN stored without a record of its derivation cannot be used any more. The
 * screen says so when it opens, and in every dialog that asks for that PIN.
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

    @Test
    fun `every PIN dialog shows the message for a PIN without a record`() {
        for (opener in OPENERS) {
            for ((type, message) in MESSAGES) {
                val activity = failWith(opener, PinWithoutRecordException(type))

                val expected = activity.getString(message)
                val dialog = checkNotNull(ShadowDialog.getLatestDialog()) { "$opener: no dialog" }
                assertTrue("$opener, $type: no dialog is open", dialog.isShowing)
                assertTrue(
                    "$opener: '$expected' not shown",
                    expected in visibleTexts(checkNotNull(dialog.window).decorView)
                )
                assertFalse("$opener: the PIN screen closed", activity.isFinishing)
            }
        }
    }

    @Test
    fun `the notice for a PIN without a record is shown before any entry`() {
        val withRecords = PinSettingsData(
            soPinSet = true, soPinHashBase64 = "AAAA", soPinDerivation = "a record",
            userPinSet = true, userPinHashBase64 = "AAAA", userPinDerivation = "a record"
        )
        val cases = listOf(
            withRecords to emptyList(),
            withRecords.copy(soPinDerivation = null) to listOf(R.string.pin_without_record_so),
            withRecords.copy(userPinDerivation = null) to listOf(R.string.pin_without_record_user),
            withRecords.copy(soPinDerivation = null, userPinDerivation = null) to
                listOf(R.string.pin_without_record_so, R.string.pin_without_record_user)
        )
        for ((settings, notices) in cases) {
            // The same with failed attempts, which show the lockout card.
            for (stored in listOf(settings, settings.copy(failedSoPinAttempts = 1, failedUserPinAttempts = 1))) {
                val activity = open(stored)
                val texts = visibleTexts(activity.window.decorView)
                for (message in MESSAGES.values) {
                    assertEquals("$message in $texts", message in notices, activity.getString(message) in texts)
                }
            }
        }
    }

    @Test
    fun `an SO PIN blocked for good and without a record shows the notice and stays blocked`() {
        val settings = PinSettingsData(
            soPinSet = true, soPinHashBase64 = "AAAA", soPinSaltBase64 = "AAAA",
            failedSoPinAttempts = PinLockout.PERMANENT_BLOCK_ATTEMPTS
        )
        val activity = open(settings)

        val texts = visibleTexts(activity.window.decorView)
        val notice = texts.indexOf(activity.getString(R.string.pin_without_record_so))
        val lockout = texts.indexOf(activity.getString(R.string.pin_lockout_title))
        assertTrue("notice $notice, lockout $lockout in $texts", notice in 0 until lockout)
        assertTrue("$texts", activity.getString(R.string.pin_lockout_badge) in texts)

        val refusal = runCatching { runBlocking { pinManagerOver(settings).verifySOPIN("123456") } }.exceptionOrNull()
        assertTrue("$refusal", refusal is PinLockedException && refusal.lockoutStatus.permanent)
    }

    /** A settings store that starts with [settings]. */
    private fun storeOf(settings: PinSettingsData): PinSettingsRepository {
        val stored = MutableStateFlow(settings)
        return mockk {
            every { settingsFlow } returns stored
            coEvery { getSettings() } answers { stored.value }
            coEvery { updateSettings(any()) } answers { stored.value = firstArg() }
        }
    }

    private fun pinManagerOver(settings: PinSettingsData) =
        PinManager(storeOf(settings), { false }, FakeLockoutClock())

    /** The PIN screen as it opens on [settings]. */
    private fun open(settings: PinSettingsData): PinManagementActivity {
        val controller = Robolectric.buildActivity(PinManagementActivity::class.java).create()
        val activity = controller.get()
        setField(activity, "pinSettingsRepository", storeOf(settings))
        setField(activity, "pinManager", pinManagerOver(settings))
        controller.start().resume().visible()
        shadowOf(Looper.getMainLooper()).idle()
        return activity
    }

    private fun setField(activity: PinManagementActivity, name: String, value: Any) {
        PinManagementActivity::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .set(activity, value)
    }

    /** The texts of [view] that are not hidden, from top to bottom. */
    private fun visibleTexts(view: View): List<String> = when {
        view.visibility != View.VISIBLE -> emptyList()
        view is TextView -> listOf(view.text?.toString().orEmpty())
        view is ViewGroup -> (0 until view.childCount).flatMap { visibleTexts(view.getChildAt(it)) }
        else -> emptyList()
    }

    private fun assertHeapFailureReported(opener: String) = assertFailureReported(
        opener, Argon2MemoryException("Argon2id PIN hash: test heap", OutOfMemoryError("test heap"))
    )

    private fun assertPbkdf2FailureReported(opener: String) =
        assertFailureReported(opener, ApprovedDerivationException("PBKDF2 PIN hash: example"))

    private fun assertFailureReported(opener: String, failure: Exception) {
        val activity = failWith(opener, failure)

        val expected = activity.getString(R.string.pin_error_operation_failed)
        assertTrue("$opener: '$expected' not shown", shows(activity.window.decorView, expected))
        assertFalse("$opener: the PIN screen closed", activity.isFinishing)
    }

    /** Confirms the dialog of [opener] on a screen whose every PIN operation throws [failure]. */
    private fun failWith(opener: String, failure: Exception): PinManagementActivity {
        val activity = Robolectric.buildActivity(PinManagementActivity::class.java).create().get()
        val pinManager = mockk<PinManager>()
        coEvery { pinManager.setSOPIN(any(), any()) } throws failure
        coEvery { pinManager.setUserPIN(any(), any()) } throws failure
        coEvery { pinManager.changeSOPIN(any(), any()) } throws failure
        coEvery { pinManager.changeUserPIN(any(), any()) } throws failure
        coEvery { pinManager.resetLockout(any()) } throws failure
        setField(activity, "pinManager", pinManager)

        PinManagementActivity::class.java.getDeclaredMethod(opener)
            .apply { isAccessible = true }
            .invoke(activity)
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        return activity
    }

    private fun shows(view: View, text: String): Boolean = when (view) {
        is TextView -> view.text?.toString() == text
        is ViewGroup -> (0 until view.childCount).any { shows(view.getChildAt(it), text) }
        else -> false
    }

    private companion object {
        /** Every method of the screen that opens a PIN dialog. */
        val OPENERS = listOf(
            "showSetSoPinDialog",
            "showSetUserPinDialog",
            "showChangeSoPinDialog",
            "showChangeUserPinDialog",
            "showResetLockoutDialog"
        )

        val MESSAGES = mapOf(
            PinType.SO_PIN to R.string.pin_without_record_so,
            PinType.USER_PIN to R.string.pin_without_record_user
        )
    }
}
