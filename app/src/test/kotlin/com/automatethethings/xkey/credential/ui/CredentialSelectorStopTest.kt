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

package com.automatethethings.xkey.credential.ui

import android.app.Application
import androidx.biometric.BiometricPrompt
import com.automatethethings.xkey.credential.ui.CredentialSelectorActivity.Companion.stoppedBy
import com.automatethethings.xkey.credential.ui.CredentialSelectorActivity.Companion.stoppedByError
import com.automatethethings.xkey.credential.ui.CredentialSelectorActivity.Stopped
import com.automatethethings.xkey.crypto.BiometricException
import com.automatethethings.xkey.crypto.BiometricLockoutException
import com.automatethethings.xkey.crypto.UserCancelledException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Credential Manager tells an explicit user cancel (TYPE_USER_CANCELED, do
 * not retry) apart from an interruption (TYPE_INTERRUPTED, may retry). Both
 * the create prompt and the signing prompt must answer Cancel, Back and the
 * negative button as the user's cancel, and a system dismissal as an
 * interruption.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [34])
class CredentialSelectorStopTest {

    @Test
    fun `the create prompt answers only the user's own cancel as a cancellation`() {
        assertEquals(Stopped.BY_USER, stoppedByError(BiometricPrompt.ERROR_USER_CANCELED))
        assertEquals(Stopped.BY_USER, stoppedByError(BiometricPrompt.ERROR_NEGATIVE_BUTTON))
        for (code in intArrayOf(
            BiometricPrompt.ERROR_CANCELED,
            BiometricPrompt.ERROR_TIMEOUT,
            BiometricPrompt.ERROR_LOCKOUT,
        )) {
            assertEquals("code $code", Stopped.INTERRUPTED, stoppedByError(code))
        }
    }

    @Test
    fun `the signing prompt answers the user's cancel as a cancellation`() {
        assertEquals(Stopped.BY_USER, stoppedBy(UserCancelledException()))
        assertEquals(Stopped.BY_USER, stoppedBy(RuntimeException("signing", UserCancelledException())))
    }

    @Test
    fun `the signing prompt answers a system dismissal as an interruption`() {
        assertEquals(Stopped.INTERRUPTED, stoppedBy(UserCancelledException(byUser = false)))
        assertEquals(
            Stopped.INTERRUPTED,
            stoppedBy(RuntimeException("signing", UserCancelledException(byUser = false)))
        )
        assertEquals(Stopped.INTERRUPTED, stoppedBy(BiometricException(BiometricPrompt.ERROR_TIMEOUT, "timed out")))
        assertEquals(Stopped.INTERRUPTED, stoppedBy(BiometricException(BiometricPrompt.ERROR_CANCELED, "cancelled")))
    }

    @Test
    fun `a signing failure is not a stopped prompt`() {
        assertNull(stoppedBy(IllegalStateException("boom")))
        assertNull(stoppedBy(BiometricLockoutException(isPermanent = false)))
        assertNull(stoppedBy(BiometricException(BiometricPrompt.ERROR_VENDOR, "vendor")))
    }
}
