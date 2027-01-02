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
package com.automatethethings.xkey.e2e

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.settings.AttestationBiometricPolicy
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.usb.UsbHsmSettingsRepository
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Live-E2E setup helper for the USB (Android Open Accessory) run of the
 * conformance probe, not a functional test. Applies exactly the settings a
 * user would choose in the app before that run, so the phone answers the
 * desktop when it attaches as a USB accessory:
 *
 *  - Native USB enabled, through the audited settings write, so the app
 *    accepts the accessory instead of ignoring it.
 *  - User verification DISABLED and attestation biometric policy NEVER,
 *    the same policies as [TcpHsmSettingEnabler], because a test device may
 *    have no enrolled biometrics and Keystore refuses to generate auth-bound
 *    keys without them.
 *
 * It changes only the app's own settings and leaves TCP pairing as it is.
 * An emulator has no accessory mode, so there it only sets and checks the
 * settings; nothing attaches.
 *
 * `make e2e-device-usb` and `make e2e-setup-usb` run this. By hand, with both
 * APKs installed:
 * ```
 * adb shell am instrument -w -e settings app \
 *   -e class com.automatethethings.xkey.e2e.NativeUsbSettingEnabler \
 *   com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
 * ```
 * Without `settings app` it changes the settings of its own run only, and says so
 * in the output.
 */
@RunWith(AndroidJUnit4::class)
class NativeUsbSettingEnabler {

    @Test
    fun configureForUsbE2E() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()

        val usbHsmSettings = UsbHsmSettingsRepository(context)
        usbHsmSettings.setNativeUsbEnabled(true)
        assertTrue(usbHsmSettings.settingsFlow.first().nativeUsbEnabled)

        val biometricSettings = BiometricSettingsRepository(context)
        biometricSettings.updateUserVerificationPolicy(UserVerificationPolicy.DISABLED)
        biometricSettings.updateAttestationBiometricPolicy(AttestationBiometricPolicy.NEVER)
        noteSettingsOfRun()
    }
}
