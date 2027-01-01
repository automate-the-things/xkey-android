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

import android.app.KeyguardManager
import android.content.Context
import android.os.UserManager
import android.provider.Settings
import android.util.Log
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.automatethethings.xkey.XKeyApplication
import com.automatethethings.xkey.XKeyTestRunner
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Seal on reboot, on an Android emulator only, in two runs with a reboot
 * between them. The instrumentation argument `appSealRebootPhase` picks the
 * run; without it the test is skipped, so a plain connected test run never
 * reaches it.
 *
 * ```
 * adb shell am instrument -w -e settings app -e appSealRebootPhase before \
 *   -e class com.automatethethings.xkey.ui.AppSealRebootInstrumentedTest \
 *   com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
 * adb reboot && adb wait-for-device
 * adb shell 'while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 1; done'
 * # Unlock the user: until the first unlock after a reboot the app's
 * # credential-encrypted storage is closed and the app cannot start.
 * adb shell input keyevent KEYCODE_WAKEUP
 * adb shell wm dismiss-keyguard
 * adb shell input text 1357
 * adb shell input keyevent KEYCODE_ENTER
 * adb shell am get-started-user-state 0   # RUNNING_UNLOCKED
 * adb shell am instrument -w -e settings app -e appSealRebootPhase after \
 *   -e class com.automatethethings.xkey.ui.AppSealRebootInstrumentedTest \
 *   com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
 * ```
 *
 * The first run sets a screen lock PIN, makes the keyring and turns seal on
 * reboot on. That setting has to outlast the run, hence `settings app`: by default
 * a run has settings of its own. Between the runs the device is unlocked with that PIN
 * ([AppSealInstrumentedTest.PIN]): the app is not direct-boot aware, so it
 * never starts before the first unlock. The second run checks the app started
 * sealed for the reboot, unseals with the PIN, then turns the setting off and
 * removes the PIN. When the unseal fails, it resets the keyring
 * ([AppSealInstrumentedTest.resetIfStillSealed]) before removing the PIN, so a
 * later run does not find the app sealed for good.
 */
@RunWith(AndroidJUnit4::class)
class AppSealRebootInstrumentedTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val keyguard = context.getSystemService(KeyguardManager::class.java)
    private val phase: String? = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)

    @Test
    fun beforeRebootTurnsSealOnRebootOn() {
        assumeTrue("runs only as the before phase", phase == PHASE_BEFORE)
        assumeTrue("runs on an emulator only", AppSealInstrumentedTest.isEmulator())
        assumeFalse("a screen lock is already set; it is never replaced", keyguard?.isDeviceSecure == true)
        shell("locksettings set-pin ${AppSealInstrumentedTest.PIN}")
        awaitCondition("the test PIN was not set") { keyguard?.isDeviceSecure == true }

        if (AppSealKeyring.installed() == null) {
            val bootCount = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
            val dir = File(context.noBackupFilesDir, XKeyApplication.APP_SEAL_DIR)
            AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { bootCount }))
        }
        assertTrue("the app has no keyring", AppSealKeyring.installed() != null)
        runBlocking { AppLockSettingsRepository(context).updateSealOnReboot(true) }
        awaitCondition("the app did not take the setting") { AppSeal.sealOnReboot }
    }

    @Test
    fun afterRebootTheAppStartsSealed() {
        assumeTrue("runs only as the after phase", phase == PHASE_AFTER)
        assumeTrue("runs on an emulator only", AppSealInstrumentedTest.isEmulator())
        assumeTrue(
            "the user is still locked after the reboot: unlock the device with the test PIN " +
                "(${AppSealInstrumentedTest.PIN}) before this phase, as the procedure above says",
            context.getSystemService(UserManager::class.java)?.isUserUnlocked == true,
        )
        XKeyTestRunner.keepAppUnlocked = false
        try {
            assertTrue("the app did not start sealed", AppSeal.isSealed)
            assertEquals(SealReason.REBOOT, AppSeal.state.reason)

            ActivityScenario.launch(UnsealActivity::class.java).use {
                val device = UiDevice.getInstance(instrumentation)
                val entry = AppSealInstrumentedTest.enterCredential(device, AppSealInstrumentedTest.PIN)
                assertNotNull(
                    "the credential screen did not show; windows: " +
                        AppSealInstrumentedTest.describeWindows(),
                    entry,
                )
                Log.i(TAG, "PIN entered through $entry")
                awaitCondition("the PIN did not unseal the app", PROMPT_TIMEOUT_MS) { !AppSeal.isSealed }
            }
        } finally {
            // Each step runs even when an earlier one fails, so the device and
            // the app are put back as far as they can be.
            runCatching { runBlocking { AppLockSettingsRepository(context).updateSealOnReboot(false) } }
                .onFailure { Log.w(TAG, "could not turn seal on reboot off", it) }
            XKeyTestRunner.keepAppUnlocked = true
            runCatching { AppLock.machine.unlocked() }
            runCatching { AppSealInstrumentedTest.resetIfStillSealed(context) }
                .onFailure { Log.w(TAG, "could not reset the app seal", it) }
            if (keyguard?.isDeviceSecure == true) shell("locksettings clear --old ${AppSealInstrumentedTest.PIN}")
        }
    }

    private fun shell(command: String) {
        instrumentation.uiAutomation.executeShellCommand(command).close()
    }

    private companion object {
        const val PHASE_ARGUMENT = "appSealRebootPhase"
        const val PHASE_BEFORE = "before"
        const val PHASE_AFTER = "after"
        const val TAG = "AppSealRebootTest"
        const val PROMPT_TIMEOUT_MS = 15_000L
    }
}
