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

import android.app.KeyguardManager
import android.content.Context
import android.os.UserManager
import android.util.Log
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.automatethethings.xkey.XKeyTestRunner
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.RunAppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.settings.SettingsOwner
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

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
 * sealed for the reboot, unseals with the PIN, then turns the setting off,
 * deletes the keyring and removes the PIN. When a keyring is still on disk then, the
 * PIN that opens it stays too, and the run fails and says why.
 *
 * Each phase first looks whether it may run at all, and fails before it changes
 * anything: without `settings app`; the first when the app holds a keyring, a
 * sealed record or the setting already; the second when the keyring is not the one
 * the first made, as its mark says ([RunAppSeal]).
 */
@RunWith(AndroidJUnit4::class)
class AppSealRebootInstrumentedTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val keyguard = context.getSystemService(KeyguardManager::class.java)
    private val phase: String? = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)
    private val settings by lazy { AppLockSettingsRepository(context) }
    private val seal = RunAppSeal(context, "AppSealRebootInstrumentedTest $PHASE_BEFORE")

    @Test
    fun beforeRebootTurnsSealOnRebootOn() {
        assumeTrue("runs only as the before phase", phase == PHASE_BEFORE)
        requireSettingsOfTheApp()
        assumeTrue("runs on an emulator only", AppSealInstrumentedTest.isEmulator())
        assumeFalse("a screen lock is already set; it is never replaced", keyguard?.isDeviceSecure == true)
        seal.requireNothingHeld()
        check(!runBlocking { settings.getSettings() }.sealOnReboot) {
            "The app already starts sealed. This test would turn that off, so it changed nothing"
        }
        shell("locksettings set-pin ${AppSealInstrumentedTest.PIN}")
        try {
            awaitCondition("the test PIN was not set") { keyguard?.isDeviceSecure == true }
            seal.create()
            runBlocking { settings.updateSealOnReboot(true) }
            awaitCondition("the app did not take the setting") { AppSeal.sealOnReboot }
        } catch (e: Throwable) {
            runCatching { putBack() }.onFailure(e::addSuppressed)
            throw e
        }
    }

    @Test
    fun afterRebootTheAppStartsSealed() {
        assumeTrue("runs only as the after phase", phase == PHASE_AFTER)
        requireSettingsOfTheApp()
        assumeTrue("runs on an emulator only", AppSealInstrumentedTest.isEmulator())
        assumeTrue(
            "the user is still locked after the reboot: unlock the device with the test PIN " +
                "(${AppSealInstrumentedTest.PIN}) before this phase, as the procedure above says",
            context.getSystemService(UserManager::class.java)?.isUserUnlocked == true,
        )
        check(seal.isOwn()) {
            "The app has no keyring that the $PHASE_BEFORE phase made, so this phase changed nothing. " +
                "Run the $PHASE_BEFORE phase first, as the procedure above says"
        }
        XKeyTestRunner.keepAppUnlocked = false
        val undoing = AutoCloseable {
            XKeyTestRunner.keepAppUnlocked = true
            AppSealInstrumentedTest.undo({ AppLock.machine.unlocked() }, { putBack() })
        }
        // A failure to put back is added to the failure of the test and does not replace it.
        undoing.use {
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
        }
    }

    private fun requireSettingsOfTheApp() {
        val owner = InstrumentationRegistry.getArguments().getString(SettingsOwner.ARGUMENT)
        check(SettingsOwner.of(owner) == SettingsOwner.APP) {
            "Seal on reboot has to outlast this run, so both phases need the instrumentation argument " +
                "-e ${SettingsOwner.ARGUMENT} app. Nothing was changed"
        }
    }

    /**
     * Undoes what the before phase did. Each step runs even when an earlier one
     * fails, so the device and the app are put back as far as they can be. The PIN
     * stays as long as a keyring is on disk.
     */
    private fun putBack() {
        AppSealInstrumentedTest.undo(
            { runBlocking { settings.updateSealOnReboot(false) } },
            {
                seal.putBack {
                    if (keyguard?.isDeviceSecure == true) {
                        shell("locksettings clear --old ${AppSealInstrumentedTest.PIN}")
                    }
                }
            },
        )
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
