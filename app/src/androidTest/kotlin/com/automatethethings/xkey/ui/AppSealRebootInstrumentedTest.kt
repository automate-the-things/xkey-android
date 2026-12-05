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
import android.provider.Settings
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.automatethethings.xkey.XKeyApplication
import com.automatethethings.xkey.XKeyTestRunner
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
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
 * adb shell am instrument -w -e appSealRebootPhase before \
 *   -e class com.automatethethings.xkey.ui.AppSealRebootInstrumentedTest \
 *   com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
 * adb reboot && adb wait-for-device
 * adb shell am instrument -w -e appSealRebootPhase after \
 *   -e class com.automatethethings.xkey.ui.AppSealRebootInstrumentedTest \
 *   com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
 * ```
 *
 * The first run sets a screen lock PIN, makes the keyring and turns seal on
 * reboot on. The second run checks the app started sealed for the reboot,
 * unseals with the PIN, then turns the setting off and removes the PIN.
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
        XKeyTestRunner.keepAppUnlocked = false
        try {
            assertTrue("the app did not start sealed", AppSeal.isSealed)
            assertEquals(SealReason.REBOOT, AppSeal.state.reason)

            ActivityScenario.launch(UnsealActivity::class.java).use {
                val device = UiDevice.getInstance(instrumentation)
                val field = device.wait(Until.findObject(By.res(SYSTEM_UI, CREDENTIAL_FIELD)), PROMPT_TIMEOUT_MS)
                assertTrue("the credential screen did not show its PIN field", field != null)
                field.text = AppSealInstrumentedTest.PIN
                device.pressEnter()
                awaitCondition("the PIN did not unseal the app", PROMPT_TIMEOUT_MS) { !AppSeal.isSealed }
            }
        } finally {
            runBlocking { AppLockSettingsRepository(context).updateSealOnReboot(false) }
            XKeyTestRunner.keepAppUnlocked = true
            AppLock.machine.unlocked()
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
        const val SYSTEM_UI = "com.android.systemui"
        const val CREDENTIAL_FIELD = "lockPassword"
        const val PROMPT_TIMEOUT_MS = 15_000L
    }
}
