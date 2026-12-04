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

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.Espresso.openActionBarOverflowOrOptionsMenu
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.automatethethings.xkey.R
import com.automatethethings.xkey.XKeyApplication
import com.automatethethings.xkey.XKeyTestRunner
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.Request
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.Response
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The app seal end to end, on an Android emulator only: the test sets a
 * screen lock PIN in its setup and removes it after, which it never does on
 * a phone (it skips unless the device is an emulator with no screen lock).
 *
 * Seal from the app bar, a paired request is refused with "App is sealed",
 * unseal with the PIN on the system credential screen through UiAutomator,
 * and the same request then succeeds.
 */
@RunWith(AndroidJUnit4::class)
class AppSealInstrumentedTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private var scenario: ActivityScenario<MainActivity>? = null
    private var pinSet = false

    @Before
    fun setUp() {
        assumeTrue("runs on an emulator only", isEmulator())
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        assumeFalse("a screen lock is already set; it is never replaced", keyguard?.isDeviceSecure == true)
        shell("locksettings set-pin $PIN")
        pinSet = true
        awaitCondition("the test PIN was not set") { keyguard?.isDeviceSecure == true }
        XKeyTestRunner.keepAppUnlocked = false
        ensureUnsealedKeyring()
    }

    @After
    fun tearDown() {
        scenario?.close()
        XKeyTestRunner.keepAppUnlocked = true
        AppLock.machine.unlocked()
        if (pinSet) shell("locksettings clear --old $PIN")
    }

    @Test
    fun sealRefusesRequestsUntilTheCredentialUnseals() {
        val handler = RequestHandler(
            context = context,
            keystoreManager = KeystoreManager(context),
            biometricLauncher = null,
            sessionAuthManager = SessionAuthManager()
        )
        assertNull("served before the seal", call(handler).error)

        AppLock.machine.unlocked()
        scenario = ActivityScenario.launch(MainActivity::class.java)
        awaitResumed(MainActivity::class.java)
        openActionBarOverflowOrOptionsMenu(context)
        onView(withText(R.string.app_seal_action)).perform(click())
        onView(withText(R.string.app_seal_confirm_button)).perform(click())

        awaitResumed(UnsealActivity::class.java)
        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.ACTION, AppSeal.state.reason)
        val refused = call(handler).error
        assertEquals(ErrorCodes.OPERATION_DENIED, refused?.code)
        assertEquals("App is sealed", refused?.message)

        val device = UiDevice.getInstance(instrumentation)
        val field = device.wait(Until.findObject(By.res(SYSTEM_UI, CREDENTIAL_FIELD)), PROMPT_TIMEOUT_MS)
        assumeTrue("the credential screen did not show its PIN field", field != null)
        field.text = PIN
        device.pressEnter()

        awaitCondition("the PIN did not unseal the app", PROMPT_TIMEOUT_MS) { !AppSeal.isSealed }
        assertTrue(!AppLock.machine.isLocked)
        assertNull("refused after the unseal", call(handler).error)
    }

    /**
     * The app started before the test's PIN existed, so it made no keyring;
     * make it now, as a start with a screen lock does.
     */
    private fun ensureUnsealedKeyring() {
        if (AppSealKeyring.installed() == null) {
            val bootCount = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
            val dir = File(context.noBackupFilesDir, XKeyApplication.APP_SEAL_DIR)
            AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { bootCount }))
        }
        assumeTrue("the app has no keyring", AppSealKeyring.installed() != null)
        assumeFalse("the app is already sealed", AppSeal.isSealed)
    }

    private fun call(handler: RequestHandler): Response =
        runBlocking { handler.handleRequest(Request(1, "getInfo", null)) }

    private fun awaitResumed(type: Class<out Activity>) {
        awaitCondition("${type.simpleName} is not in front", PROMPT_TIMEOUT_MS) {
            var resumed = false
            instrumentation.runOnMainSync {
                resumed = ActivityLifecycleMonitorRegistry.getInstance()
                    .getActivitiesInStage(Stage.RESUMED)
                    .any { type.isInstance(it) }
            }
            resumed
        }
    }

    private fun shell(command: String) {
        instrumentation.uiAutomation.executeShellCommand(command).close()
    }

    companion object {
        const val PIN = "1357"
        private const val SYSTEM_UI = "com.android.systemui"
        private const val CREDENTIAL_FIELD = "lockPassword"
        private const val PROMPT_TIMEOUT_MS = 15_000L

        /** True on the Android emulator, never on a phone. */
        fun isEmulator(): Boolean =
            Build.HARDWARE == "ranchu" || Build.HARDWARE == "goldfish" ||
                Build.PRODUCT.startsWith("sdk_") || Build.FINGERPRINT.startsWith("generic")
    }
}
