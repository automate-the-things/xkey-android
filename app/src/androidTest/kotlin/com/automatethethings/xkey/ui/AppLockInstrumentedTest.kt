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
import android.app.KeyguardManager
import android.content.Context
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.Espresso.openActionBarOverflowOrOptionsMenu
import androidx.test.espresso.NoMatchingViewException
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.automatethethings.xkey.R
import com.automatethethings.xkey.XKeyTestRunner
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockMachine
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import kotlinx.coroutines.runBlocking
import org.hamcrest.Matchers.allOf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app lock end to end, on the emulator: the app starts on the lock
 * screen; the device credential opens it; the Lock action and an idle
 * timeout lock it again.
 *
 * The credential step needs a screen lock PIN set on the emulator and passed
 * as the `appLockPin` instrumentation argument; without either it is skipped,
 * never failed. The idle step waits out a real minute: the clock is not faked.
 */
@RunWith(AndroidJUnit4::class)
class AppLockInstrumentedTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val settings = AppLockSettingsRepository(context)
    private var savedIdleTimeout = AppLockMachine.DEFAULT_IDLE_TIMEOUT_MINUTES
    private var scenario: ActivityScenario<MainActivity>? = null

    @Before
    fun setUp() {
        XKeyTestRunner.keepAppUnlocked = false
        savedIdleTimeout = runBlocking { settings.getSettings().idleTimeoutMinutes }
    }

    @After
    fun tearDown() {
        scenario?.close()
        runBlocking { settings.updateIdleTimeout(savedIdleTimeout) }
        awaitCondition("the idle timeout was not restored") {
            AppLock.machine.idleTimeoutMinutes == savedIdleTimeout
        }
        XKeyTestRunner.keepAppUnlocked = true
        AppLock.machine.unlocked()
    }

    @Test
    fun appStartsOnTheLockScreen() {
        AppLock.machine.lock(LockReason.ACTION)

        scenario = ActivityScenario.launch(MainActivity::class.java)

        awaitLockScreen()
        assertTrue(AppLock.machine.isLocked)
    }

    @Test
    fun deviceCredentialReachesMainActivity() {
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        assumeTrue("no screen lock is set on this device", keyguard?.isDeviceSecure == true)
        val pin = InstrumentationRegistry.getArguments().getString(PIN_ARGUMENT)
        assumeFalse("no $PIN_ARGUMENT argument was passed", pin.isNullOrEmpty())
        // An enrolled biometric would show its own prompt and wait for a person.
        assumeNoEnrolledStrongBiometric()
        AppLock.machine.lock(LockReason.ACTION)

        scenario = ActivityScenario.launch(MainActivity::class.java)
        awaitLockScreen()

        val device = UiDevice.getInstance(instrumentation)
        val field = device.wait(Until.findObject(By.res(SYSTEM_UI, CREDENTIAL_FIELD)), PROMPT_TIMEOUT_MS)
        assumeTrue("the credential prompt did not show its PIN field", field != null)
        field.text = pin
        device.pressEnter()

        awaitCondition("the device credential did not unlock the app", PROMPT_TIMEOUT_MS) {
            !AppLock.machine.isLocked
        }
        awaitResumed(MainActivity::class.java)
    }

    @Test
    fun lockActionReturnsToTheLockScreen() {
        AppLock.machine.unlocked()
        scenario = ActivityScenario.launch(MainActivity::class.java)
        awaitResumed(MainActivity::class.java)

        clickLockAction()

        awaitLockScreen()
        assertEquals(LockReason.ACTION, AppLock.machine.lockReason)
    }

    @Test
    fun idleTimeoutOfOneMinuteLocksOnResume() {
        runBlocking { settings.updateIdleTimeout(1) }
        awaitCondition("the stored idle timeout did not reach the lock") {
            AppLock.machine.idleTimeoutMinutes == 1
        }
        AppLock.machine.unlocked()
        val launched = ActivityScenario.launch(MainActivity::class.java)
        scenario = launched
        awaitResumed(MainActivity::class.java)

        launched.moveToState(Lifecycle.State.CREATED)
        Thread.sleep(IDLE_WAIT_MS)
        launched.moveToState(Lifecycle.State.RESUMED)

        awaitLockScreen()
        assertEquals(LockReason.IDLE, AppLock.machine.lockReason)
    }

    private fun awaitLockScreen() = awaitResumed(AppLockActivity::class.java)

    /** The toolbar shows the Lock action as an action when it fits, otherwise in the overflow. */
    private fun clickLockAction() {
        val inToolbar = try {
            onView(allOf(withId(R.id.action_lock), isDisplayed())).perform(click())
            true
        } catch (e: NoMatchingViewException) {
            false
        }
        if (!inToolbar) {
            openActionBarOverflowOrOptionsMenu(context)
            onView(withText(R.string.app_lock_action)).perform(click())
        }
    }

    private fun awaitResumed(type: Class<out Activity>) {
        awaitCondition("${type.simpleName} is not in front") {
            var resumed = false
            instrumentation.runOnMainSync {
                resumed = ActivityLifecycleMonitorRegistry.getInstance()
                    .getActivitiesInStage(Stage.RESUMED)
                    .any { type.isInstance(it) }
            }
            resumed
        }
    }

    private companion object {
        const val PIN_ARGUMENT = "appLockPin"
        const val SYSTEM_UI = "com.android.systemui"
        const val CREDENTIAL_FIELD = "lockPassword"
        const val PROMPT_TIMEOUT_MS = 15_000L

        /** One minute and a margin: the idle timeout passes for real. */
        const val IDLE_WAIT_MS = 65_000L
    }
}
