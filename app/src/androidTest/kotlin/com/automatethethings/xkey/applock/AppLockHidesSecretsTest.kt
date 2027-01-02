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

package com.automatethethings.xkey.applock

import android.app.Activity
import android.content.Context
import android.view.View
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import com.automatethethings.xkey.R
import com.automatethethings.xkey.XKeyTestRunner
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.oath.OathRepository
import com.automatethethings.xkey.oath.OathSecretManager
import com.automatethethings.xkey.password.PasswordRecord
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.OathActivity
import com.automatethethings.xkey.ui.PasswordManagementActivity
import com.automatethethings.xkey.ui.awaitCondition
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

/**
 * While the app is locked no OATH account or password entry is on screen, on
 * the emulator: a secret screen opened while locked shows the lock screen
 * and none of its content, and a lock while a secret screen is in front
 * hides its content and shows the lock screen.
 *
 * The suite seeds one OATH credential and one password record with unique
 * names, looks for those names on screen with UI Automator, and deletes both
 * in @After.
 */
@RunWith(AndroidJUnit4::class)
class AppLockHidesSecretsTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val database = XKeyDatabase.getInstance(context)
    private val oath = OathRepository(database.oathCredentialDao(), OathSecretManager())
    private val passwords = PasswordRepository(database.passwordDao())

    private val suffix = UUID.randomUUID().toString().take(8)
    private val oathAccount = "LockHideOath-$suffix"
    private val passwordName = "LockHidePwd-$suffix"
    private val passwordId = "lock-hide-$suffix"
    private var oathId: String? = null
    private var scenario: ActivityScenario<out Activity>? = null

    @Before
    fun setUp() {
        XKeyTestRunner.keepAppUnlocked = false
        runBlocking {
            oathId = oath.addCredential(
                issuer = OATH_ISSUER,
                accountName = oathAccount,
                secret = OATH_SECRET.toByteArray(Charsets.US_ASCII)
            )
            passwords.upsert(
                PasswordRecord(
                    passwordId = passwordId,
                    name = passwordName,
                    title = passwordName,
                    username = "lock-hide-user",
                    password = "lock-hide-secret",
                    url = null,
                    source = "local"
                )
            )
        }
    }

    @After
    fun tearDown() {
        scenario?.close()
        XKeyTestRunner.keepAppUnlocked = true
        AppLock.machine.unlocked()
        instrumentation.runOnMainSync {
            ActivityLifecycleMonitorRegistry.getInstance()
                .getActivitiesInStage(Stage.RESUMED)
                .filterIsInstance<AppLockActivity>()
                .forEach { it.finish() }
        }
        runBlocking {
            oathId?.let { oath.deleteCredential(it) }
            passwords.delete(passwordId)
        }
    }

    // -----------------------------------------------------------------
    // Opened while locked
    // -----------------------------------------------------------------

    @Test
    fun oathScreenOpenedWhileLockedShowsOnlyTheLockScreen() {
        AppLock.machine.lock(LockReason.ACTION)

        scenario = ActivityScenario.launch(OathActivity::class.java)

        awaitLockScreen()
        assertNotOnScreen(oathAccount)
        assertContentHidden(OathActivity::class.java)
    }

    @Test
    fun passwordScreenOpenedWhileLockedShowsOnlyTheLockScreen() {
        AppLock.machine.lock(LockReason.ACTION)

        scenario = ActivityScenario.launch(PasswordManagementActivity::class.java)

        awaitLockScreen()
        assertNotOnScreen(passwordName)
        assertContentHidden(PasswordManagementActivity::class.java)
    }

    // -----------------------------------------------------------------
    // Locked while in front
    // -----------------------------------------------------------------

    @Test
    fun lockWhileTheOathScreenIsInFrontHidesItsAccounts() {
        AppLock.machine.unlocked()
        scenario = ActivityScenario.launch(OathActivity::class.java)
        awaitOnScreen(oathAccount)

        instrumentation.runOnMainSync { AppLock.machine.lock(LockReason.ACTION) }

        awaitLockScreen()
        assertNotOnScreen(oathAccount)
        assertContentHidden(OathActivity::class.java)
    }

    @Test
    fun lockWhileThePasswordScreenIsInFrontHidesItsEntries() {
        AppLock.machine.unlocked()
        scenario = ActivityScenario.launch(PasswordManagementActivity::class.java)
        awaitOnScreen(passwordName)

        instrumentation.runOnMainSync { AppLock.machine.lock(LockReason.ACTION) }

        awaitLockScreen()
        assertNotOnScreen(passwordName)
        assertContentHidden(PasswordManagementActivity::class.java)
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private fun awaitLockScreen() {
        awaitCondition("the lock screen is not in front") {
            var resumed = false
            instrumentation.runOnMainSync {
                resumed = ActivityLifecycleMonitorRegistry.getInstance()
                    .getActivitiesInStage(Stage.RESUMED)
                    .any { it is AppLockActivity }
            }
            resumed
        }
        val title = context.getString(R.string.app_lock_title)
        awaitCondition("the lock screen title is not on screen") {
            device.findObject(By.text(title)) != null
        }
    }

    private fun awaitOnScreen(text: String) {
        awaitCondition("\"$text\" is not on screen") {
            device.findObject(By.textContains(text)) != null
        }
    }

    private fun assertNotOnScreen(text: String) {
        device.waitForIdle()
        assertNull("\"$text\" is on screen while locked", device.findObject(By.textContains(text)))
    }

    /** Every live instance of [type] has its content view hidden. */
    private fun assertContentHidden(type: Class<out Activity>) {
        var visible = false
        instrumentation.runOnMainSync {
            val monitor = ActivityLifecycleMonitorRegistry.getInstance()
            visible = Stage.values()
                .filter { it != Stage.DESTROYED }
                .flatMap { monitor.getActivitiesInStage(it) }
                .filter { type.isInstance(it) }
                .any { it.findViewById<View>(android.R.id.content).visibility == View.VISIBLE }
        }
        assertFalse("${type.simpleName} content is visible while locked", visible)
    }

    private companion object {
        const val OATH_ISSUER = "LockHideIssuer"
        const val OATH_SECRET = "12345678901234567890"
    }
}
