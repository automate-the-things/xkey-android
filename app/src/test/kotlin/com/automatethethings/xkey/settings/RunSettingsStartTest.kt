// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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

package com.automatethethings.xkey.settings

import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.ContextWrapper
import com.automatethethings.xkey.XKeyApplication
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * The start of the app in a run of the device tests, with the app's own start code
 * and its own settings collector: [XKeyApplication] runs both in its onCreate, the
 * collector on a thread of its own, so either can be first.
 *
 * The app held a keyring and seal settings that are not the defaults before the
 * run. They decide that it starts sealed; after that the defaults are in force.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class RunSettingsStartTest {

    private val device: Application = RuntimeEnvironment.getApplication()
    private val run = RunSettings()
    private val context = RunSettingsContext(object : ContextWrapper(device.baseContext) {
        override fun getApplicationContext(): Context = app
    })
    private val app: Application = Instrumentation.newApplication(XKeyApplication::class.java, context)

    /** The store the process has for the app lock. It is made once, so each test takes it away and puts it back. */
    private val store = Class.forName("com.automatethethings.xkey.settings.AppLockSettingsKt")
        .getDeclaredField("appLockSettingsDataStore\$delegate").apply { isAccessible = true }.get(null)!!
        .let { delegate -> delegate to delegate.javaClass.getDeclaredField("INSTANCE").apply { isAccessible = true } }
    private val storeBefore = store.second.get(store.first)

    private val ownCopy = device.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE)
    private lateinit var ownValues: Map<String, *>

    @Before
    fun setUp() {
        forgetTheProcess()
        FakeAndroidKeyStore.install()
        store.second.set(store.first, null)

        // What an earlier process of the app left.
        val own = AppLockSettingsData(sealTimeoutHours = 7, sealOnReboot = true)
        AppSealStartupSettings(ownCopy).write(own.effective(null))
        ownValues = ownCopy.all.toMap()
        AppSeal.createAtLaunch(AppSealKeyring(File(device.noBackupFilesDir, XKeyApplication.APP_SEAL_DIR), { 0 }))
        forgetTheProcess()

        // What the runner does before the app's onCreate.
        context.useRun(run)
        run.bind(app, RunSettings.APP_STORES.filter { it.name == "app_lock_settings" })
    }

    @After
    fun tearDown() {
        store.second.set(store.first, storeBefore)
        forgetTheProcess()
        FakeAndroidKeyStore.clear()
    }

    private fun forgetTheProcess() {
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        EnterprisePolicyStoreHolder.resetForTest()
    }

    private fun call(name: String) {
        XKeyApplication::class.java.getDeclaredMethod(name).apply { isAccessible = true }.invoke(app)
    }

    private fun runTheStartCode() = call("startAppSeal")

    /** Starts the collector and waits for the last thing it does with the settings: to copy them. */
    private fun runTheCollector() {
        call("followAppLockSettings")
        val copy = AppSealStartupSettings(device.getSharedPreferences(run.startupCopyName, Context.MODE_PRIVATE))
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(60)
        while (copy.read() == null) {
            assertTrue("the collector did not copy the settings", System.nanoTime() < end)
            Thread.sleep(10)
        }
    }

    /** What the runner does once the app's onCreate has returned. */
    private fun endTheStart() = context.started(AppLockSettingsRepository(app))

    private fun assertDecidedByTheAppsOwnSettings() {
        assertTrue("the app starts sealed, as its own settings say", AppSeal.isSealed)
    }

    private fun assertDefaultsInForce() {
        assertEquals("seal timeout", null, AppSeal.sealTimeoutMs)
        assertFalse("seal on reboot", AppSeal.sealOnReboot)
        assertEquals("the app's own copy", ownValues, ownCopy.all)
        assertFalse("the app's own store", File(device.filesDir, "datastore").exists())
    }

    @Test
    fun `the defaults are in force after the start when the collector runs first`() {
        runTheCollector()
        runTheStartCode()
        assertDecidedByTheAppsOwnSettings()

        endTheStart()

        assertDefaultsInForce()
    }

    @Test
    fun `the defaults are in force after the start when the start code runs first`() {
        runTheStartCode()
        assertDecidedByTheAppsOwnSettings()

        endTheStart()
        assertDefaultsInForce()
        runTheCollector()

        assertDefaultsInForce()
    }

    @Test
    fun `the defaults are in force after the start when the collector runs between the two`() {
        runTheStartCode()
        runTheCollector()
        assertDecidedByTheAppsOwnSettings()

        endTheStart()

        assertDefaultsInForce()
    }

    @Test
    fun `a run with the app's own settings keeps them in force after the start`() {
        val ofTheApp = RunSettingsContext(device).apply { useApp() }
        AppSealStartupSettings(ofTheApp.getSharedPreferences(AppSealStartupSettings.PREFS_NAME, Context.MODE_PRIVATE))
            .read()!!.applyToSeal()

        ofTheApp.started(AppLockSettingsRepository(app))

        assertEquals("seal timeout", TimeUnit.HOURS.toMillis(7), AppSeal.sealTimeoutMs)
        assertTrue("seal on reboot", AppSeal.sealOnReboot)
    }
}
