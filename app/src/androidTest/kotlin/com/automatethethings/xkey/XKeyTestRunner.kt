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
package com.automatethethings.xkey

import android.app.Activity
import android.app.Application
import android.content.Context
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.util.Log
import android.view.WindowManager
import androidx.test.runner.AndroidJUnitRunner
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.settings.RunSettings
import com.automatethethings.xkey.settings.RunSettingsContext
import com.automatethethings.xkey.settings.SettingsOwner

/**
 * The instrumentation runner for the whole androidTest suite.
 *
 * The suite runs on emulators and on real, owner-used phones. A real phone left
 * alone for a long run sleeps after its screen-off timeout, locks behind its
 * keyguard and animates every window and dialog transition; Espresso then fails
 * with `NoActivityResumedException`, `RootViewWithoutFocusException` or an
 * "animations are enabled" `PerformException`, none of which says anything about
 * the app. This runner puts the device into a testable state before the first
 * test and puts it back after the last one:
 *
 * - the three animation scales are set to 0;
 * - the screen is woken, kept on while the device is powered
 *   (`stay_on_while_plugged_in`) and its screen-off timeout is raised;
 * - every activity of the app process shows over the keyguard, turns the screen
 *   on and keeps it on ([ShowOverKeyguard]). The keyguard itself is never
 *   dismissed or weakened.
 * - the app's own lock is kept open while [keepAppUnlocked] is set
 *   ([KeepAppUnlocked]), so the screens under test are not covered by the lock
 *   screen. A test of the lock itself clears it.
 *
 * Every value it changes is read first and written back in [finish], through
 * [SettingsGuard] and [DeviceSettings], which read back every write. The
 * originals are parked in `Settings.Global` under [SAVED_PREFIX] keys, and each
 * saved value stays until its restore has been read back, so a failed restore
 * or a run killed before [finish] (a crashed test
 * process, a pulled cable) is repaired by the next run instead of having its
 * zeroed values taken as the device's own.
 *
 * The app's settings are not written back, because a run does not touch them: it
 * keeps settings in files of its own ([RunSettings]), which start with the app's
 * defaults and are deleted at the end, or at the next start after a run that was
 * killed. The instrumentation argument `settings=app` turns that off, for a helper
 * that sets a setting of the app itself. The app's database, Keystore entries and
 * other files are the app's own in every run.
 */
class XKeyTestRunner : AndroidJUnitRunner() {

    private var restored = false

    private lateinit var app: Application
    private lateinit var appContext: RunSettingsContext
    private var runSettings: RunSettings? = null

    /**
     * Makes the app over a context that can redirect its start-up settings. The
     * arguments of the run are not known yet, so [onCreate] decides.
     */
    override fun newApplication(cl: ClassLoader?, className: String?, context: Context?): Application {
        appContext = RunSettingsContext(requireNotNull(context))
        return super.newApplication(cl, className, appContext).also { app = it }
    }

    /** Runs before the app's own onCreate, which already reads settings. */
    override fun onCreate(arguments: Bundle?) {
        val owner = SettingsOwner.of(arguments?.getString(SettingsOwner.ARGUMENT))
        if (!RunSettings.removeLeftovers(app)) Log.w(TAG, "could not delete all settings of earlier runs")
        when (owner) {
            SettingsOwner.APP -> appContext.useApp()
            SettingsOwner.RUN -> {
                val run = RunSettings().also { runSettings = it }
                // First the start-up copy: the repository of the app lock opens it.
                appContext.useRun(run)
                run.bind(app)
            }
        }
        super.onCreate(arguments)
    }

    /**
     * In its onCreate the app decides about its seal, by the settings it had before
     * the run. After that the settings of the run are in force.
     */
    override fun callApplicationOnCreate(app: Application) {
        super.callApplicationOnCreate(app)
        appContext.started(AppLockSettingsRepository(app))
    }

    override fun onStart() {
        runCatching { prepareDevice() }
            .onFailure { Log.w(TAG, "could not prepare the device; tests run as it is", it) }
        val app = targetContext.applicationContext as? Application
        app?.registerActivityLifecycleCallbacks(ShowOverKeyguard)
        app?.registerActivityLifecycleCallbacks(KeepAppUnlocked)
        super.onStart()
    }

    override fun finish(resultCode: Int, results: Bundle?) {
        restoreDevice()
        removeRunSettings()
        super.finish(resultCode, results)
    }

    override fun onDestroy() {
        restoreDevice()
        removeRunSettings()
        super.onDestroy()
    }

    private val guard by lazy {
        SettingsGuard(DeviceSettings(SettingsShell { shell(it) }), TESTING_VALUES) { message, error ->
            Log.w(TAG, message, error)
        }
    }

    private fun prepareDevice() {
        guard.prepare()
        shell("input keyevent KEYCODE_WAKEUP")
        shell("wm dismiss-keyguard") // only clears a swipe keyguard; a secure one stays
    }

    @Synchronized
    private fun restoreDevice() {
        if (restored) return
        restored = true
        guard.restore()
    }

    @Synchronized
    private fun removeRunSettings() {
        val run = runSettings ?: return
        runSettings = null
        if (!run.remove(app)) Log.w(TAG, "could not delete all settings of this run; the next run does")
    }

    /** Runs [command] as the shell user and returns its standard output. */
    private fun shell(command: String): String {
        val pfd = uiAutomation.executeShellCommand(command)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).use { stream ->
            stream.readBytes().toString(Charsets.UTF_8)
        }
    }

    /**
     * Shows every activity of the app process over the keyguard, turns the
     * screen on for it and keeps the screen on while it is in front. These
     * flags are set from the test process only; the release app never sees
     * them.
     */
    private object ShowOverKeyguard : Application.ActivityLifecycleCallbacks {
        override fun onActivityPreCreated(activity: Activity, savedInstanceState: Bundle?) {
            activity.setShowWhenLocked(true)
            activity.setTurnScreenOn(true)
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }

        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
            // Activities created before the callback existed still get the flags.
            onActivityPreCreated(activity, savedInstanceState)
        }

        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    /**
     * Opens the app's lock before each activity of the app process is created
     * and again when it starts (after an idle check that
     * may have locked), while [keepAppUnlocked] is set. Test side
     * only: the app has no switch that skips its lock.
     */
    private object KeepAppUnlocked : Application.ActivityLifecycleCallbacks {
        private fun unlock() {
            if (keepAppUnlocked) AppLock.machine.unlocked()
        }

        override fun onActivityPreCreated(activity: Activity, savedInstanceState: Bundle?) = unlock()
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityStarted(activity: Activity) = unlock()
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    companion object {
        private const val TAG = "XKeyTestRunner"

        /**
         * Whether the runner keeps the app unlocked (the default). A test of
         * the app lock sets it to false, and back to true when it ends.
         */
        @Volatile
        @JvmStatic
        var keepAppUnlocked = true

        /** Prefix of the `Settings.Global` keys holding the owner's values mid-run. */
        const val SAVED_PREFIX = SettingsGuard.SAVED_PREFIX

        /** Thirty minutes: long enough that the stay-on setting never races it. */
        private const val SCREEN_OFF_TIMEOUT_MS = 30 * 60 * 1000

        /** `BatteryManager.BATTERY_PLUGGED_AC | USB | WIRELESS | DOCK`. */
        private const val STAY_ON_ANY_POWER = 1 or 2 or 4 or 8

        private val TESTING_VALUES: Map<DeviceSetting, String> = linkedMapOf(
            DeviceSetting("global", "window_animation_scale") to "0",
            DeviceSetting("global", "transition_animation_scale") to "0",
            DeviceSetting("global", "animator_duration_scale") to "0",
            DeviceSetting("global", "stay_on_while_plugged_in") to STAY_ON_ANY_POWER.toString(),
            DeviceSetting("system", "screen_off_timeout") to SCREEN_OFF_TIMEOUT_MS.toString(),
        )
    }
}
