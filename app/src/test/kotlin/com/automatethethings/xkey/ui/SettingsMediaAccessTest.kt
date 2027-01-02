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

import android.Manifest
import android.app.Application
import android.app.NotificationManager
import android.content.ComponentName
import android.content.DialogInterface
import android.content.pm.PackageManager
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.media.CaptureType
import com.automatethethings.xkey.media.MediaAccess
import com.automatethethings.xkey.media.MediaSigningService
import com.automatethethings.xkey.settings.MediaSigningSettingsData
import com.automatethethings.xkey.settings.MediaSigningSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.ScreenWork
import com.google.android.material.materialswitch.MaterialSwitch
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog

/**
 * Turning "Auto-Sign Media" on asks for the media access it needs, and the
 * service starts only after the answer. What was refused is switched off and
 * explained; what keeps signing from working shows under the switch.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SettingsMediaAccessTest {

    private companion object {
        const val IMAGES = Manifest.permission.READ_MEDIA_IMAGES
        const val VIDEO = Manifest.permission.READ_MEDIA_VIDEO
        const val SELECTED = Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED
        const val NOTIFICATIONS = Manifest.permission.POST_NOTIFICATIONS
        const val MAX_WAIT_MS = 20_000L
    }

    private lateinit var app: Application
    private lateinit var repository: MediaSigningSettingsRepository
    private var controller: ActivityController<SettingsActivity>? = null

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        repository = MediaSigningSettingsRepository(app)
        // The store is per process: switching off also forgets an earlier test's pause.
        store(MediaSigningSettingsData(autoSignEnabled = false))
        shadowOf(app).denyPermissions(IMAGES, VIDEO, SELECTED, NOTIFICATIONS)
        ShadowDialog.reset()
    }

    @After
    fun tearDown() {
        try {
            controller?.let { runCatching { it.pause().stop().destroy() } }
            controller?.let { ScreenWork.awaitEnd(it.get()) }
            store(MediaSigningSettingsData(autoSignEnabled = false))
        } finally {
            XKeyDatabase.closeAndClear()
            FakeAndroidKeyStore.clear()
        }
    }

    // --- the permissions ---------------------------------------------------

    @Test
    fun theRequestNamesThePermissionsOfTheAndroidVersion() {
        fun request(sdk: Int, photos: Boolean = true, videos: Boolean = true) =
            MediaAccess.permissionsToRequest(sdk, photos, videos).toSet()

        for (sdk in listOf(28, 32)) {
            assertEquals("API $sdk", setOf(Manifest.permission.READ_EXTERNAL_STORAGE), request(sdk))
        }
        assertEquals(setOf(IMAGES, VIDEO, NOTIFICATIONS), request(33))
        assertEquals(setOf(IMAGES, VIDEO, SELECTED, NOTIFICATIONS), request(36))
        // Only what the types that are on need.
        assertEquals(setOf(IMAGES, NOTIFICATIONS), request(33, videos = false))
        assertEquals(setOf(VIDEO, SELECTED, NOTIFICATIONS), request(36, photos = false))
    }

    @Test
    fun aSelectionOfItemsIsPartialAccessFromApi34() {
        fun access(sdk: Int, vararg granted: String) =
            MediaAccess.access(sdk, CaptureType.PHOTO) { it in granted }

        assertEquals(MediaAccess.Level.FULL, access(28, Manifest.permission.READ_EXTERNAL_STORAGE))
        assertEquals(MediaAccess.Level.NONE, access(33, Manifest.permission.READ_EXTERNAL_STORAGE))
        assertEquals(MediaAccess.Level.NONE, access(33, SELECTED))
        assertEquals(MediaAccess.Level.PARTIAL, access(34, SELECTED))
        assertEquals(MediaAccess.Level.FULL, access(34, SELECTED, IMAGES))
        assertEquals("the other type's access", MediaAccess.Level.NONE, access(34, VIDEO))
    }

    // --- the answer --------------------------------------------------------

    @Test
    fun theServiceStartsOnlyAfterTheAccessIsGranted() {
        val activity = launch()

        autoSign(activity).performClick()

        val request = awaitRequest(activity)
        assertEquals(setOf(IMAGES, VIDEO, SELECTED, NOTIFICATIONS), request.requestedPermissions.toSet())
        assertTrue("the setting is saved before the answer", settings().autoSignEnabled)
        assertNull("the service must wait for the answer", startedService())

        answer(activity, IMAGES, VIDEO, SELECTED, NOTIFICATIONS)

        awaitServiceStart()
        assertTrue(settings().autoSignEnabled)
        assertNull("nothing was refused", ShadowDialog.getLatestDialog())
    }

    @Test
    fun withEverythingGrantedNothingIsAsked() {
        shadowOf(app).grantPermissions(IMAGES, VIDEO, SELECTED, NOTIFICATIONS)
        val activity = launch()

        autoSign(activity).performClick()

        awaitServiceStart()
        assertNull(shadowOf(activity).lastRequestedPermission)
    }

    @Test
    fun refusedNotificationsDoNotStopSigning() {
        val activity = launch()
        autoSign(activity).performClick()

        answer(activity, IMAGES, VIDEO, SELECTED)

        awaitServiceStart()
        assertTrue(settings().autoSignEnabled)
        assertNull(ShadowDialog.getLatestDialog())
    }

    @Test
    fun refusedAccessSwitchesAutoSignOffAndSaysWhy() {
        val activity = launch()
        autoSign(activity).performClick()

        answer(activity)

        val dialog = awaitDialog()
        assertEquals(app.getString(R.string.settings_media_access_refused_all), message(dialog))
        val settings = settings()
        assertFalse(settings.autoSignEnabled)
        assertTrue("the type switches stay", settings.signPhotos && settings.signVideos)
        assertFalse(autoSign(activity).isChecked)
        assertNull(startedService())

        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        idle()
        val opened = shadowOf(activity).nextStartedActivity
        assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, opened.action)
        assertEquals("package:${app.packageName}", opened.dataString)
    }

    @Test
    fun accessToSelectedItemsOnlyIsRefusedAndSaysWhatIsNeeded() {
        val activity = launch()
        autoSign(activity).performClick()

        answer(activity, SELECTED, NOTIFICATIONS)

        val message = message(awaitDialog())
        assertTrue(message, message.startsWith(app.getString(R.string.settings_media_access_refused_all)))
        assertTrue(message, message.endsWith(app.getString(R.string.settings_media_access_partial)))
        assertFalse(settings().autoSignEnabled)
        assertNull(startedService())
    }

    @Test
    fun oneRefusedTypeIsSwitchedOffAndTheOtherIsSigned() {
        val activity = launch()
        autoSign(activity).performClick()

        answer(activity, IMAGES, NOTIFICATIONS)

        awaitServiceStart()
        assertEquals(app.getString(R.string.settings_media_access_refused_videos), message(awaitDialog()))
        assertEquals(MediaSigningSettingsData(autoSignEnabled = true, signVideos = false), settings())
        assertTrue(switch(activity, R.string.settings_media_signing_photos).isChecked)
        assertFalse(switch(activity, R.string.settings_media_signing_videos).isChecked)
    }

    @Test
    fun aTypeSwitchedOnLaterAsksToo() {
        store(MediaSigningSettingsData(autoSignEnabled = true, signVideos = false))
        shadowOf(app).grantPermissions(IMAGES, NOTIFICATIONS)
        val activity = launch()

        switch(activity, R.string.settings_media_signing_videos).performClick()
        assertTrue(VIDEO in awaitRequest(activity).requestedPermissions)
        assertNull(startedService())
        answer(activity, IMAGES, VIDEO, SELECTED, NOTIFICATIONS)

        awaitServiceStart()
        assertEquals(MediaSigningSettingsData(autoSignEnabled = true), settings())
    }

    @Test
    fun anInterruptedRequestSwitchesNothingOff() {
        val activity = launch()
        autoSign(activity).performClick()
        val request = awaitRequest(activity)

        // What the system reports when it drops a request.
        activity.onRequestPermissionsResult(request.requestCode, emptyArray(), IntArray(0))

        awaitText(activity, R.string.settings_media_signing_status_access)
        settle()
        assertTrue(settings().autoSignEnabled)
        assertNull(ShadowDialog.getLatestDialog())
        assertNull(startedService())
    }

    @Test
    fun openingSettingsAsksForNothing() {
        store(MediaSigningSettingsData(autoSignEnabled = true))
        val activity = launch()

        awaitText(activity, R.string.settings_media_signing_status_access)
        settle()

        assertTrue(autoSign(activity).isChecked)
        assertNull(shadowOf(activity).lastRequestedPermission)
        assertNull(startedService())
    }

    // --- the status line ---------------------------------------------------

    @Test
    fun theFirstProblemIsShownAndNoneWhileSwitchedOff() {
        val on = MediaSigningSettingsData(autoSignEnabled = true)
        fun status(
            settings: MediaSigningSettingsData = on,
            pausedSince: Long? = 1L,
            notificationsOn: Boolean = false,
            photos: MediaAccess.Level = MediaAccess.Level.FULL,
            videos: MediaAccess.Level = MediaAccess.Level.FULL
        ) = mediaSigningStatus(settings, pausedSince, notificationsOn) {
            if (it == CaptureType.PHOTO) photos else videos
        }

        assertNull(status(on.copy(autoSignEnabled = false), photos = MediaAccess.Level.NONE))
        assertEquals(MediaSigningStatus.AccessMissing, status(videos = MediaAccess.Level.NONE))
        assertEquals(MediaSigningStatus.AccessMissing, status(photos = MediaAccess.Level.PARTIAL))
        assertEquals(
            "a type that is off needs no access",
            MediaSigningStatus.Paused(1L),
            status(on.copy(signVideos = false), videos = MediaAccess.Level.NONE)
        )
        assertEquals(MediaSigningStatus.Paused(1L), status())
        assertEquals(MediaSigningStatus.NotificationsOff, status(pausedSince = null))
        assertNull(status(pausedSince = null, notificationsOn = true))
    }

    @Test
    fun missingAccessIsShownAndATapAsksAgain() {
        store(MediaSigningSettingsData(autoSignEnabled = true))
        val activity = launch()

        awaitText(activity, R.string.settings_media_signing_status_access).performClick()

        assertTrue(IMAGES in awaitRequest(activity).requestedPermissions)
        answer(activity, IMAGES, VIDEO, SELECTED, NOTIFICATIONS)
        awaitServiceStart()
        await("the line to go") { statusLine(activity, R.string.settings_media_signing_status_access) == null }
    }

    @Test
    fun aPauseIsShownWhileItIsRecorded() {
        shadowOf(app).grantPermissions(IMAGES, VIDEO, SELECTED, NOTIFICATIONS)
        store(MediaSigningSettingsData(autoSignEnabled = true))
        val since = 1_767_000_000_000L
        val activity = launch()

        runBlocking { repository.pause(since) }

        val time = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(since))
        awaitText(activity, R.string.settings_media_signing_status_paused, time)

        runBlocking { repository.clearPause(since) }
        await("the line to go") { statusLine(activity, R.string.settings_media_signing_status_paused, time) == null }
    }

    @Test
    fun notificationsSwitchedOffAreShown() {
        shadowOf(app).grantPermissions(IMAGES, VIDEO, SELECTED, NOTIFICATIONS)
        store(MediaSigningSettingsData(autoSignEnabled = true))
        val notifications = shadowOf(app.getSystemService(NotificationManager::class.java))
        val activity = launch()
        settle()
        assertNull(statusLine(activity, R.string.settings_media_signing_status_notifications))

        // Switched off in the system's settings, while this screen is stopped.
        controller!!.pause().stop()
        notifications.setNotificationsEnabled(false)
        controller!!.restart().start().resume()

        awaitText(activity, R.string.settings_media_signing_status_notifications)
        notifications.setNotificationsEnabled(true)
    }

    // --- helpers -----------------------------------------------------------

    private fun store(settings: MediaSigningSettingsData) = runBlocking { repository.updateSettings(settings) }

    private fun settings() = runBlocking { repository.getSettings() }

    private fun launch(): SettingsActivity {
        val activity = Robolectric.buildActivity(SettingsActivity::class.java).setup()
            .also { controller = it }
            .get()
        val initializing = SettingsActivity::class.java.getDeclaredField("isInitializing").apply { isAccessible = true }
        await("the settings to load") { !initializing.getBoolean(activity) }
        return activity
    }

    /** The user's answer to the open request: exactly [granted]. */
    private fun answer(activity: SettingsActivity, vararg granted: String) {
        val request = awaitRequest(activity)
        shadowOf(app).grantPermissions(*granted)
        val results = request.requestedPermissions.map {
            if (it in granted) PackageManager.PERMISSION_GRANTED else PackageManager.PERMISSION_DENIED
        }
        activity.onRequestPermissionsResult(
            request.requestCode,
            request.requestedPermissions,
            results.toIntArray()
        )
    }

    private fun awaitRequest(activity: SettingsActivity): org.robolectric.shadows.ShadowActivity.PermissionsRequest {
        await("the permission request") { shadowOf(activity).lastRequestedPermission != null }
        return shadowOf(activity).lastRequestedPermission
    }

    private fun awaitServiceStart() {
        var started: ComponentName? = null
        await("the service start") { startedService()?.also { started = it } != null }
        assertEquals(ComponentName(app, MediaSigningService::class.java), started)
        idle()
    }

    private fun startedService(): ComponentName? = shadowOf(app).nextStartedService?.component

    private fun awaitDialog(): AlertDialog {
        await("the dialog") { ShadowDialog.getLatestDialog() != null }
        return ShadowDialog.getLatestDialog() as AlertDialog
    }

    private fun message(dialog: AlertDialog): String =
        dialog.findViewById<TextView>(android.R.id.message)!!.text.toString()

    private fun autoSign(activity: SettingsActivity) = switch(activity, R.string.settings_media_signing_auto)

    private fun switch(activity: SettingsActivity, title: Int): MaterialSwitch {
        val view = findText(activity.window.decorView, app.getString(title))
        assertNotNull("no switch ${app.getString(title)}", view)
        return view as MaterialSwitch
    }

    private fun awaitText(activity: SettingsActivity, text: Int, vararg args: Any): TextView {
        await(app.getString(text, *args)) { statusLine(activity, text, *args) != null }
        return statusLine(activity, text, *args)!!
    }

    private fun statusLine(activity: SettingsActivity, text: Int, vararg args: Any): TextView? =
        findText(activity.window.decorView, app.getString(text, *args))?.takeIf { it.visibility == View.VISIBLE }

    private fun findText(view: View, text: String): TextView? {
        if (view is TextView && view.text?.toString() == text) return view
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) findText(view.getChildAt(i), text)?.let { return it }
        }
        return null
    }

    private fun idle() = shadowOf(Looper.getMainLooper()).idle()

    /** Gives something that must not happen the time to happen. */
    private fun settle() {
        val end = System.currentTimeMillis() + 500
        while (System.currentTimeMillis() < end) {
            idle()
            Thread.sleep(10)
        }
    }

    private fun await(what: String, done: () -> Boolean) {
        val deadline = System.currentTimeMillis() + MAX_WAIT_MS
        while (true) {
            idle()
            if (done()) return
            if (System.currentTimeMillis() > deadline) throw AssertionError("$what: not within $MAX_WAIT_MS ms")
            Thread.sleep(10)
        }
    }
}
