// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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

package com.automatethethings.xkey.applock

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.room.Room
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockGate
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.ui.AppLockActivity
import com.automatethethings.xkey.ui.CoSignActivity
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.ui.FileOperationActivity
import com.automatethethings.xkey.ui.VerifiedMediaViewerActivity
import kotlinx.coroutines.job
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/**
 * The app lock covers the file, co-signing and media viewer screens as it
 * covers the key screens: [AppLockGate] hides their content while the app is
 * locked and starts the lock screen over them.
 *
 * The file and viewer screens finish at once without the file they are for,
 * so each screen here gets the intent that keeps it open, and every case
 * checks that it stayed open.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class MediaScreensLockTest {

    @get:Rule
    val folder = TemporaryFolder()

    private lateinit var app: Application
    private val controllers = mutableListOf<ActivityController<out Activity>>()

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        AppLock.resetForTest()
        app.registerActivityLifecycleCallbacks(AppLockGate)
    }

    @After
    fun tearDown() {
        controllers.toList().forEach(::close)
        app.unregisterActivityLifecycleCallbacks(AppLockGate)
        AppLock.resetForTest()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    // -----------------------------------------------------------------
    // The file screen
    // -----------------------------------------------------------------

    @Test
    fun theFileScreenResumedWhileLockedIsHiddenUnderTheLockScreen() = assertHiddenWhenResumedLocked(::fileScreen)

    @Test
    fun theFileScreenInFrontIsHiddenAtOnceByALock() = assertHiddenAtOnceByALock(::fileScreen)

    @Test
    fun theFileScreenShowsItsContentWhileUnlocked() = assertShownWhileUnlocked(::fileScreen)

    // -----------------------------------------------------------------
    // The co-signing screen
    // -----------------------------------------------------------------

    @Test
    fun theCoSignScreenResumedWhileLockedIsHiddenUnderTheLockScreen() = assertHiddenWhenResumedLocked(::coSignScreen)

    @Test
    fun theCoSignScreenInFrontIsHiddenAtOnceByALock() = assertHiddenAtOnceByALock(::coSignScreen)

    @Test
    fun theCoSignScreenShowsItsContentWhileUnlocked() = assertShownWhileUnlocked(::coSignScreen)

    // -----------------------------------------------------------------
    // The media viewer
    // -----------------------------------------------------------------

    @Test
    fun theViewerResumedWhileLockedIsHiddenUnderTheLockScreen() = assertHiddenWhenResumedLocked(::viewerScreen)

    @Test
    fun theViewerInFrontIsHiddenAtOnceByALock() = assertHiddenAtOnceByALock(::viewerScreen)

    @Test
    fun theViewerShowsItsContentWhileUnlocked() = assertShownWhileUnlocked(::viewerScreen)

    // -----------------------------------------------------------------
    // Cases
    // -----------------------------------------------------------------

    private fun assertHiddenWhenResumedLocked(open: () -> Activity) {
        assertTrue("the app starts locked", AppLock.machine.isLocked)
        lockScreenStarts()

        val activity = open()
        idleMain()

        assertFalse("the screen finished itself", activity.isFinishing)
        assertFalse("content visible while locked", contentVisible(activity))
        assertEquals("lock screen starts", 1, lockScreenStarts())
    }

    private fun assertHiddenAtOnceByALock(open: () -> Activity) {
        AppLock.machine.unlocked()
        val activity = open()
        idleMain()
        assertFalse("the screen finished itself", activity.isFinishing)
        assertTrue("content hidden while unlocked", contentVisible(activity))
        lockScreenStarts()

        AppLock.machine.lock(LockReason.ACTION)

        // Hidden before the main looper runs anything posted.
        assertFalse("content visible right after the lock", contentVisible(activity))
        idleMain()
        assertFalse("content visible while locked", contentVisible(activity))
        assertEquals("lock screen starts", 1, lockScreenStarts())
    }

    private fun assertShownWhileUnlocked(open: () -> Activity) {
        AppLock.machine.unlocked()
        lockScreenStarts()

        val activity = open()
        idleMain()

        assertFalse("the screen finished itself", activity.isFinishing)
        assertTrue("content hidden while unlocked", contentVisible(activity))
        val content = activity.findViewById<ViewGroup>(android.R.id.content)
        assertTrue("the screen has no content", content.childCount > 0)
        assertEquals("lock screen starts", 0, lockScreenStarts())
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private fun fileScreen(): Activity = launch(
        FileOperationActivity::class.java,
        Intent(app, FileOperationActivity::class.java)
            .setAction(Intent.ACTION_SEND)
            .putExtra(Intent.EXTRA_STREAM, Uri.parse("content://com.example.files/1"))
    )

    private fun coSignScreen(): Activity =
        launch(CoSignActivity::class.java, Intent(app, CoSignActivity::class.java))

    private fun viewerScreen(): Activity {
        val image = folder.newFile("photo.jpg").apply { writeText("not a picture") }
        return launch(
            VerifiedMediaViewerActivity::class.java,
            Intent(app, VerifiedMediaViewerActivity::class.java).setDataAndType(Uri.fromFile(image), "image/jpeg")
        )
    }

    private fun <A : Activity> launch(type: Class<A>, intent: Intent): A =
        Robolectric.buildActivity(type, intent).also { controllers += it }.setup().get()

    /** Lets the screen finish the reads it started, then takes it down, so none outlives the database. */
    private fun close(controller: ActivityController<out Activity>) {
        controllers -= controller
        val activity = controller.get()
        if (activity.isDestroyed) return
        MainLooperWait.until("${activity.javaClass.simpleName} never finished loading") {
            (activity as LifecycleOwner).lifecycleScope.coroutineContext.job.children.none { it.isActive }
        }
        controller.pause().stop().destroy()
        idleMain()
    }

    private fun idleMain() = shadowOf(Looper.getMainLooper()).idle()

    private fun contentVisible(activity: Activity): Boolean =
        activity.findViewById<View>(android.R.id.content).visibility == View.VISIBLE

    /** Every lock-screen start recorded since the last call, draining the rest. */
    private fun lockScreenStarts(): Int {
        var count = 0
        val shadow = shadowOf(app)
        while (true) {
            val intent: Intent = shadow.nextStartedActivity ?: return count
            if (intent.component?.className == AppLockActivity::class.java.name) count++
        }
    }
}
