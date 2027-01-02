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

package com.automatethethings.xkey.media

import android.app.Activity
import android.app.Application
import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.Service
import android.content.ComponentName
import android.content.ContentUris
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockGate
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Capture
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Companion.IMAGES
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Companion.VIDEOS
import io.mockk.verify
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowPowerManager
import java.io.File

/**
 * What [MediaSigningService] does when the system takes its foreground away,
 * at the daily time limit or by refusing a start: it pauses, and signs what
 * it missed once it runs again.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class MediaSigningServiceTimeoutTest {

    private companion object {
        const val HOUR_MS = 60 * 60 * 1000L
        const val TEN_MINUTES_MS = 10 * 60 * 1000L
    }

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var fixture: MediaSigningServiceFixture
    private var seed = 0

    /** How far the service's clock is ahead of the system's. */
    @Volatile
    private var aheadMs = 0L

    private fun now(): Long = System.currentTimeMillis() + aheadMs

    @Before
    fun setUp() {
        fixture = MediaSigningServiceFixture(tempFolder.newFolder("media"))
        fixture.setUp()
        MediaSigningService.clock = ::now
    }

    @After
    fun tearDown() {
        AppLock.resetForTest()
        fixture.tearDown()
        MediaSigningService.clock = System::currentTimeMillis
    }

    private fun startAndSettle() {
        fixture.start()
        fixture.awaitSigning()
    }

    private fun photo(): Capture =
        fixture.addCapture(IMAGES, "IMG_${++seed}.png", MediaSigningServiceFixture.png(seed), "image/png")

    private fun jpeg(): Capture =
        fixture.addCapture(IMAGES, "IMG_${++seed}.jpg", MediaSigningServiceFixture.jpeg(), "image/jpeg")

    private fun video(): Capture =
        fixture.addCapture(VIDEOS, "VID_${++seed}.mp4", MediaSigningServiceFixture.video(seed), "video/mp4")

    private fun assertSignedOnce(capture: Capture) {
        assertNotNull("${capture.file.name} must be signed", XmpMetadataHelper.readSignature(capture.file.path))
        verify(exactly = 1) { AuditLogger.logMediaAutoSigned(any(), any(), capture.uri.toString()) }
    }

    private fun refusal() = ForegroundServiceStartNotAllowedException("Time limit already exhausted")

    /** Resumes an ordinary screen through the app lock's gate. */
    private fun bringAppToForeground() {
        val activity = Robolectric.buildActivity(Activity::class.java).get()
        AppLockGate.onActivityResumed(activity)
        AppLockGate.onActivityPaused(activity)
    }

    /** The service start requested since the last call, if one comes within a moment. */
    private fun requestedStart(): ComponentName? {
        val deadline = System.currentTimeMillis() + 500
        while (System.currentTimeMillis() < deadline) {
            shadowOf(fixture.app).nextStartedService?.let { return it.component }
            Thread.sleep(10)
        }
        return null
    }

    // -------------------------------------------------------------------------
    // The daily limit
    // -------------------------------------------------------------------------

    @Test
    fun `the time limit stops the service and leaves signing paused but switched on`() {
        startAndSettle()
        val service = fixture.service
        val before = System.currentTimeMillis()

        service.onTimeout(1, 1)

        assertTrue("the service must stop itself", shadowOf(service).isStoppedBySelf)
        assertTrue("the foreground notification must go", shadowOf(service).isForegroundStopped)
        assertTrue(fixture.observers(IMAGES).isEmpty())
        assertTrue(fixture.observers(VIDEOS).isEmpty())
        assertFalse("the wake lock must be released", ShadowPowerManager.getLatestWakeLock()!!.isHeld)

        assertTrue("the pause must not start later than the limit", fixture.awaitPaused() <= before)
        val notification = fixture.pausedNotification()!!
        assertEquals("media_signing_channel", notification.channelId)
        assertEquals("dismissible", 0, notification.flags and Notification.FLAG_ONGOING_EVENT)
        assertEquals("Media Signing Paused", notification.extras.getString(Notification.EXTRA_TITLE))
        assertTrue(runBlocking { fixture.settingsStore.getSettings() }.autoSignEnabled)
    }

    @Test
    fun `captures made during the pause are signed exactly once after the resume`() {
        startAndSettle()
        val observer = fixture.observers(IMAGES).single()
        fixture.timeOut()
        val photo = photo()
        val video = video()
        fixture.fire(observer, photo.uri)
        fixture.assertUnsigned(photo)
        fixture.assertUnsigned(video)

        startAndSettle()

        assertSignedOnce(photo)
        assertSignedOnce(video)
        assertNull("the pause must be over", fixture.pausedSince())
        assertNull("the paused notification must go", fixture.pausedNotification())

        // The change event of a capture the catch-up already took.
        fixture.deliver(photo.uri)
        startAndSettle()
        assertSignedOnce(photo)
        assertEquals(2, fixture.signCalls.size)
    }

    @Test
    fun `a capture in flight at the limit is signed after the resume`() {
        startAndSettle()
        val photo = photo()
        fixture.observers(IMAGES).single().onChange(false, photo.uri)

        fixture.timeOut()
        fixture.assertUnsigned(photo)
        assertTrue("the pause must cover it", fixture.pausedSince()!! <= photo.addedAt)

        startAndSettle()
        assertSignedOnce(photo)
    }

    @Test
    fun `a pause reaches back to the oldest capture in flight`() {
        startAndSettle()
        val photo = photo()
        fixture.observers(IMAGES).single().onChange(false, photo.uri)
        // Models a job that has run for an hour.
        @Suppress("UNCHECKED_CAST")
        val jobs = MediaSigningService::class.java.getDeclaredField("signingJobs")
            .apply { isAccessible = true }.get(fixture.service) as MutableMap<Any, Long>
        val arrived = System.currentTimeMillis() - HOUR_MS
        jobs.keys.forEach { jobs[it] = arrived }

        fixture.timeOut()

        assertTrue(fixture.pausedSince()!! <= arrived)
    }

    @Test
    fun `a recording that began before the pause and ended in it is signed`() {
        startAndSettle()
        fixture.timeOut()
        val recording = video().apply { addedAt = System.currentTimeMillis() - HOUR_MS }

        startAndSettle()

        assertSignedOnce(recording)
    }

    @Test
    fun `the catch-up leaves captures from before the pause alone`() {
        startAndSettle()
        val old = photo().apply { addedAt -= HOUR_MS; modifiedAt = addedAt }
        fixture.timeOut()

        startAndSettle()

        fixture.assertUnsigned(old)
    }

    @Test
    fun `the catch-up does not sign a signed capture again`() {
        startAndSettle()
        val photo = photo()
        val jpeg = jpeg()
        fixture.deliver(photo.uri)
        fixture.deliver(jpeg.uri)
        fixture.timeOut()
        assertTrue("both must be in the catch-up's range", fixture.pausedSince()!! <= photo.addedAt)

        startAndSettle()

        assertSignedOnce(photo)
        assertSignedOnce(jpeg)
        assertEquals(2, fixture.signCalls.size)
    }

    @Test
    fun `the catch-up does not sign again a capture whose signature is in the private store`() {
        XmpMetadataHelper.privateStore = PrivateSignatureStore(File(tempFolder.root, "private"))
        try {
            startAndSettle()
            val jpeg = fixture.addCapture(
                IMAGES, "IMG_${++seed}.jpg", MediaSigningServiceFixture.jpeg(), "image/jpeg", withPath = false
            ).apply { writable = false }
            fixture.deliver(jpeg.uri)
            assertNotNull(
                "the private store must hold the signature",
                XmpMetadataHelper.readSignatureFromUri(fixture.resolver, jpeg.uri, "image/jpeg")
            )
            assertEquals(1, fixture.signCalls.size)
            fixture.timeOut()

            startAndSettle()

            assertEquals(1, fixture.signCalls.size)
        } finally {
            XmpMetadataHelper.privateStore = null
        }
    }

    @Test
    fun `a sidecar that cannot be read does not hide a signature in the private store`() {
        XmpMetadataHelper.privateStore = PrivateSignatureStore(File(tempFolder.root, "private"))
        try {
            startAndSettle()
            val photo = photo()
            // A directory in the sidecar's place: the signer cannot write it, and no read gets a signature.
            assertTrue(File(XmpMetadataHelper.getSidecarPath(photo.file.path)).mkdir())
            fixture.deliver(photo.uri)
            assertNotNull(
                "the private store must hold the signature",
                XmpMetadataHelper.readSignatureFromUri(fixture.resolver, photo.uri, "image/png")
            )
            assertEquals(1, fixture.signCalls.size)
            fixture.timeOut()

            startAndSettle()

            assertEquals(1, fixture.signCalls.size)
        } finally {
            XmpMetadataHelper.privateStore = null
        }
    }

    @Test
    fun `the catch-up respects photo signing switched off`() {
        startAndSettle()
        fixture.timeOut()
        fixture.settings = fixture.settings.copy(signPhotos = false)
        val photo = photo()
        val video = video()

        startAndSettle()

        fixture.assertUnsigned(photo)
        assertSignedOnce(video)
    }

    @Test
    fun `the catch-up respects video signing switched off`() {
        startAndSettle()
        fixture.timeOut()
        fixture.settings = fixture.settings.copy(signVideos = false)
        val photo = photo()
        val video = video()

        startAndSettle()

        fixture.assertUnsigned(video)
        assertSignedOnce(photo)
    }

    @Test
    fun `the catch-up goes past its first page`() {
        startAndSettle()
        fixture.timeOut()
        val signed = ContentAuthenticityData(
            contentHash = "00",
            signatures = listOf(SignatureEntry("ab", "Other", "ES256", "AA==", "2026-01-01T00:00:00Z", SignerRole.CREATOR))
        )
        repeat(200) { photo().let { XmpMetadataHelper.writeSignature(it.file.path, signed) } }
        val last = photo()

        startAndSettle()

        assertSignedOnce(last)
        assertEquals(1, fixture.signCalls.size)
    }

    @Test
    fun `a catch-up that cannot read MediaStore keeps the pause for the next start`() {
        startAndSettle()
        fixture.timeOut()
        val photo = photo()
        MediaSigningServiceFixture.collectionsReadable = false
        startAndSettle()
        assertNotNull("nothing was caught up", fixture.pausedSince())

        MediaSigningServiceFixture.collectionsReadable = true
        startAndSettle()

        assertSignedOnce(photo)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a second limit before the catch-up keeps the first pause`() {
        startAndSettle()
        fixture.timeOut()
        val first = fixture.pausedSince()
        MediaSigningServiceFixture.collectionsReadable = false
        startAndSettle()

        fixture.timeOut()

        assertEquals(first, fixture.pausedSince())
    }

    // -------------------------------------------------------------------------
    // Captures that cannot be signed yet
    // -------------------------------------------------------------------------

    @Test
    fun `one unreadable capture keeps the pause and is signed once it becomes readable`() {
        startAndSettle()
        fixture.timeOut()
        val captures = List(6) { photo() } + video()
        val broken = captures[2].apply { readable = false }

        startAndSettle()

        (captures - broken).forEach(::assertSignedOnce)
        fixture.assertUnsigned(broken)
        assertNotNull("a capture is still unsigned", fixture.pausedSince())

        // Nothing changed: the next start tries it again without listing MediaStore again.
        startAndSettle()
        assertNotNull(fixture.pausedSince())
        assertEquals(1, MediaSigningServiceFixture.queries[IMAGES])
        assertEquals(1, MediaSigningServiceFixture.queries[VIDEOS])

        broken.readable = true
        startAndSettle()

        captures.forEach(::assertSignedOnce)
        assertEquals(captures.size, fixture.signCalls.size)
        assertNull("nothing is left", fixture.pausedSince())
    }

    @Test
    fun `a pause reaches back to a capture that could not be signed`() {
        startAndSettle()
        val broken = photo().apply { readable = false }
        fixture.deliver(broken.uri)
        fixture.ageUnfinished(HOUR_MS)
        // A repeated event keeps the first time.
        fixture.deliver(broken.uri)
        val later = photo()
        fixture.deliver(later.uri)
        assertSignedOnce(later)

        fixture.timeOut()

        assertTrue(
            "the pause must cover the unsigned capture",
            fixture.pausedSince()!! <= System.currentTimeMillis() - HOUR_MS
        )
        broken.readable = true
        startAndSettle()
        assertSignedOnce(broken)
        assertSignedOnce(later)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `an event for the bare collection URI does not hold the progress back`() {
        startAndSettle()
        photo()
        fixture.deliver(IMAGES)
        fixture.ageUnfinished(HOUR_MS)

        fixture.timeOut()

        assertTrue(fixture.pausedSince()!! > System.currentTimeMillis() - HOUR_MS)
    }

    @Test
    fun `the pause ends when the unreadable capture is deleted`() {
        startAndSettle()
        fixture.timeOut()
        val broken = photo().apply { readable = false }
        startAndSettle()
        assertNotNull(fixture.pausedSince())

        MediaSigningServiceFixture.captures.remove(broken.uri)
        startAndSettle()

        assertNull(fixture.pausedSince())
        assertTrue(fixture.signCalls.isEmpty())
    }

    /** A photo made at the service's time. */
    private fun photoNow(): Capture = photo().apply { addedAt = now(); modifiedAt = addedAt }

    /** A photo made at the service's time whose event arrives while MediaStore shows no row for it. */
    private fun deliverHidden(): Capture = photoNow().also {
        MediaSigningServiceFixture.captures.remove(it.uri)
        fixture.deliver(it.uri)
        fixture.assertUnsigned(it)
    }

    private fun signedUpTo(): Long = runBlocking { checkNotNull(fixture.settingsStore.signedUpTo()) }

    /** A capture without a row at first becomes visible after [end] stopped the service. */
    private fun assertHiddenCaptureIsSignedAfter(end: () -> Unit) {
        startAndSettle()
        aheadMs += TEN_MINUTES_MS
        val hidden = deliverHidden()
        aheadMs += TEN_MINUTES_MS
        val later = photoNow()
        fixture.deliver(later.uri)
        assertSignedOnce(later)

        end()
        MediaSigningServiceFixture.captures[hidden.uri] = hidden
        startAndSettle()

        assertSignedOnce(hidden)
        assertSignedOnce(later)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a capture that becomes visible in a pause is signed`() =
        assertHiddenCaptureIsSignedAfter { fixture.timeOut() }

    @Test
    fun `a capture that becomes visible after the process died is signed`() =
        assertHiddenCaptureIsSignedAfter { fixture.destroy() }

    @Test
    fun `a capture that is still not visible in a catch-up is signed later`() =
        assertHiddenCaptureIsSignedAfter {
            startAndSettle()
            assertNull("a capture without a row must not keep the pause", fixture.pausedSince())
            fixture.destroy()
        }

    @Test
    fun `a deleted capture holds the progress back for a bounded time and restarts nothing`() {
        startAndSettle()
        aheadMs += TEN_MINUTES_MS
        deliverHidden()
        val arrived = now()
        aheadMs += TEN_MINUTES_MS
        fixture.deliver(photoNow().uri)
        assertTrue("it may still become visible", signedUpTo() <= arrived)

        startAndSettle()
        assertNull("it must not keep the pause", fixture.pausedSince())
        assertTrue("it may still become visible", signedUpTo() <= arrived)
        MediaSigningService.resumeIfPaused(fixture.app)
        assertNull("nothing to resume", requestedStart())

        aheadMs += MediaSigningService.MISSING_ROW_MS
        fixture.deliver(photoNow().uri)
        assertTrue("it counts as deleted", signedUpTo() > arrived)
        fixture.timeOut()
        assertTrue(fixture.pausedSince()!! > arrived)
        startAndSettle()
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a capture that counted as deleted is signed when an event says it is there`() {
        startAndSettle()
        val hidden = deliverHidden()
        aheadMs += MediaSigningService.MISSING_ROW_MS
        fixture.deliver(hidden.uri)

        MediaSigningServiceFixture.captures[hidden.uri] = hidden
        fixture.deliver(hidden.uri)

        assertSignedOnce(hidden)
    }

    /** The captures the service keeps as unfinished. */
    private fun unfinishedCount(): Int =
        (
            MediaSigningService::class.java.getDeclaredField("unfinished").apply { isAccessible = true }
                .get(fixture.service) as Map<*, *>
            ).size

    /**
     * A photo that could not be signed while the list of unfinished captures
     * was full, and when that was. The list, full of videos, is empty again
     * afterwards: videos are switched off, and a start drops them all at
     * once. The photo has no row during that start, which so does not find
     * it, and it is not old enough to count as deleted.
     */
    private fun photoLeftOut(): Pair<Capture, Long> {
        val withKey = fixture.settings
        fixture.settings = withKey.copy(signingKeyId = null)
        val observer = fixture.observers(VIDEOS).single()
        repeat(MediaSigningService.MAX_UNFINISHED) {
            observer.onChange(false, ContentUris.withAppendedId(VIDEOS, 1_000_000L + it))
        }
        fixture.awaitSigning()
        aheadMs += TEN_MINUTES_MS
        val leftOut = deliverHidden()
        val arrived = now()
        assertEquals("the list has a limit", MediaSigningService.MAX_UNFINISHED, unfinishedCount())

        fixture.settings = withKey.copy(signVideos = false)
        aheadMs += MediaSigningService.MISSING_ROW_MS - TEN_MINUTES_MS / 2
        startAndSettle()
        assertTrue("the videos are dropped", unfinishedCount() < 2)
        MediaSigningServiceFixture.captures[leftOut.uri] = leftOut
        val later = photoNow()
        fixture.deliver(later.uri)
        assertSignedOnce(later)
        fixture.assertUnsigned(leftOut)
        return leftOut to arrived
    }

    @Test
    fun `a capture left out of the full list is signed after the process died`() {
        startAndSettle()
        val (leftOut, arrived) = photoLeftOut()
        assertTrue("the progress must not pass it", signedUpTo() <= arrived)

        fixture.destroy()
        startAndSettle()

        assertSignedOnce(leftOut)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a capture left out of the full list is signed after a pause`() {
        startAndSettle()
        val (leftOut, arrived) = photoLeftOut()

        fixture.timeOut()
        assertTrue("the pause must cover it", fixture.pausedSince()!! <= arrived)
        startAndSettle()

        assertSignedOnce(leftOut)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a capture left out of the full list is signed by the next start and then holds nothing back`() {
        startAndSettle()
        val (leftOut, arrived) = photoLeftOut()

        startAndSettle()
        assertSignedOnce(leftOut)
        assertNull(fixture.pausedSince())

        aheadMs += TEN_MINUTES_MS
        startAndSettle()
        fixture.deliver(photoNow().uri)
        assertTrue("the progress goes on", signedUpTo() > arrived)
        assertSignedOnce(leftOut)
    }

    @Test
    fun `a capture left out of the full list and not visible in a catch-up is signed later`() {
        startAndSettle()
        val (leftOut, arrived) = photoLeftOut()
        MediaSigningServiceFixture.captures.remove(leftOut.uri)

        startAndSettle()
        assertTrue("it may still become visible", signedUpTo() <= arrived)

        MediaSigningServiceFixture.captures[leftOut.uri] = leftOut
        fixture.destroy()
        startAndSettle()
        assertSignedOnce(leftOut)
    }

    @Test
    fun `a capture left out of the full list is found although the pause was already listed`() {
        startAndSettle()
        fixture.timeOut()
        val broken = photo().apply { readable = false }
        startAndSettle()
        assertNotNull("a capture is still unsigned", fixture.pausedSince())
        val (leftOut, _) = photoLeftOut()

        startAndSettle()

        assertSignedOnce(leftOut)
        broken.readable = true
        startAndSettle()
        assertSignedOnce(broken)
        assertNull("nothing is left", fixture.pausedSince())
    }

    @Test
    fun `an empty signature list in a sidecar or a JPEG is not a signature`() {
        startAndSettle()
        fixture.timeOut()
        val none = ContentAuthenticityData(contentHash = "00", signatures = emptyList())
        val captures = listOf(photo(), jpeg())
        captures.forEach { XmpMetadataHelper.writeSignature(it.file.path, none) }

        startAndSettle()

        captures.forEach {
            assertSignedOnce(it)
            assertEquals(1, XmpMetadataHelper.readSignature(it.file.path)!!.signatures.size)
        }
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a type that is switched off is neither listed nor opened`() {
        XmpMetadataHelper.privateStore = PrivateSignatureStore(File(tempFolder.root, "private")).apply {
            put(ContentAuthenticityData(contentHash = "ab".repeat(32), signatures = emptyList()))
        }
        try {
            startAndSettle()
            fixture.timeOut()
            fixture.settings = fixture.settings.copy(signVideos = false)
            val video = video()
            val photo = photo()

            startAndSettle()

            assertSignedOnce(photo)
            assertNull(MediaSigningServiceFixture.queries[VIDEOS])
            assertNull(MediaSigningServiceFixture.queries[video.uri])
            assertNull(MediaSigningServiceFixture.opens[video.uri])
            assertNull("every type that is on was caught up", fixture.pausedSince())
        } finally {
            XmpMetadataHelper.privateStore = null
        }
    }

    @Test
    fun `without a signing key the pause stays and nothing is listed`() {
        startAndSettle()
        fixture.timeOut()
        val photo = photo()
        for (noKey in listOf(null, "deleted-key")) {
            fixture.settings = fixture.settings.copy(signingKeyId = noKey)
            startAndSettle()
            assertNotNull(fixture.pausedSince())
            assertNull(MediaSigningServiceFixture.queries[IMAGES])
        }

        fixture.settings = fixture.settings.copy(signingKeyId = MediaSigningServiceFixture.KEY_ID)
        startAndSettle()

        assertSignedOnce(photo)
        assertNull(fixture.pausedSince())
    }

    // -------------------------------------------------------------------------
    // Media access
    // -------------------------------------------------------------------------

    /** Pauses, limits the access, and checks that the pause ends only after the full grant. */
    private fun assertPauseStaysUntilGranted(photos: Boolean, selected: Boolean) {
        startAndSettle()
        fixture.timeOut()
        fixture.grantMedia(photos = photos, videos = false, selected = selected)
        val photo = photo()
        val video = video()

        startAndSettle()

        if (photos) assertSignedOnce(photo) else fixture.assertUnsigned(photo)
        fixture.assertUnsigned(video)
        assertNotNull("not every capture could be seen", fixture.pausedSince())
        assertNull("a type without access is not listed", MediaSigningServiceFixture.queries[VIDEOS])

        fixture.grantMedia(photos = true, videos = true)
        startAndSettle()

        assertSignedOnce(photo)
        assertSignedOnce(video)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `without media access the pause stays until it is granted`() =
        assertPauseStaysUntilGranted(photos = false, selected = false)

    @Test
    fun `with access to photos only the pause stays for the videos`() =
        assertPauseStaysUntilGranted(photos = true, selected = false)

    @Test
    fun `access to selected items only is no access`() =
        assertPauseStaysUntilGranted(photos = false, selected = true)

    @Test
    fun `a capture hidden for want of access is unfinished, not deleted`() {
        startAndSettle()
        fixture.grantMedia(photos = false, videos = false)
        fixture.deliver(photo().uri)
        fixture.ageUnfinished(HOUR_MS)

        fixture.timeOut()

        assertTrue(fixture.pausedSince()!! <= System.currentTimeMillis() - HOUR_MS)
    }

    // -------------------------------------------------------------------------
    // Refused starts
    // -------------------------------------------------------------------------

    @Test
    fun `a refused startForeground pauses without a crash or a restart`() {
        val service = fixture.create()
        shadowOf(service).setThrowInStartForeground(refusal())

        assertEquals(Service.START_NOT_STICKY, service.onStartCommand(Intent(), 0, 1))

        assertTrue(shadowOf(service).isStoppedBySelf)
        assertTrue(fixture.observers(IMAGES).isEmpty())
        fixture.awaitPaused()
    }

    @Test
    fun `a refused restart by the system reaches back to the last time captures were handled`() {
        startAndSettle()
        fixture.deliver(photo().uri)
        val handled = System.currentTimeMillis()
        // The process dies here, and a capture arrives before the restart.
        fixture.destroy()
        Thread.sleep(20)

        val restarted = fixture.create()
        shadowOf(restarted).setThrowInStartForeground(refusal())
        restarted.onStartCommand(null, 0, 2)

        assertTrue(fixture.awaitPaused() <= handled)
    }

    @Test
    fun `another failure of startForeground is not hidden`() {
        val service = fixture.create()
        shadowOf(service).setThrowInStartForeground(IllegalStateException("not a refusal"))

        assertThrows(IllegalStateException::class.java) { service.onStartCommand(Intent(), 0, 1) }
    }

    @Test
    fun `a refused startForegroundService pauses without a crash`() {
        val refusing = object : ContextWrapper(fixture.app) {
            override fun getApplicationContext(): Context = fixture.app
            override fun startForegroundService(service: Intent): ComponentName = throw refusal()
        }

        MediaSigningService.start(refusing)

        fixture.awaitPaused()
    }

    /** The service dies after it recorded progress; a refusal by [refuse] must pause from there, not from now. */
    private fun assertRefusalPausesFromProgress(refuse: () -> Unit) {
        startAndSettle()
        fixture.deliver(photo().uri)
        fixture.destroy()
        val died = System.currentTimeMillis()
        // Longer than nothing, so a pause from now cannot pass.
        Thread.sleep(20)

        refuse()

        assertTrue(fixture.awaitPaused() <= died)
    }

    @Test
    fun `a refused startForegroundService pauses from the recorded progress`() = assertRefusalPausesFromProgress {
        MediaSigningService.start(object : ContextWrapper(fixture.app) {
            override fun getApplicationContext(): Context = fixture.app
            override fun startForegroundService(service: Intent): ComponentName = throw refusal()
        })
    }

    @Test
    fun `a refused start with an intent pauses from the recorded progress`() = assertRefusalPausesFromProgress {
        val restarted = fixture.create()
        shadowOf(restarted).setThrowInStartForeground(refusal())
        restarted.onStartCommand(Intent(), 0, 2)
    }

    // -------------------------------------------------------------------------
    // Switching off before a start arrives
    // -------------------------------------------------------------------------

    /** Requests a start as the app does, and returns the intent the system would deliver. */
    private fun requestStart(): Intent {
        MediaSigningService.start(fixture.app)
        return checkNotNull(shadowOf(fixture.app).nextStartedService) { "no start was requested" }
    }

    @Test
    fun `a stop before the start arrives stops that start`() {
        val requested = requestStart()

        MediaSigningService.stop(fixture.app)
        assertNull("the system crashes the app for this stop", shadowOf(fixture.app).nextStoppedService)
        val service = fixture.create()
        service.onStartCommand(requested, 0, 1)

        assertTrue(shadowOf(service).isStoppedBySelf)
        assertTrue(fixture.observers(MediaSigningServiceFixture.IMAGES).isEmpty())
    }

    @Test
    fun `a start that never arrives leaves no stop for the next one`() {
        requestStart()
        MediaSigningService.stop(fixture.app)

        val service = fixture.start()

        assertFalse(shadowOf(service).isStoppedBySelf)
        assertEquals(1, fixture.observers(MediaSigningServiceFixture.IMAGES).size)
    }

    @Test
    fun `switched off and on again before the first start arrives, the service runs`() {
        val first = requestStart()
        MediaSigningService.stop(fixture.app)
        val second = requestStart()

        val service = fixture.create()
        service.onStartCommand(first, 0, 1)
        service.onStartCommand(second, 0, 2)

        assertFalse(shadowOf(service).isStoppedBySelf)
        assertEquals(1, fixture.observers(MediaSigningServiceFixture.IMAGES).size)
    }

    @Test
    fun `an earlier start that arrives late does not take the stop of a later one`() {
        val first = requestStart()
        val second = requestStart()

        val service = fixture.create()
        service.onStartCommand(first, 0, 1)
        MediaSigningService.stop(fixture.app)
        assertNull("the second start is still pending", shadowOf(fixture.app).nextStoppedService)
        service.onStartCommand(second, 0, 2)

        assertTrue(shadowOf(service).isStoppedBySelf)
    }

    /** A start that [startForeground] answers without starting anything must not swallow a later stop. */
    private fun assertStopReachesTheServiceAfter(startForeground: () -> ComponentName?) {
        val failing = object : ContextWrapper(fixture.app) {
            override fun getApplicationContext(): Context = fixture.app
            override fun startForegroundService(service: Intent): ComponentName? = startForeground()
        }
        runCatching { MediaSigningService.start(failing) }

        MediaSigningService.stop(fixture.app)

        assertEquals(
            ComponentName(fixture.app, MediaSigningService::class.java),
            shadowOf(fixture.app).nextStoppedService?.component
        )
    }

    @Test
    fun `a stop after a start the system did not take stops the service`() = assertStopReachesTheServiceAfter { null }

    @Test
    fun `a stop after a start that threw stops the service`() =
        assertStopReachesTheServiceAfter { throw SecurityException("not allowed") }

    @Test
    fun `a stop while the start is refused stops the service`() {
        MediaSigningService.start(object : ContextWrapper(fixture.app) {
            override fun getApplicationContext(): Context = fixture.app
            override fun startForegroundService(service: Intent): ComponentName {
                MediaSigningService.stop(fixture.app)
                throw refusal()
            }
        })

        assertEquals(
            ComponentName(fixture.app, MediaSigningService::class.java),
            shadowOf(fixture.app).nextStoppedService?.component
        )
    }

    // -------------------------------------------------------------------------
    // Resuming with the app
    // -------------------------------------------------------------------------

    @Test
    fun `the unlocked app in the foreground starts a paused service, a locked one does not`() {
        startAndSettle()
        fixture.timeOut()

        bringAppToForeground()
        assertNull("a locked app must start nothing", requestedStart())

        AppLock.machine.unlocked()
        bringAppToForeground()
        assertEquals(ComponentName(fixture.app, MediaSigningService::class.java), requestedStart())
    }

    @Test
    fun `the app in the foreground starts nothing while the service runs`() {
        startAndSettle()
        assertNull(fixture.pausedSince())

        AppLock.machine.unlocked()
        bringAppToForeground()

        assertNull(requestedStart())
    }

    @Test
    fun `the app in the foreground starts nothing when signing is switched off`() {
        runBlocking { fixture.settingsStore.setAutoSignEnabled(false) }

        AppLock.machine.unlocked()
        bringAppToForeground()

        assertNull(requestedStart())
    }

    @Test
    fun `a service that died without a pause is started by the app and signs what it missed`() {
        startAndSettle()
        fixture.destroy()
        val missed = photo()
        assertNull("nothing recorded the death", fixture.pausedSince())

        AppLock.machine.unlocked()
        bringAppToForeground()
        assertEquals(ComponentName(fixture.app, MediaSigningService::class.java), requestedStart())
        startAndSettle()

        assertSignedOnce(missed)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `switching off while paused ends the pause and the app then starts nothing`() {
        startAndSettle()
        fixture.timeOut()

        runBlocking { fixture.settingsStore.setAutoSignEnabled(false) }
        MediaSigningService.stop(fixture.app)

        assertNull(fixture.pausedSince())
        assertNull(fixture.pausedNotification())
        AppLock.machine.unlocked()
        bringAppToForeground()
        assertNull(requestedStart())

        // Switched on again, the captures made while it was off stay unsigned.
        val whileOff = photo()
        runBlocking { fixture.settingsStore.setAutoSignEnabled(true) }
        startAndSettle()
        fixture.assertUnsigned(whileOff)
    }

    @Test
    fun `a pause is not recorded once signing is switched off`() {
        startAndSettle()
        fixture.settings = fixture.settings.copy(autoSignEnabled = false)

        assertFalse(runBlocking { fixture.settingsStore.pause(1L) })

        assertNull(fixture.pausedSince())
    }
}
