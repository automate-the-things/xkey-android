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

import android.app.Application
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Capture
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Companion.IMAGES
import com.automatethethings.xkey.media.MediaSigningServiceFixture.Companion.VIDEOS
import com.automatethethings.xkey.settings.MediaSigningSettingsRepository
import io.mockk.every
import io.mockk.verify
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.atomic.AtomicReference

/**
 * The catch-up of [MediaSigningService] after photos or videos were switched
 * off for a time: nothing made in that time is signed, and nothing of the
 * other type is forgotten.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class MediaSigningOffPeriodTest {

    private companion object {
        const val HOUR_MS = 60 * 60 * 1000L

        /** Past the second in which a type was switched on. */
        const val NEXT_SECOND_MS = 2_000L
    }

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var fixture: MediaSigningServiceFixture
    private var seed = 0

    @Before
    fun setUp() {
        fixture = MediaSigningServiceFixture(tempFolder.newFolder("media"))
        fixture.setUp()
    }

    @After
    fun tearDown() = fixture.tearDown()

    private fun startAndSettle() {
        fixture.start()
        fixture.awaitSigning()
    }

    private fun capture(type: CaptureType): Capture = when (type) {
        CaptureType.PHOTO ->
            fixture.addCapture(IMAGES, "IMG_${++seed}.png", MediaSigningServiceFixture.png(seed), "image/png")
        CaptureType.VIDEO ->
            fixture.addCapture(VIDEOS, "VID_${++seed}.mp4", MediaSigningServiceFixture.video(seed), "video/mp4")
    }

    private fun assertSignedOnce(capture: Capture) {
        assertNotNull("${capture.file.name} must be signed", XmpMetadataHelper.readSignature(capture.file.path))
        verify(exactly = 1) { AuditLogger.logMediaAutoSigned(any(), any(), capture.uri.toString()) }
    }

    private fun store(change: suspend MediaSigningSettingsRepository.() -> Unit) =
        runBlocking { fixture.settingsStore.change() }

    /** Switches [type] as its switch on the settings screen does. */
    private fun switch(type: CaptureType, on: Boolean) = store {
        if (type == CaptureType.PHOTO) setSignPhotos(on) else setSignVideos(on)
    }

    /** Switches [type] by storing all settings at once. */
    private fun store(type: CaptureType, on: Boolean) {
        fixture.settings =
            if (type == CaptureType.PHOTO) fixture.settings.copy(signPhotos = on) else fixture.settings.copy(signVideos = on)
    }

    /** After [end] ended the service, [type] is off for a time, with captures in and after it. */
    private fun assertOffPeriodIsLeftOut(
        type: CaptureType,
        switch: (CaptureType, Boolean) -> Unit = ::switch,
        end: () -> Unit
    ) {
        val other = CaptureType.entries.single { it != type }
        startAndSettle()
        end()
        val otherBefore = capture(other)
        switch(type, false)
        val whileOff = capture(type)
        val otherWhileOff = capture(other)
        switch(type, true)
        val after = capture(type).apply { addedAt += NEXT_SECOND_MS; modifiedAt = addedAt }

        startAndSettle()

        fixture.assertUnsigned(whileOff)
        assertSignedOnce(otherBefore)
        assertSignedOnce(otherWhileOff)
        assertSignedOnce(after)
        assertNull("everything the user asked for was signed", fixture.pausedSince())
    }

    @Test
    fun `photos made while photos were off in a pause stay unsigned`() =
        assertOffPeriodIsLeftOut(CaptureType.PHOTO) { fixture.timeOut() }

    @Test
    fun `videos made while videos were off in a pause stay unsigned`() =
        assertOffPeriodIsLeftOut(CaptureType.VIDEO) { fixture.timeOut() }

    @Test
    fun `photos made while photos were off after the process died stay unsigned`() =
        assertOffPeriodIsLeftOut(CaptureType.PHOTO) { fixture.destroy() }

    @Test
    fun `videos made while videos were off after the process died stay unsigned`() =
        assertOffPeriodIsLeftOut(CaptureType.VIDEO) { fixture.destroy() }

    @Test
    fun `storing all settings at once leaves the off period out too`() {
        assertOffPeriodIsLeftOut(CaptureType.PHOTO, ::store) { fixture.timeOut() }
        assertOffPeriodIsLeftOut(CaptureType.VIDEO, ::store) { fixture.timeOut() }
    }

    @Test
    fun `a photo made while photos were off and changed afterwards stays unsigned`() {
        startAndSettle()
        fixture.timeOut()
        switch(CaptureType.PHOTO, false)
        val whileOff = capture(CaptureType.PHOTO)
        switch(CaptureType.PHOTO, true)
        whileOff.modifiedAt += HOUR_MS

        startAndSettle()

        fixture.assertUnsigned(whileOff)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a photo made while photos were off is not tried again by the catch-up`() {
        startAndSettle()
        switch(CaptureType.PHOTO, false)
        val whileOff = capture(CaptureType.PHOTO).apply { readable = false }
        switch(CaptureType.PHOTO, true)
        // Changed after the switch, and not readable yet: the service keeps it as unfinished.
        fixture.deliver(whileOff.uri)
        whileOff.readable = true

        startAndSettle()

        fixture.assertUnsigned(whileOff)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `a photo made while photos were off during the catch-up stays unsigned`() {
        startAndSettle()
        fixture.timeOut()
        val signed = ContentAuthenticityData(
            contentHash = "00",
            signatures = listOf(SignatureEntry("ab", "Other", "ES256", "AA==", "2026-01-01T00:00:00Z", SignerRole.CREATOR))
        )
        // More than are signed at the same time, so the catch-up goes on after the switch.
        val first = capture(CaptureType.PHOTO)
        repeat(4) { XmpMetadataHelper.writeSignature(capture(CaptureType.PHOTO).file.path, signed) }
        val whileOff = AtomicReference<Capture>()
        every { AuditLogger.logMediaAutoSigned(any(), any(), first.uri.toString()) } answers {
            switch(CaptureType.PHOTO, false)
            whileOff.set(capture(CaptureType.PHOTO))
            switch(CaptureType.PHOTO, true)
        }

        startAndSettle()
        startAndSettle()

        assertSignedOnce(first)
        fixture.assertUnsigned(whileOff.get())
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `switching on a type that is already on gives up nothing`() {
        startAndSettle()
        fixture.timeOut()
        val captures = CaptureType.entries.map { type ->
            capture(type).apply { addedAt -= NEXT_SECOND_MS; modifiedAt = addedAt }
        }
        CaptureType.entries.forEach {
            switch(it, true)
            store(it, true)
        }

        startAndSettle()

        captures.forEach(::assertSignedOnce)
        assertNull(fixture.pausedSince())
    }

    @Test
    fun `switching auto-signing off forgets when the types were switched on`() {
        val switchOff = listOf<() -> Unit>(
            { store { setAutoSignEnabled(false) } },
            { fixture.settings = fixture.settings.copy(autoSignEnabled = false) }
        )
        for (off in switchOff) {
            CaptureType.entries.forEach {
                switch(it, false)
                switch(it, true)
            }
            store {
                assertNotNull(photosOnSince())
                assertNotNull(videosOnSince())
            }

            off()

            store {
                assertNull(photosOnSince())
                assertNull(videosOnSince())
            }
            fixture.settings = fixture.settings.copy(autoSignEnabled = true)
        }
    }
}
