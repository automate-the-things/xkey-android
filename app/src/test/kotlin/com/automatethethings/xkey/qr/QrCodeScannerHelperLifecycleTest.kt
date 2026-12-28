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

package com.automatethethings.xkey.qr

import com.automatethethings.xkey.testing.ReleaseMocks
import org.junit.Rule
import android.app.Application
import androidx.camera.view.PreviewView
import androidx.lifecycle.LifecycleOwner
import io.mockk.mockk
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * The helper scans again after a rejected code, until stop() ends it for good:
 * a decode in flight then delivers nothing.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class QrCodeScannerHelperLifecycleTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()


    /** Stands in for the camera: [show] decodes at once, [showPending] when [finishPending] runs. */
    private class FakeFrames : QrCodeScannerHelper.FrameSource {
        private var analyzer: ((QrCodeScannerHelper.Frame) -> Unit)? = null
        private var pending: (() -> Unit)? = null

        val bound get() = analyzer != null

        var binds = 0
            private set

        override fun bind(analyzer: (QrCodeScannerHelper.Frame) -> Unit) {
            binds++
            this.analyzer = analyzer
        }

        override fun unbind() {
            analyzer = null
        }

        fun show(value: String, place: DecodedQrCode.PlaceInSet? = null) {
            analyzer?.invoke(object : QrCodeScannerHelper.Frame {
                override fun decode(onBarcodes: (List<DecodedQrCode>) -> Unit, onFailure: () -> Unit) {
                    onBarcodes(listOf(DecodedQrCode(value, place)))
                }

                override fun close() = Unit
            })
        }

        fun showPending(value: String, place: DecodedQrCode.PlaceInSet? = null) {
            analyzer?.invoke(object : QrCodeScannerHelper.Frame {
                override fun decode(onBarcodes: (List<DecodedQrCode>) -> Unit, onFailure: () -> Unit) {
                    pending = { onBarcodes(listOf(DecodedQrCode(value, place))) }
                }

                override fun close() = Unit
            })
        }

        fun finishPending() {
            val callback = pending
            pending = null
            callback?.invoke()
        }
    }

    private val frames = FakeFrames()
    private val results = mutableListOf<String>()

    private fun helper(joinSet: ((String, DecodedQrCode.PlaceInSet) -> String?)? = null) = QrCodeScannerHelper(
        context = RuntimeEnvironment.getApplication(),
        lifecycleOwner = mockk<LifecycleOwner>(relaxed = true),
        previewView = mockk<PreviewView>(relaxed = true),
        onResult = { results += it },
        frameSource = frames,
        joinSet = joinSet
    )

    private fun place(position: Int) = DecodedQrCode.PlaceInSet(position, count = 2, parity = 7)

    @Test
    fun `restarts after rejected codes deliver each value and stop ends the scan`() {
        val helper = helper()

        helper.start()
        frames.show("https://example.com/1")
        assertFalse("a delivered value unbinds the frames", frames.bound)
        helper.start()
        frames.show("https://example.com/2")
        helper.start()
        assertTrue(frames.bound)
        helper.stop()
        helper.stop()
        assertFalse("stop unbinds the frames", frames.bound)
        helper.start()
        assertFalse("a stopped scan does not start again", frames.bound)
        frames.show("https://example.com/3")

        assertEquals(listOf("https://example.com/1", "https://example.com/2"), results)
    }

    @Test
    fun `a stop during a pending decode delivers nothing when that decode calls back`() {
        val helper = helper()

        helper.start()
        frames.showPending("https://example.com")
        helper.stop()
        frames.finishPending()

        assertTrue("a decode that ends after stop delivers nothing", results.isEmpty())
    }

    @Test
    fun `the codes of a set go to the join and the camera keeps reading until it gives a text`() {
        val taken = mutableListOf<Pair<String, DecodedQrCode.PlaceInSet>>()
        val helper = helper { text, place ->
            taken += text to place
            if (taken.size == 2) "whole" else null
        }

        helper.start()
        frames.show("a", place(0))
        assertTrue("an open set leaves the frames bound", frames.bound)
        assertTrue("an open set delivers nothing", results.isEmpty())
        frames.show("b", place(1))

        assertEquals(listOf("a" to place(0), "b" to place(1)), taken)
        assertEquals(listOf("whole"), results)
        assertFalse("the whole set unbinds the frames", frames.bound)
        assertEquals("the camera was bound once", 1, frames.binds)
    }

    @Test
    fun `a code outside a set does not go to the join`() {
        val helper = helper { _, _ -> error("not a code of a set") }

        helper.start()
        frames.show("https://example.com")

        assertEquals(listOf("https://example.com"), results)
    }

    @Test
    fun `without a join a code of a set is delivered like any other`() {
        val helper = helper()

        helper.start()
        frames.show("a", place(0))

        assertEquals(listOf("a"), results)
        assertFalse(frames.bound)
    }

    @Test
    fun `a code of a set that ends its decode after stop does not go to the join`() {
        val helper = helper { _, _ -> error("the scan has ended") }

        helper.start()
        frames.showPending("a", place(0))
        helper.stop()
        frames.finishPending()

        assertTrue(results.isEmpty())
    }
}
