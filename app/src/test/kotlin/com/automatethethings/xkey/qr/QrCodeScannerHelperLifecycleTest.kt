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

        override fun bind(analyzer: (QrCodeScannerHelper.Frame) -> Unit) {
            this.analyzer = analyzer
        }

        override fun unbind() {
            analyzer = null
        }

        fun show(value: String) {
            analyzer?.invoke(object : QrCodeScannerHelper.Frame {
                override fun decode(onBarcodes: (List<String?>) -> Unit, onFailure: () -> Unit) {
                    onBarcodes(listOf(value))
                }

                override fun close() = Unit
            })
        }

        fun showPending(value: String) {
            analyzer?.invoke(object : QrCodeScannerHelper.Frame {
                override fun decode(onBarcodes: (List<String?>) -> Unit, onFailure: () -> Unit) {
                    pending = { onBarcodes(listOf(value)) }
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

    private fun helper() = QrCodeScannerHelper(
        context = RuntimeEnvironment.getApplication(),
        lifecycleOwner = mockk<LifecycleOwner>(relaxed = true),
        previewView = mockk<PreviewView>(relaxed = true),
        onResult = { results += it },
        frameSource = frames
    )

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
}
