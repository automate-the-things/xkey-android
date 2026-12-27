/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.ui

import android.Manifest
import android.app.Application
import android.content.Intent
import android.widget.TextView
import com.automatethethings.xkey.R
import com.automatethethings.xkey.qr.QrCodeScannerHelper
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** The scanner says which kind of code it was opened for. */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class QrScannerInstructionTest {

    /** Stands in for the camera and delivers no frame. */
    private object NoFrames : QrCodeScannerHelper.FrameSource {
        override fun bind(analyzer: (QrCodeScannerHelper.Frame) -> Unit) = Unit
        override fun unbind() = Unit
    }

    @Before
    fun setUp() {
        QrScannerActivity.frameSourceForTest = NoFrames
        shadowOf(RuntimeEnvironment.getApplication()).grantPermissions(Manifest.permission.CAMERA)
    }

    @After
    fun tearDown() {
        QrScannerActivity.frameSourceForTest = null
    }

    /** The instruction on a scanner opened with [kind] as its extra, or without the extra. */
    private fun instructionFor(kind: String?): String {
        val intent = Intent(RuntimeEnvironment.getApplication(), QrScannerActivity::class.java)
        kind?.let { intent.putExtra(QrScannerActivity.EXTRA_PAYLOAD_KIND, it) }
        val view = Robolectric.buildActivity(QrScannerActivity::class.java, intent).setup().get()
            .findViewById<TextView>(R.id.textInstruction)
        assertTrue("the instruction is on screen", view.isShown)
        return view.text.toString()
    }

    @Test
    fun `the account scanner asks for an authenticator code`() {
        assertEquals("Point camera at authenticator QR code", instructionFor(QrPayloadKind.OTPAUTH.name))
    }

    @Test
    fun `the co-sign scanner asks for a co-sign code`() {
        assertEquals("Point camera at co-sign QR code", instructionFor(QrPayloadKind.COSIGN.name))
    }

    @Test
    fun `the policy scanner asks for a policy code and says there can be several`() {
        assertEquals(
            "Point camera at organization policy QR code. A policy can be spread over several codes: scan each of them.",
            instructionFor(QrPayloadKind.POLICY.name)
        )
    }

    @Test
    fun `a scanner opened without a known kind asks for an authenticator code`() {
        assertEquals("Point camera at authenticator QR code", instructionFor(null))
        assertEquals("Point camera at authenticator QR code", instructionFor("UNKNOWN"))
    }

    @Test
    fun `every kind has an instruction of its own`() {
        val texts = QrPayloadKind.entries.map { instructionFor(it.name) }

        assertEquals(texts.size, texts.toSet().size)
    }
}
