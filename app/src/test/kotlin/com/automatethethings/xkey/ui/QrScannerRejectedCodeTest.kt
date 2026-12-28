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
import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import android.os.Parcel
import android.view.View
import android.widget.TextView
import com.automatethethings.xkey.R
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.qr.DecodedQrCode
import com.automatethethings.xkey.qr.QrCodeScannerHelper
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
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

/**
 * A rejected code (a web link where an otpauth URI is wanted) leaves the
 * scanner reading: the next frame with the right code is decoded and returned.
 * The policy scanner also reads on until every code of a set is read, and
 * returns the set as one file.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class QrScannerRejectedCodeTest {

    /** Stands in for the camera: delivers one frame per [show], decoded to the value given. */
    private class FakeFrames : QrCodeScannerHelper.FrameSource {
        private var analyzer: ((QrCodeScannerHelper.Frame) -> Unit)? = null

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
    }

    private val frames = FakeFrames()

    @Before
    fun setUp() {
        QrScannerActivity.frameSourceForTest = frames
        shadowOf(RuntimeEnvironment.getApplication()).grantPermissions(Manifest.permission.CAMERA)
    }

    @After
    fun tearDown() {
        QrScannerActivity.frameSourceForTest = null
    }

    @Test
    fun `after a rejected code the scanner reads the next one`() {
        val app = RuntimeEnvironment.getApplication()
        val otpauth = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
        val activity = Robolectric.buildActivity(
            QrScannerActivity::class.java,
            Intent(app, QrScannerActivity::class.java)
        ).setup().get()

        frames.show("https://example.com")
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse("a rejected code does not finish the scanner", activity.isFinishing)

        frames.show(otpauth)
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue("the second code finishes the scanner", activity.isFinishing)
        val shadow = shadowOf(activity)
        assertEquals(Activity.RESULT_OK, shadow.resultCode)
        assertEquals(otpauth, shadow.resultIntent.getStringExtra(QrScannerActivity.EXTRA_SCANNED_URI))
    }

    // A policy split over a set of codes

    private val policyFile = String(sign(payload(4), p256()), Charsets.UTF_8)
    private val policyCodes = codesOf(policyFile)

    private fun codesOf(file: String, count: Int = 3): List<DecodedQrCode> {
        val parity = file.fold(0) { sum, char -> sum xor char.code }
        return file.chunked((file.length + count - 1) / count).mapIndexed { position, part ->
            DecodedQrCode(part, DecodedQrCode.PlaceInSet(position, count, parity))
        }
    }

    private fun scanner(kind: QrPayloadKind): ActivityController<QrScannerActivity> = Robolectric.buildActivity(
        QrScannerActivity::class.java,
        Intent(RuntimeEnvironment.getApplication(), QrScannerActivity::class.java)
            .putExtra(QrScannerActivity.EXTRA_PAYLOAD_KIND, kind.name)
    ).setup()

    private fun show(vararg codes: DecodedQrCode) = codes.forEach {
        frames.show(it.text, it.place)
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun QrScannerActivity.progress() = findViewById<TextView>(R.id.textSetProgress).text.toString()

    /** The text view of the message on screen, or null when there is none. */
    private fun QrScannerActivity.message(): TextView? =
        findViewById(com.google.android.material.R.id.snackbar_text)

    private fun QrScannerActivity.assertMessage(expected: Int) =
        assertEquals(getString(expected), message()?.text?.toString())

    private fun assertReturns(expected: String, activity: QrScannerActivity) {
        assertTrue("the scanner is finished", activity.isFinishing)
        assertEquals(Activity.RESULT_OK, shadowOf(activity).resultCode)
        assertEquals(expected, shadowOf(activity).resultIntent.getStringExtra(QrScannerActivity.EXTRA_SCANNED_URI))
    }

    private fun assertStillReading(activity: QrScannerActivity) {
        assertFalse("the scanner is still open", activity.isFinishing)
        assertNull("nothing is returned", shadowOf(activity).resultIntent)
    }

    @Test
    fun `the policy scanner counts the codes of a set and returns the whole file`() {
        val activity = scanner(QrPayloadKind.POLICY).get()
        assertEquals("", activity.progress())

        show(policyCodes[2])
        assertEquals("1 of 3 codes read", activity.progress())
        show(policyCodes[2], policyCodes[2])
        assertEquals("1 of 3 codes read", activity.progress())
        show(policyCodes[0], policyCodes[2])
        assertEquals("2 of 3 codes read", activity.progress())
        assertNull("a code read again shows no message", activity.message())
        assertStillReading(activity)
        assertEquals("the camera is not started again between two codes", 1, frames.binds)

        show(policyCodes[1])
        assertReturns(policyFile, activity)
    }

    @Test
    fun `the count of the codes read is announced`() {
        val view = scanner(QrPayloadKind.POLICY).get().findViewById<TextView>(R.id.textSetProgress)

        assertEquals(View.ACCESSIBILITY_LIVE_REGION_POLITE, view.accessibilityLiveRegion)
        assertEquals("a hidden view is not announced", View.VISIBLE, view.visibility)
    }

    @Test
    fun `a code of another policy is refused once and the set stays`() {
        val activity = scanner(QrPayloadKind.POLICY).get()
        val other = codesOf(policyFile, count = 4)[1]

        show(policyCodes[0], other)
        activity.assertMessage(R.string.policy_qr_set_other_policy)
        val message = activity.message()
        show(other, other)
        assertSame("the same code in the next frames gives no new message", message, activity.message())
        assertEquals("1 of 3 codes read", activity.progress())
        assertStillReading(activity)

        show(policyCodes[1], policyCodes[2])
        assertReturns(policyFile, activity)
    }

    @Test
    fun `a code that cannot carry a policy is refused`() {
        val activity = scanner(QrPayloadKind.POLICY).get()

        show(DecodedQrCode("a", DecodedQrCode.PlaceInSet(position = 3, count = 2, parity = 0)))

        activity.assertMessage(R.string.policy_qr_set_bad_code)
        assertEquals("", activity.progress())
        assertStillReading(activity)
    }

    @Test
    fun `codes that do not fit together are refused and the set starts again`() {
        val activity = scanner(QrPayloadKind.POLICY).get()
        val wrongParity = policyCodes[0].place!!.parity xor 1

        show(*policyCodes.map { it.copy(place = it.place!!.copy(parity = wrongParity)) }.toTypedArray())
        activity.assertMessage(R.string.policy_qr_set_wrong_parity)
        assertEquals("", activity.progress())
        assertStillReading(activity)

        show(*policyCodes.toTypedArray())
        assertReturns(policyFile, activity)
    }

    @Test
    fun `a complete set that is no policy is refused like one code`() {
        val activity = scanner(QrPayloadKind.POLICY).get()

        show(*codesOf("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP").toTypedArray())
        activity.assertMessage(R.string.policy_qr_invalid)
        assertEquals("", activity.progress())
        assertStillReading(activity)

        show(*policyCodes.toTypedArray())
        assertReturns(policyFile, activity)
    }

    @Test
    fun `a whole policy in one code is accepted while a set is open`() {
        val activity = scanner(QrPayloadKind.POLICY).get()

        show(policyCodes[0], DecodedQrCode(policyFile))

        assertReturns(policyFile, activity)
    }

    @Test
    fun `one code of a set is not taken for a whole policy`() {
        val activity = scanner(QrPayloadKind.POLICY).get()

        show(DecodedQrCode(policyFile, policyCodes[0].place))

        assertEquals("1 of 3 codes read", activity.progress())
        assertStillReading(activity)
    }

    @Test
    fun `leaving the scanner drops the set and none of it is saved`() {
        val first = scanner(QrPayloadKind.POLICY)
        show(policyCodes[0], policyCodes[1])
        val state = Bundle()
        first.pause().stop().saveInstanceState(state).destroy()
        val parcel = Parcel.obtain()
        parcel.writeBundle(state)
        // ASCII text reads the same in one or two bytes a character once the zeros are out.
        val saved = String(parcel.marshall().filter { it != 0.toByte() }.toByteArray(), Charsets.ISO_8859_1)
        parcel.recycle()
        assertTrue("the state is readable as text", saved.contains("permission_request_in_flight"))
        policyCodes.forEach { assertFalse("no part of the policy is saved", saved.contains(it.text.take(20))) }
        assertFalse("the count is not saved", saved.contains("codes read"))

        val second = scanner(QrPayloadKind.POLICY).get()
        assertEquals("", second.progress())
        show(policyCodes[2])

        assertEquals("1 of 3 codes read", second.progress())
        assertStillReading(second)
    }

    @Test
    fun `the other scanners answer a code of a set like any other code`() {
        val answers = mapOf(
            QrPayloadKind.OTPAUTH to ("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP" to R.string.oath_qr_invalid),
            QrPayloadKind.COSIGN to ("{\"v\":1}" to R.string.cosign_qr_invalid)
        )
        answers.forEach { (kind, answer) ->
            val (accepted, refusal) = answer
            val activity = scanner(kind).get()

            show(policyCodes[0])
            activity.assertMessage(refusal)
            assertEquals("", activity.progress())
            assertStillReading(activity)

            show(DecodedQrCode(accepted, policyCodes[1].place))
            assertReturns(accepted, activity)
        }
    }
}
