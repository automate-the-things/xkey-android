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

import android.app.Application
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.just
import io.mockk.mockkObject
import io.mockk.runs
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The detail screen and the paired list say "Verified by this phone" only for
 * a desktop whose enrollment ceremony this phone completed and whose
 * certificate is in date, and never say that a desktop is attested.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class, qualifiers = "w411dp-h1600dp")
class DesktopTrustScreensTest {

    private companion object {
        const val DEVICE_KEY = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"
        const val DEVICE_NAME = "desk"
        const val SUBJECT = "CN=desk"
        const val OTHER_LEVEL = "external-ca"
        const val DAY_MS = 86_400_000L
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var paired: PairedDeviceRepository

    private val verified = context.getString(R.string.desktop_trust_verified_by_this_phone)

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        mockkObject(AuditLogger)
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just runs
        paired = PairedDeviceRepository(context)
        paired.addDevice(publicKeyHex = DEVICE_KEY, deviceName = DEVICE_NAME)
    }

    @After
    fun tearDown() {
        paired.removeDevice(DEVICE_KEY)
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun storeCertificate(
        trustLevel: String = TrustedComputingPolicy.ONBOARDED_TRUST_LEVEL,
        notAfter: Long = System.currentTimeMillis() + DAY_MS
    ) = paired.updateDeviceIDevID(
        publicKeyHex = DEVICE_KEY,
        certificateDER = byteArrayOf(0x30, 0x00),
        certificateChain = null,
        trustLevel = trustLevel,
        subjectDN = SUBJECT,
        notAfter = notAfter
    )

    private fun storeCheck() = paired.updateDeviceAttestation(
        publicKeyHex = DEVICE_KEY,
        bootHashHex = "00",
        securityLevel = "tpm",
        bootStateVerified = true
    )

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun shownLabels(root: View): List<TextView> =
        views(root).filterIsInstance<TextView>().filter { it.isShown }.toList()

    private fun List<TextView>.texts(): List<String> = map { it.text.toString() }

    /** No shown text says the desktop is attested. Names of settings and actions may use the word. */
    private fun assertNothingSaysAttested(texts: List<String>) = assertFalse(
        "no text says the desktop is attested; shown: $texts",
        texts.any { Regex("\\battested\\b|full-attestation", RegexOption.IGNORE_CASE).containsMatchIn(it) }
    )

    private fun onDetail(block: (List<String>) -> Unit) {
        val intent = Intent(context, DeviceDetailActivity::class.java)
            .putExtra(DeviceDetailActivity.EXTRA_PUBLIC_KEY_HEX, DEVICE_KEY)
        ActivityScenario.launch<DeviceDetailActivity>(intent).use { scenario ->
            shadowOf(Looper.getMainLooper()).idle()
            scenario.onActivity { activity ->
                val texts = shownLabels(activity.window.decorView).texts()
                assertTrue("the desktop is shown; shown: $texts", DEVICE_NAME in texts)
                assertNothingSaysAttested(texts)
                block(texts)
            }
        }
    }

    private fun onList(block: (RecyclerView) -> Unit) {
        ActivityScenario.launch(PairedDevicesActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val root = activity.window.decorView
                val list = views(root).filterIsInstance<RecyclerView>().single()
                if (!MainLooperWait.holds { DEVICE_NAME in shownLabels(list).texts() && !list.isLayoutRequested }) {
                    fail("the desktop is not listed; shown: ${shownLabels(root).texts()}")
                }
                assertNothingSaysAttested(shownLabels(root).texts())
                block(list)
            }
        }
    }

    @Test
    fun `the detail screen says a desktop is verified by this phone`() {
        storeCertificate()

        onDetail { texts ->
            assertEquals("the badge and the trust level row; shown: $texts", 2, texts.count { it == verified })
            assertTrue("shown: $texts", SUBJECT in texts)
        }
    }

    @Test
    fun `the detail screen says a certificate this phone issued has expired`() {
        storeCertificate(notAfter = System.currentTimeMillis() - DAY_MS)

        onDetail { texts ->
            assertFalse("shown: $texts", verified in texts)
            assertTrue("the badge; shown: $texts", context.getString(R.string.device_idevid_expired) in texts)
            assertTrue(
                "the trust level row; shown: $texts",
                context.getString(R.string.desktop_trust_certificate_expired) in texts
            )
            assertTrue("shown: $texts", SUBJECT in texts)
        }
    }

    @Test
    fun `the detail screen does not verify a certificate with another trust level`() {
        storeCertificate(trustLevel = OTHER_LEVEL)

        onDetail { texts ->
            assertFalse("shown: $texts", verified in texts)
            assertTrue("the badge; shown: $texts", context.getString(R.string.device_idevid_not_verified) in texts)
            assertTrue("the stored value; shown: $texts", OTHER_LEVEL.uppercase() in texts)
            assertTrue("the certificate rows stay; shown: $texts", SUBJECT in texts)
        }
    }

    @Test
    fun `the detail screen does not take a recent check for the ceremony`() {
        storeCheck()

        onDetail { texts ->
            assertFalse("shown: $texts", verified in texts)
            assertTrue("shown: $texts", context.getString(R.string.device_idevid_not_verified) in texts)
            assertTrue("shown: $texts", context.getString(R.string.device_attest_status_current) in texts)
            assertTrue("shown: $texts", "Last Checked" in texts)
        }
    }

    @Test
    fun `the paired list says a desktop is verified by this phone`() {
        storeCertificate()

        onList { list ->
            val texts = shownLabels(list).texts()
            assertEquals("shown: $texts", 1, texts.count { it == verified })
        }
    }

    @Test
    fun `the paired list does not verify an expired certificate`() {
        storeCertificate(notAfter = System.currentTimeMillis() - DAY_MS)

        onList { list -> assertNotVerified(list) }
    }

    @Test
    fun `the paired list does not verify a certificate with another trust level`() {
        storeCertificate(trustLevel = OTHER_LEVEL)

        onList { list -> assertNotVerified(list) }
    }

    @Test
    fun `the paired list calls a recent check current, not verified`() {
        storeCheck()

        onList { list ->
            assertNotVerified(list)
            val texts = shownLabels(list).texts()
            assertTrue("shown: $texts", context.getString(R.string.paired_devices_check_current) in texts)
        }
    }

    private fun assertNotVerified(list: RecyclerView) {
        val texts = shownLabels(list).texts()
        assertTrue(
            "nothing says verified or trusted; shown: $texts",
            texts.none { it.contains("verified", ignoreCase = true) || it.contains("trusted", ignoreCase = true) }
        )
    }

    /** At a narrow width and the largest font, both badges show their whole text inside the row. */
    @Test
    @Config(qualifiers = "w320dp-h1600dp")
    fun `both badges of a row stay whole on a narrow screen with a large font`() {
        RuntimeEnvironment.setFontScale(2f)
        storeCertificate()
        storeCheck()

        onList { list ->
            val labels = shownLabels(list)
            for (text in listOf(verified, context.getString(R.string.paired_devices_check_current))) {
                val badge = labels.single { it.text.toString() == text }
                val visible = Rect()
                assertTrue("\"$text\" is on the screen", badge.getGlobalVisibleRect(visible))
                assertEquals("\"$text\" is not cut off", badge.width, visible.width())
                assertEquals("\"$text\" is not cut off", badge.height, visible.height())
                val lines = requireNotNull(badge.layout) { "\"$text\" is not laid out" }
                val room = badge.width - badge.paddingLeft - badge.paddingRight
                for (line in 0 until lines.lineCount) {
                    assertTrue("\"$text\" fits its badge", lines.getLineWidth(line) <= room)
                    val end = lines.getLineEnd(line)
                    assertTrue("\"$text\" breaks only between words", end == text.length || text[end - 1] == ' ')
                }
                assertTrue(
                    "\"$text\" is as high as its lines",
                    lines.height <= badge.height - badge.paddingTop - badge.paddingBottom
                )
            }
        }
    }
}
