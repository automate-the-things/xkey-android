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
package com.automatethethings.xkey.ui

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.app.Application
import android.content.Context
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.ConcatAdapter
import androidx.recyclerview.widget.RecyclerView
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.EnrollmentRefusal
import com.automatethethings.xkey.ca.EnrollmentRefusalRecord
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.just
import io.mockk.mockkObject
import io.mockk.runs
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Duration

/**
 * The encrypted prefs file [name], seen from below its encryption. A broken
 * value does not decrypt, as after the loss of the key it was written with.
 */
internal class BreakableStore(context: Context, name: String) {
    private val raw = context.getSharedPreferences(name, Context.MODE_PRIVATE)
    private val saved = HashMap<String, String>()

    fun breakValues() {
        val values = raw.all.filterKeys { !it.startsWith("__androidx_security_crypto_") }
        check(values.isNotEmpty()) { "nothing is stored" }
        val editor = raw.edit()
        values.forEach { (key, value) ->
            saved[key] = value as String
            editor.putString(key, "AAAA".repeat(16))
        }
        editor.apply()
    }

    /** Puts the values back; does nothing for a store that was not broken. */
    fun restore() {
        val editor = raw.edit()
        saved.forEach { (key, value) -> editor.putString(key, value) }
        editor.apply()
        saved.clear()
    }
}

/**
 * A desktop that trusted computing refused loses its paired record, so it has
 * no row in the paired list. Its refusal is listed below the paired devices,
 * which is the user's way to the reason.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class, qualifiers = "w411dp-h1600dp")
class PairedDevicesRefusalUiTest {

    private companion object {
        const val REFUSED_KEY = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"
        const val PAIRED_KEY = "beefcafebeefcafebeefcafebeefcafebeefcafebeefcafebeefcafebeefcafe"
        const val REFUSED_NAME = "refused-desk"
        const val PAIRED_NAME = "paired-desk"
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var paired: PairedDeviceRepository
    private lateinit var enrolled: EnrolledDeviceRepository
    private val refusalStore = BreakableStore(context, "xkey_enrolled_devices")

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        mockkObject(AuditLogger)
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just runs
        paired = PairedDeviceRepository(context)
        enrolled = EnrolledDeviceRepository(context)
        refuse(REFUSED_KEY, REFUSED_NAME)
    }

    @After
    fun tearDown() {
        refusalStore.restore()
        paired.removeDevice(REFUSED_KEY)
        paired.removeDevice(PAIRED_KEY)
        enrolled.clear()
        releaseMocks()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun refuse(deviceId: String, deviceName: String) = enrolled.recordRefusal(
        EnrollmentRefusalRecord(
            deviceId = deviceId,
            deviceName = deviceName,
            refusal = EnrollmentRefusal.ActivationUnsupported("TPM has no EK certificate"),
            refusedAt = System.currentTimeMillis()
        )
    )

    private val refusedCase: String
        get() = context.getString(
            R.string.paired_devices_refused_case,
            context.getString(R.string.device_enrollment_refused_activation_unsupported)
        )

    private val dismissDescription: String
        get() = context.getString(R.string.paired_devices_refused_dismiss_description, REFUSED_NAME)

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun shown(activity: PairedDevicesActivity): List<View> =
        views(activity.window.decorView).filter { it.isShown }.toList()

    private fun shownTexts(activity: PairedDevicesActivity): List<String> =
        shown(activity).filterIsInstance<TextView>().map { it.text.toString() }

    /**
     * Waits until [condition] holds for the shown texts, and fails with what
     * was shown when it never does. A list adapter compares its old and new
     * rows on a thread of its own, which idling the main looper once does not
     * wait for.
     */
    private fun awaitShown(
        activity: PairedDevicesActivity,
        expected: String,
        condition: (List<String>) -> Boolean
    ) {
        if (!MainLooperWait.holds { condition(shownTexts(activity)) }) {
            fail("expected $expected; shown: ${shownTexts(activity)}")
        }
    }

    /** Waits until the lists hold exactly these desktops, by name, and are laid out. */
    private fun awaitDrawn(activity: PairedDevicesActivity, paired: List<String>, refused: List<String>) {
        val list = views(activity.window.decorView).filterIsInstance<RecyclerView>().single()
        val adapters = (list.adapter as ConcatAdapter).adapters
        val pairedRows = adapters.filterIsInstance<PairedDeviceAdapter>().single()
        val refusedRows = adapters.filterIsInstance<RefusedDeviceAdapter>().single()
        awaitShown(activity, "the rows of paired $paired and refused $refused") {
            pairedRows.currentList.map { it.deviceName }.sorted() == paired.sorted() &&
                refusedRows.currentList.map { it.deviceName }.sorted() == refused.sorted() &&
                // A hidden list is not laid out, so its updates stay pending.
                (!list.isShown || !list.hasPendingAdapterUpdates() && !list.isAnimating)
        }
    }

    /** Clicks the one shown view with this content description. */
    private fun click(activity: PairedDevicesActivity, description: String) {
        val matches = shown(activity).filter { it.contentDescription?.toString() == description }
        assertEquals("one view described \"$description\"; shown: ${shownTexts(activity)}", 1, matches.size)
        assertTrue(matches.single().performClick())
    }

    /** Opens the screen and runs [block] once it has drawn these desktops, by name. */
    private fun onScreen(
        paired: List<String> = emptyList(),
        refused: List<String> = listOf(REFUSED_NAME),
        block: (PairedDevicesActivity) -> Unit
    ) {
        ActivityScenario.launch(PairedDevicesActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                awaitDrawn(activity, paired, refused)
                block(activity)
            }
        }
    }

    @Test
    fun `a refused and unpaired desktop is listed below the paired devices and not counted`() {
        paired.addDevice(publicKeyHex = PAIRED_KEY, deviceName = PAIRED_NAME)

        onScreen(paired = listOf(PAIRED_NAME)) { activity ->
            val texts = shownTexts(activity)
            assertTrue("the refused desktop is listed; shown: $texts", REFUSED_NAME in texts)
            assertTrue("its refusal case is named; shown: $texts", refusedCase in texts)
            assertTrue(
                "the paired device comes first; shown: $texts",
                texts.indexOf(PAIRED_NAME) in 0 until texts.indexOf(REFUSED_NAME)
            )
            assertTrue("only the paired device is counted; shown: $texts", "1" in texts)
        }
    }

    @Test
    fun `a refused desktop that is still paired is listed once, as a paired device`() {
        // The paired record and the refusal may differ in the case of the key.
        paired.addDevice(publicKeyHex = REFUSED_KEY.uppercase(), deviceName = REFUSED_NAME)
        refuse(PAIRED_KEY, "other-desk")

        try {
            onScreen(paired = listOf(REFUSED_NAME), refused = listOf("other-desk")) { activity ->
                val texts = shownTexts(activity)
                assertEquals("shown: $texts", 1, texts.count { it == REFUSED_NAME })
                assertEquals("only the unpaired refusal is listed; shown: $texts", 1, texts.count { it == refusedCase })
                assertTrue("shown: $texts", "other-desk" in texts)
            }
        } finally {
            paired.removeDevice(REFUSED_KEY.uppercase())
        }
    }

    @Test
    fun `a tap on a refused desktop opens its detail screen`() {
        onScreen { activity ->
            click(
                activity,
                activity.getString(
                    R.string.paired_devices_refused_description,
                    REFUSED_NAME,
                    activity.getString(R.string.device_enrollment_refused_activation_unsupported)
                )
            )
            val started = shadowOf(activity).nextStartedActivity
            assertNotNull("the detail screen is started", started)
            assertEquals(DeviceDetailActivity::class.java.name, started.component?.className)
            assertEquals(REFUSED_KEY, started.getStringExtra(DeviceDetailActivity.EXTRA_PUBLIC_KEY_HEX))
        }
    }

    @Test
    fun `dismiss clears the stored refusal and removes the entry`() {
        refuse(PAIRED_KEY, "other-desk")
        onScreen(refused = listOf(REFUSED_NAME, "other-desk")) { activity ->
            click(activity, dismissDescription)
        }

        assertNull(enrolled.lastRefusal(REFUSED_KEY))
        assertNotNull("another desktop's refusal stays", enrolled.lastRefusal(PAIRED_KEY))
    }

    @Test
    fun `dismissing the last refusal brings the empty state back`() {
        onScreen { activity ->
            click(activity, dismissDescription)
            awaitDrawn(activity, paired = emptyList(), refused = emptyList())

            val texts = shownTexts(activity)
            assertTrue("the entry is gone; shown: $texts", REFUSED_NAME !in texts)
            assertTrue("shown: $texts", activity.getString(R.string.paired_devices_empty_title) in texts)
        }
        assertNull(enrolled.lastRefusal(REFUSED_KEY))
    }

    @Test
    fun `an empty paired list still shows the refused desktop`() {
        onScreen { activity ->
            val texts = shownTexts(activity)
            assertTrue("the refused desktop is listed; shown: $texts", REFUSED_NAME in texts)
            assertTrue("its refusal case is named; shown: $texts", refusedCase in texts)
            assertTrue("no device is counted as paired; shown: $texts", "0" in texts)
        }
    }

    @Test
    fun `an open list follows a refusal and an unpairing made elsewhere`() {
        enrolled.clear()
        paired.addDevice(publicKeyHex = PAIRED_KEY, deviceName = PAIRED_NAME)

        onScreen(paired = listOf(PAIRED_NAME), refused = emptyList()) { activity ->
            val before = shownTexts(activity)
            assertTrue("shown: $before", PAIRED_NAME in before && "1" in before)
            assertTrue("nothing is refused yet; shown: $before", refusedCase !in before)

            // As the ceremony does it: the refusal first, then the unpairing.
            refuse(PAIRED_KEY, PAIRED_NAME)
            paired.removeDevice(PAIRED_KEY)
            awaitDrawn(activity, paired = emptyList(), refused = listOf(PAIRED_NAME))

            val refused = shownTexts(activity)
            assertTrue("the refusal is listed; shown: $refused", refusedCase in refused)
            assertTrue("no device is counted as paired; shown: $refused", "0" in refused)

            enrolled.clearRefusal(PAIRED_KEY)
            awaitDrawn(activity, paired = emptyList(), refused = emptyList())

            val empty = shownTexts(activity)
            assertTrue("shown: $empty", activity.getString(R.string.paired_devices_empty_title) in empty)
            assertTrue("the entry is gone; shown: $empty", refusedCase !in empty)
        }
    }

    @Test
    fun `dismissing an entry keeps a newer refusal of the same desktop`() {
        onScreen { activity ->
            // Recorded after the entry was drawn, and not drawn yet itself.
            enrolled.recordRefusal(
                EnrollmentRefusalRecord(
                    deviceId = REFUSED_KEY,
                    deviceName = REFUSED_NAME,
                    refusal = EnrollmentRefusal.QuoteInvalid("newer"),
                    refusedAt = System.currentTimeMillis()
                )
            )
            click(activity, dismissDescription)

            assertEquals("newer", enrolled.lastRefusal(REFUSED_KEY)?.refusal?.detail)
            val newerCase = activity.getString(
                R.string.paired_devices_refused_case,
                activity.getString(EnrollmentRefusal.QuoteInvalid("newer").labelRes)
            )
            awaitShown(activity, "the newer refusal in place of the older") { texts ->
                newerCase in texts && refusedCase !in texts
            }
        }
    }

    /** Makes the stored refusals undecryptable, and checks that a direct read then fails. */
    private fun breakRefusals() {
        refusalStore.breakValues()
        assertThrows(SecurityException::class.java) { enrolled.getAllRefusals() }
    }

    private val unreadableLine: String
        get() = context.getString(R.string.paired_devices_refused_unreadable)

    @Test
    fun `a list opened over unreadable refusals says so and recovers`() {
        breakRefusals()

        onScreen(refused = emptyList()) { activity ->
            awaitShown(activity, "the line about unreadable refusals") { unreadableLine in it }

            // A change of the paired devices reloads the list.
            paired.addDevice(publicKeyHex = PAIRED_KEY, deviceName = PAIRED_NAME)
            awaitShown(activity, "the paired device beside the line") { texts ->
                PAIRED_NAME in texts && "1" in texts && unreadableLine in texts
            }

            refusalStore.restore()
            paired.removeDevice(PAIRED_KEY)
            awaitShown(activity, "the refusal, and no line about unreadable ones") { texts ->
                refusedCase in texts && unreadableLine !in texts
            }
        }
    }

    @Test
    fun `an open list keeps its refusals when the store becomes unreadable`() {
        onScreen { activity ->
            val before = shownTexts(activity)
            assertTrue("shown: $before", refusedCase in before && unreadableLine !in before)

            breakRefusals()
            paired.addDevice(publicKeyHex = PAIRED_KEY, deviceName = PAIRED_NAME)
            awaitShown(activity, "the paired device, the known refusal and the line") { texts ->
                PAIRED_NAME in texts && refusedCase in texts && unreadableLine in texts
            }
        }
    }

    @Test
    fun `a dismissal that cannot read the store keeps the entry and says so`() {
        onScreen { activity ->
            breakRefusals()
            click(activity, dismissDescription)
            awaitShown(activity, "the entry and the line") { texts ->
                refusedCase in texts && unreadableLine in texts
            }
        }

        refusalStore.restore()
        assertNotNull("the refusal is still stored", enrolled.lastRefusal(REFUSED_KEY))
    }

    @Test
    fun `an empty list fades in once, not on every reload`() {
        enrolled.clear()

        onScreen(refused = emptyList()) { activity ->
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))
            val title = shown(activity).filterIsInstance<TextView>()
                .single { it.text.toString() == activity.getString(R.string.paired_devices_empty_title) }
            val emptyState = title.parent as View
            assertEquals("the empty state has faded in", 1f, emptyState.alpha, 0f)

            // idle() plays a whole animation, so its start is what tells.
            var restarted = false
            emptyState.animate().setListener(object : AnimatorListenerAdapter() {
                override fun onAnimationStart(animation: Animator) {
                    restarted = true
                }
            })
            enrolled.clear()
            shadowOf(Looper.getMainLooper()).idle()

            assertFalse("a reload leaves it in place", restarted)
        }
    }
}
