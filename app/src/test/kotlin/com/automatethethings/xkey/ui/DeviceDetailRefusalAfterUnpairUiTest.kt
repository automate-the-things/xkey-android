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
import android.app.Dialog
import android.content.Context
import android.content.Intent
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ble.EnrollmentRefusedException
import com.automatethethings.xkey.ble.TcgEnrollmentCeremony
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.EnrollmentRefusal
import com.automatethethings.xkey.ca.EnrollmentRefusalRecord
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.ProtocolException
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.releaseMocks
import com.google.android.material.materialswitch.MaterialSwitch
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.runs
import java.text.SimpleDateFormat
import java.time.Duration
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog

/**
 * When trusted computing requires onboarding, a desktop whose TPM has no EK
 * certificate is answered -32010 and the ceremony removes its paired record.
 * The device screen then has no device to show; the refusal must still be in
 * front of the user, with the desktop's code, rather than the screen closing
 * before it is drawn.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DeviceDetailRefusalAfterUnpairUiTest {

    private companion object {
        const val DEVICE_KEY = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"
        const val DEVICE_NAME = "desk"
        const val FIXTURE = "tcg-enrollment/remote.getTCGCSRIDevID.error.attestation-unsupported.json"
        const val DETAIL =
            "remote.getTCGCSRIDevID: desktop answered -32010 (attestation unsupported): " +
                "the TPM has no endorsement key certificate"
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var paired: PairedDeviceRepository
    private lateinit var enrolled: EnrolledDeviceRepository
    private val pairedStore = BreakableStore(context, "xkey_paired_devices")
    private val refusalStore = BreakableStore(context, "xkey_enrolled_devices")

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        mockkObject(AuditLogger)
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just runs
        every {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = any(), deviceName = any(), refusalCase = any(), detail = any()
            )
        } just runs
        paired = PairedDeviceRepository(context)
        enrolled = EnrolledDeviceRepository(context)
        paired.addDevice(publicKeyHex = DEVICE_KEY, deviceName = DEVICE_NAME)
    }

    @After
    fun tearDown() {
        pairedStore.restore()
        refusalStore.restore()
        paired.removeDevice(DEVICE_KEY)
        enrolled.removeDevice(DEVICE_KEY)
        releaseMocks()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun shownTexts(root: View): List<String> =
        views(root).filterIsInstance<TextView>()
            .filter { it.isShown }
            .map { it.text.toString() }
            .toList()

    /** Runs the onboarding ceremony against a desktop that answers the -32010 fixture. */
    private fun runCeremonyAgainstTpmWithoutEkCert() {
        val text = requireNotNull(javaClass.classLoader!!.getResourceAsStream(FIXTURE)) { "missing error fixture" }
            .use { it.readBytes().toString(Charsets.UTF_8) }
        val error = requireNotNull(Response.fromJson(text).error)
        assertEquals(ErrorCodes.ATTESTATION_UNSUPPORTED, error.code)

        val ceremony = TcgEnrollmentCeremony(
            requester = { _, _ -> throw ProtocolException("Remote error: ${error.message}", errorCode = error.code) },
            ca = mockk(),
            enrolledRepo = enrolled,
            pairedRepo = paired,
            pairing = paired.pairingGeneration(DEVICE_KEY)!!,
            idevidVerifier = mockk(),
            isCurrent = { true },
            xkmsServerConfigured = { false },
            daysToIssueFor = { error("nothing is issued here") },
            allowedPcrBanks = { error("no quote is asked for here") },
            onboardingRequired = true
        )
        try {
            runBlocking { ceremony.run(DEVICE_KEY, DEVICE_NAME) }
            fail("the ceremony must refuse a desktop answering -32010")
        } catch (expected: EnrollmentRefusedException) {
        }
    }

    @Test
    fun `the refusal stays visible after the paired record is removed`() {
        runCeremonyAgainstTpmWithoutEkCert()
        // The removal itself is unchanged: the desktop is no longer paired.
        assertNull(paired.getDevice(DEVICE_KEY))
        assertNotNull(enrolled.lastRefusal(DEVICE_KEY))

        onScreen("a dialog", { dialogShown() }) { activity ->
            val dialog = ShadowDialog.getLatestDialog()
            val shown = shownTexts(activity.window.decorView) +
                (dialog?.takeIf { it.isShowing }?.window?.decorView?.let(::shownTexts) ?: emptyList())
            assertTrue(
                "the refusal with the desktop's code is shown; shown: $shown",
                shown.any { DETAIL in it }
            )
            assertTrue(
                "the refusal case is named; shown: $shown",
                shown.any { it == activity.getString(com.automatethethings.xkey.R.string.device_enrollment_refused_activation_unsupported) }
            )
            assertFalse("the screen stays until the user has seen the refusal", activity.isFinishing)

            dismissAndIdle(dialog)
            assertTrue("dismissing the refusal closes the screen", activity.isFinishing)
        }
    }

    @Test
    fun `the end date of the certificate this phone issued is shown`() {
        val end = System.currentTimeMillis() + Duration.ofDays(90).toMillis()
        paired.updateDeviceIDevID(
            publicKeyHex = DEVICE_KEY,
            certificateDER = byteArrayOf(0x30, 0x00),
            certificateChain = null,
            trustLevel = "full-attestation",
            subjectDN = "CN=$DEVICE_NAME",
            notAfter = end
        )

        onScreen { activity ->
            val shown = shownTexts(activity.window.decorView)
            val date = SimpleDateFormat("MMM d, yyyy", Locale.getDefault()).format(Date(end))
            val label = shown.indexOf(activity.getString(R.string.device_idevid_expires))
            assertTrue("the certificate is named by what it is; shown: $shown",
                "Device Identity Certificate (LDevID)" in shown)
            assertTrue("no row for the end date; shown: $shown", label >= 0)
            assertEquals("the end date; shown: $shown", date, shown[label + 1])
        }
    }

    private fun dismissAndIdle(dialog: Dialog) {
        dialog.dismiss()
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun refuse(deviceId: String) = enrolled.recordRefusal(
        EnrollmentRefusalRecord(
            deviceId = deviceId,
            deviceName = DEVICE_NAME,
            refusal = EnrollmentRefusal.ActivationUnsupported(DETAIL),
            refusedAt = System.currentTimeMillis()
        )
    )

    private fun dialogShown() = ShadowDialog.getLatestDialog()?.isShowing == true

    /**
     * Opens the device screen of [DEVICE_KEY] and runs [block] on it once
     * [loaded] holds: the device is on the screen, or what a case without a
     * readable device shows instead. A screen that closes ends the wait.
     */
    private fun onScreen(
        what: String = "the device",
        loaded: (List<String>) -> Boolean = { DEVICE_NAME in it },
        block: (DeviceDetailActivity) -> Unit
    ) {
        val intent = Intent(context, DeviceDetailActivity::class.java)
            .putExtra(DeviceDetailActivity.EXTRA_PUBLIC_KEY_HEX, DEVICE_KEY)
        ActivityScenario.launch<DeviceDetailActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                val root = activity.window.decorView
                MainLooperWait.holds { activity.isFinishing || loaded(shownTexts(root)) }
                assertTrue("$what is shown; shown: ${shownTexts(root)}", loaded(shownTexts(root)))
                block(activity)
            }
        }
    }

    @Test
    fun `a refusal recorded in another case of the key is shown`() {
        refuse(DEVICE_KEY.uppercase())

        onScreen { activity ->
            val shown = shownTexts(activity.window.decorView)
            assertTrue("the refusal is shown; shown: $shown", DETAIL in shown)
        }
    }

    @Test
    fun `an open screen shows a new refusal, and closes with it when the desktop is removed`() {
        onScreen { activity ->
            assertFalse(DETAIL in shownTexts(activity.window.decorView))

            refuse(DEVICE_KEY)
            shadowOf(Looper.getMainLooper()).idle()
            val shown = shownTexts(activity.window.decorView)
            assertTrue("the refusal is shown without a resume; shown: $shown", DETAIL in shown)

            paired.removeDevice(DEVICE_KEY)
            shadowOf(Looper.getMainLooper()).idle()
            val dialog = requireNotNull(ShadowDialog.getLatestDialog()) { "no refusal dialog" }
            assertTrue(dialog.isShowing)
            val inDialog = shownTexts(requireNotNull(dialog.window).decorView)
            assertTrue("the dialog names the refusal; shown: $inDialog", DETAIL in inDialog)
            assertFalse(activity.isFinishing)

            dismissAndIdle(dialog)
            assertTrue("dismissing the refusal closes the screen", activity.isFinishing)
        }
    }

    @Test
    fun `opening the screen writes nothing to the store it follows`() {
        // A period outside the presets, so the spinner gets its extra entry.
        paired.updateDeviceSettings(
            publicKeyHex = DEVICE_KEY,
            requireAttestationForKeyUse = false,
            requireAttestationForKeyAttestation = false,
            attestationGracePeriodMinutes = 45
        )
        val before = PairedDeviceRepository.storeChanges.value

        onScreen {
            assertEquals(before, PairedDeviceRepository.storeChanges.value)
            assertEquals(45, paired.getDevice(DEVICE_KEY)?.attestationGracePeriodMinutes)
        }
    }

    @Test
    fun `a user who unpairs a refused desktop is not shown the refusal again`() {
        refuse(DEVICE_KEY)

        onScreen { activity ->
            val label = activity.getString(R.string.device_unpair_button)
            views(activity.window.decorView).filterIsInstance<TextView>()
                .single { it.text.toString() == label && it.isClickable }
                .performClick()
            val confirm = ShadowDialog.getLatestDialog() as AlertDialog
            confirm.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            shadowOf(Looper.getMainLooper()).idle()

            assertNull(paired.getDevice(DEVICE_KEY))
            assertTrue("the screen closes", activity.isFinishing)
            assertSame("no further dialog is shown", confirm, ShadowDialog.getLatestDialog())
        }
    }

    /** Makes the stored refusals undecryptable, and checks that a direct read then fails. */
    private fun breakRefusals() {
        refusalStore.breakValues()
        assertThrows(SecurityException::class.java) { enrolled.lastRefusal(DEVICE_KEY) }
    }

    /** The same for the paired devices. */
    private fun breakPairedDevices() {
        pairedStore.breakValues()
        assertThrows(SecurityException::class.java) { paired.getDevice(DEVICE_KEY) }
    }

    /** Stores both requirements as on, so that a control that was never loaded differs from them. */
    private fun requireAttestation() = paired.updateDeviceSettings(
        publicKeyHex = DEVICE_KEY,
        requireAttestationForKeyUse = true,
        requireAttestationForKeyAttestation = true,
        attestationGracePeriodMinutes = 45
    )

    private fun assertSettingsUnchanged() {
        val stored = requireNotNull(paired.getDevice(DEVICE_KEY)) { "the device is no longer paired" }
        assertTrue(stored.requireAttestationForKeyUse)
        assertTrue(stored.requireAttestationForKeyAttestation)
        assertEquals(45, stored.attestationGracePeriodMinutes)
    }

    private fun idledTexts(activity: DeviceDetailActivity): List<String> {
        shadowOf(Looper.getMainLooper()).idle()
        return shownTexts(activity.window.decorView)
    }

    private fun keyUseSwitch(activity: DeviceDetailActivity): MaterialSwitch =
        views(activity.window.decorView).filterIsInstance<MaterialSwitch>()
            .single { it.text.toString() == activity.getString(R.string.device_require_attest_key_use) }

    @Test
    fun `a paired device whose refusal cannot be read says so, and recovers`() {
        refuse(DEVICE_KEY)
        breakRefusals()
        val unreadable = context.getString(R.string.device_refusal_unreadable)

        onScreen { activity ->
            val shown = shownTexts(activity.window.decorView)
            assertTrue("the refusal row says so; shown: $shown", unreadable in shown)
            assertTrue("the device is shown; shown: $shown", DEVICE_NAME in shown)

            refusalStore.restore()
            // A change of the paired record reloads the screen.
            requireAttestation()
            val restored = idledTexts(activity)
            assertTrue("shown: $restored", DETAIL in restored && unreadable !in restored)

            breakRefusals()
            paired.updateDeviceSettings(DEVICE_KEY, false, false, 5)
            val broken = idledTexts(activity)
            assertTrue("shown: $broken", unreadable in broken && DETAIL !in broken)
            assertFalse(activity.isFinishing)
        }
    }

    /** The dialog that says the reason cannot be read is up, and dismissing it closes the screen. */
    private fun assertClosesAfterSayingUnreadable(activity: DeviceDetailActivity) {
        assertFalse("the screen does not close silently", activity.isFinishing)
        val dialog = requireNotNull(ShadowDialog.getLatestDialog()) { "no dialog" }
        assertTrue(dialog.isShowing)
        val inDialog = shownTexts(requireNotNull(dialog.window).decorView)
        assertTrue(
            "shown: $inDialog",
            activity.getString(R.string.device_unpaired_refusal_unreadable) in inDialog
        )
        dismissAndIdle(dialog)
        assertTrue("dismissing it closes the screen", activity.isFinishing)
    }

    @Test
    fun `a device that is not paired says that its refusal cannot be read before closing`() {
        refuse(DEVICE_KEY)
        paired.removeDevice(DEVICE_KEY)
        breakRefusals()

        onScreen("a dialog", { dialogShown() }) { activity -> assertClosesAfterSayingUnreadable(activity) }
    }

    @Test
    fun `an open screen whose device is unpaired says that its refusal cannot be read`() {
        refuse(DEVICE_KEY)

        onScreen { activity ->
            breakRefusals()
            paired.removeDevice(DEVICE_KEY)
            shadowOf(Looper.getMainLooper()).idle()
            assertClosesAfterSayingUnreadable(activity)
        }
    }

    @Test
    fun `a record that cannot be read is not a device that is not paired`() {
        requireAttestation()
        breakPairedDevices()
        val unreadable = context.getString(R.string.device_unreadable)

        onScreen("that the record cannot be read", { unreadable in it }) { activity ->
            val shown = shownTexts(activity.window.decorView)
            assertTrue("shown: $shown", unreadable in shown)
            assertFalse("the screen stays", activity.isFinishing)
            assertNull("no dialog says the device is gone", ShadowDialog.getLatestDialog())

            // The switch was never loaded; what it holds must not be stored.
            val switch = keyUseSwitch(activity)
            assertFalse("the settings are off", switch.isEnabled)
            pairedStore.restore()
            switch.toggle()
            shadowOf(Looper.getMainLooper()).idle()
            assertSettingsUnchanged()

            // A refusal reloads the screen, which can read the record again.
            refuse(DEVICE_KEY)
            val restored = idledTexts(activity)
            assertTrue("shown: $restored", DEVICE_NAME in restored && unreadable !in restored)
            assertTrue(switch.isEnabled && switch.isChecked)
        }
    }

    @Test
    fun `an open screen says when the record becomes unreadable, and stays`() {
        onScreen { activity ->
            breakPairedDevices()
            refuse(DEVICE_KEY)
            val shown = idledTexts(activity)
            assertTrue("shown: $shown", activity.getString(R.string.device_unreadable) in shown)
            assertFalse(activity.isFinishing)
            assertNull(ShadowDialog.getLatestDialog())
        }
    }

    @Test
    fun `a settings change that cannot read the record saves nothing and says so`() {
        requireAttestation()

        onScreen { activity ->
            breakPairedDevices()
            keyUseSwitch(activity).toggle()
            val shown = idledTexts(activity)
            assertTrue("shown: $shown", activity.getString(R.string.device_unreadable) in shown)
            assertFalse(activity.isFinishing)
        }
        pairedStore.restore()
        assertSettingsUnchanged()
    }

    @Test
    fun `an unpairing that cannot read the store keeps the screen and says so`() {
        onScreen { activity ->
            breakPairedDevices()
            val label = activity.getString(R.string.device_unpair_button)
            views(activity.window.decorView).filterIsInstance<TextView>()
                .single { it.text.toString() == label && it.isClickable }
                .performClick()
            (ShadowDialog.getLatestDialog() as AlertDialog).getButton(AlertDialog.BUTTON_POSITIVE).performClick()
            val shown = idledTexts(activity)
            assertTrue("shown: $shown", activity.getString(R.string.device_unreadable) in shown)
            assertFalse("the device is still paired", activity.isFinishing)
        }
        pairedStore.restore()
        assertNotNull(paired.getDevice(DEVICE_KEY))
    }
}
