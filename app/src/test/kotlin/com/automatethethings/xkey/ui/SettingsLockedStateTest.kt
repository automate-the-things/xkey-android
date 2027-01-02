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

package com.automatethethings.xkey.ui

import android.app.Application
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.room.Room
import com.automatethethings.xkey.R
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.settings.forcesAttestation
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ScreenWork
import com.google.android.material.materialswitch.MaterialSwitch
import java.time.Duration
import java.time.Instant
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
 * Settings shows what the enterprise policy decides: a switch the policy
 * locks is disabled, keeps the enforced value the repositories give it and
 * says "Set by your organisation"; an unreadable policy locks every such
 * switch and shows a banner saying the app must be cleared; the home
 * screen's audit log entry point follows `user_can_view_audit_log`.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SettingsLockedStateTest {

    private lateinit var app: Application
    private var controller: ActivityController<SettingsActivity>? = null

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        FakeAndroidKeyStore.install()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
    }

    @After
    fun tearDown() {
        try {
            controller?.let { runCatching { it.pause().stop().destroy() } }
            controller?.let { ScreenWork.awaitEnd(it.get()) }
        } finally {
            XKeyDatabase.closeAndClear()
            FakeAndroidKeyStore.clear()
        }
    }

    // --- which controls a policy locks -------------------------------

    @Test
    fun noPolicyLocksNothing() {
        assertEquals(emptySet<PolicyLockedControl>(), policyLockedControls(EffectivePolicy.None))
        assertEquals(emptySet<PolicyLockedControl>(), policyLockedControls(applied(PhonePolicy())))
    }

    @Test
    fun anUnreadablePolicyLocksEveryControl() {
        assertEquals(PolicyLockedControl.entries.toSet(), policyLockedControls(EffectivePolicy.Unreadable))
    }

    @Test
    fun eachFieldLocksItsControl() {
        assertEquals(
            setOf(PolicyLockedControl.BIOMETRIC_REQUIRED),
            policyLockedControls(applied(PhonePolicy(fido2AlwaysUv = true)))
        )
        assertEquals(
            setOf(PolicyLockedControl.ATTESTATION_BIOMETRIC),
            policyLockedControls(applied(PhonePolicy(phoneAttestationBiometricPolicy = "never")))
        )
        assertEquals(
            setOf(PolicyLockedControl.REQUIRE_IDEVID, PolicyLockedControl.FULL_ATTESTATION),
            policyLockedControls(applied(PhonePolicy(attestationMode = "tpm2")))
        )
        assertEquals(
            emptySet<PolicyLockedControl>(),
            policyLockedControls(applied(PhonePolicy(attestationMode = "auto", fido2AlwaysUv = false)))
        )
        assertEquals(
            setOf(PolicyLockedControl.TRUST_NEW_DEVICES),
            policyLockedControls(applied(PhonePolicy(pairingAllowUnattestableDevices = false)))
        )
        assertEquals(
            setOf(PolicyLockedControl.NATIVE_USB, PolicyLockedControl.TCP_HSM),
            policyLockedControls(applied(PhonePolicy(phoneAllowNativeUsb = false, phoneAllowTcpTransport = false)))
        )
        assertEquals(
            setOf(PolicyLockedControl.TPM_CERTIFICATE_DAYS),
            policyLockedControls(applied(PhonePolicy(phoneTpmCertificateValidity = Duration.ofDays(30))))
        )
    }


    @Test
    fun attestationLocksFollowTheRepositoryRule() {
        val attestationLocks = setOf(PolicyLockedControl.REQUIRE_IDEVID, PolicyLockedControl.FULL_ATTESTATION)
        for (mode in listOf("", "auto", "software")) {
            assertFalse(mode, forcesAttestation(mode))
            assertEquals(mode, emptySet<PolicyLockedControl>(), policyLockedControls(applied(PhonePolicy(attestationMode = mode))))
        }
        // tpm2 and strict force attestation, and so does a mode the phone
        // does not know (fail closed).
        for (mode in listOf("tpm2", "strict", "a-future-mode")) {
            assertTrue(mode, forcesAttestation(mode))
            assertEquals(mode, attestationLocks, policyLockedControls(applied(PhonePolicy(attestationMode = mode))))
        }
    }

    @Test
    fun theAuditLogEntryPointFollowsThePolicy() {
        assertTrue(auditLogVisible(EffectivePolicy.None))
        assertTrue(auditLogVisible(applied(PhonePolicy(userCanViewAuditLog = true))))
        assertFalse(auditLogVisible(applied(PhonePolicy(userCanViewAuditLog = false))))
        assertFalse(auditLogVisible(EffectivePolicy.Unreadable))
    }

    // --- the screen ----------------------------------------------------

    @Test
    fun aLockedSwitchIsDisabledAndSaysWhoSetIt() {
        val activity = launch()

        activity.applyPolicyLocks(applied(PhonePolicy(pairingAllowUnattestableDevices = false)))
        idle()

        val trust = switchTitled(activity, app.getString(R.string.settings_trusted_computing_trust_new))
        assertFalse("locked switch still enabled", trust.isEnabled)
        assertTrue("no summary on the locked switch", rowSays(trust, POLICY_LOCK_SUMMARY))
        val usb = switchTitled(activity, app.getString(R.string.settings_usb_native_title))
        assertTrue("an unlocked switch was disabled", usb.isEnabled)
        assertFalse("summary on an unlocked switch", rowSays(usb, POLICY_LOCK_SUMMARY))
        assertFalse("banner without an unreadable policy", screenSays(activity, POLICY_UNREADABLE_MESSAGE))

        // A policy that stops locking the switch gives it back.
        activity.applyPolicyLocks(EffectivePolicy.None)
        idle()
        assertTrue(trust.isEnabled)
        assertFalse(rowSays(trust, POLICY_LOCK_SUMMARY))
    }

    @Test
    fun anUnreadablePolicyLocksTheSwitchesAndShowsTheBanner() {
        val activity = launch()

        activity.applyPolicyLocks(EffectivePolicy.Unreadable)
        activity.applyPolicyLocks(EffectivePolicy.Unreadable)
        idle()

        for (title in listOf(R.string.settings_trusted_computing_trust_new, R.string.settings_usb_native_title)) {
            val switch = switchTitled(activity, app.getString(title))
            assertFalse("${app.getString(title)} still enabled", switch.isEnabled)
            assertTrue(rowSays(switch, POLICY_LOCK_SUMMARY))
        }
        assertEquals("one banner", 1, countText(activity.window.decorView, POLICY_UNREADABLE_MESSAGE))

        activity.applyPolicyLocks(EffectivePolicy.None)
        idle()
        assertFalse("banner kept after the policy became readable", screenSays(activity, POLICY_UNREADABLE_MESSAGE))
    }

    // --- helpers ---------------------------------------------------------

    private fun launch(): SettingsActivity {
        val activity = Robolectric.buildActivity(SettingsActivity::class.java).setup()
            .also { controller = it }
            .get()
        val initializing = SettingsActivity::class.java.getDeclaredField("isInitializing").apply { isAccessible = true }
        MainLooperWait.until("the settings never loaded") { !initializing.getBoolean(activity) }
        idle()
        return activity
    }

    private fun idle() = shadowOf(Looper.getMainLooper()).idle()

    /** The switch in the row whose title is [title]. */
    private fun switchTitled(activity: SettingsActivity, title: String): MaterialSwitch {
        val label = findText(activity.window.decorView, title)
        assertNotNull("no row titled $title", label)
        val row = (label!!.parent as View).parent as ViewGroup
        return (0 until row.childCount).map { row.getChildAt(it) }.filterIsInstance<MaterialSwitch>().single()
    }

    private fun rowSays(switch: MaterialSwitch, text: String): Boolean {
        val column = (switch.parent as ViewGroup).getChildAt(0) as LinearLayout
        return countText(column, text) > 0
    }

    private fun screenSays(activity: SettingsActivity, text: String) =
        countText(activity.window.decorView, text) > 0

    private fun findText(view: View, text: String): TextView? {
        if (view is TextView && view.text?.toString() == text) return view
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) findText(view.getChildAt(i), text)?.let { return it }
        }
        return null
    }

    private fun countText(view: View, text: String): Int {
        var n = if (view is TextView && view.text?.toString() == text) 1 else 0
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) n += countText(view.getChildAt(i), text)
        }
        return n
    }

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = phone
        )
    )
}
