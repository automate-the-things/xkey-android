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
import android.view.View
import android.view.ViewGroup
import androidx.lifecycle.Lifecycle
import androidx.room.Room
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ScreenWork
import java.time.Instant
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config

/**
 * The settings controls take input only once the stored values are shown:
 * they are disabled from the start, enabled when the initial load ends, and a
 * policy lock holds whether it arrives before or after that.
 *
 * The main looper is paused, so nothing the load reads in the background is
 * applied before a test runs the looper.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SettingsLoadingStateTest {

    private lateinit var controller: ActivityController<SettingsActivity>
    private val activity get() = controller.get()

    @Before
    fun setUp() {
        val app = RuntimeEnvironment.getApplication()
        FakeAndroidKeyStore.install()
        forgetPolicy()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java)
                .allowMainThreadQueries()
                .build()
        )
        controller = Robolectric.buildActivity(SettingsActivity::class.java).create()
    }

    @After
    fun tearDown() {
        try {
            // The settings stores outlive a test: a read cut off here never
            // ends, and the next screen would wait for it.
            if (!activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) controller.start()
            awaitLoad()
        } finally {
            runCatching { controller.pause().stop().destroy() }
            try {
                ScreenWork.awaitEnd(activity)
            } finally {
                XKeyDatabase.closeAndClear()
                forgetPolicy()
            }
        }
    }

    /**
     * The policy store is one for the process, so a screen would show the
     * policy an earlier test left in it. The key and the file go first: a
     * store built while only one of them is left reads as unreadable, which
     * locks the controls.
     */
    private fun forgetPolicy() {
        FakeAndroidKeyStore.clear()
        RuntimeEnvironment.getApplication().filesDir.resolve(EnterprisePolicyStore.FILE_NAME).delete()
        EnterprisePolicyStoreHolder.resetForTest()
    }

    @Test
    fun controlsAreDisabledUntilTheLoadEnds() {
        assertStillLoading()
        for (name in CONTROLS) assertFalse("$name is enabled before the load ends", view(name).isEnabled)
    }

    @Test
    fun controlsAreEnabledWhenTheLoadHasEnded() {
        controller.start().resume().visible()
        awaitLoad()
        for (name in CONTROLS) assertTrue("$name is disabled after the load", view(name).isEnabled)
    }

    @Test
    fun aPolicyLockAppliedBeforeTheLoadEndsStays() {
        startLoading()
        activity.applyPolicyLocks(LOCKING)
        assertStillLoading()

        awaitLoad()
        assertLockable(enabled = false, "locked, after the load")
        assertTrue("a control without a lock is disabled", view("switchUsbNative").isEnabled)

        activity.applyPolicyLocks(EffectivePolicy.None)
        assertLockable(enabled = true, "after the policy lifted the lock")
    }

    @Test
    fun aPolicyLockLiftedBeforeTheLoadEndsEnablesNothingYet() {
        startLoading()
        activity.applyPolicyLocks(LOCKING)
        activity.applyPolicyLocks(EffectivePolicy.None)
        assertStillLoading()
        assertLockable(enabled = false, "lock lifted, before the load ends")

        awaitLoad()
        assertLockable(enabled = true, "lock lifted, after the load")
    }

    // --- helpers ---------------------------------------------------------

    /** Starts the screen, which reports the stored policy (none) at once, but applies no stored value yet. */
    private fun startLoading() {
        controller.start()
        assertStillLoading()
    }

    private fun field(name: String): Any? =
        SettingsActivity::class.java.getDeclaredField(name).apply { isAccessible = true }.get(activity)

    private fun view(name: String) = field(name) as View

    private fun assertStillLoading() = assertTrue("the load has already ended", field("isInitializing") as Boolean)

    private fun awaitLoad() =
        MainLooperWait.until("the settings never loaded") { !(field("isInitializing") as Boolean) }

    /** The switch and the radio group that [LOCKING] locks, with the buttons of the group. */
    private fun assertLockable(enabled: Boolean, state: String) {
        val group = view("attestationPolicyRadioGroup") as ViewGroup
        val buttons = (0 until group.childCount).map { group.getChildAt(it) }
        assertTrue("the group has no buttons", buttons.isNotEmpty())
        for (control in buttons + group + view("switchTrustNewDevices")) {
            assertTrue("$control, $state: enabled=${control.isEnabled}", control.isEnabled == enabled)
        }
    }

    private companion object {
        /** Switches, a check box, buttons inside radio groups, text fields and lists. */
        val CONTROLS = listOf(
            "switchBiometricAuth", "switchUsbNative", "checkboxDane",
            "radioPerOperation", "radioTimeWindow", "radioCAxkms", "radioCANone",
            "editTextCAUrl", "editTextCAOrg", "editTextNoiseStaticKey",
            "spinnerTimeWindow", "spinnerBootstrapTimeout"
        )

        val LOCKING = EffectivePolicy.Applied(
            PolicyPayload(
                policyVersion = 1,
                policySerial = 1,
                orgId = "org.example",
                notBefore = Instant.parse("2026-01-01T00:00:00Z"),
                expires = Instant.parse("2027-01-01T00:00:00Z"),
                organizationName = "Example Org",
                nextSoKeySpki = null,
                phone = PhonePolicy(
                    phoneAttestationBiometricPolicy = "never",
                    pairingAllowUnattestableDevices = false
                )
            )
        )
    }
}
