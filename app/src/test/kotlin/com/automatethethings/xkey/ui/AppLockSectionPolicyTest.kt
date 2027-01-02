package com.automatethethings.xkey.ui

import android.app.Application
import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.enterprise.ApplyResult
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.NO_MANAGED_KEY
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ScreenWork
import com.google.android.material.materialswitch.MaterialSwitch
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The App lock section of the built settings screen, with the four policy
 * fields read from the app's own policy store: each control the organization
 * sets has its mark, and none has one without a policy.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockSectionPolicyTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val repository by lazy { AppLockSettingsRepository(context) }

    private val mark = context.getString(R.string.app_lock_set_by_organization)
    private val idleTitle = context.getString(R.string.app_lock_idle_timeout_title)
    private val screenOffTitle = context.getString(R.string.app_lock_screen_off_title)
    private val sealTimeoutTitle = context.getString(R.string.app_seal_timeout_title)
    private val sealOnRebootTitle = context.getString(R.string.app_seal_on_reboot_title)

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        EnterprisePolicyStoreHolder.resetForTest()
        storeUserValues(sealTimeoutHours = 3)
    }

    @After
    fun tearDown() {
        EnterprisePolicyStoreHolder.resetForTest()
        FakeAndroidKeyStore.clear()
        context.filesDir.resolve(EnterprisePolicyStore.FILE_NAME).delete()
        storeUserValues(sealTimeoutHours = null)
        EnterprisePolicyStoreHolder.resetForTest()
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    /** The user's own choices: the defaults, but for the seal timeout. */
    private fun storeUserValues(sealTimeoutHours: Int?) = runBlocking {
        repository.updateIdleTimeout(5)
        repository.updateLockOnScreenOff(true)
        repository.updateSealTimeout(sealTimeoutHours)
        repository.updateSealOnReboot(false)
    }

    /** Stores a signed policy with the app lock [fields] where the app reads its policy. */
    private fun storePolicy(fields: String) {
        val key = PolicyTestSigner.p256()
        val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
        val result = runBlocking {
            EnterprisePolicyStore(context, clock).applyPolicy(
                PolicyTestSigner.sign(PolicyTestSigner.payload(serial = 1, extra = fields), key),
                PolicySourceKind.USER_IMPORT,
                managedPin = null,
                managedName = NO_MANAGED_KEY,
                offeredKey = PolicyTestSigner.spki(key),
            )
        }
        assertTrue("policy applied: $result", result is ApplyResult.Applied)
        EnterprisePolicyStoreHolder.resetForTest()
    }

    private fun views(root: View): Sequence<View> = sequence {
        yield(root)
        if (root is ViewGroup) for (i in 0 until root.childCount) yieldAll(views(root.getChildAt(i)))
    }

    private fun shownTexts(activity: SettingsActivity): List<String> =
        views(activity.window.decorView).filterIsInstance<TextView>()
            .filter { it.isShown }
            .map { it.text.toString() }
            .toList()

    /** The texts shown after [title], up to [next]. */
    private fun List<String>.under(title: String, next: String): List<String> =
        subList(indexOf(title) + 1, indexOf(next))

    private fun switchOf(activity: SettingsActivity, title: String): MaterialSwitch {
        val label = views(activity.window.decorView).filterIsInstance<TextView>().single { it.text.toString() == title }
        val row = label.parent.parent as ViewGroup
        return views(row).filterIsInstance<MaterialSwitch>().single()
    }

    /** Runs [check] on the screen once its App lock section shows the stored values. */
    private fun onSettings(check: (SettingsActivity) -> Unit) {
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                val hours = context.resources.getQuantityString(R.plurals.app_seal_timeout_hours, 3, 3)
                MainLooperWait.until("the app lock settings never loaded") { hours in shownTexts(activity) }
                check(activity)
            }
        }
    }

    @Test
    fun aPolicyWithAllFourFieldsShowsAMarkAtEachControl() {
        storePolicy(
            "\"phone_max_idle_timeout\":\"5m\",\"phone_seal_timeout\":\"1h30m\"," +
                "\"phone_lock_on_screen_off\":true,\"phone_allow_requests_while_locked\":false"
        )

        onSettings { activity ->
            val texts = shownTexts(activity)
            assertTrue("idle timeout", mark in texts.under(idleTitle, screenOffTitle))
            assertTrue("screen-off lock", mark in texts.under(screenOffTitle, sealTimeoutTitle))
            val sealTime = context.resources.getQuantityString(R.plurals.app_seal_timeout_by_organization_minutes, 90, 90)
            assertTrue("seal timeout", sealTime in texts.under(sealTimeoutTitle, sealOnRebootTitle))
            assertTrue("seal on restart", mark in texts.drop(texts.indexOf(sealOnRebootTitle)))
            assertTrue("requests", context.getString(R.string.app_lock_requests_not_allowed) in texts)
            assertFalse(context.getString(R.string.app_lock_requests_allowed) in texts)

            val sealOnReboot = switchOf(activity, sealOnRebootTitle)
            assertTrue("a forced seal on restart shows on", sealOnReboot.isChecked)
            assertFalse("a forced seal on restart cannot be changed", sealOnReboot.isEnabled)
        }
        assertFalse("the user's own choice is not rewritten", runBlocking { repository.getSettings() }.sealOnReboot)
    }

    @Test
    fun aPolicyThatAllowsRequestsShowsOnlyThatLine() {
        storePolicy("\"phone_allow_requests_while_locked\":true")

        onSettings { activity ->
            val texts = shownTexts(activity)
            assertTrue(context.getString(R.string.app_lock_requests_allowed) in texts)
            assertEquals(1, texts.count { it.startsWith(mark) })
            assertTrue(switchOf(activity, sealOnRebootTitle).isEnabled)
        }
    }

    @Test
    fun withoutAPolicyNoMarkIsShown() {
        onSettings { activity ->
            assertEquals(emptyList<String>(), shownTexts(activity).filter { it.startsWith(mark) })
            val sealOnReboot = switchOf(activity, sealOnRebootTitle)
            assertFalse(sealOnReboot.isChecked)
            assertTrue(sealOnReboot.isEnabled)
        }
    }
}
