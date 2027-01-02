package com.automatethethings.xkey.ui

import android.app.Application
import android.content.Context
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.Spinner
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.enterprise.ApplyResult
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.EnterprisePolicyStoreHolder
import com.automatethethings.xkey.enterprise.NO_MANAGED_KEY
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ScreenWork
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The session length list of the built settings screen: when it is shown, what
 * it shows as chosen, and what a choice stores.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SessionLengthSettingUiTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val title = context.getString(R.string.settings_session_length_title)
    private val untilDisconnect = context.getString(R.string.session_length_until_disconnect)
    private val offered =
        listOf("5 minutes", "15 minutes", "30 minutes", "1 hour", "4 hours", "8 hours", untilDisconnect)

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        EnterprisePolicyStoreHolder.resetForTest()
        store(BiometricSettingsData.DEFAULT)
    }

    @After
    fun tearDown() {
        // A policy file that is gone while its key store record stays reads as unreadable.
        FakeAndroidKeyStore.clear()
        removePolicy()
        store(BiometricSettingsData.DEFAULT)
        XKeyDatabase.closeAndClear()
        FakeAndroidKeyStore.clear()
    }

    /**
     * Stores [settings] off the main thread and keeps the main looper running
     * meanwhile: a write the screen started may still need it, and this one
     * waits behind that write.
     */
    private fun store(settings: BiometricSettingsData) {
        val write = CoroutineScope(Dispatchers.IO).async { BiometricSettingsRepository(context).updateSettings(settings) }
        MainLooperWait.until("the settings were never stored") { write.isCompleted }
        runBlocking { write.await() }
    }

    private fun storeSession(seconds: Int?) =
        store(BiometricSettingsData(authMode = BiometricAuthMode.PER_SESSION, sessionLengthSeconds = seconds))

    private fun storedLength(): Int? = runBlocking {
        BiometricSettingsRepository(context).getSettings().effectiveSessionLengthSeconds
    }

    private fun removePolicy() {
        context.filesDir.resolve(EnterprisePolicyStore.FILE_NAME).delete()
        EnterprisePolicyStoreHolder.resetForTest()
    }

    /** Stores a signed policy with the limit [max] where the app reads its policy. */
    private fun storeLimit(max: String) {
        val key = PolicyTestSigner.p256()
        val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
        val fields = "\"phone_auth_time_window_max\":\"$max\""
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

    private fun isShown(activity: SettingsActivity): Boolean =
        views(activity.window.decorView).filterIsInstance<TextView>().single { it.text.toString() == title }.isShown

    private fun list(activity: SettingsActivity): Spinner {
        val label = views(activity.window.decorView).filterIsInstance<TextView>().single { it.text.toString() == title }
        return views(label.parent as ViewGroup).filterIsInstance<Spinner>().single()
    }

    private fun entries(list: Spinner): List<String> = (0 until list.count).map { list.getItemAtPosition(it).toString() }

    /** Chooses [entry] as a tap in the open list does. */
    private fun choose(list: Spinner, entry: String) {
        val position = entries(list).indexOf(entry)
        assertTrue("$entry is offered", position >= 0)
        list.setSelection(position)
        list.onItemSelectedListener!!.onItemSelected(list, null, position, position.toLong())
    }

    /** Runs [check] on the screen once it shows the stored settings and has no work waiting. */
    private fun onSettings(check: (SettingsActivity) -> Unit) {
        ScreenWork.onScreen<SettingsActivity> { scenario ->
            scenario.onActivity { activity ->
                val initializing = SettingsActivity::class.java.getDeclaredField("isInitializing")
                initializing.isAccessible = true
                MainLooperWait.until("the settings never loaded") { !initializing.getBoolean(activity) }
                shadowOf(Looper.getMainLooper()).idle()
                check(activity)
            }
        }
    }

    @Test
    fun theListIsShownOnlyForPerSession() {
        for (mode in BiometricAuthMode.entries) {
            store(BiometricSettingsData(authMode = mode))
            onSettings { assertEquals("$mode", mode == BiometricAuthMode.PER_SESSION, isShown(it)) }
        }
    }

    @Test
    fun theListIsHiddenWhileVerificationIsOff() {
        store(
            BiometricSettingsData(
                uvPolicy = UserVerificationPolicy.DISABLED,
                authMode = BiometricAuthMode.PER_SESSION
            )
        )
        onSettings { assertEquals(false, isShown(it)) }
    }

    @Test
    fun theListFollowsAChangeOfTheMode() {
        onSettings { activity ->
            for ((radio, shown) in listOf("radioPerSession" to true, "radioTimeWindow" to false)) {
                val field = SettingsActivity::class.java.getDeclaredField(radio)
                field.isAccessible = true
                (field.get(activity) as android.widget.RadioButton).isChecked = true
                assertEquals(radio, shown, isShown(activity))
            }
        }
    }

    @Test
    fun theStoredLengthIsTheChosenEntry() {
        val lengths = listOf(300, 900, 1800, 3600, 14_400, 28_800, null)
        for ((seconds, entry) in lengths.zip(offered)) {
            storeSession(seconds)
            onSettings { activity ->
                assertEquals(offered, entries(list(activity)))
                assertEquals(entry, list(activity).selectedItem)
            }
            assertEquals("filling the screen stores nothing", seconds, storedLength())
        }
    }

    @Test
    fun aLengthThatIsNotOfferedIsItsOwnEntry() {
        for ((seconds, entry, position) in listOf(Triple(2700, "45 minutes", 3), Triple(301, "301 seconds", 1))) {
            storeSession(seconds)
            onSettings { activity ->
                assertEquals(offered.toMutableList().apply { add(position, entry) }, entries(list(activity)))
                assertEquals(entry, list(activity).selectedItem)
            }
            assertEquals("filling the screen stores nothing", seconds, storedLength())
        }
    }

    @Test
    fun aLengthCutByTheLimitIsShownAsItIsAndNotStored() = assertCutTo2Hours(28_800)

    @Test
    fun noLengthUnderALimitIsShownAsTheLimitAndNotStored() = assertCutTo2Hours(null)

    private fun assertCutTo2Hours(seconds: Int?) {
        storeSession(seconds)
        storeLimit("2h")
        onSettings { assertEquals("2 hours", list(it).selectedItem) }
        removePolicy()
        assertEquals("the user's own choice is not rewritten", seconds, storedLength())
    }

    @Test
    fun aLimitOfSecondsIsShownAsTheLength() = assertLimitIsTheLength("90s", "90 seconds")

    @Test
    fun aLimitOfTwoMinutesIsShownAsTheLength() = assertLimitIsTheLength("2m", "2 minutes")

    private fun assertLimitIsTheLength(limit: String, entry: String) {
        storeSession(3600)
        storeLimit(limit)
        onSettings { activity ->
            assertTrue("the list is shown", isShown(activity))
            assertEquals(listOf(entry) + offered, entries(list(activity)))
            assertEquals(entry, list(activity).selectedItem)
        }
        removePolicy()
        assertEquals("the user's own choice is not rewritten", 3600, storedLength())
    }

    @Test
    fun aChoiceIsStored() {
        storeSession(null)
        onSettings { activity ->
            choose(list(activity), "1 hour")
            MainLooperWait.until("the length was never stored") { storedLength() == 3600 }
            choose(list(activity), untilDisconnect)
            MainLooperWait.until("the length was never removed") { storedLength() == null }
        }
        assertNull(storedLength())
    }

    @Test
    fun aRefusedChoiceIsPutBack() {
        storeSession(1800)
        storeLimit("2h")
        onSettings { activity ->
            for (refused in listOf("8 hours", untilDisconnect)) {
                choose(list(activity), refused)
                assertEquals(refused, list(activity).selectedItem)
                MainLooperWait.until("$refused was never put back") { list(activity).selectedItem == "30 minutes" }
            }
        }
        removePolicy()
        assertEquals(1800, storedLength())
    }
}
