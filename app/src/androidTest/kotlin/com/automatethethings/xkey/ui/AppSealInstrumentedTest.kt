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

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.EditText
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.Espresso.openActionBarOverflowOrOptionsMenu
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import com.automatethethings.xkey.R
import com.automatethethings.xkey.XKeyTestRunner
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.RunAppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.Request
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.Response
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

/**
 * The app seal end to end, on an Android emulator only: the test sets a
 * screen lock PIN in its setup and removes it after, which it never does on
 * a phone (it skips unless the device is an emulator with no screen lock).
 * It fails, before it changes anything, when the app holds a keyring, a Keystore key
 * of one or a sealed record, and it deletes the keyring it makes at its end ([RunAppSeal]). When a
 * keyring is still on disk then, the PIN that opens it stays too, and the test fails
 * and says why.
 *
 * Seal from the app bar, a paired request is refused with "App is sealed",
 * unseal with the PIN on the system credential screen through UiAutomator,
 * and the same request then succeeds.
 */
@RunWith(AndroidJUnit4::class)
class AppSealInstrumentedTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private var scenario: ActivityScenario<MainActivity>? = null
    private var pinSet = false
    private val seal = RunAppSeal(context, "AppSealInstrumentedTest ${UUID.randomUUID()}")

    @Before
    fun setUp() {
        assumeTrue("runs on an emulator only", isEmulator())
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        assumeFalse("a screen lock is already set; it is never replaced", keyguard?.isDeviceSecure == true)
        seal.requireNothingHeld()
        pinSet = true
        setPin()
        XKeyTestRunner.keepAppUnlocked = false
        // requireNothingHeld saw no screen lock, so the start of the app made no keyring and makes none now.
        seal.create()
        assertFalse("the app is sealed", AppSeal.isSealed)
    }

    @After
    fun tearDown() {
        // Closing the activity can fail, and then the keyring and the PIN still have to go.
        // JUnit reports what fails here beside the failure of the test.
        undo(
            { scenario?.close() },
            { XKeyTestRunner.keepAppUnlocked = true },
            { AppLock.machine.unlocked() },
            { if (pinSet) seal.putBack(::clearPin) },
        )
    }

    @Test
    fun sealRefusesRequestsUntilTheCredentialUnseals() {
        val handler = RequestHandler(
            context = context,
            keystoreManager = KeystoreManager(context),
            biometricLauncher = null,
            sessionAuthManager = SessionAuthManager()
        )
        assertNull("served before the seal", call(handler).error)

        AppLock.machine.unlocked()
        scenario = ActivityScenario.launch(MainActivity::class.java)
        awaitResumed(MainActivity::class.java)
        pickSealAction()
        onView(withText(R.string.app_seal_confirm_button)).perform(click())

        awaitResumed(UnsealActivity::class.java)
        assertTrue(AppSeal.isSealed)
        assertEquals(SealReason.ACTION, AppSeal.state.reason)
        val refused = call(handler).error
        assertEquals(ErrorCodes.OPERATION_DENIED, refused?.code)
        assertEquals("App is sealed", refused?.message)

        val device = UiDevice.getInstance(instrumentation)
        val entry = enterCredential(device, PIN)
        assertNotNull("the credential screen did not show; windows: ${describeWindows()}", entry)
        Log.i(TAG, "PIN entered through $entry")

        awaitCondition("the PIN did not unseal the app", PROMPT_TIMEOUT_MS) { !AppSeal.isSealed }
        assertTrue(!AppLock.machine.isLocked)
        assertNull("refused after the unseal", call(handler).error)
    }

    /** Without the old PIN locksettings answers on its error output only, and the screen lock stays. */
    @Test
    fun theErrorOutputOfAFailedScreenLockCallIsInTheMessage() {
        val message = assertThrows(AssertionError::class.java) { clearPin("") }.message.orEmpty()

        assertTrue(message, "the device still has a screen lock" in message)
        assertTrue(message, "Error while executing command: clear" in message)
    }

    /**
     * Picks Seal xKey from the main screen's toolbar: as an action when the
     * toolbar has room for it, else from its overflow menu.
     */
    private fun pickSealAction() {
        val shownAsAction = runCatching {
            onView(withId(R.id.action_seal)).check(matches(isDisplayed()))
        }.isSuccess
        if (shownAsAction) {
            onView(withId(R.id.action_seal)).perform(click())
        } else {
            openActionBarOverflowOrOptionsMenu(context)
            onView(withText(R.string.app_seal_action)).perform(click())
        }
    }

    private fun call(handler: RequestHandler): Response =
        runBlocking { handler.handleRequest(Request(1, "getInfo", null)) }

    private fun awaitResumed(type: Class<out Activity>) {
        awaitCondition("${type.simpleName} is not in front", PROMPT_TIMEOUT_MS) {
            var resumed = false
            instrumentation.runOnMainSync {
                resumed = ActivityLifecycleMonitorRegistry.getInstance()
                    .getActivitiesInStage(Stage.RESUMED)
                    .any { type.isInstance(it) }
            }
            resumed
        }
    }

    /** How [enterCredential] put the PIN into the credential screen. */
    enum class CredentialEntry {
        /** Set as the text of the screen's PIN field. */
        FIELD,

        /** Typed into the focused System UI window with `input text`. */
        SHELL_INPUT,
    }

    companion object {
        const val PIN = "1357"
        private const val TAG = "AppSealInstrumentedTest"
        private const val SYSTEM_UI = "com.android.systemui"
        private const val CREDENTIAL_FIELD = "lockPassword"
        private const val PROMPT_TIMEOUT_MS = 15_000L
        private const val POLL_MS = 250L
        private const val TREE_MAX_DEPTH = 10
        private const val TREE_MAX_NODES = 80

        /**
         * Enters [pin] on the system device-credential screen and presses
         * Enter. The PIN field is used when one is found ([findCredentialField]);
         * the credential screen of newer releases exposes no editable node, so
         * when none is found but a System UI window is showing (the prompt is
         * up), the PIN is typed into it with `input text` instead. Returns the
         * path used, or null when no credential screen showed. Whether the PIN
         * was taken is for the caller to check: the app unseals.
         */
        fun enterCredential(device: UiDevice, pin: String): CredentialEntry? {
            require(pin.isNotEmpty() && pin.all { it.isDigit() }) { "the PIN must be digits" }
            val field = findCredentialField(device, PROMPT_TIMEOUT_MS)
            if (field != null) {
                field.text = pin
                device.pressEnter()
                return CredentialEntry.FIELD
            }
            if (!systemUiWindowShowing()) return null
            shellToEnd("input text $pin")
            device.pressEnter()
            return CredentialEntry.SHELL_INPUT
        }

        /** True when a System UI window is on screen. */
        private fun systemUiWindowShowing(): Boolean {
            retrieveAllWindows()
            val windows = runCatching { InstrumentationRegistry.getInstrumentation().uiAutomation.windows }
                .getOrElse { return false }
            return windows.any { it.root?.packageName == SYSTEM_UI }
        }

        /** Sets [PIN] as the screen lock and waits until the device has one. */
        fun setPin() {
            val answer = shellToEnd("locksettings set-pin $PIN")
            awaitCondition(describe = { "the test PIN was not set; locksettings said: $answer" }) { hasScreenLock() }
        }

        /** Takes the screen lock [PIN] away and waits until the device has none. */
        fun clearPin(): Unit = clearPin(PIN)

        /** Takes the screen lock away with the PIN [old], which it has to be for that. */
        private fun clearPin(old: String) {
            val answer = shellToEnd("locksettings clear --old $old")
            awaitCondition(
                describe = {
                    "the device still has a screen lock, so the next seal test cannot run; locksettings said: $answer"
                }
            ) { !hasScreenLock() }
        }

        private fun hasScreenLock(): Boolean {
            val context = InstrumentationRegistry.getInstrumentation().targetContext
            return checkNotNull(context.getSystemService(KeyguardManager::class.java)) { "no keyguard" }.isDeviceSecure
        }

        /**
         * Runs a shell command and waits for it to finish by reading its output to the end.
         * Returns the output with the error output in it.
         *
         * UiAutomation starts a program without a shell and keeps the error output apart only
         * from API 34 on. So this starts a shell, which puts both into one stream.
         */
        private fun shellToEnd(command: String): String {
            val (output, input) = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommandRw("sh")
            ParcelFileDescriptor.AutoCloseOutputStream(input).use {
                it.write("$command </dev/null 2>&1\n".encodeToByteArray())
            }
            return ParcelFileDescriptor.AutoCloseInputStream(output).use { it.readBytes() }.decodeToString().trim()
        }

        /**
         * Runs every step, also when an earlier one failed. Throws the first failure
         * then, with the later ones added to it.
         */
        fun undo(vararg steps: () -> Unit) {
            val failures = steps.mapNotNull { runCatching(it).exceptionOrNull() }
            val first = failures.firstOrNull() ?: return
            failures.drop(1).forEach(first::addSuppressed)
            throw first
        }

        /** True on the Android emulator, never on a phone. */
        fun isEmulator(): Boolean =
            Build.HARDWARE == "ranchu" || Build.HARDWARE == "goldfish" ||
                Build.PRODUCT.startsWith("sdk_") || Build.FINGERPRINT.startsWith("generic")

        /**
         * The PIN field of the system device-credential screen, or null after
         * [timeoutMs]. The `lockPassword` id of older releases is tried first,
         * then the focused EditText of a System UI window, then any EditText
         * of one: the credential screen of newer releases names its field
         * otherwise. That screen is a separate, secure window that is not the
         * active one, so every window is searched. A miss logs what each window
         * holds ([describeWindows]), so the next run names the field.
         */
        fun findCredentialField(device: UiDevice, timeoutMs: Long): UiObject2? {
            retrieveAllWindows()
            val selectors = listOf(
                By.res(SYSTEM_UI, CREDENTIAL_FIELD),
                By.clazz(EditText::class.java).pkg(SYSTEM_UI).focused(true),
                By.clazz(EditText::class.java).pkg(SYSTEM_UI),
            )
            val deadline = SystemClock.uptimeMillis() + timeoutMs
            while (true) {
                for (selector in selectors) {
                    device.findObject(selector)?.let { return it }
                }
                if (SystemClock.uptimeMillis() >= deadline) break
                SystemClock.sleep(POLL_MS)
            }
            Log.w(TAG, "no credential field found; windows: ${describeWindows()}")
            return null
        }

        /**
         * Each window's type, title and package, and the class and resource
         * id of its first editable field. The node tree of each System UI
         * window is logged too ([logNodeTree]), so a run that finds no field
         * shows what the credential screen holds.
         */
        fun describeWindows(): String {
            retrieveAllWindows()
            val windows = runCatching { InstrumentationRegistry.getInstrumentation().uiAutomation.windows }
                .getOrElse { return "unavailable (${it.message})" }
            if (windows.isEmpty()) return "none"
            return windows.joinToString("; ") { window ->
                val root = window.root
                val field = root?.let { firstEditable(it) }
                if (root?.packageName == SYSTEM_UI) logNodeTree(root)
                "type=${window.type} title=${window.title} pkg=${root?.packageName} " +
                    "field=${field?.className}#${field?.viewIdResourceName}"
            }
        }

        /**
         * Logs a window's accessibility nodes, depth first, one line each:
         * class, resource id, text length (never the text), editable and
         * focused. At most [TREE_MAX_NODES] nodes to depth [TREE_MAX_DEPTH].
         */
        private fun logNodeTree(root: AccessibilityNodeInfo) {
            val stack = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
            stack.addLast(root to 0)
            var logged = 0
            while (stack.isNotEmpty() && logged < TREE_MAX_NODES) {
                val (node, depth) = stack.removeLast()
                Log.w(
                    TAG,
                    "node ${"  ".repeat(depth)}${node.className}#${node.viewIdResourceName} " +
                        "textLength=${node.text?.length ?: 0} editable=${node.isEditable} focused=${node.isFocused}",
                )
                logged++
                if (depth < TREE_MAX_DEPTH) {
                    for (i in node.childCount - 1 downTo 0) node.getChild(i)?.let { stack.addLast(it to depth + 1) }
                }
            }
            if (stack.isNotEmpty()) Log.w(TAG, "node tree cut at $TREE_MAX_NODES nodes")
        }

        /** Lets the test's UiAutomation see every interactive window, not only the active one. */
        private fun retrieveAllWindows() {
            val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
            val info = automation.serviceInfo ?: return
            val flag = AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
            if (info.flags and flag == 0) {
                info.flags = info.flags or flag
                automation.serviceInfo = info
            }
        }

        private fun firstEditable(root: AccessibilityNodeInfo): AccessibilityNodeInfo? {
            val queue = ArrayDeque<AccessibilityNodeInfo>()
            queue.addLast(root)
            while (queue.isNotEmpty()) {
                val node = queue.removeFirst()
                if (node.isEditable || node.className == EditText::class.java.name) return node
                for (i in 0 until node.childCount) node.getChild(i)?.let { queue.addLast(it) }
            }
            return null
        }
    }
}
