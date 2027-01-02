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
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.RadioButton
import android.widget.Spinner
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.R
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.ContactDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.ContactEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * The file operation screen when its keys or contacts cannot be read: it says
 * so, does not claim that there are none, and reads again on Process.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class, qualifiers = "w411dp-h1600dp")
class FileOperationLoadFailureTest {

    private companion object {
        const val SECRET = "secret-detail-of-the-failed-read"
        const val TAG = "FileOperationActivity"
        const val KEY_ITEM = "my-key (ES256)"
        const val CONTACT_ITEM = "my-contact (ES256)"
    }

    private val context = ApplicationProvider.getApplicationContext<Context>()

    /** What escaped a coroutine: on a device each of these ends the app. */
    private val uncaught = CopyOnWriteArrayList<Throwable>()
    private var previousHandler: Thread.UncaughtExceptionHandler? = null

    private val keyReads = AtomicInteger()

    @Volatile
    private var readKeys: suspend () -> List<KeyEntity> = { emptyList() }

    @Volatile
    private var readContacts: suspend () -> List<ContactEntity> = { emptyList() }

    private var controller: ActivityController<FileOperationActivity>? = null

    private val storedKeys = listOf(
        KeyEntity(
            keyId = "key-1",
            keyType = "signing",
            algorithm = "ES256",
            label = "my-key",
            keySizeBits = 256,
            source = "local"
        )
    )
    private val storedContacts = listOf(
        ContactEntity(
            name = "my-contact",
            publicKeyDer = byteArrayOf(1),
            publicKeyFingerprint = "ab",
            algorithm = "ES256",
            source = "file"
        )
    )

    @Before
    fun setUp() {
        previousHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
        FakeAndroidKeyStore.install()
        val keyDao = mockk<KeyDao>()
        coEvery { keyDao.getAll() } coAnswers {
            keyReads.incrementAndGet()
            readKeys()
        }
        val contactDao = mockk<ContactDao>()
        coEvery { contactDao.getAll() } coAnswers { readContacts() }
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.contactDao() } returns contactDao
        XKeyDatabase.installForTest(database)
        ShadowLog.clear()
    }

    @After
    fun tearDown() {
        controller?.let { if (!it.get().isDestroyed) it.pause().stop().destroy() }
        XKeyDatabase.closeAndClear()
        releaseMocks()
        FakeAndroidKeyStore.clear()
        Thread.setDefaultUncaughtExceptionHandler(previousHandler)
    }

    private fun failing(): Nothing = throw IllegalStateException(SECRET)

    private fun open(): FileOperationActivity {
        val intent = Intent(context, FileOperationActivity::class.java)
            .setAction(Intent.ACTION_SEND)
            .putExtra(Intent.EXTRA_STREAM, Uri.parse("content://com.example.files/1"))
        return Robolectric.buildActivity(FileOperationActivity::class.java, intent)
            .also { controller = it }
            .setup()
            .get()
    }

    private fun text(id: Int): String = context.getString(id)

    private val loadFailed get() = text(R.string.file_operation_load_failed)
    private val noKeys get() = text(R.string.file_operation_no_keys)
    private val noContacts get() = text(R.string.file_operation_no_contacts)

    private fun views(root: View): List<View> =
        listOf(root) + ((root as? ViewGroup)?.let { group ->
            (0 until group.childCount).flatMap { views(group.getChildAt(it)) }
        } ?: emptyList())

    private fun views(activity: FileOperationActivity): List<View> = views(activity.window.decorView)

    private fun shownTexts(activity: FileOperationActivity): List<String> =
        views(activity).filter { it.isShown }.filterIsInstance<TextView>().map { it.text.toString() }

    /** The items each spinner offers, the key spinner first. */
    private fun spinnerItems(activity: FileOperationActivity): List<List<String>> =
        views(activity).filterIsInstance<Spinner>().map { spinner ->
            val adapter = spinner.adapter
            if (adapter == null) emptyList() else (0 until adapter.count).map { adapter.getItem(it).toString() }
        }

    /** Every text the screen holds, in a hidden view and in a closed spinner too. */
    private fun allTexts(activity: FileOperationActivity): List<String> =
        views(activity).filterIsInstance<TextView>().map { it.text.toString() } + spinnerItems(activity).flatten()

    private fun processButton(activity: FileOperationActivity): Button =
        views(activity).filterIsInstance<Button>().single {
            it.text.toString() in setOf(text(R.string.file_operation_process), text(R.string.file_operation_processing))
        }

    private fun select(activity: FileOperationActivity, operation: Int) {
        views(activity).filterIsInstance<RadioButton>().single { it.text.toString() == text(operation) }.performClick()
    }

    /** Waits for [done]; an exception that ends the app ends the wait and fails the test. */
    private fun await(what: String, done: () -> Boolean) {
        MainLooperWait.until(what) { uncaught.isNotEmpty() || done() }
        assertEquals("exceptions that end the app", emptyList<Throwable>(), uncaught.toList())
    }

    private fun awaitLoadFailed(activity: FileOperationActivity) {
        await("the load-failed text is shown and Process is enabled") {
            loadFailed in shownTexts(activity) && processButton(activity).isEnabled
        }
    }

    private fun awaitLoaded(activity: FileOperationActivity) {
        await("both spinners are filled and Process is enabled") {
            spinnerItems(activity).all { it.isNotEmpty() } && processButton(activity).isEnabled
        }
    }

    private fun openWithFailedLoad(): FileOperationActivity {
        readKeys = { failing() }
        return open().also { awaitLoadFailed(it) }
    }

    private fun assertNeverClaimsAnEmptyStore(activity: FileOperationActivity) {
        val texts = allTexts(activity)
        assertFalse("a failed read is not an empty key store; texts: $texts", noKeys in texts)
        assertFalse("a failed read is not an empty contact list; texts: $texts", noContacts in texts)
    }

    private fun assertFailureIsReportedWithoutItsMessage(activity: FileOperationActivity) {
        val result = views(activity).filterIsInstance<TextView>().single { it.text.toString() == loadFailed }
        assertEquals(ContextCompat.getColor(activity, R.color.security_danger), result.currentTextColor)
        assertTrue("Process is enabled", processButton(activity).isEnabled)
        assertTrue("the screen holds the exception's message", allTexts(activity).none { SECRET in it })

        val logs = ShadowLog.getLogs()
        assertTrue(
            "the log holds the exception's message",
            logs.none { SECRET in it.msg.orEmpty() || SECRET in it.throwable?.stackTraceToString().orEmpty() }
        )
        val logged = logs.filter { it.tag == TAG && it.type >= Log.WARN }
        assertEquals("one line about the failure: $logged", 1, logged.size)
        assertTrue("it names the class: $logged", "IllegalStateException" in logged.single().msg)
        assertNull("no exception object is logged", logged.single().throwable)
    }

    @Test
    fun `a failed key read shows the load-failed text and does not end the app`() {
        val activity = openWithFailedLoad()

        assertFailureIsReportedWithoutItsMessage(activity)
        assertNeverClaimsAnEmptyStore(activity)
    }

    @Test
    fun `a failed contact read shows the same text and publishes no keys`() {
        readKeys = { storedKeys }
        readContacts = { failing() }

        val activity = open()
        awaitLoadFailed(activity)

        assertFailureIsReportedWithoutItsMessage(activity)
        for (operation in listOf(R.string.file_operation_decrypt, R.string.file_operation_sign)) {
            select(activity, operation)
            assertEquals("nothing is half loaded", listOf(emptyList<String>(), emptyList()), spinnerItems(activity))
        }
    }

    @Test
    fun `Process reads again after a failed load and fills the lists`() {
        val activity = openWithFailedLoad()
        readKeys = { storedKeys }
        readContacts = { storedContacts }

        processButton(activity).performClick()
        awaitLoaded(activity)

        assertEquals(listOf(listOf(KEY_ITEM), listOf(CONTACT_ITEM)), spinnerItems(activity))
        assertFalse("the error text is gone", loadFailed in shownTexts(activity))
        assertEquals("one more read", 2, keyReads.get())
        assertEquals(text(R.string.file_operation_process), processButton(activity).text.toString())
        // The user presses Process again; the operation does not start by itself.
        assertNull(shadowOf(activity).nextStartedActivity)
        assertFalse(
            "no operation has run",
            views(activity).filterIsInstance<TextView>().any {
                it.isShown && it.currentTextColor == ContextCompat.getColor(activity, R.color.security_danger)
            }
        )
    }

    @Test
    fun `a read that still fails shows the load-failed text for every operation that needs the lists`() {
        val activity = openWithFailedLoad()

        val operations = listOf(
            R.string.file_operation_sign,
            R.string.file_operation_encrypt,
            R.string.file_operation_decrypt
        )
        operations.forEachIndexed { index, operation ->
            select(activity, operation)
            processButton(activity).performClick()
            awaitLoadFailed(activity)

            assertEquals("Process reads again", index + 2, keyReads.get())
            assertNeverClaimsAnEmptyStore(activity)
        }
    }

    @Test
    fun `switching the operation after a failed load claims no empty store`() {
        val activity = openWithFailedLoad()

        for (operation in listOf(R.string.file_operation_decrypt, R.string.file_operation_sign)) {
            select(activity, operation)
            shadowOf(activity.mainLooper).idle()
            assertNeverClaimsAnEmptyStore(activity)
        }
    }

    @Test
    fun `pressing Process twice starts one load`() {
        val activity = openWithFailedLoad()
        val release = CompletableDeferred<Unit>()
        readKeys = {
            release.await()
            storedKeys
        }
        readContacts = { storedContacts }

        // performClick reaches the listener of a disabled button as well.
        processButton(activity).performClick()
        processButton(activity).performClick()
        await("the second load has begun") { keyReads.get() >= 2 }
        assertFalse("Process is disabled while it loads", processButton(activity).isEnabled)
        release.complete(Unit)
        awaitLoaded(activity)

        assertEquals("the first load and one more", 2, keyReads.get())
    }

    @Test
    fun `Process during the first load waits for it and enables the button again`() {
        val release = CompletableDeferred<Unit>()
        readKeys = {
            release.await()
            storedKeys
        }
        readContacts = { storedContacts }
        val activity = open()

        processButton(activity).performClick()
        assertFalse("Process is disabled while it loads", processButton(activity).isEnabled)
        assertNeverClaimsAnEmptyStore(activity)
        release.complete(Unit)
        awaitLoaded(activity)

        assertEquals("only the first load", 1, keyReads.get())
        assertNeverClaimsAnEmptyStore(activity)
    }

    @Test
    fun `Verify does not need the lists`() {
        val release = CompletableDeferred<Unit>()
        readKeys = {
            release.await()
            failing()
        }
        val activity = open()
        select(activity, R.string.file_operation_verify)
        release.complete(Unit)
        await("the failed load is logged") {
            ShadowLog.getLogs().any { it.tag == TAG && "IllegalStateException" in it.msg.orEmpty() }
        }
        shadowOf(activity.mainLooper).idle()
        assertFalse("Verify is not told about lists it does not use", loadFailed in shownTexts(activity))

        processButton(activity).performClick()
        // The file holds no signature, so Verify goes on to ask for the signature file.
        await("Verify asks for the signature file") {
            shadowOf(activity).peekNextStartedActivity()?.action == Intent.ACTION_OPEN_DOCUMENT
        }

        assertEquals("Verify loads no lists", 1, keyReads.get())
        assertFalse("Verify gives its own result", loadFailed in shownTexts(activity))
    }

    /** Destroys the screen while the key read is held, lets [read] end, and waits for the screen's work to end. */
    private fun destroyDuringTheRead(read: suspend (CompletableDeferred<Unit>) -> List<KeyEntity>) {
        val release = CompletableDeferred<Unit>()
        readKeys = { read(release) }
        val activity = open()
        await("the read has begun") { keyReads.get() == 1 }
        val screenJob = activity.lifecycleScope.coroutineContext.job

        controller!!.pause().stop().destroy()
        release.complete(Unit)
        await("the screen's work has ended") { screenJob.isCompleted }
        shadowOf(activity.mainLooper).idle()

        assertEquals("exceptions that end the app", emptyList<Throwable>(), uncaught.toList())
        assertFalse("no error is shown", loadFailed in allTexts(activity))
        val logged = ShadowLog.getLogs().filter { it.tag == TAG && it.type >= Log.WARN }
        assertTrue("no error is logged: $logged", logged.isEmpty())
    }

    @Test
    fun `a read cancelled with the screen is no error`() {
        destroyDuringTheRead { release ->
            release.await()
            storedKeys
        }
    }

    @Test
    fun `a read that fails after the screen is gone is no error`() {
        destroyDuringTheRead { release ->
            withContext(NonCancellable) { release.await() }
            failing()
        }
    }

    @Test
    fun `an empty store still says that there are no keys and no contacts`() {
        val activity = open()
        awaitLoaded(activity)
        assertEquals(listOf(listOf(noKeys), listOf(noContacts)), spinnerItems(activity))

        processButton(activity).performClick()
        await("Sign says that there are no keys") { views(activity).any { isResult(it, noKeys, activity) } }

        select(activity, R.string.file_operation_encrypt)
        processButton(activity).performClick()
        await("Encrypt says that there are no contacts") { views(activity).any { isResult(it, noContacts, activity) } }

        assertEquals("an empty store is not read again", 1, keyReads.get())
    }

    /** Whether [view] is the shown error result [message], and not a spinner's item of the same text. */
    private fun isResult(view: View, message: String, activity: FileOperationActivity): Boolean =
        view is TextView && view.isShown && view.text.toString() == message &&
            view.currentTextColor == ContextCompat.getColor(activity, R.color.security_danger)
}
