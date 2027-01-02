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

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Looper
import android.widget.TextView
import androidx.room.withTransaction
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.FileEncryptor
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcBacking
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.piv.PivAlgorithm
import com.automatethethings.xkey.piv.PivKeyManager
import com.automatethethings.xkey.piv.PivSlot
import com.automatethethings.xkey.piv.PivSlotDao
import com.automatethethings.xkey.piv.PivSlotEntity
import com.automatethethings.xkey.piv.testPivKeyManager
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.dao.ContactDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.MainLooperWait
import com.automatethethings.xkey.testing.ReleaseMocks
import com.google.android.material.button.MaterialButton
import com.google.android.material.floatingactionbutton.ExtendedFloatingActionButton
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.verify
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.security.KeyPairGenerator
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** The PIV, contact and file screens when the database write of an action fails. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PivContactFileWriteFailureTest : WriteFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val slot = PivSlot.entries.single { it.hexId == "9A" }
    private val emptySlot = PivSlot.entries.single { it.hexId == "9C" }

    @Before
    fun setUpWrites() {
        val slots = database.pivSlotDao()
        every { database.pivSlotDao() } returns object : PivSlotDao by slots {
            override suspend fun deleteBySlotId(slotId: String) = write("deleteSlot") { slots.deleteBySlotId(slotId) }

            override suspend fun upsert(entity: PivSlotEntity) = write("upsertSlot") { slots.upsert(entity) }
        }
        val contacts = database.contactDao()
        every { database.contactDao() } returns object : ContactDao by contacts {
            override suspend fun deleteByFingerprint(fingerprint: String) =
                write("deleteContact") { contacts.deleteByFingerprint(fingerprint) }
        }
        val keys = database.keyDao()
        every { database.keyDao() } returns object : KeyDao by keys {
            override suspend fun recordUsage(keyId: String, timestamp: Long) =
                write("recordUsage") { keys.recordUsage(keyId, timestamp) }
        }
    }

    // --- PIV ---

    private fun row(slot: PivSlot) = runBlocking { real.pivSlotDao().getBySlotId(slot.hexId) }

    /** [onGenerate] runs just before a key pair is made, on the same thread. */
    private fun manager(onGenerate: () -> Unit = {}): PivKeyManager = testPivKeyManager(
        database.pivSlotDao(),
        generateKeyPair = { _, _ ->
            onGenerate()
            KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        }
    )

    private fun setField(screen: Activity, name: String, value: Any) {
        screen.javaClass.getDeclaredField(name).apply { isAccessible = true }.set(screen, value)
    }

    @Test
    fun `a slot delete that did not finish says so and a second delete removes the row`() {
        store()
        val intent = Intent(context, PivSlotDetailActivity::class.java)
            .putExtra(PivSlotDetailActivity.EXTRA_SLOT_ID, slot.hexId)
        val controller = open(PivSlotDetailActivity::class.java, intent)
        setField(controller.get(), "pivKeyManager", manager())
        failingWrites = setOf("deleteSlot#1")

        call(controller.get(), "deleteKey", slot)
        awaitText(controller, text(R.string.piv_delete_incomplete))

        assertNotNull("the slot is still listed", row(slot))
        assertFalse("the screen stays open", controller.get().isFinishing)
        assertNotShown(controller, context.getString(R.string.piv_deleted, slot.hexId), "Error: ")
        assertLoggedByClassName(controller)

        call(controller.get(), "deleteKey", slot)
        await("the screen closes") { controller.get().isFinishing }
        assertNull("the row is gone", row(slot))
    }

    private fun openPiv(policy: EffectivePolicy, onGenerate: () -> Unit = {}): ActivityController<PivActivity> {
        val controller = open(PivActivity::class.java)
        setField(controller.get(), "pivKeyManager", manager(onGenerate))
        setField(controller.get(), "policyGate\$delegate", lazyOf(EnterprisePolicyGate(flowOf(policy))))
        return controller
    }

    private fun generate(controller: ActivityController<PivActivity>) {
        call(controller.get(), "generateKey", emptySlot, PivAlgorithm.ES256, PqcBacking.SOFTWARE)
        await("the generation ends") { controller.get().generateJob!!.isCompleted }
    }

    @Test
    fun `a slot key that is not stored says that none was created`() {
        val controller = openPiv(EffectivePolicy.None)
        failingWrites = setOf("upsertSlot")

        generate(controller)
        awaitText(controller, text(R.string.piv_generate_incomplete))

        assertEquals("the write was tried", 1, callsOf("upsertSlot"))
        assertNull("no key is listed", row(emptySlot))
        assertNotShown(
            controller, context.getString(R.string.piv_generate_success, emptySlot.hexId),
            context.getString(R.string.piv_generate_error, "")
        )
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a slot key the policy refuses keeps the refusal's text`() {
        val controller = openPiv(EffectivePolicy.Unreadable)

        generate(controller)
        awaitText(controller, context.getString(R.string.piv_generate_error, ""))

        assertEquals("nothing is written", 0, callsOf("upsertSlot"))
        assertNotShown(controller, text(R.string.piv_generate_incomplete))
    }

    @Test
    fun `a slot key is generated off the main thread`() {
        val onMain = CopyOnWriteArrayList<Boolean>()
        val controller = openPiv(EffectivePolicy.None) { onMain += Looper.myLooper() == Looper.getMainLooper() }

        generate(controller)
        awaitText(controller, context.getString(R.string.piv_generate_success, emptySlot.hexId))

        assertEquals("one key, not made on the main thread", listOf(false), onMain.toList())
        assertNotNull("the key is listed", row(emptySlot))
    }

    /** Counts the key pairs made; the first one is held until [release]. */
    private class HeldGeneration {
        private val gate = CountDownLatch(1)
        private val calls = AtomicInteger()

        val started: Int get() = calls.get()

        fun onGenerate() {
            if (calls.incrementAndGet() == 1) {
                check(gate.await(2 * MainLooperWait.DEADLINE_MS, TimeUnit.MILLISECONDS)) { "never released" }
            }
        }

        fun release() = gate.countDown()
    }

    /**
     * Asks for a key and returns the screen's most recent generation. When the
     * start is dropped, that is the job of an earlier start on this screen, not
     * a new one; a screen that has started none has no job, and this fails.
     */
    private fun start(controller: ActivityController<PivActivity>, slot: PivSlot, algorithm: PivAlgorithm): Job {
        call(controller.get(), "generateKey", slot, algorithm, PqcBacking.SOFTWARE)
        return controller.get().generateJob!!
    }

    /** Starts an ES256 key in [emptySlot] and runs [block] with its job while that key is being made. */
    private fun whileHeld(block: (ActivityController<PivActivity>, HeldGeneration, Job) -> Unit) {
        val held = HeldGeneration()
        val controller = openPiv(EffectivePolicy.None, held::onGenerate)
        try {
            val first = start(controller, emptySlot, PivAlgorithm.ES256)
            await("the first key is being made") { held.started == 1 }
            block(controller, held, first)
        } finally {
            held.release()
        }
    }

    @Test
    fun `a second start for a slot makes no key while the first one runs`() = whileHeld { controller, held, _ ->
        start(controller, emptySlot, PivAlgorithm.ES384)
        awaitText(controller, context.getString(R.string.piv_generate_running, emptySlot.hexId))
        held.release()
        // Without the check this is the second generation, so both have ended.
        await("the generation ends") { controller.get().generateJob!!.isCompleted }

        assertEquals("one key is made", 1, held.started)
        assertEquals("one row is written", 1, callsOf("upsertSlot"))
        assertEquals("the first key is kept", PivAlgorithm.ES256.name, row(emptySlot)?.algorithm)
    }

    @Test
    fun `a key for another slot is made while the first slot's is held`() = whileHeld { controller, held, first ->
        val other = start(controller, slot, PivAlgorithm.ES384)
        await("the other slot's generation ends") { other.isCompleted }

        assertFalse("the first one still runs", first.isCompleted)
        assertEquals("the other slot has its key", PivAlgorithm.ES384.name, row(slot)?.algorithm)
        assertNull("the first slot has none yet", row(emptySlot))

        held.release()
        await("the first generation ends") { first.isCompleted }
        assertEquals("the first slot has its key", PivAlgorithm.ES256.name, row(emptySlot)?.algorithm)
    }

    /** A start after the first generation has ended makes a second key, ES384. */
    private fun assertStartsAgain(controller: ActivityController<PivActivity>, keysMade: () -> Int) {
        assertEquals("one key was made before", 1, keysMade())
        val again = start(controller, emptySlot, PivAlgorithm.ES384)
        await("the new generation ends") { again.isCompleted }
        assertEquals("a new key is made", 2, keysMade())
        assertEquals("the new key is listed", PivAlgorithm.ES384.name, row(emptySlot)?.algorithm)
    }

    @Test
    fun `a slot takes a new key after a generation that succeeded`() {
        val made = AtomicInteger()
        val controller = openPiv(EffectivePolicy.None) { made.incrementAndGet() }

        generate(controller)
        assertEquals("the first key is listed", PivAlgorithm.ES256.name, row(emptySlot)?.algorithm)

        assertStartsAgain(controller, made::get)
    }

    @Test
    fun `a slot takes a new key after a generation that failed`() {
        val made = AtomicInteger()
        val controller = openPiv(EffectivePolicy.None) { made.incrementAndGet() }
        failingWrites = setOf("upsertSlot#1")

        generate(controller)
        assertNull("the first key is not listed", row(emptySlot))

        assertStartsAgain(controller, made::get)
    }

    @Test
    fun `a slot takes a new key once a cancelled generation has ended`() = whileHeld { controller, held, first ->
        first.cancel()
        start(controller, emptySlot, PivAlgorithm.ES384)
        assertSame("nothing starts before it has ended", first, controller.get().generateJob)

        held.release()
        await("the cancelled generation ends") { first.isCompleted }
        assertTrue("it was cancelled", first.isCancelled)

        assertStartsAgain(controller) { held.started }
    }

    @Test
    fun `a new screen starts no key while one that a destroyed screen started is made`() =
        whileHeld { controller, held, first ->
            controller.pause().stop().destroy()
            assertTrue("the generation is cancelled with its screen", first.isCancelled)
            assertFalse("its key is still being made", first.isCompleted)

            val second = openPiv(EffectivePolicy.None, held::onGenerate)
            call(second.get(), "generateKey", emptySlot, PivAlgorithm.ES384, PqcBacking.SOFTWARE)
            assertNull("the new screen starts nothing", second.get().generateJob)
            assertEquals("one key pair was started", 1, held.started)
            awaitText(second, context.getString(R.string.piv_generate_running, emptySlot.hexId))

            held.release()
            await("the first generation ends") { first.isCompleted }

            assertStartsAgain(second) { held.started }
        }

    // --- Contacts ---

    private fun openAndDeleteContact(beforeDelete: () -> Unit = {}): ActivityController<*> {
        store()
        val contact = runBlocking { real.contactDao().getByFingerprint("ab")!! }
        val controller = open(ContactManagementActivity::class.java)
        awaitText(controller, ROW)
        beforeDelete()
        call(controller.get(), "deleteContact", contact)
        return controller
    }

    @Test
    fun `a contact that is not deleted is still in the list and the screen says so`() {
        failingWrites = setOf("deleteContact")

        val controller = openAndDeleteContact()
        awaitText(controller, text(R.string.contact_delete_failed))

        assertNotNull("the contact is stored", runBlocking { real.contactDao().getByFingerprint("ab") })
        assertTrue("the contact is listed", ROW in shownTexts(controller))
        assertNotShown(
            controller, text(R.string.contact_deleted), context.getString(R.string.contact_import_error, "")
        )
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a contact that is already gone is not reported as deleted now`() {
        val controller = openAndDeleteContact {
            runBlocking { assertEquals(1, real.contactDao().deleteByFingerprint("ab")) }
        }
        await("the delete is reported") {
            shownTexts(controller).any { it == text(R.string.contact_deleted) || it == text(R.string.contact_already_deleted) }
        }

        assertTrue(text(R.string.contact_already_deleted) in shownTexts(controller))
        assertNotShown(controller, text(R.string.contact_deleted), text(R.string.contact_delete_failed))
    }

    @Test
    fun `a QR code that cannot be made is not reported as a failed import`() {
        val controller = open(ContactManagementActivity::class.java)
        // More text than the largest QR code holds.
        val key = Class.forName("${ContactManagementActivity::class.java.name}\$OwnPublicKey")
            .getDeclaredConstructor(*Array(4) { String::class.java }).apply { isAccessible = true }
            .newInstance("key-1", "x".repeat(5000), "ES256", "pem")

        call(controller.get(), "showPublicKeyQrDialog", key)
        awaitText(controller, text(R.string.contact_export_qr_failed))

        assertTrue("the message stands alone", text(R.string.contact_export_qr_failed) in shownTexts(controller))
        assertNotShown(controller, context.getString(R.string.contact_import_error, "").trim())
    }

    private fun buttons(controller: ActivityController<*>) =
        views(controller.get().window.decorView).filterIsInstance<MaterialButton>()

    /** Presses [button], which names importing in general, and finds the file row in the sheet it opens. */
    private fun assertOpensTheImportSheet(button: MaterialButton) {
        assertEquals(text(R.string.contact_import), button.text.toString())
        button.performClick()
        await("the import sheet") { ShadowDialog.getLatestDialog() != null }
        val rows = views(ShadowDialog.getLatestDialog().window!!.decorView).filterIsInstance<TextView>()
            .map { it.text.toString() }
        assertTrue("the file row keeps its name: $rows", text(R.string.contact_import_file) in rows)
        assertFalse("no row has the button's name: $rows", text(R.string.contact_import) in rows)
    }

    @Test
    fun `the button of the empty contact list names importing in general`() {
        val controller = open(ContactManagementActivity::class.java)
        awaitText(controller, text(R.string.contact_empty_title))

        assertOpensTheImportSheet(buttons(controller).single { it.isShown && it !is ExtendedFloatingActionButton })
    }

    @Test
    fun `the floating button of the contact list names importing in general`() {
        store()
        val controller = open(ContactManagementActivity::class.java)
        awaitText(controller, ROW)

        assertOpensTheImportSheet(buttons(controller).single { it is ExtendedFloatingActionButton })
    }

    // --- Files ---

    private val file = Uri.parse("content://com.example.files/file")
    private val written = ByteArrayOutputStream()

    /** Opens the file screen on [content], with a key whose signature and decryption always work. */
    private fun openFile(content: ByteArray): ActivityController<*> {
        runBlocking {
            real.keyDao().insert(
                KeyEntity(
                    keyId = "key-1", keyType = "signing", algorithm = "ES256", label = ROW, keySizeBits = 256,
                    source = "local", publicKeyDer = byteArrayOf(1)
                )
            )
        }
        mockkObject(KeyPolicyStore.Companion)
        every { KeyPolicyStore.of(any(), any(), any()) } returns KeyPolicyStore(
            real.keyPolicyDao(),
            object : KeyPolicyStore.Transactor {
                override suspend fun <T> run(block: suspend () -> T): T = real.withTransaction { block() }
            }
        )
        mockkConstructor(KeystoreManager::class)
        coEvery {
            anyConstructed<KeystoreManager>()
                .signApprovedWithPrompt(any(), any(), any(), any(), any(), any(), any(), any())
        } returns byteArrayOf(1, 2, 3)
        mockkConstructor(FileEncryptor::class)
        coEvery { anyConstructed<FileEncryptor>().decryptWithKey(any(), any(), any(), any()) } answers {
            thirdArg<OutputStream>().write(content)
        }
        mockkObject(AuditLogger)
        val intent = Intent(context, FileOperationActivity::class.java).setAction(Intent.ACTION_SEND)
            .putExtra(Intent.EXTRA_STREAM, file)
        val controller = open(FileOperationActivity::class.java, intent)
        shadowOf(controller.get().contentResolver).apply {
            registerInputStreamSupplier(file) { ByteArrayInputStream(content) }
            registerOutputStreamSupplier(file) { written }
        }
        await("the keys are read") {
            FileOperationActivity::class.java.getDeclaredField("signingKeys").apply { isAccessible = true }
                .get(controller.get()).let { it as List<*> }.isNotEmpty()
        }
        failingWrites = setOf("recordUsage")
        return controller
    }

    private fun picker(controller: ActivityController<*>) =
        shadowOf(controller.get()).peekNextStartedActivityForResult()?.intent?.action

    private fun assertOnlyTheCountFailed(controller: ActivityController<*>) {
        assertEquals("the count was tried", 1, callsOf("recordUsage"))
        assertNotShown(controller, context.getString(R.string.file_operation_error, ""))
        assertLoggedByClassName(controller)
    }

    private fun operationResult(controller: ActivityController<*>, done: () -> Boolean) {
        val failed = context.getString(R.string.file_operation_error, "")
        await("the operation ends") { done() || shownTexts(controller).any { failed in it } }
    }

    @Test
    fun `a signed image is reported signed although its use is not counted`() {
        val jpeg = ByteArrayOutputStream().also {
            Bitmap.createBitmap(8, 8, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.JPEG, 90, it)
        }.toByteArray()
        val controller = openFile(jpeg)

        call(controller.get(), "performSign")
        operationResult(controller) { text(R.string.file_operation_sign_success) in shownTexts(controller) }

        assertOnlyTheCountFailed(controller)
        assertTrue("the image is written back signed", written.size() > jpeg.size)
        verify(exactly = 1) { AuditLogger.logFileSigned("key-1", any(), any()) }
    }

    @Test
    fun `a signature file is offered although its use is not counted`() {
        val controller = openFile("text".toByteArray())

        call(controller.get(), "performSign")
        operationResult(controller) { picker(controller) == Intent.ACTION_CREATE_DOCUMENT }

        assertOnlyTheCountFailed(controller)
        verify(exactly = 1) { AuditLogger.logFileSigned("key-1", any(), any()) }
    }

    @Test
    fun `a decrypted file is offered although its use is not counted`() {
        val controller = openFile("text".toByteArray())

        call(controller.get(), "performDecrypt")
        operationResult(controller) { picker(controller) == Intent.ACTION_CREATE_DOCUMENT }

        assertOnlyTheCountFailed(controller)
        verify(exactly = 1) { AuditLogger.logFileDecrypted("key-1", any()) }
    }

    @Test
    fun `a file that cannot be signed is still reported`() {
        val controller = openFile("text".toByteArray())
        coEvery {
            anyConstructed<KeystoreManager>()
                .signApprovedWithPrompt(any(), any(), any(), any(), any(), any(), any(), any())
        } throws IllegalStateException("no key")

        call(controller.get(), "performSign")
        awaitText(controller, context.getString(R.string.file_operation_error, "no key"))

        assertEquals("no use is counted", 0, callsOf("recordUsage"))
        assertNull("nothing is offered", picker(controller))
    }
}
