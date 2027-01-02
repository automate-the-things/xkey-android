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
import android.net.Uri
import android.widget.Button
import android.widget.RadioButton
import android.widget.Spinner
import android.widget.TextView
import androidx.activity.result.ActivityResultLauncher
import androidx.core.content.ContextCompat
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.media.ContentAuthenticityData
import com.automatethethings.xkey.media.MediaHasher
import com.automatethethings.xkey.media.SignatureEntry
import com.automatethethings.xkey.media.SignatureVerifier
import com.automatethethings.xkey.media.SignerVerification
import com.automatethethings.xkey.media.XmpMetadataHelper
import com.automatethethings.xkey.storage.entity.ContactEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkObject
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList

/** A signed file, its signers, and what the audit log says about each check. */
abstract class VerifyTestBase : LoadFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    protected val media = "the signed content".toByteArray()
    protected val contentHash = MediaHasher.hashBytes(media)

    /** The `verified` value of every check that was logged. */
    protected val logged = CopyOnWriteArrayList<Boolean>()

    @Before
    fun recordAuditLog() {
        mockkObject(AuditLogger)
        every { AuditLogger.logFileVerified(any(), any(), any()) } answers { logged += thirdArg<Boolean>() }
    }

    protected fun newKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    /** An entry signed by [signer] that names [named] as its key. */
    protected fun entry(signer: KeyPair, named: KeyPair = signer): SignatureEntry = SignatureEntry(
        keyFingerprint = MediaHasher.hashBytes(named.public.encoded),
        signerName = null,
        algorithm = "ES256",
        value = Base64.getEncoder().encodeToString(
            Signature.getInstance("SHA256withECDSA").apply {
                initSign(signer.private)
                update(SignatureVerifier.hexToBytes(contentHash))
            }.sign()
        ),
        timestamp = "2026-11-12T00:00:00Z"
    )

    protected fun storeContact(keyPair: KeyPair, name: String) = runBlocking {
        real.contactDao().insert(
            ContactEntity(
                name = name, publicKeyDer = keyPair.public.encoded,
                publicKeyFingerprint = MediaHasher.hashBytes(keyPair.public.encoded), algorithm = "ES256",
                source = "file"
            )
        )
        Unit
    }

    protected fun assertFingerprintNotLogged(entry: SignatureEntry) {
        assertTrue(
            "the log holds the signer's fingerprint",
            ShadowLog.getLogs().none { entry.keyFingerprint in it.msg.orEmpty() }
        )
    }

    /** Opens the screen on a file with [signatures] that cover [hash], and waits until [text] is shown. */
    protected abstract fun check(
        signatures: List<SignatureEntry>,
        text: String,
        hash: String = contentHash
    ): ActivityController<*>

    protected val notChecked get() = text(R.string.signature_lookup_failed)
    protected val notCheckedHeader get() = text(R.string.signature_lookup_failed_header)

    protected fun holds(controller: ActivityController<*>, text: String) =
        shownTexts(controller).any { text in it }
}

/** Where the file screen finds the signatures. */
enum class SignatureSource { EMBEDDED, SIDECAR }

/**
 * Verify on the file screen when the contacts or the keys cannot be read: the
 * signature could not be checked, which is neither a good nor a bad signature.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
class VerifyLookupFailureTest(private val source: SignatureSource) : VerifyTestBase() {

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun sources(): List<Array<Any>> = SignatureSource.entries.map { arrayOf(it) }
    }

    private val success get() = text(R.string.file_operation_verify_success)
    private val failed get() = text(R.string.file_operation_verify_failed)

    override fun check(signatures: List<SignatureEntry>, text: String, hash: String): ActivityController<*> {
        val data = ContentAuthenticityData(contentHash = hash, signatures = signatures)
        val file = Uri.parse("content://com.example.files/1")
        val sidecar = Uri.parse("content://com.example.files/2")
        shadowOf(context.contentResolver).registerInputStreamSupplier(file) { media.inputStream() }
        shadowOf(context.contentResolver)
            .registerInputStreamSupplier(sidecar) { data.toJsonString().toByteArray().inputStream() }
        if (source == SignatureSource.EMBEDDED) {
            mockkObject(XmpMetadataHelper)
            every { XmpMetadataHelper.readSignatureFromUri(any(), any(), any()) } returns data
        }

        val controller = open(
            FileOperationActivity::class.java,
            Intent(context, FileOperationActivity::class.java)
                .setAction(Intent.ACTION_SEND)
                .putExtra(Intent.EXTRA_STREAM, file)
        )
        val all = views(controller.get().window.decorView)
        // The end of the screen's own load hides the result card.
        await("the screen's own load ends") {
            all.filterIsInstance<Spinner>().all { it.adapter != null } || loadFailed(controller)
        }
        all.filterIsInstance<RadioButton>().single { it.text.toString() == text(R.string.file_operation_verify) }
            .performClick()
        all.filterIsInstance<Button>().single { it.text.toString() == text(R.string.file_operation_process) }
            .performClick()
        if (source == SignatureSource.SIDECAR) {
            val shadow = shadowOf(controller.get())
            await("the signature file is asked for") {
                shadow.peekNextStartedActivity()?.action == Intent.ACTION_OPEN_DOCUMENT
            }
            shadow.receiveResult(shadow.nextStartedActivity, Activity.RESULT_OK, Intent().setData(sidecar))
        }
        awaitText(controller, text)
        return controller
    }

    private fun loadFailed(controller: ActivityController<*>) =
        holds(controller, text(R.string.file_operation_load_failed))

    private fun assertNotChecked(read: String) {
        val signer = newKeyPair()
        val entry = entry(signer)
        failing = setOf(read)

        val controller = check(listOf(entry), notChecked)

        assertTrue(holds(controller, notCheckedHeader))
        assertFalse("not checked is not verified", holds(controller, success))
        assertFalse("not checked is not failed", holds(controller, failed))
        val result = views(controller.get().window.decorView).filterIsInstance<TextView>()
            .single { notCheckedHeader in it.text }
        assertEquals(ContextCompat.getColor(context, R.color.security_warning), result.currentTextColor)
        assertEquals("the audit log", listOf(false), logged.toList())
        assertLoggedByClassName(controller)
        assertFingerprintNotLogged(entry)
    }

    @Test
    fun `a signature is not checked when the contact read fails`() = assertNotChecked("contacts.getByFingerprint")

    @Test
    fun `a signature is not checked when the key read fails`() = assertNotChecked("keys.getAll")

    @Test
    fun `a changed file fails also when the signers cannot be read`() {
        failing = setOf("contacts.getByFingerprint")

        val controller = check(listOf(entry(newKeyPair())), failed, hash = "00".repeat(32))

        assertFalse(holds(controller, notChecked))
        assertFalse(holds(controller, success))
        assertEquals("the audit log", listOf(false), logged.toList())
    }

    @Test
    fun `one signature that could not be checked keeps the file from being verified`() {
        val signer = newKeyPair()
        storeContact(signer, "signer-1")
        failing = setOf("contacts.getByFingerprint#2")

        val controller = check(listOf(entry(signer), entry(newKeyPair())), notChecked)

        assertTrue("the first one is verified", holds(controller, "signer-1: Verified"))
        assertTrue(holds(controller, notCheckedHeader))
        assertFalse(holds(controller, success))
        assertEquals("the audit log", listOf(false), logged.toList())
    }

    @Test
    fun `a bad signature beside one that could not be checked is still reported as failed`() {
        val signer = newKeyPair()
        storeContact(signer, "signer-1")
        failing = setOf("contacts.getByFingerprint#2")

        val controller = check(listOf(entry(newKeyPair(), named = signer), entry(newKeyPair())), notChecked)

        assertTrue(holds(controller, failed))
        assertFalse(holds(controller, notCheckedHeader))
        assertEquals("the audit log", listOf(false), logged.toList())
    }

    @Test
    fun `an exception of the check itself is a failed signature`() {
        mockkObject(SignerVerification)
        every { SignerVerification.verify(any(), any(), any(), any(), any()) } throws IllegalStateException(SECRET)

        val controller = check(listOf(entry(newKeyPair())), failed)

        assertFalse(holds(controller, notChecked))
        assertEquals("the audit log", listOf(false), logged.toList())
    }

    @Test
    fun `a good signature is still verified`() {
        val signer = newKeyPair()
        storeContact(signer, "signer-1")

        check(listOf(entry(signer)), success)

        assertEquals("the audit log", listOf(true), logged.toList())
    }
}

/** The media viewer when the contacts or the keys cannot be read. */
@RunWith(RobolectricTestRunner::class)
class VerifiedMediaLookupFailureTest : VerifyTestBase() {

    private val failedMark = "\u2717"
    private val verifiedMark = "\u2713"

    override fun check(signatures: List<SignatureEntry>, text: String, hash: String): ActivityController<*> {
        val file = File(context.cacheDir, "photo.png").apply { writeBytes(media) }
        File(context.cacheDir, "photo.png.xkeysig")
            .writeText(ContentAuthenticityData(contentHash = hash, signatures = signatures).toJsonString())
        val controller = open(
            VerifiedMediaViewerActivity::class.java,
            Intent(context, VerifiedMediaViewerActivity::class.java).setDataAndType(Uri.fromFile(file), "image/png")
        )
        awaitText(controller, text)
        await("the check is in the audit log") { logged.isNotEmpty() }
        return controller
    }

    private fun assertNotChecked(read: String) {
        val entry = entry(newKeyPair())
        failing = setOf(read)

        val controller = check(listOf(entry), notChecked)

        assertTrue(holds(controller, notCheckedHeader))
        assertFalse("not checked is not failed", holds(controller, failedMark))
        assertFalse("not checked is not verified", holds(controller, verifiedMark))
        val mark = views(controller.get().window.decorView).filterIsInstance<TextView>()
            .single { it.text.toString() == "?" }
        assertEquals(ContextCompat.getColor(context, R.color.security_warning), mark.currentTextColor)
        assertEquals("the audit log", listOf(false), logged.toList())
        assertLoggedByClassName(controller)
        assertFingerprintNotLogged(entry)
    }

    @Test
    fun `a signature is not checked when the contact read fails`() = assertNotChecked("contacts.getByFingerprint")

    @Test
    fun `a signature is not checked when the key read fails`() = assertNotChecked("keys.getAll")

    @Test
    fun `a changed file fails also when the signers cannot be read`() {
        failing = setOf("contacts.getByFingerprint")

        val controller = check(listOf(entry(newKeyPair())), failedMark, hash = "00".repeat(32))

        assertFalse(holds(controller, notChecked))
        assertEquals("the audit log", listOf(false), logged.toList())
    }

    @Test
    fun `a bad signature beside one that could not be checked keeps its mark`() {
        val signer = newKeyPair()
        storeContact(signer, "signer-1")
        failing = setOf("contacts.getByFingerprint#2")

        val controller = check(listOf(entry(newKeyPair(), named = signer), entry(newKeyPair())), notChecked)

        assertTrue(holds(controller, failedMark))
        assertFalse(holds(controller, notCheckedHeader))
        assertEquals("the audit log", listOf(false), logged.toList())
    }

    @Test
    fun `an exception of the check itself is a failed signature and is logged by its class`() {
        mockkObject(SignerVerification)
        every { SignerVerification.verify(any(), any(), any(), any(), any()) } throws IllegalStateException(SECRET)
        val entry = entry(newKeyPair())

        val controller = check(listOf(entry), failedMark)

        assertFalse(holds(controller, notChecked))
        assertEquals("the audit log", listOf(false), logged.toList())
        assertLoggedByClassName(controller)
        assertFingerprintNotLogged(entry)
    }

    @Test
    fun `a good signature is still verified`() {
        val signer = newKeyPair()
        storeContact(signer, "signer-1")

        check(listOf(entry(signer)), verifiedMark)

        assertEquals("the audit log", listOf(true), logged.toList())
    }
}

/** A file picker of the file screen that is closed without a choice. */
@RunWith(RobolectricTestRunner::class)
class CancelledFilePickerTest : LoadFailureTestBase() {

    private lateinit var controller: ActivityController<FileOperationActivity>

    private fun processButton(): Button = views(controller.get().window.decorView).filterIsInstance<Button>().single {
        it.text.toString() in setOf(text(R.string.file_operation_process), text(R.string.file_operation_processing))
    }

    /** Presses Process for Verify and returns the request for the signature file. */
    private fun verify(): Intent {
        processButton().performClick()
        val shadow = shadowOf(controller.get())
        await("the signature file is asked for") {
            shadow.peekNextStartedActivity()?.action == Intent.ACTION_OPEN_DOCUMENT
        }
        assertFalse("Process waits for the picker", processButton().isEnabled)
        return shadow.nextStartedActivity
    }

    private fun cancel(request: Intent) {
        shadowOf(controller.get()).receiveResult(request, Activity.RESULT_CANCELED, null)
        shadowOf(controller.get().mainLooper).idle()
    }

    private fun openVerify() {
        val file = Uri.parse("content://com.example.files/1")
        shadowOf(context.contentResolver).registerInputStreamSupplier(file) { "unsigned".toByteArray().inputStream() }
        controller = open(
            FileOperationActivity::class.java,
            Intent(context, FileOperationActivity::class.java)
                .setAction(Intent.ACTION_SEND)
                .putExtra(Intent.EXTRA_STREAM, file)
        )
        views(controller.get().window.decorView).filterIsInstance<RadioButton>()
            .single { it.text.toString() == text(R.string.file_operation_verify) }
            .performClick()
    }

    @Test
    fun `a cancelled signature picker lets Verify start again`() {
        openVerify()

        cancel(verify())

        assertTrue("Process is enabled", processButton().isEnabled)
        assertEquals(text(R.string.file_operation_process), processButton().text.toString())
        assertFalse(shownTexts(controller).any { text(R.string.file_operation_verify_failed) in it })
        verify()
    }

    /** Sign, Encrypt and Decrypt ask where to save while Process still shows its progress. */
    private fun assertCancelledSaveEnablesProcess(launcher: String) {
        openVerify()
        val activity = controller.get()
        FileOperationActivity::class.java.getDeclaredMethod("showProgress", Boolean::class.java)
            .apply { isAccessible = true }
            .invoke(activity, true)
        @Suppress("UNCHECKED_CAST")
        val save = FileOperationActivity::class.java.getDeclaredField(launcher)
            .apply { isAccessible = true }
            .get(activity) as ActivityResultLauncher<String>
        save.launch("file")

        cancel(shadowOf(activity).nextStartedActivity)

        assertTrue("Process is enabled", processButton().isEnabled)
    }

    @Test
    fun `a cancelled save of a signature enables Process`() =
        assertCancelledSaveEnablesProcess("createSignatureFileLauncher")

    @Test
    fun `a cancelled save of an encrypted file enables Process`() =
        assertCancelledSaveEnablesProcess("createEncryptedFileLauncher")

    @Test
    fun `a cancelled save of a decrypted file enables Process`() =
        assertCancelledSaveEnablesProcess("createDecryptedFileLauncher")
}
