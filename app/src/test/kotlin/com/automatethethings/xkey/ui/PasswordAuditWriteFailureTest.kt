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

import android.content.DialogInterface
import android.widget.EditText
import androidx.recyclerview.widget.RecyclerView
import com.automatethethings.xkey.R
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.password.PasswordDao
import com.automatethethings.xkey.password.PasswordEntity
import com.automatethethings.xkey.password.PasswordRepository
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.ScreenWork
import com.google.android.material.floatingactionbutton.ExtendedFloatingActionButton
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowDialog

/** The password screen's add and delete, and the audit log screen's two deletes, when their write fails. */
@RunWith(RobolectricTestRunner::class)
class PasswordAuditWriteFailureTest : WriteFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val typed = listOf("added", "user of it", "password of it", "https://example.com", "notes on it")

    /** Completed by a test that let the password insert wait. */
    private var insertMayEnd = CompletableDeferred(Unit)
    private val confirmation = AuditLogActivity.deleteConfirmation

    @Before
    fun setUpWrites() {
        val passwords = database.passwordDao()
        every { database.passwordDao() } returns object : PasswordDao by passwords {
            override suspend fun insert(password: PasswordEntity) = write("insert") {
                insertMayEnd.await()
                passwords.insert(password)
            }

            override suspend fun deleteAndRecordDeletion(passwordId: String, tenantId: String?, deletedAt: Long) =
                write("delete") { passwords.deleteAndRecordDeletion(passwordId, tenantId, deletedAt) }
        }
        val auditLog = database.auditLogDao()
        every { database.auditLogDao() } returns object : AuditLogDao by auditLog {
            override suspend fun deleteAllAndRecord(record: (Int) -> AuditLogEntity) =
                write("clear") { auditLog.deleteAllAndRecord(record) }

            override suspend fun deleteOlderThanAndRecord(olderThan: Long, record: (Int) -> AuditLogEntity) =
                write("prune") { auditLog.deleteOlderThanAndRecord(olderThan, record) }
        }
        AuditLogActivity.deleteConfirmation = object : AuditLogActivity.DeleteConfirmation {
            override suspend fun confirm(activity: AuditLogActivity, title: String) = true
        }
        val cipher = mockk<KeystoreAeadCipher>()
        every { cipher.encrypt(any()) } answers { firstArg() }
        every { cipher.decrypt(any()) } answers { firstArg() }
        PasswordManagementActivity.repositoryForTest = PasswordRepository(database.passwordDao(), cipher)
        store()
    }

    @After
    fun resetSeams() {
        PasswordManagementActivity.repositoryForTest = null
        AuditLogActivity.deleteConfirmation = confirmation
    }

    private fun openPasswords() = open(PasswordManagementActivity::class.java).also { awaitText(it, ROW) }

    private fun storedNames() = runBlocking { real.passwordDao().getAll().map { it.name }.sorted() }

    /** Opens the add dialog and fills every field. */
    private fun typeAnEntry(controller: ActivityController<*>) {
        views(controller.get().window.decorView).filterIsInstance<ExtendedFloatingActionButton>().single()
            .performClick()
        await("the add dialog") { ShadowDialog.getLatestDialog() != null }
        fields().zip(typed) { field, text -> field.setText(text) }
    }

    private fun fields() = views(latestDialog().window!!.decorView).filterIsInstance<EditText>()

    @Test
    fun `a password that is not stored stays in its dialog until a second save stores it`() {
        val controller = openPasswords()
        typeAnEntry(controller)
        failingWrites = setOf("insert")

        confirm()
        await("the failure is shown") { toast() == text(R.string.password_not_saved) }

        assertTrue("the dialog stays open", latestDialog().isShowing)
        assertTrue("Save can be pressed again", saveButton().isEnabled)
        assertEquals("every field is as typed", typed, fields().map { it.text.toString() })
        assertEquals(listOf(ROW), storedNames())
        assertLoggedByClassName(controller)

        failingWrites = emptySet()
        confirm()
        await("the dialog closes") { !latestDialog().isShowing }
        assertEquals(listOf("added", ROW), storedNames())
    }

    @Test
    fun `a second press of Save before the first write ends stores one password`() {
        val controller = openPasswords()
        typeAnEntry(controller)
        insertMayEnd = CompletableDeferred()

        confirm()
        await("the write starts") { callsOf("insert") > 0 }
        val enabledDuringWrite = saveButton().isEnabled
        confirm()
        insertMayEnd.complete(Unit)
        await("the dialog closes") { !latestDialog().isShowing }
        ScreenWork.awaitEnd(controller.get())

        assertEquals(listOf("added", ROW), storedNames())
        assertEquals("one write", 1, callsOf("insert"))
        assertFalse("Save is off while the write runs", enabledDuringWrite)
    }

    private fun saveButton() = latestDialog().getButton(DialogInterface.BUTTON_POSITIVE)

    @Test
    fun `a password that is not deleted is still stored and the screen says so`() {
        val controller = openPasswords()
        views(controller.get().window.decorView).filterIsInstance<RecyclerView>().single().getChildAt(0).performClick()
        await("the detail dialog") { ShadowDialog.getLatestDialog() != null }
        val detail = latestDialog()
        detail.getButton(DialogInterface.BUTTON_NEUTRAL).performClick()
        await("the delete dialog") { latestDialog() !== detail }
        failingWrites = setOf("delete")

        confirm()
        await("the failure is shown") { toast() == text(R.string.password_not_deleted) }

        assertEquals(listOf(ROW), storedNames())
        assertTrue("the entry is still listed", ROW in shownTexts(controller))
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a clear that fails deletes no audit entry and says so`() =
        assertNothingDeleted("confirmClearAllLogs", "clear")

    @Test
    fun `a delete of older entries that fails deletes none and says so`() =
        assertNothingDeleted("confirmDeleteOlderLogs", "prune")

    private fun assertNothingDeleted(action: String, write: String) {
        runBlocking {
            real.auditLogDao().insert(
                AuditLogEntity(operationType = AuditOperationType.SIGNING_REQUEST, keyLabel = ROW, timestamp = 1)
            )
        }
        val controller = open(AuditLogActivity::class.java)
        call(controller.get(), action)
        failingWrites = setOf(write)

        confirm()
        awaitText(controller, text(R.string.audit_logs_not_deleted))

        assertEquals("the write was tried", 1, callsOf(write))
        assertEquals("both entries are left", 2, runBlocking { real.auditLogDao().getAll().count { it.keyLabel == ROW } })
        assertNotShown(
            controller, text(R.string.audit_logs_cleared),
            context.getString(R.string.audit_old_logs_deleted, 0), context.getString(R.string.audit_old_logs_deleted, 1)
        )
        assertFalse("the screen stays open", controller.get().isFinishing)
        assertLoggedByClassName(controller)
    }
}
