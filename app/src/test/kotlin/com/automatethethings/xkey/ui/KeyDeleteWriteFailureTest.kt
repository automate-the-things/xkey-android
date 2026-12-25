/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.app.Activity
import android.content.DialogInterface
import android.content.Intent
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.room.withTransaction
import com.automatethethings.xkey.R
import com.automatethethings.xkey.storage.KeyMaterial
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.KeyStoreSyncManager
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.CredentialMetadataDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.CredentialMetadataEntity
import com.automatethethings.xkey.storage.entity.KeyDeletionEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockkConstructor
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowDialog
import org.robolectric.shadows.ShadowLog
import org.robolectric.shadows.ShadowToast

/**
 * The setup of the write failure tests: the database of [LoadFailureTestBase],
 * and writes that fail while [failingWrites] holds their name. A test class
 * stubs the DAO it needs with [write] around the write under test.
 */
abstract class WriteFailureTestBase : LoadFailureTestBase() {

    /** The writes that fail now, or, as `name#2`, for their second call only. */
    @Volatile
    protected var failingWrites: Set<String> = emptySet()

    private val calls = java.util.concurrent.ConcurrentHashMap<String, Int>()

    /** The database the screens open. */
    protected val database: XKeyDatabase get() = XKeyDatabase.getInstance(context)

    protected fun callsOf(name: String): Int = calls[name] ?: 0

    protected fun failIfNamed(name: String) {
        val call = calls.merge(name, 1, Int::plus)
        if (name in failingWrites || "$name#$call" in failingWrites) throw IllegalStateException(SECRET)
    }

    protected inline fun <T> write(name: String, query: () -> T): T {
        failIfNamed(name)
        return query()
    }

    protected fun latestDialog(): AlertDialog = ShadowDialog.getLatestDialog() as AlertDialog

    /** Confirms the dialog shown now. */
    protected fun confirm() {
        latestDialog().getButton(DialogInterface.BUTTON_POSITIVE).performClick()
    }

    protected fun toast(): String? = ShadowToast.getTextOfLatestToast()

    /** Calls the screen's private function [name], as its menu entry does. */
    protected fun call(screen: Activity, name: String, vararg arguments: Any) {
        screen.javaClass.declaredMethods.single { it.name == name && it.parameterCount == arguments.size }
            .apply { isAccessible = true }
            .invoke(screen, *arguments)
    }

    protected fun assertNotShown(controller: ActivityController<*>, vararg texts: String) {
        val shown = shownTexts(controller) + listOfNotNull(toast())
        for (text in texts) assertFalse("\"$text\" is shown: $shown", shown.any { text in it })
        assertFalse("the exception's message is shown", shown.any { SECRET in it })
    }
}

/** What the key delete tests share: a policy store and a sign-in entry table whose deletes can fail. */
abstract class KeyDeleteTestBase : WriteFailureTestBase() {

    protected val store: KeyPolicyStore by lazy {
        val dao = object : KeyPolicyDao by real.keyPolicyDao() {
            override suspend fun putDeletion(row: KeyDeletionEntity) =
                write("putDeletion") { real.keyPolicyDao().putDeletion(row) }
        }
        KeyPolicyStore(dao, object : KeyPolicyStore.Transactor {
            override suspend fun <T> run(block: suspend () -> T): T = real.withTransaction { block() }
        })
    }

    @Before
    fun setUpCredentials() {
        val credentials = real.credentialMetadataDao()
        every { database.credentialMetadataDao() } returns object : CredentialMetadataDao by credentials {
            override suspend fun deleteByCredentialId(credentialId: String) =
                write("deleteByCredentialId") { credentials.deleteByCredentialId(credentialId) }
        }
        store()
        runBlocking {
            credentials.insert(
                CredentialMetadataEntity(
                    credentialId = "key-1", rpId = ROW, rpName = ROW, userId = "user", userName = ROW,
                    userDisplayName = ROW, publicKeyCose = byteArrayOf(1)
                )
            )
        }
    }

    protected fun key(): KeyEntity? = runBlocking { real.keyDao().getByKeyId("key-1") }

    protected fun entry() = runBlocking { real.credentialMetadataDao().getByCredentialId("key-1") }
}

/** Every screen that deletes a key or a passkey, when the delete's transaction fails. */
@RunWith(ParameterizedRobolectricTestRunner::class)
class KeyDeleteWriteFailureTest(private val screen: Screen) : KeyDeleteTestBase() {

    /** A screen of the table; [delete] is the function its delete entry calls, [confirms] if that asks first. */
    class Screen(
        val type: Class<out Activity>,
        val delete: String,
        val confirms: Boolean,
        val extra: String? = null
    ) {
        override fun toString(): String = type.simpleName
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "{0}")
        fun screens(): List<Array<Any>> = listOf(
            Screen(KeyManagementActivity::class.java, "deleteKey", confirms = false),
            Screen(KeyDetailActivity::class.java, "deleteKey", confirms = false, KeyDetailActivity.EXTRA_KEY_ID),
            Screen(PasskeysActivity::class.java, "showDeleteConfirmation", confirms = true),
            Screen(
                PasskeyDetailActivity::class.java, "showDeleteConfirmation", confirms = true,
                PasskeyDetailActivity.EXTRA_KEY_ID
            )
        ).map { arrayOf(it) }
    }

    private fun openAndDelete(): ActivityController<*> {
        val intent = Intent(context, screen.type).apply { screen.extra?.let { putExtra(it, "key-1") } }
        val controller = open(screen.type, intent)
        awaitText(controller, ROW)
        screen.type.getDeclaredField("keyPolicyStore\$delegate").apply { isAccessible = true }
            .set(controller.get(), lazyOf(store))
        call(controller.get(), screen.delete, key()!!)
        if (screen.confirms) confirm()
        return controller
    }

    @Test
    fun `a failed delete says the key is still there`() {
        failingWrites = setOf("putDeletion")

        val controller = openAndDelete()
        awaitText(controller, text(R.string.key_delete_failed))

        assertNotNull("the key is still stored", key())
        assertNotNull("its sign-in entry is still stored", entry())
        assertFalse("the screen stays open", controller.get().isFinishing)
        assertNotShown(controller, text(R.string.key_deleted), text(R.string.passkey_deleted))
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a sign-in entry that cannot be removed is reported and the key is gone`() {
        if (!screen.confirms) return // No passkey screen: it removes no sign-in entry.
        failingWrites = setOf("deleteByCredentialId")
        val left = text(R.string.passkey_deleted_entry_left)

        val controller = openAndDelete()
        await("the text is shown") { left == toast() || left in shownTexts(controller) }

        assertNull("the key is deleted", key())
        assertNotNull("the entry is left", entry())
        assertEquals("only the detail screen closes", screen.extra != null, controller.get().isFinishing)
        assertNotShown(controller, text(R.string.passkey_deleted) + "\n", text(R.string.key_delete_failed))
        assertFalse(text(R.string.passkey_deleted) in shownTexts(controller))
        assertLoggedByClassName(controller)
    }

    @Test
    fun `a delete that works still deletes the key`() {
        val controller = openAndDelete()
        await("the key is deleted") { key() == null }
        if (screen.confirms) await("the entry is deleted") { entry() == null }
        if (screen.extra != null) await("the screen closes") { controller.get().isFinishing }

        assertNotShown(controller, text(R.string.key_delete_failed), text(R.string.passkey_deleted_entry_left))
    }
}

/** A passkey delete whose screen closes while the key delete is still waiting. */
@RunWith(RobolectricTestRunner::class)
class PasskeyDeleteCancelledTest : KeyDeleteTestBase() {

    @Test
    fun `the sign-in entry is removed although the caller is cancelled`() = runBlocking {
        val deleting = CompletableDeferred<Unit>()
        val proceed = CompletableDeferred<Unit>()
        val material = object : KeyMaterial {
            override suspend fun generation(held: KeyPolicyStore.KeyMaterialHeld, source: String?) = "g"
            override suspend fun delete(held: KeyPolicyStore.KeyMaterialHeld, tombstone: KeyDeletionEntity): Boolean {
                deleting.complete(Unit)
                proceed.await()
                return true
            }
        }
        var reported = false

        val caller = CoroutineScope(Dispatchers.Default).launch {
            deletePasskey(key()!!, store, material, database.credentialMetadataDao())
            reported = true
        }
        deleting.await()
        caller.cancel()
        proceed.complete(Unit)
        caller.join()

        assertNull("the key is deleted", key())
        assertNull("the sign-in entry is deleted", entry())
        assertFalse("a closed screen is told nothing", reported)
    }
}

/** The key list when a timeout inside the key sync ends it. */
@RunWith(RobolectricTestRunner::class)
class KeySyncTimeoutTest : WriteFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val timeout = runBlocking {
        try {
            withTimeout(1) { awaitCancellation() }
        } catch (e: TimeoutCancellationException) {
            e
        }
    }

    @Test
    fun `a key sync that timed out still lists the keys`() {
        store()
        mockkConstructor(KeyStoreSyncManager::class)
        coEvery { anyConstructed<KeyStoreSyncManager>().syncAll() } answers { throw timeout }

        val controller = open(KeyManagementActivity::class.java)
        awaitText(controller, ROW)

        val texts = views(controller.get().window.decorView).filterIsInstance<TextView>().map { it.text.toString() }
        assertTrue("the timeout is not shown", texts.none { "Timed out" in it })
        assertTrue(
            "the failed sync is logged",
            ShadowLog.getLogs().any {
                it.tag == "KeyManagementActivity" && it.msg == "Key sync failed: TimeoutCancellationException"
            }
        )
    }
}
