/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.lock

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import com.automatethethings.xkey.XKeyApplication
import com.automatethethings.xkey.ble.XKeyGattService
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.AppSealMigration
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.storage.XKeyDatabase
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking

/**
 * The app seal keyring a device test makes.
 *
 * The app has one keyring. Making it moves the records of every sealed store
 * under it, and deleting it loses each record it holds. So a test first asks
 * [requireNothingHeld], makes the keyring with [create], and takes it away with
 * [remove], which deletes only a keyring that the mark beside it says [owner] made.
 *
 * The app may make its own keyring in the background at the same moment, and the
 * last of two writers wins. So the test makes its keyring in a directory that the
 * app does not know and takes the mark from the file there. Then it puts the whole
 * directory in the app's place, which fails when another keyring is there by then.
 *
 * @param owner Who makes the keyring. A name with a random part belongs to one run;
 *   a fixed one also to a later run that carries on.
 * @param createAtLaunch Makes and installs the keyring; true only when this call did both.
 * @param rows How many records of the sealed stores the app's database holds, by what they are.
 */
internal class RunAppSeal(
    private val context: Context,
    private val owner: String,
    private val createAtLaunch: (AppSealKeyring) -> Boolean = AppSeal::createAtLaunch,
    private val rows: suspend () -> Map<String, Int> = { rowsOf(XKeyDatabase.getInstance(context)) }
) {
    private val directory = File(context.noBackupFilesDir, XKeyApplication.APP_SEAL_DIR)
    private val credential = File(directory, AppSealKeyring.CREDENTIAL_FILE)

    /**
     * Where the test makes its keyring. Once that is in the app's place this is a link
     * to it, because the keyring in memory goes on reading and writing under this name.
     */
    private val workshop = File(context.noBackupFilesDir, WORKSHOP_DIR)

    /** Beside the keyring, because the app makes and lists the keyring's directory itself. */
    private val mark = File(context.noBackupFilesDir, MARK_FILE)

    /**
     * Stops a test when the app holds a keyring or a record that a new keyring
     * would take over. It only reads.
     *
     * @throws IllegalStateException saying what was found.
     */
    fun requireNothingHeld() {
        val keyring = when {
            directory.exists() && mark.exists() -> listOf("a keyring that an earlier run of a seal test left")
            directory.exists() || AppSealKeyring.installed() != null -> listOf("a keyring")
            else -> emptyList()
        }
        val held = keyring + records()
        check(held.isEmpty()) {
            "The app holds ${held.joinToString()}. A seal test would re-encrypt or delete it, so it changed " +
                "nothing. Run it on an emulator where the app has no data"
        }
    }

    /** Whether the keyring on disk is the one [owner] made. */
    fun isOwn(): Boolean = credential.isFile && mark.isFile && mark.readText() == markOf(credential)

    /**
     * Makes the keyring as a start of the app with a screen lock does, and waits
     * until the app has noted every store as moved: a note written after [remove]
     * would make the records a person adds later unreadable.
     *
     * Only a keyring that this call made gets the mark of [owner]. When another one
     * is in the app's place, before or after the test put its own there, that one
     * stays without a mark and the message says so. The test's own then goes.
     */
    fun create() {
        val bootCount = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
        check(!directory.exists()) { "the app made a keyring after the test had looked for one" }
        deleteWorkshop()
        val keyring = AppSealKeyring(workshop, bootCount = { bootCount })
        try {
            makeInPlace(keyring)
        } catch (e: Throwable) {
            if (!isOwn()) runCatching { discard(keyring) }.onFailure(e::addSuppressed)
            throw e
        }
    }

    private fun makeInPlace(keyring: AppSealKeyring) {
        val made = try {
            createAtLaunch(keyring)
        } catch (e: Exception) {
            throw IllegalStateException("the keyring could not be made${leftUnmarked()}", e)
        }
        check(made) { "the app has another keyring${leftUnmarked()}" }
        markOwn(workshop)
        // A rename replaces an empty directory and no other.
        check(workshop.renameTo(directory)) { "the app has another keyring${leftUnmarked()}" }
        Files.createSymbolicLink(workshop.toPath(), directory.toPath())
        check(awaitMoved()) { "the app did not move its stores under the keyring" }
        check(isOwn()) { "the app replaced the keyring of the test${leftUnmarked()}" }
    }

    /** Waits until the app has noted every store as moved. False when it did not in time. */
    private fun awaitMoved(): Boolean {
        val deadline = SystemClock.uptimeMillis() + MOVE_TIMEOUT_MS
        while (!STORES.all(KeystoreAeadCipher::isMigrated)) {
            if (SystemClock.uptimeMillis() >= deadline) return false
            SystemClock.sleep(POLL_MS)
        }
        return true
    }

    /**
     * Takes back a [keyring] that did not get into the app's place or did not stay
     * there: the app must not go on with a data key that no file holds.
     */
    private fun discard(keyring: AppSealKeyring) {
        if (AppSealKeyring.installed() === keyring) {
            // The app notes its stores as moved in the background; a note must not come later.
            awaitMoved()
            forgetInstalled()
        }
        check(!mark.exists() || mark.delete()) { "could not delete the mark of the test" }
        deleteWorkshop()
    }

    /**
     * Writes the mark for the keyring in [made], if there is one. The caller has to
     * know that [owner] made it: the mark is what lets [remove] delete it.
     */
    fun markOwn(made: File = directory) {
        val file = File(made, AppSealKeyring.CREDENTIAL_FILE)
        if (file.isFile) mark.writeText(markOf(file))
    }

    /**
     * Deletes the keyring [owner] made, the notes of what was moved under it, and
     * then the mark. Any other keyring stays, and so does one that holds records.
     *
     * @return Whether the keyring was deleted.
     */
    fun remove(): Boolean {
        val reason = removeOrReason()
        if (reason != null && isLeft()) Log.w(TAG, "the keyring in $directory stays, because $reason")
        return reason == null
    }

    /** Deletes the keyring as [remove] says. Null when it did, and otherwise why it did not. */
    private fun removeOrReason(): String? {
        if (!isOwn()) return "it does not have the mark of $owner"
        val records = records()
        if (records.isNotEmpty()) return "the app now holds ${records.joinToString()}"
        AppSealKeyring.uninstallForTest()
        check(directory.deleteRecursively()) { "could not delete the keyring of the test" }
        forgetInstalled()
        deleteWorkshop()
        check(mark.delete()) { "could not delete the mark of the test" }
        return null
    }

    /** Takes the keyring out of the memory of the app, and the notes of what was moved under it. */
    private fun forgetInstalled() {
        AppSealKeyring.uninstallForTest()
        val notes = context.getSharedPreferences(MIGRATION_PREFS, Context.MODE_PRIVATE)
        check(notes.edit().remove(AppSealMigration.KEY_MIGRATED).commit()) { "could not delete the notes of the move" }
        KeystoreAeadCipher.clearMigratedForTest()
    }

    /** Deletes what is left under the name of [workshop], and of a link only the link. */
    private fun deleteWorkshop() {
        val gone = if (Files.isSymbolicLink(workshop.toPath())) workshop.delete() else workshop.deleteRecursively()
        check(gone) { "could not delete $workshop" }
    }

    /**
     * Deletes the keyring [owner] made, as [remove] does, and then takes the screen
     * lock of the test away with [clearLock]. Without the lock a keyring that is
     * still on disk opens no more, so the lock stays as long as one is there.
     *
     * @throws IllegalStateException when the lock stays, saying what was kept and why.
     */
    fun putBack(clearLock: () -> Unit) {
        val removal = runCatching { removeOrReason() }
        val failure = removal.exceptionOrNull()
        if (isLeft()) {
            val reason = failure?.let { "deleting it failed with $it" } ?: removal.getOrNull()
            throw IllegalStateException(
                "The screen lock PIN of the test stays, because the keyring in $directory stays: $reason",
                failure
            )
        }
        try {
            clearLock()
        } catch (e: Throwable) {
            failure?.let(e::addSuppressed)
            throw e
        }
        failure?.let { throw it }
    }

    /** Whether a keyring, or a part of one, is on disk. A directory that cannot be listed counts as one. */
    private fun isLeft(): Boolean = directory.exists() && directory.list()?.isEmpty() != true

    /** What a message adds when a keyring is left that this run may not call its own. */
    private fun leftUnmarked(): String = if (isLeft()) {
        "; a keyring was left in $directory. It has no mark, because the test cannot tell whose it is, " +
            "so the test does not delete it"
    } else {
        ""
    }

    private fun records(): List<String> {
        val files = RECORD_FILES.mapNotNull { (name, suffix) ->
            val store = File(context.filesDir, name)
            val names = store.list() ?: return@mapNotNull if (store.exists()) "$name, which cannot be read" else null
            val count = names.count { it.endsWith(suffix) }
            if (count > 0) "$count records in $name" else null
        }
        return files + runBlocking { rows() }.filterValues { it > 0 }.map { (what, count) -> "$count $what" }
    }

    /** Names the keyring too, so the mark of one that is gone fits no later one. */
    private fun markOf(credential: File): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(credential.readBytes())
        return "$owner ${digest.joinToString("") { "%02x".format(it) }}"
    }

    companion object {
        private const val TAG = "RunAppSeal"
        const val MARK_FILE = "xkey-test-app-seal"
        const val WORKSHOP_DIR = "xkey-test-app-seal-keyring"

        /** The preferences in which the app notes the stores it moved. */
        private const val MIGRATION_PREFS = "app_seal"
        private const val MOVE_TIMEOUT_MS = 15_000L
        private const val POLL_MS = 50L

        /** The directories of the stores that keep files, and how a record's file ends. */
        private val RECORD_FILES = mapOf(
            XKeyGattService.SEAL_STORE_DIR to ".sealed",
            "software_keys" to ".key",
            "pqc_keys" to ".key",
        )

        /** The stores the app moves, as in `XKeyApplication.appSealStores`. */
        private val STORES = listOf(
            KeystoreAeadCipher.SEAL_STORE_ALIAS,
            KeystoreAeadCipher.SOFTWARE_KEY_STORE_ALIAS,
            KeystoreAeadCipher.PQC_WRAP_ALIAS_PREFIX,
            KeystoreAeadCipher.PASSWORD_ALIAS,
            KeystoreAeadCipher.OATH_SECRET_ALIAS,
        )

        private suspend fun rowsOf(database: XKeyDatabase) = mapOf(
            "passwords" to database.passwordDao().getAll().size,
            "OATH credentials" to database.oathCredentialDao().getAll().size,
        )
    }
}
