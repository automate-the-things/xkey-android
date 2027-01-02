// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.lock

import android.app.KeyguardManager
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
import java.security.KeyStore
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
 * The files of a keyring can be told apart, but its Keystore keys cannot: every
 * keyring of the app uses the same aliases, and making one replaces the key of
 * another. So whose keyring it is has to be settled before the first key is made:
 * - The app makes a keyring only at its start (`XKeyApplication.startAppSeal`), and
 *   only when the device has a screen lock then. [requireNothingHeld] refuses a device
 *   that has one, and the test sets its own only after that. So the start of this
 *   process makes none later.
 * - The app makes its directory before the key. [create] makes that directory in one
 *   step that fails when it is there already, and only then a key.
 * - A process that starts later, with the screen lock of the test, finds the keyring
 *   on disk, and then the app takes that one and makes none.
 *
 * The files are still made in a directory that the app does not know, and the mark is
 * taken from the file there. Then the whole directory takes the place of the empty one,
 * which fails when somebody has put a file in it by then.
 *
 * @param owner Who makes the keyring. A name with a random part belongs to one run;
 *   a fixed one also to a later run that carries on.
 * @param make Makes the keyring's keys and files, and tells the app nothing of it.
 * @param start Hands the finished keyring to the app at a boot count, as a start of the
 *   app that finds it on disk does. From then on the app moves its stores under it.
 * @param rows How many records of the sealed stores the app's database holds, by what they are.
 */
internal class RunAppSeal(
    private val context: Context,
    private val owner: String,
    private val make: (AppSealKeyring) -> Unit = { it.create() },
    private val start: (AppSealKeyring, Int) -> Unit = { keyring, bootCount ->
        AppSeal.resumeAtLaunch(keyring, bootCount, AppSeal.sealOnReboot)
    },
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

    /** Whether [requireNothingHeld] has found the app free for this run. */
    private var free = false

    /**
     * The keyring this run has begun to make and not taken back yet. It says what is the
     * test's in the memory of the app and under [workshop], also when the mark no longer
     * fits the files because another writer replaced them.
     */
    private var made: AppSealKeyring? = null

    /**
     * Stops a test when the app holds a keyring, a key of one, or a record that a new
     * keyring would take over, and when the device has a screen lock, with which the
     * start of the app makes a keyring in the background. It only reads.
     *
     * @throws IllegalStateException saying what was found.
     */
    fun requireNothingHeld() {
        free = false
        val keyring = when {
            directory.exists() && mark.exists() -> listOf("a keyring that an earlier run of a seal test left")
            directory.exists() || AppSealKeyring.installed() != null -> listOf("a keyring")
            else -> keys().map { "the Keystore key $it of a keyring" }
        }
        val held = keyring + records()
        check(held.isEmpty()) {
            "The app holds ${held.joinToString()}. A seal test would re-encrypt or delete it, so it changed " +
                "nothing. Run it on an emulator where the app has no data"
        }
        val keyguard = checkNotNull(context.getSystemService(KeyguardManager::class.java)) { "no keyguard" }
        check(!keyguard.isDeviceSecure) {
            "The device has a screen lock, so the app may be making a keyring of its own at this moment. " +
                "A seal test would replace its key, so it changed nothing. Run it on an emulator without a screen lock"
        }
        free = true
    }

    /** Whether the keyring on disk is the one [owner] made. */
    fun isOwn(): Boolean = credential.isFile && mark.isFile && mark.readText() == markOf(credential)

    /**
     * Makes the keyring, hands it to the app, and waits until the app has noted every
     * store as moved: a note written after [remove] would make the records a person
     * adds later unreadable.
     *
     * Call [requireNothingHeld] before. When the app has made a keyring since, this stops
     * before it touches a key.
     *
     * Only a keyring that this call made gets the mark of [owner]. When another one
     * is in the app's place, before or after the test put its own there, that one
     * stays without a mark and the message says so. The test's own then goes.
     *
     * When the move does not end in time nothing is deleted, because the app may still
     * write under the keyring. The message says what is left, and [remove] tries again.
     */
    fun create() {
        check(free) { "requireNothingHeld has to find the app free before a seal test makes a keyring" }
        free = false
        val bootCount = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
        val strange = keys()
        check(strange.isEmpty()) { "the app made the Keystore key ${strange.first()} after the test had looked for one" }
        // The one step that settles whose keyring it will be: it fails when the directory is there.
        check(directory.mkdir()) { "the app made a keyring after the test had looked for one" }
        val keyring = AppSealKeyring(workshop, bootCount = { bootCount })
        made = keyring
        takingBackOnFailure {
            makeInPlace(keyring)
            start(keyring, bootCount)
            check(AppSealKeyring.installed() === keyring) { "the app has another keyring in its memory" }
        }
        // Not taken back: what the move still writes under has to stay.
        check(awaitMoved()) { MOVING + whatIsLeft() }
        takingBackOnFailure {
            check(isOwn()) { "the app replaced the keyring of the test${leftUnmarked()}" }
        }
    }

    /** Runs [step]. When it fails, what this run made goes, and a failure of that is added to the first. */
    private fun takingBackOnFailure(step: () -> Unit) {
        try {
            step()
        } catch (e: Throwable) {
            runCatching { takeBack()?.let { error("the keyring of the test stays, because $it") } }
                .onFailure(e::addSuppressed)
            throw e
        }
    }

    private fun makeInPlace(keyring: AppSealKeyring) {
        deleteWorkshop()
        try {
            make(keyring)
        } catch (e: Exception) {
            throw IllegalStateException("the keyring could not be made${leftUnmarked()}", e)
        }
        markOwn(workshop)
        // A rename replaces an empty directory and no other.
        check(workshop.renameTo(directory)) { "the app has another keyring${leftUnmarked()}" }
        Files.createSymbolicLink(workshop.toPath(), directory.toPath())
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
     * Writes the mark for the keyring in [place], if there is one. The caller has to
     * know that [owner] made it: the mark is what lets [remove] delete it.
     */
    fun markOwn(place: File = directory) {
        val file = File(place, AppSealKeyring.CREDENTIAL_FILE)
        if (file.isFile) mark.writeText(markOf(file))
    }

    /**
     * Deletes the keyring [owner] made, the notes of what was moved under it, its
     * Keystore keys, and then the mark. Any other keyring stays, and so does one that
     * holds records or that the app still moves its stores under.
     *
     * When another writer has replaced the files of the keyring, those stay with their
     * keys. What else the test made goes all the same: its keyring in the memory of the
     * app, the notes, the link and the mark.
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
        val own = isOwn()
        // The name of the owner is in the mark also when its keyring is not there any more.
        val madeMore = made != null || (mark.isFile && mark.readText().startsWith("$owner "))
        val kept = if (own || madeMore) takeBack() else null
        return kept ?: if (own) null else "it does not have the mark of $owner"
    }

    /**
     * Takes back all that the test made, and nothing that another writer did.
     *
     * @return Null when it did, and otherwise why it changed nothing.
     */
    private fun takeBack(): String? {
        val own = isOwn()
        val records = records()
        if (records.isNotEmpty()) return "the app now holds ${records.joinToString()}"
        val installed = AppSealKeyring.installed()
        // In a later run of the same owner it is the app that installed the keyring.
        val installedIsOwn = installed != null && (made?.let { it === installed } ?: own)
        if (installedIsOwn && !awaitMoved()) return MOVING + whatIsLeft()
        if (installedIsOwn) AppSealKeyring.uninstallForTest()
        if (own) {
            check(directory.deleteRecursively()) { "could not delete the keyring of the test" }
        } else if (made != null) {
            // Of a directory that is not empty this deletes nothing: the files are another writer's.
            directory.delete()
        }
        if (own || installedIsOwn) forgetMoved()
        // The keys go with the last keyring. While one is there they may be what opens it.
        if (!directory.exists()) deleteKeys()
        deleteWorkshop()
        check(!mark.exists() || mark.delete()) { "could not delete the mark of the test" }
        made = null
        return null
    }

    /** Takes the notes of what was moved under the keyring out of the memory and the preferences of the app. */
    private fun forgetMoved() {
        val notes = context.getSharedPreferences(MIGRATION_PREFS, Context.MODE_PRIVATE)
        check(notes.edit().remove(AppSealMigration.KEY_MIGRATED).commit()) { "could not delete the notes of the move" }
        KeystoreAeadCipher.clearMigratedForTest()
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** The Keystore keys of a keyring that are there. */
    private fun keys(): List<String> = keyStore().let { store -> KEYS.filter(store::containsAlias) }

    private fun deleteKeys() = keyStore().let { store -> KEYS.filter(store::containsAlias).forEach(store::deleteEntry) }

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

    /** What of the test is there, for the message that says it was not deleted. */
    private fun whatIsLeft(): String {
        val files = listOf(directory, workshop, mark).filter { it.exists() }
        return (files + keys().map { "the Keystore key $it" } + "the notes of the move in the preferences $MIGRATION_PREFS")
            .joinToString()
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

        private const val MOVING = "the app did not finish moving its stores under the keyring in time, " +
            "so nothing was deleted. Left are: "

        /** The Keystore keys of the app's keyring, the same for every keyring. */
        private val KEYS = listOf(KeystoreAeadCipher.APP_SEAL_CREDENTIAL_ALIAS, KeystoreAeadCipher.APP_SEAL_RESUME_ALIAS)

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
