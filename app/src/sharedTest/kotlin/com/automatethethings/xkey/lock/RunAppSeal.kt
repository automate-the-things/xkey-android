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
 * @param owner Who makes the keyring. A name with a random part belongs to one run;
 *   a fixed one also to a later run that carries on.
 * @param rows How many records of the sealed stores the app's database holds, by what they are.
 */
internal class RunAppSeal(
    private val context: Context,
    private val owner: String,
    private val rows: suspend () -> Map<String, Int> = { rowsOf(XKeyDatabase.getInstance(context)) }
) {
    private val directory = File(context.noBackupFilesDir, XKeyApplication.APP_SEAL_DIR)
    private val credential = File(directory, AppSealKeyring.CREDENTIAL_FILE)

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
    fun isOwn(): Boolean = credential.isFile && mark.isFile && mark.readText() == markOfKeyring()

    /**
     * Makes the keyring as a start of the app with a screen lock does, and waits
     * until the app has noted every store as moved: a note written after [remove]
     * would make the records a person adds later unreadable.
     */
    fun create() {
        val bootCount = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
        check(!directory.exists()) { "the app made a keyring after the test had looked for one" }
        try {
            check(AppSeal.createAtLaunch(AppSealKeyring(directory, bootCount = { bootCount }))) {
                "the app has another keyring"
            }
        } finally {
            markOwn()
        }
        val deadline = SystemClock.uptimeMillis() + MOVE_TIMEOUT_MS
        while (!STORES.all(KeystoreAeadCipher::isMigrated)) {
            check(SystemClock.uptimeMillis() < deadline) { "the app did not move its stores under the keyring" }
            SystemClock.sleep(POLL_MS)
        }
    }

    /** Writes the mark for the keyring on disk, if there is one. */
    fun markOwn() {
        if (credential.isFile) mark.writeText(markOfKeyring())
    }

    /**
     * Deletes the keyring [owner] made, the notes of what was moved under it, and
     * then the mark. Any other keyring stays, and so does one that holds records.
     *
     * @return Whether the keyring was deleted.
     */
    fun remove(): Boolean {
        if (!isOwn()) return false
        val records = records()
        if (records.isNotEmpty()) {
            Log.w(TAG, "the keyring of the test stays, because the app now holds ${records.joinToString()}")
            return false
        }
        AppSealKeyring.uninstallForTest()
        check(directory.deleteRecursively()) { "could not delete the keyring of the test" }
        val notes = context.getSharedPreferences(MIGRATION_PREFS, Context.MODE_PRIVATE)
        check(notes.edit().remove(AppSealMigration.KEY_MIGRATED).commit()) { "could not delete the notes of the move" }
        KeystoreAeadCipher.clearMigratedForTest()
        check(mark.delete()) { "could not delete the mark of the test" }
        return true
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
    private fun markOfKeyring(): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(credential.readBytes())
        return "$owner ${digest.joinToString("") { "%02x".format(it) }}"
    }

    companion object {
        private const val TAG = "RunAppSeal"
        const val MARK_FILE = "xkey-test-app-seal"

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
