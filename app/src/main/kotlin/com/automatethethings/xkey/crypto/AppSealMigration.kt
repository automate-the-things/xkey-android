// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.crypto

import android.content.SharedPreferences
import java.io.IOException

/**
 * What a store's `reencryptAll` does to each of its sealed records: given the
 * record and the store's own [decrypt] and [encrypt], the record to write back.
 */
fun interface AppSealRecordTransform {
    fun apply(record: ByteArray, decrypt: (ByteArray) -> ByteArray, encrypt: (ByteArray) -> ByteArray): ByteArray

    companion object {
        /**
         * Opens the record and seals it again. With the app data key in hand
         * the cipher writes v2, so a v1 record comes back v2 (and a v2 one
         * under a fresh IV). The plaintext is wiped after.
         */
        val REENCRYPT = AppSealRecordTransform { record, decrypt, encrypt ->
            val plaintext = decrypt(record)
            try {
                encrypt(plaintext)
            } finally {
                plaintext.fill(0)
            }
        }
    }
}

/**
 * The move of every store built on [KeystoreAeadCipher] from v1 records to v2,
 * on the first unseal after an upgrade.
 *
 * Each [Store] re-encrypts all its records (each written to a temporary file
 * and renamed, or updated in one database write), and only then is its key
 * recorded as moved, in [prefs] first and then in the cipher
 * ([KeystoreAeadCipher.markMigrated]). From then on a v1 record under that key
 * is refused; until then v1 records of that key still read. A move cut short
 * leaves the store unmarked, with some records v2 and the rest v1, all
 * readable; the next [run] re-encrypts them all again and marks it.
 *
 * @param prefs where the moved keys are kept across restarts.
 * @param stores every store to move, each under its key's flag.
 * @param transform what each record goes through; [AppSealRecordTransform.REENCRYPT] in the app.
 */
class AppSealMigration(
    private val prefs: SharedPreferences,
    private val stores: List<Store>,
    private val transform: AppSealRecordTransform = AppSealRecordTransform.REENCRYPT,
    private val onIncomplete: (Incomplete) -> Unit = {}
) {
    /**
     * A [run] that left records behind: [skipped] counts, per store alias, the
     * records that did not open and were left as they were; [failed] names the
     * stores whose pass failed. Those stores stay unmarked and are tried again
     * on the next run.
     */
    data class Incomplete(val skipped: Map<String, Int>, val failed: List<String>)

    /**
     * One store to move: [alias] is its cipher's key (its migrated flag is
     * [KeystoreAeadCipher.migrationScope] of it), and [reencryptAll] passes
     * every record through the transform, returning how many it rewrote.
     */
    class Store(val alias: String, val reencryptAll: suspend (AppSealRecordTransform) -> Int)

    /** The flags of the stores already moved, in [prefs]. */
    private fun moved(): Set<String> = prefs.getStringSet(KEY_MIGRATED, null).orEmpty()

    /** Marks every store already moved (in an earlier process) as moved in the cipher. */
    fun loadFlags() {
        moved().forEach(KeystoreAeadCipher::markMigrated)
    }

    /**
     * Moves every store not moved yet and marks it; returns how many records
     * were rewritten.
     *
     * A store skips a record that does not open and leaves it as it was; the
     * transform counts it here, and a store that skipped any stays unmarked,
     * so its v1 records still read. A store whose pass throws stays unmarked
     * too, and the stores after it still move. Either way [onIncomplete]
     * reports it once the other stores are done, and then the first pass
     * failure is thrown.
     *
     * @throws AppSealedException when no keyring is installed or it holds no
     *   data key: a pass then would write v1, and must not be marked done.
     * @throws IOException when a moved flag cannot be stored, or the first
     *   failure of a store's pass.
     */
    suspend fun run(): Int {
        loadFlags()
        AppSealKeyring.installed()?.requireDataKey() ?: throw AppSealedException("No app keyring is installed")
        var rewritten = 0
        val skipped = linkedMapOf<String, Int>()
        val failed = mutableListOf<String>()
        var firstFailure: Exception? = null
        for (store in stores) {
            val scope = KeystoreAeadCipher.migrationScope(store.alias)
            if (scope in moved()) continue
            val counting = CountingTransform(transform)
            try {
                rewritten += store.reencryptAll(counting)
                if (counting.failures.get() > 0) {
                    skipped[store.alias] = counting.failures.get()
                    continue
                }
                if (!prefs.edit().putStringSet(KEY_MIGRATED, moved() + scope).commit()) {
                    throw IOException("Cannot record the store as moved")
                }
                KeystoreAeadCipher.markMigrated(scope)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: AppSealedException) {
                throw e
            } catch (e: Exception) {
                failed += store.alias
                if (firstFailure == null) firstFailure = e
            }
        }
        if (skipped.isNotEmpty() || failed.isNotEmpty()) onIncomplete(Incomplete(skipped, failed))
        firstFailure?.let { throw it }
        return rewritten
    }

    /** Passes each record to [delegate] and counts the records it could not open. */
    private class CountingTransform(private val delegate: AppSealRecordTransform) : AppSealRecordTransform {
        val failures = java.util.concurrent.atomic.AtomicInteger()

        override fun apply(
            record: ByteArray,
            decrypt: (ByteArray) -> ByteArray,
            encrypt: (ByteArray) -> ByteArray
        ): ByteArray = try {
            delegate.apply(record, decrypt, encrypt)
        } catch (e: java.security.GeneralSecurityException) {
            failures.incrementAndGet()
            throw e
        } catch (e: IllegalArgumentException) {
            failures.incrementAndGet()
            throw e
        }
    }

    companion object {
        /** The [prefs] key of the moved flags. */
        const val KEY_MIGRATED = "app_seal_migrated_scopes"
    }
}
