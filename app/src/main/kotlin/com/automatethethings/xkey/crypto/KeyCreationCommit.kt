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

package com.automatethethings.xkey.crypto

import android.util.Log
import com.automatethethings.xkey.storage.KeyPolicyStore
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * Makes a key and stores its row as one step, under the id's key material
 * lock ([held]).
 *
 * A caller cancelled before the step starts makes nothing. Once started, the
 * step runs to its end whatever happens to the caller: [generate] makes the
 * key material, [commit] checks it and stores its row. If either throws, the
 * material is removed by [discard] (best effort; a removal that throws or
 * returns [GeneratedKeyDiscard.FAILED] is logged)
 * and the error is rethrown, so no key is left without its row. [audit]
 * records the creation exactly once, after the row is stored, and never for a
 * key whose row was not stored; an audit that throws does not remove a stored
 * key.
 *
 * @return what [commit] returned.
 */
suspend fun <M, T> createKeyAndCommit(
    held: KeyPolicyStore.KeyMaterialHeld,
    generate: suspend () -> M,
    discard: () -> Any?,
    commit: suspend (M) -> T,
    audit: (T) -> Unit
): T {
    currentCoroutineContext().ensureActive()
    return withContext(NonCancellable) {
        val committed = try {
            commit(generate())
        } catch (e: Throwable) {
            // A discard reports a failed removal either by throwing or by
            // returning GeneratedKeyDiscard.FAILED; both leave the key behind.
            val removal = runCatching { discard() }
            val removalFailure = removal.exceptionOrNull()?.message
                ?: "its removal failed".takeIf { removal.getOrNull() == GeneratedKeyDiscard.FAILED }
            if (removalFailure != null || removal.isFailure) {
                Log.w(TAG, "Could not remove uncommitted key ${held.keyId}: $removalFailure")
            }
            throw e
        }
        runCatching { audit(committed) }.onFailure {
            Log.w(TAG, "Could not record the creation of key ${held.keyId}: ${it.message}")
        }
        committed
    }
}

private const val TAG = "KeyCreationCommit"
