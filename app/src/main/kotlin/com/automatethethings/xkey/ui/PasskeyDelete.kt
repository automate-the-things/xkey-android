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
package com.automatethethings.xkey.ui

import android.util.Log
import com.automatethethings.xkey.storage.KeyMaterial
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.dao.CredentialMetadataDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * The passkey screens' one delete. The passkey is deleted as every other
 * user key is, through [deleteUserKey] and [KeyPolicyStore.deleteKey]:
 * its key_deletions tombstone is written in the row delete's transaction
 * and its material is deleted, so the next key sync cannot copy it back.
 * Only once the key is [UserKeyDelete.DELETED] is its credential_metadata
 * row deleted, so the credential provider stops offering it; a passkey
 * gone, refused or still blocked keeps its row. A row that could not be
 * deleted is [UserKeyDelete.ENTRY_LEFT]: the passkey itself is gone.
 * Both deletes run to their end when the caller is cancelled, which then
 * gets the cancellation in place of the outcome: a screen closed between
 * the two leaves no sign-in entry for a passkey that is gone.
 */
internal suspend fun deletePasskey(
    key: KeyEntity,
    store: KeyPolicyStore,
    material: KeyMaterial,
    credentials: CredentialMetadataDao
): UserKeyDelete {
    val result = withContext(NonCancellable) {
        val outcome = deleteUserKey(key, store, material)
        if (outcome != UserKeyDelete.DELETED) return@withContext outcome
        try {
            credentials.deleteByCredentialId(key.keyId)
            outcome
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.w("PasskeyDelete", "Sign-in entry not deleted: ${e.javaClass.simpleName}")
            UserKeyDelete.ENTRY_LEFT
        }
    }
    currentCoroutineContext().ensureActive()
    return result
}
