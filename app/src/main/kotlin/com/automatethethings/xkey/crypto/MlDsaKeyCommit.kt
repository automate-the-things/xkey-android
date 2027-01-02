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

import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.storage.KeyPolicyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Makes the ML-DSA [set] key [keyId] on the IO dispatcher and runs [commit]
 * with its SubjectPublicKeyInfo DER as one [createKeyAndCommit] step
 * cancellation cannot interrupt: a caller cancelled at any point leaves both
 * the key and what [commit] stored, or neither. A key whose [commit] throws is
 * removed; the key's creation is audited once [commit] has stored its row.
 *
 * Every ML-DSA key the app makes goes through here.
 *
 * @return the result of [commit]
 * @throws UnsupportedAlgorithmException for [PqcBacking.HARDWARE] when the
 *   device does not make [set] in hardware.
 */
suspend fun <T> KeystoreManager.generateMlDsaKeyAndCommit(
    held: KeyPolicyStore.KeyMaterialHeld,
    keyId: String,
    set: MlDsaParameterSet,
    backing: PqcBacking,
    authDurationSeconds: Int,
    preferStrongBox: Boolean = true,
    commit: suspend (publicKeyDer: ByteArray) -> T
): T = createKeyAndCommit(
    held,
    generate = {
        withContext(Dispatchers.IO) {
            generateMlDsaKey(keyId, set, backing, authDurationSeconds, preferStrongBox)
        }
    },
    // Best effort: the failure the caller sees is the one that stopped the commit.
    // The discard removes only this key's own general alias and software
    // record, never through the cross-backend presence guard.
    discard = { discardGeneratedMlDsaKey(keyId) },
    commit = commit,
    audit = {
        AuditLogger.logKeyCreated(
            keyId = keyId,
            keyLabel = keyId,
            keyType = "general",
            algorithm = set.wireName,
            strongBox = runCatching { generalKeySecurityLevel(keyId) }.getOrNull() == KeySecurityLevel.STRONGBOX
        )
    }
)
