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

import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.createKeyAndCommit
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.storage.KeyPolicyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** The algorithm of the signing key a certificate is issued for. */
internal const val CERTIFICATE_KEY_ALGORITHM = "ES256"

/**
 * Makes the ES256 signing key the certificate screen issues a certificate
 * for, as the general key [keyId], behind the enterprise policy's key
 * creation locks: [EnterprisePolicyGate.checkKeyCreation] before any key
 * material is made, and the StrongBox backstop
 * ([EnterprisePolicyGate.refuseOutsideStrongBox]) once it is made and before
 * [insertRow] stores its row. A refusal throws
 * [com.automatethethings.xkey.enterprise.PolicyLockedException]; a key
 * already made is discarded first, so nothing is left behind.
 *
 * Runs inside the store's [KeyPolicyStore.withKeyMaterial] for [keyId]
 * ([held]). [auditKeyCreated] records the creation once the row is stored. Returns the
 * new key's public key (DER).
 */
internal suspend fun createCertificateSigningKey(
    policyGate: EnterprisePolicyGate,
    keystoreManager: KeystoreManager,
    keyId: String,
    held: KeyPolicyStore.KeyMaterialHeld,
    insertRow: suspend (publicKeyDer: ByteArray) -> Unit,
    auditKeyCreated: () -> Unit,
): ByteArray {
    policyGate.checkKeyCreation(
        CERTIFICATE_KEY_ALGORITHM,
        strongBox = keystoreManager.isStrongBoxAvailable(),
        exportable = false
    )
    val keystoreAlias = KeystoreManager.generalKeyAlias(keyId)
    return createKeyAndCommit(
        held,
        generate = {
            withContext(Dispatchers.IO) {
                keystoreManager.generateKeyForAlgorithm(keyId, CERTIFICATE_KEY_ALGORITHM, -1)
            }
        },
        discard = { keystoreManager.discardGeneratedKey(keystoreAlias) },
        commit = { publicKeyDer ->
            // A level that cannot be read counts as outside StrongBox; a
            // refusal here makes createKeyAndCommit discard the key.
            val level = runCatching { keystoreManager.generalKeySecurityLevel(keyId) }.getOrNull()
            policyGate.refuseOutsideStrongBox(CERTIFICATE_KEY_ALGORITHM, level)
            insertRow(publicKeyDer)
            publicKeyDer
        },
        audit = { auditKeyCreated() }
    )
}
