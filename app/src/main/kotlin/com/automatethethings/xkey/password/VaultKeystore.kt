/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.password

import android.security.keystore.KeyPermanentlyInvalidatedException
import java.security.Key
import java.security.KeyStore
import java.security.UnrecoverableKeyException

/** The platform's Keystore, as the vaults' keys use it. */
internal object VaultKeystore {
    const val PROVIDER = "AndroidKeyStore"

    /**
     * The key [alias], or null if it is gone: not there, or permanently
     * invalidated. A missing key is told, never made.
     *
     * @throws java.security.GeneralSecurityException if the Keystore does not answer.
     */
    fun find(alias: String): Key? {
        val keyStore = open()
        return try {
            keyStore.getKey(alias, null)
        } catch (e: UnrecoverableKeyException) {
            // The lookup of a permanently invalidated key fails with its
            // message alone; every other failure has the Keystore's as cause.
            if (e.cause == null) null else throw e
        }
    }

    fun delete(alias: String) = open().deleteEntry(alias)

    /** Whether [failure] says that its key is permanently invalidated. A cipher may wrap the Keystore's exception in its own. */
    fun saysKeyIsGone(failure: Throwable): Boolean =
        generateSequence(failure) { it.cause }.any { it is KeyPermanentlyInvalidatedException }

    private fun open(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
}
