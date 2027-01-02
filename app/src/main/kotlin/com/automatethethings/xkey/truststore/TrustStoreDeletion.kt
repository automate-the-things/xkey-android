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
package com.automatethethings.xkey.truststore

import com.automatethethings.xkey.audit.AuditLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/**
 * Removes one certificate from the trust store, then its database row.
 *
 * The row is deleted only once the certificate is neither on disk nor in the
 * trust store's metadata, so a certificate that stays trusted stays listed.
 *
 * @param deleteRow deletes the certificate's database row
 * @return true when the certificate is no longer trusted, false when the
 *   trust store could not remove it (its row is kept)
 */
public suspend fun removeTrustedCertificate(
    repository: TrustStoreRepository,
    fingerprint: String,
    deleteRow: suspend () -> Unit
): Boolean {
    if (!repository.deleteCertificate(fingerprint) && isStillStored(repository, fingerprint)) {
        return false
    }
    deleteRow()
    return true
}

/**
 * Runs [delete], a deletion of an issued certificate through
 * [removeTrustedCertificate], and writes its one audit entry: a successful one
 * only when this call removed the certificate's row, else a failed one that
 * names the exception's class, never its message. A row that was already gone
 * writes none: the deletion that removed it wrote its own. The result or
 * exception of [delete] is passed on.
 *
 * A row deletion that has started is not cancelled, so its count is known
 * also when the screen closes meanwhile.
 *
 * @param deleteRow deletes the certificate's database row and returns the
 *   number of rows removed
 * @param delete removes the certificate, with the row deletion it must use
 */
internal suspend fun <T> recordCertificateDeletion(
    serialNumber: String,
    subjectDN: String,
    deleteRow: suspend () -> Int,
    delete: suspend (deleteRow: suspend () -> Unit) -> T
): T {
    var rowsDeleted: Int? = null
    var error: Throwable? = null
    try {
        return delete {
            try {
                // As a Result: an exception thrown out of withContext may arrive as a copy.
                rowsDeleted = withContext(NonCancellable) { runCatching { deleteRow() } }.getOrThrow()
            } catch (e: Throwable) {
                error = e
                throw e
            }
        }
    } catch (e: Throwable) {
        error = e
        throw e
    } finally {
        val rows = rowsDeleted
        if (rows != 0 && AuditLogger.isInitialized()) {
            val failure = error
            AuditLogger.logCertificateDeleted(
                serialNumber,
                subjectDN,
                success = rows != null,
                errorMessage = when {
                    rows != null -> null
                    failure == null -> "the certificate was not removed from the trust store"
                    failure is CancellationException -> "cancelled"
                    else -> failure.javaClass.simpleName
                }
            )
        }
    }
}

/**
 * Clears the trust store, then deletes the database rows of the certificates
 * it removed; those it could not remove keep their rows.
 *
 * @param deleteRow deletes the database row of one fingerprint
 * @return the trust store's [ClearResult]; check [ClearResult.complete]
 */
public suspend fun clearTrustStore(
    repository: TrustStoreRepository,
    deleteRow: suspend (String) -> Unit
): ClearResult {
    val result = repository.clearAll()
    result.removed.forEach { deleteRow(it) }
    return result
}

private suspend fun isStillStored(repository: TrustStoreRepository, fingerprint: String): Boolean =
    repository.hasCertificateFile(fingerprint) || repository.getCertificate(fingerprint) != null
