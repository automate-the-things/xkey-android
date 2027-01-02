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
package com.automatethethings.xkey.ui

import android.content.Context
import com.automatethethings.xkey.R
import com.automatethethings.xkey.truststore.ImportResult
import com.automatethethings.xkey.truststore.MALFORMED_CERTIFICATE
import com.automatethethings.xkey.truststore.TrustStoreRepository
import kotlinx.coroutines.CancellationException

/**
 * Tally of what one import attempt did with a bundle of certificates.
 *
 * [rejected] is deliberately not folded into [skipped]. A skip means the
 * certificate was already trusted and there is nothing to do; a rejection
 * means the store refused it, and telling the user it was "already imported"
 * hides the one outcome they have to act on. [errors] names every certificate
 * that was not stored, the rejected ones included; [failures] only those that
 * were not rejected: the storage failures, then the blocks that do not parse.
 */
internal data class ImportOutcome(
    val imported: Int,
    val skipped: Int,
    val rejected: Int,
    val errors: List<String>,
    val failures: List<String>
)

/**
 * Imports each DER-encoded certificate in [certificates] under [label].
 *
 * The file picker and every bootstrap import store a bundle this way, so the
 * loop and its tally live here rather than being duplicated at each call site
 * and drifting apart. [malformed] certificates of the bundle could not be
 * read; each counts as a failure.
 */
internal suspend fun TrustStoreRepository.importAll(
    certificates: List<ByteArray>,
    label: String,
    malformed: Int = 0
): ImportOutcome {
    var imported = 0
    var skipped = 0
    var rejected = 0
    val errors = mutableListOf<String>()
    val failures = mutableListOf<String>()

    for (certDER in certificates) {
        try {
            if (importCertificate(certDER, label) != null) {
                imported++
            } else {
                skipped++
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: IllegalArgumentException) {
            // The store only throws this for a certificate it refuses to
            // trust, which is a failure and not a duplicate.
            rejected++
            errors.add(e.message ?: "Certificate rejected")
        } catch (e: Exception) {
            failures.add(e.message ?: "Unknown error")
        }
    }
    repeat(malformed) { failures.add(MALFORMED_CERTIFICATE) }

    return ImportOutcome(imported, skipped, rejected, errors + failures, failures)
}

/** The outcome of an import from a URL; its skipped count includes the rejected certificates, so take them out. */
internal fun ImportResult.toOutcome(): ImportOutcome =
    ImportOutcome(imported, skipped = skipped - rejected, rejected, errors, failures)

/**
 * Renders [outcome] as the message shown after an import.
 *
 * Rejections come first: reporting them after the "already imported" arm is
 * what let a refused certificate masquerade as a duplicate. An import that also
 * failed for other certificates names both. [successSuffix] is
 * appended to the plain-success message only, for callers that want to name
 * the transport they used.
 */
internal fun Context.importOutcomeMessage(
    outcome: ImportOutcome,
    successSuffix: String = ""
): String = when {
    outcome.rejected > 0 && outcome.failures.isNotEmpty() && outcome.imported == 0 ->
        getString(
            R.string.trust_store_import_rejected_and_failed,
            outcome.rejected,
            outcome.failures.size,
            outcome.failures.first()
        )
    outcome.rejected > 0 && outcome.failures.isNotEmpty() ->
        getString(
            R.string.trust_store_import_partial_rejected_and_failed,
            outcome.imported,
            outcome.rejected,
            outcome.failures.size,
            outcome.failures.first()
        )
    outcome.rejected > 0 && outcome.imported == 0 ->
        getString(R.string.trust_store_import_rejected, outcome.rejected)
    outcome.rejected > 0 ->
        getString(
            R.string.trust_store_import_partial_rejected,
            outcome.imported,
            outcome.rejected
        )
    outcome.imported > 0 && outcome.errors.isEmpty() ->
        getString(R.string.trust_store_import_success, outcome.imported) + successSuffix
    outcome.imported > 0 ->
        getString(R.string.trust_store_import_partial, outcome.imported, outcome.errors.size)
    outcome.skipped > 0 && outcome.errors.isEmpty() ->
        getString(R.string.trust_store_import_all_exist)
    else ->
        getString(
            R.string.trust_store_import_failed,
            outcome.errors.firstOrNull() ?: "Unknown"
        )
}
