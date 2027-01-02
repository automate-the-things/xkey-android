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

import android.content.res.Resources
import androidx.annotation.StringRes
import com.automatethethings.xkey.R
import com.automatethethings.xkey.remote.RemoteSyncClient
import com.automatethethings.xkey.remote.RemoteSyncClient.StoreOutcome
import kotlinx.coroutines.CancellationException
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.time.format.FormatStyle
import java.util.Locale

/**
 * The text of the Sync with Desktop result: what the run did with each store,
 * and the line about the desktop's own sync status (`remote.syncStatus`). Kept
 * free of views so it runs on the JVM.
 */
object SyncStatusText {

    /**
     * What [result] did: the totals of a full sync, or for an incomplete one
     * the totals, the stores that synced, and those that did not and why.
     */
    fun resultText(resources: Resources, result: RemoteSyncClient.SyncResult): String {
        if (result.isComplete) {
            return resources.getString(R.string.sync_complete, result.totalPushed, result.totalPulled)
        }
        val synced = mutableListOf<String>()
        val notSynced = mutableListOf<String>()
        for ((name, outcome) in listOf(
            R.string.sync_store_trust_store to result.trustStoreOutcome,
            R.string.sync_store_oath to result.oathOutcome,
            R.string.sync_store_passwords to result.passwordsOutcome
        )) {
            val store = resources.getString(name)
            when (outcome) {
                StoreOutcome.SYNCED -> synced += store
                StoreOutcome.FAILED -> notSynced += resources.getString(R.string.sync_store_failed, store)
                StoreOutcome.SKIPPED_VAULT_LOCKED ->
                    notSynced += resources.getString(R.string.sync_store_vault_locked, store)
            }
        }
        return listOfNotNull(
            resources.getString(R.string.sync_incomplete, result.totalPushed, result.totalPulled),
            synced.takeIf { it.isNotEmpty() }
                ?.let { resources.getString(R.string.sync_incomplete_synced, it.joinToString()) },
            resources.getString(R.string.sync_incomplete_not_synced, notSynced.joinToString())
        ).joinToString("\n")
    }

    /** [message] takes [arg] when it is not null, and no argument otherwise. */
    data class DesktopLine(@StringRes val message: Int, val arg: String? = null)

    /**
     * Runs [request] for the desktop's status and turns any failure into
     * null: the stores already synced, so a status failure does not fail the
     * sync. Cancellation still propagates.
     */
    suspend fun fetch(request: suspend () -> RemoteSyncClient.DesktopSyncStatus): RemoteSyncClient.DesktopSyncStatus? =
        try {
            request()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }

    /**
     * The line for [status]: the desktop's last sync time in [zone], or that
     * it has never synced, or that its status is unavailable when [status] is
     * null. A time the phone cannot parse as RFC 3339 is shown as sent.
     */
    fun desktopLine(status: RemoteSyncClient.DesktopSyncStatus?, zone: ZoneId, locale: Locale): DesktopLine {
        if (status == null) return DesktopLine(R.string.sync_desktop_status_unavailable)
        val lastSync = status.lastSync ?: return DesktopLine(R.string.sync_desktop_never)
        val shown = try {
            OffsetDateTime.parse(lastSync)
                .atZoneSameInstant(zone)
                .format(DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM).withLocale(locale))
        } catch (e: DateTimeParseException) {
            lastSync
        }
        return DesktopLine(R.string.sync_desktop_last_sync, shown)
    }
}
