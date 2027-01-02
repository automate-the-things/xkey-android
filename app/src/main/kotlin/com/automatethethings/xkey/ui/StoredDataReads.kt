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

import android.content.Context
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.content.ContextCompat
import com.automatethethings.xkey.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.onEach

/**
 * The result of [read], a read of the database for a screen. If it fails, the
 * log gets the exception's class name under [tag] and [onFailed] says what the
 * screen does instead. A read that fails after its screen is gone counts as
 * cancelled.
 */
internal suspend inline fun <T> readStoredData(tag: String, read: () -> T, onFailed: () -> T): T =
    try {
        read()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        currentCoroutineContext().ensureActive()
        logUnread(tag, e)
        onFailed()
    }

/**
 * [readStoredData] for a flow of the database: apply it to the DAO's flow
 * itself, so that it sees no exception of the code that shows the data. The
 * flow ends after a failure, and the collector keeps what it had.
 */
internal fun <T> Flow<T>.catchUnread(tag: String, onFailed: suspend () -> Unit): Flow<T> = catch { e ->
    if (e is CancellationException || e !is Exception) throw e
    currentCoroutineContext().ensureActive()
    logUnread(tag, e)
    onFailed()
}

/**
 * This flow of the database, with a null when it fails before its first value.
 * After a later failure the last value stands.
 */
internal fun <T : Any> Flow<T>.orNullIfUnread(tag: String): Flow<T?> = flow {
    var hasValue = false
    var unread = false
    emitAll(onEach { hasValue = true }.catchUnread(tag) { unread = true })
    if (unread && !hasValue) emit(null)
}

internal fun logUnread(tag: String, e: Exception) {
    Log.w(tag, "stored data not read: ${e.javaClass.simpleName}")
}

/** The text a screen shows when the database could not be read; gone until then. */
internal fun storedDataFailedText(context: Context): TextView = TextView(context).apply {
    setText(R.string.stored_data_load_failed)
    setTextColor(ContextCompat.getColor(context, R.color.security_danger))
    val margin = UIHelpers.dpToPxInt(context, 16)
    layoutParams = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply { setMargins(margin, margin, margin, margin) }
    visibility = View.GONE
}

/** Puts [storedDataFailedText] above what a detail screen's [content] shows; drawing the content again removes it. */
internal fun showStoredDataFailed(content: LinearLayout) {
    if (content.findViewWithTag<View>(TAG_DATA_FAILED) != null) return
    val text = storedDataFailedText(content.context).apply {
        tag = TAG_DATA_FAILED
        visibility = View.VISIBLE
    }
    content.addView(text, 0)
}

private const val TAG_DATA_FAILED = "stored_data_load_failed"

/**
 * Whether a list screen has read its list, and its text when a read failed.
 * [summary], the card with the count, is hidden while a failed read leaves no
 * count to show. The text goes to the end of [parent], so create this right
 * after the summary card is added.
 */
internal class StoredListNotice(parent: LinearLayout, private val summary: View) {

    private val text = storedDataFailedText(parent.context).also { parent.addView(it) }

    /** False until the first read has succeeded: until then the list is unknown, not empty. */
    var hasList = false
        private set

    fun onRead() {
        hasList = true
        text.visibility = View.GONE
        summary.visibility = View.VISIBLE
    }

    fun onReadFailed() {
        text.visibility = View.VISIBLE
        if (!hasList) summary.visibility = View.GONE
    }
}
