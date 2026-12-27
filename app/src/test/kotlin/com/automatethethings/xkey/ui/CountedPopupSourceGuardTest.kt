/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/**
 * Every popup menu, spinner and drop-down field in the app is built through
 * [CountedPopups], [CountedSpinner] or [CountedDropDownField], which count the
 * use of their popups as use of the app. One built past them lets the app lock
 * as idle while the user works in it.
 *
 * The guard reads all main sources, comments left out, and all layout files.
 * The exempt lists name exact places; an entry that no longer matches anything
 * fails too.
 */
class CountedPopupSourceGuardTest {

    /** A popup, or a view that opens one, being constructed, subclassed or referenced as a constructor. */
    private val built = Regex(
        "(?<![A-Za-z])(?:[A-Z][A-Za-z]*)?(?:PopupMenu|PopupWindow|Spinner|AutoCompleteTextView)\\s*\\(" +
            "|::(?:[A-Z][A-Za-z]*)?(?:PopupMenu|PopupWindow|Spinner|AutoCompleteTextView)\\b(?!::)"
    )

    private val inLayout = Regex("<[\\w.]*(?:Spinner|AutoCompleteTextView)\\b")

    /** The helpers themselves. */
    private val exemptBuilt = listOf(
        "ui/CountedPopups.kt: PopupMenu(",
        "ui/CountedPopups.kt: Spinner(",
        "ui/CountedPopups.kt: AutoCompleteTextView(",
    )

    /** Inside a card the settings screen takes out of its layout, so it is never shown. */
    private val exemptInLayout = listOf("layout/activity_settings.xml: <Spinner")

    @Test
    fun everyPopupIsBuiltThroughTheHelpers() {
        val found = files("src/main/kotlin/com/automatethethings/xkey", "kt").flatMap { (name, source) ->
            built.findAll(withoutComments(source)).map { it.value }
                .filterNot { it.startsWith("CountedSpinner") }
                .map { "$name: $it" }
        }
        assertEquals("popups built past CountedPopups.kt", exemptBuilt, found)
    }

    @Test
    fun noLayoutHoldsAnUncountedDropDown() {
        val found = files("src/main/res", "xml").flatMap { (name, source) ->
            inLayout.findAll(source).map { "$name: ${it.value}" }
        }
        assertEquals("drop-downs in layout files", exemptInLayout, found)
    }

    /** Every file under [rel] with [extension], by its path there. */
    private fun files(rel: String, extension: String): List<Pair<String, String>> {
        val root = listOf(File(rel), File("app/$rel")).first { it.isDirectory }
        return root.walkTopDown().filter { it.isFile && it.extension == extension }
            .map { it.relativeTo(root).invariantSeparatorsPath to it.readText() }
            .sortedBy { it.first }
            .toList()
    }

    private fun withoutComments(source: String): String = source
        .replace(Regex("(?s)/\\*\\*?\\s.*?\\*/"), "")
        .replace(Regex("(?m)(?:^|\\s)//.*$"), "")
}
