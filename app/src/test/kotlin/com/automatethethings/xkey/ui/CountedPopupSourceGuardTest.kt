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
            uncounted(source).map { "$name: $it" }
        }
        assertEquals("popups built past CountedPopups.kt", exemptBuilt, found)
    }

    @Test
    fun onlyTheCountedSpinnerItselfIsLetThrough() {
        val source = """
            val a = CountedSpinner(context)
            val b = CountedSpinnerPopupWindow(context)
            val c = CountedSpinnerSpinner(context)
            val d = Spinner(context)
        """
        assertEquals(listOf("CountedSpinnerPopupWindow(", "CountedSpinnerSpinner(", "Spinner("), uncounted(source))
    }

    @Test
    fun aCommentMarkInAStringHidesNoCode() {
        val source = """
            val a = "see // there"; Spinner(context)
            val b = "/* "; PopupMenu(context, anchor); val c = " */"
            val d = '"'; PopupWindow(context) // Spinner(context)
            /* Spinner(context) */ val e = "\" // "; AutoCompleteTextView(context)
            /** Isn't a "Spinner(context) */
            // "Spinner(context)
        """
        assertEquals(
            listOf("Spinner(", "PopupMenu(", "PopupWindow(", "AutoCompleteTextView("),
            uncounted(source)
        )
    }

    @Test
    fun removingCommentsLeavesLiteralsWhole() {
        val raw = "\"\"\"a \"quoted\" // b /* c */ \"\"\"\""
        val long = "\"" + "x\\n // ".repeat(50_000) + "\""
        for (literal in listOf("\"https://host/a /* b\"", "\"\"", "\"\\\\\"", "'\\''", "'\\u0022'", raw, long)) {
            assertEquals("val a = $literal ", withoutComments("val a = $literal // it's \"gone\""))
        }
        assertEquals("a  b\n", withoutComments("a /** one\n * \"two\n */ b\n"))
    }

    /** What [source] builds past the helpers. */
    private fun uncounted(source: String): List<String> =
        built.findAll(withoutComments(source)).map { it.value }.filterNot { it == "CountedSpinner(" }.toList()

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
}
