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
 * Every dialog and bottom sheet in the app is shown through [CountedDialogs]
 * or [SecureScreens.show], which count its touches and keys as use of the app.
 * One shown past them lets the app lock as idle while the user works in it.
 *
 * The guard reads all main sources, comments left out. In each file the
 * number of dialogs built equals the number of counted shows, no dialog is
 * shown by a `show()` in its own chain of calls, no dialog variable is shown
 * directly, and a fragment is shown only at the places listed. The exempt
 * lists name exact places; an entry that no longer matches anything fails too.
 *
 * It cannot see a dialog that is kept in a variable with another name, or
 * shown inside a block such as `apply`, in a file where another dialog is
 * counted twice.
 */
class CountedDialogSourceGuardTest {

    /** A dialog, bottom sheet or dialog builder being constructed. */
    private val built = Regex(
        "(?<![A-Za-z])(?:[A-Z][A-Za-z]*DialogBuilder|(?:[A-Z][A-Za-z]*)?Dialog(?:\\.Builder)?)\\("
    )

    private val countedShow = Regex("SecureScreens\\.show\\(|CountedDialogs\\.show\\(|\\.showCounted\\(\\)")

    /** A dialog, sheet or builder variable shown by its own `show()`. */
    private val directShow = Regex("\\b\\w*(?:[dD]ialog|[sS]heet|[bB]uilder)\\??\\.show\\(\\)")

    /** `.name(` or `.name {` right after another call. */
    private val chainedCall = Regex("\\s*(?:\\?|!!)?\\.\\s*(\\w+)\\s*(?:<[^<>(){}]*>)?\\s*[({]")

    private val lambda = Regex("[ \\t]*\\{")

    /** A fragment shown through a fragment manager or transaction. */
    private val fragmentShow = Regex("\\b\\w+\\??\\.show(?:Now)?\\(\\s*\\w*(?:[fF]ragmentManager|[tT]ransaction)\\b")

    /** The one dialog built past the helpers: a prompt host's, which must not count. */
    private val exemptBuilt = mapOf("ui/TransparentBiometricActivity.kt" to 1)

    /** `showCounted()` itself: its declaration and its call of the helper. */
    private val exemptCounted = mapOf("ui/CountedDialogs.kt" to 2)

    /** The prompt host's dialog, and the helpers themselves. */
    private val exemptDirectShows = listOf(
        "ui/CountedDialogs.kt: dialog.show()",
        "ui/SecureScreens.kt: dialog.show()",
        "ui/TransparentBiometricActivity.kt: dialog.show()",
    )

    /**
     * DialogFragments, which the gate's fragment callback counts. The two
     * KeySharingBottomSheet.show calls go to the sheet's own `fragment.show`.
     */
    private val exemptFragmentShows = listOf(
        "ui/AuditLogActivity.kt: picker.show(supportFragmentManager",
        "ui/KeyDetailActivity.kt: KeySharingBottomSheet.show(supportFragmentManager",
        "ui/KeyManagementActivity.kt: KeySharingBottomSheet.show(supportFragmentManager",
        "ui/KeySharingBottomSheet.kt: fragment.show(fragmentManager",
    )

    @Test
    fun everyDialogBuiltIsShownCounted() {
        val uncounted = sources().mapNotNull { (name, source) ->
            val dialogs = built.findAll(source).count() - (exemptBuilt[name] ?: 0)
            val counted = countedShow.findAll(source).count() - (exemptCounted[name] ?: 0)
            if (dialogs == counted) null else "$name: $dialogs dialogs built, $counted counted shows"
        }
        assertEquals("dialogs shown past CountedDialogs and SecureScreens.show", emptyList<String>(), uncounted)
    }

    @Test
    fun noDialogIsShownByItsOwnChain() {
        val found = sources().flatMap { (name, source) -> shownByTheirChain(source).map { "$name: $it" } }
        assertEquals("dialogs shown by a chained show()", emptyList<String>(), found)
    }

    /** One dialog counted twice and one not at all: the numbers agree, the chain tells. */
    @Test
    fun aChainThatEndsInShowIsReported() {
        val source = withoutComments(
            """
            val first = AlertDialog.Builder(this).setTitle("one").create()
            SecureScreens.show(first)
            SecureScreens.show(first)
            MaterialAlertDialogBuilder(this, style(R.style.Theme))
                .setTitle("a ) in // a string")
                .setPositiveButton(R.string.ok) { d, _ -> d.dismiss() } // then
                .apply { setMessage("}") }
                .create()
                ?.show()
            """
        )
        assertEquals(built.findAll(source).count(), countedShow.findAll(source).count())
        assertEquals(listOf("MaterialAlertDialogBuilder("), shownByTheirChain(source))
    }

    @Test
    fun aChainThatIsShownCountedIsNotReported() {
        val source = """
            MaterialAlertDialogBuilder(this).setItems(names) { _, i -> menu.show() }.showCounted()
            CountedDialogs.show(BottomSheetDialog(this).apply { setContentView(view) })
            val dialog = Dialog(this)
            popup.show()
        """
        assertEquals(emptyList<String>(), shownByTheirChain(source))
    }

    @Test
    fun noDialogIsShownDirectly() {
        assertEquals(exemptDirectShows, matches(directShow))
    }

    @Test
    fun fragmentsAreShownOnlyAtTheKnownPlaces() {
        assertEquals(exemptFragmentShows, matches(fragmentShow))
    }

    private fun matches(pattern: Regex): List<String> = sources().flatMap { (name, source) ->
        pattern.findAll(source).map { "$name: ${it.value}" }
    }

    /** Every main source by its path under the app's package, without comments. */
    private fun sources(): List<Pair<String, String>> {
        val rel = "src/main/kotlin/com/automatethethings/xkey"
        val root = listOf(File(rel), File("app/$rel")).first { it.isDirectory }
        return root.walkTopDown().filter { it.isFile && it.extension == "kt" }
            .map { it.relativeTo(root).invariantSeparatorsPath to withoutComments(it.readText()) }
            .sortedBy { it.first }
            .toList()
    }

    /** The dialogs in [source] whose own chain of calls has a `show`. */
    private fun shownByTheirChain(source: String): List<String> {
        val text = withoutLiteralContents(source)
        return built.findAll(text).filter { "show" in callsAfter(text, it.range.last) }.map { it.value }.toList()
    }

    /** The names of the calls chained to the one whose argument list opens at [open]. */
    private fun callsAfter(text: String, open: Int): List<String> {
        val names = mutableListOf<String>()
        var at = afterBracket(text, open)
        while (true) {
            val call = chainedCall.matchAt(text, at) ?: return names
            names += call.groupValues[1]
            at = afterBracket(text, call.range.last)
            // A lambda after the arguments.
            lambda.matchAt(text, at)?.let { at = afterBracket(text, it.range.last) }
        }
    }

    /** The place after the bracket that closes the one at [open]. */
    private fun afterBracket(text: String, open: Int): Int {
        var depth = 0
        for (at in open until text.length) {
            when (text[at]) {
                '(', '[', '{' -> depth++
                ')', ']', '}' -> if (--depth == 0) return at + 1
            }
        }
        return text.length
    }
}
