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
 * Every dialog and bottom sheet in the app is shown through [CountedDialogs]
 * or [SecureScreens.show], which count its touches and keys as use of the app.
 * One shown past them lets the app lock as idle while the user works in it.
 *
 * The guard reads all main sources, comments left out. In each file the
 * number of dialogs built equals the number of counted shows, no dialog
 * variable is shown directly, and a fragment is shown only at the places
 * listed. The exempt lists name exact places; an entry that no longer matches
 * anything fails too.
 */
class CountedDialogSourceGuardTest {

    /** A dialog, bottom sheet or dialog builder being constructed. */
    private val built = Regex(
        "(?<![A-Za-z])(?:[A-Z][A-Za-z]*DialogBuilder|(?:[A-Z][A-Za-z]*)?Dialog(?:\\.Builder)?)\\("
    )

    private val countedShow = Regex("SecureScreens\\.show\\(|CountedDialogs\\.show\\(|\\.showCounted\\(\\)")

    /** A dialog, sheet or builder variable shown by its own `show()`. */
    private val directShow = Regex("\\b\\w*(?:[dD]ialog|[sS]heet|[bB]uilder)\\??\\.show\\(\\)")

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

    private fun withoutComments(source: String): String = source
        .replace(Regex("(?s)/\\*\\*?\\s.*?\\*/"), "")
        .replace(Regex("(?m)(?:^|\\s)//.*$"), "")
}
