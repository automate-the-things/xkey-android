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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every dialog a secret screen opens goes through [SecureScreens.show].
 *
 * A dialog does not inherit its activity's FLAG_SECURE, so a screen that
 * takes a PIN, password, passphrase or OATH secret must protect each dialog
 * on its own. The guarded set is every UI source file with a password-type
 * input, plus the OATH secret entry dialog, plus every screen that shows
 * keys, codes, contacts, passkeys or PIV slots or prompts to sign; in each,
 * the number of dialog builders and bottom sheets equals the number of
 * [SecureScreens.show] calls, and no other kind of window is opened.
 *
 * [SecureScreens.show] also closes the dialog on the next app lock: a dialog
 * is a window of its own, which the lock's hiding of the screen's content
 * does not hide. So this guard is also what keeps every secret dialog from
 * staying readable while the app is locked ([SecureScreensLockDismissTest]
 * covers the dismiss itself).
 */
class SecureDialogSourceGuardTest {

    private val passwordMarkers = listOf(
        "END_ICON_PASSWORD_TOGGLE",
        "TYPE_TEXT_VARIATION_PASSWORD",
        "TYPE_NUMBER_VARIATION_PASSWORD",
        "PasswordTransformationMethod",
    )

    /** Screens that show keys, codes, contacts, passkeys or PIV slots, or prompt to sign. */
    private val secretScreens = listOf(
        "OathActivity.kt",
        "OathCredentialDetailActivity.kt",
        "KeyManagementActivity.kt",
        "KeyDetailActivity.kt",
        "DesktopKeysActivity.kt",
        "ContactManagementActivity.kt",
        "PasskeysActivity.kt",
        "PasskeyDetailActivity.kt",
        "PivActivity.kt",
        "PivSlotDetailActivity.kt",
        "CryptoSigningActivity.kt",
    )

    @Test
    fun everyDialogOnASecretScreenIsShownSecure() {
        val guarded = guardedFiles()
        val names = guarded.map { it.name }.toSet()
        for (required in listOf(
            "PinManagementActivity.kt",
            "PasswordManagementActivity.kt",
            "DesktopBackupDialogs.kt",
            "AddOathDialog.kt",
        ) + secretScreens) {
            assertTrue("$required not in the guarded set: $names", required in names)
        }

        for (file in guarded) {
            val source = file.readText()
            val builders = count(source, "MaterialAlertDialogBuilder(") +
                count(source, "AlertDialog.Builder(") +
                count(source, "BottomSheetDialog(")
            val secured = count(source, "SecureScreens.show(")
            assertEquals(
                "${file.name}: $builders dialog builders and bottom sheets, $secured SecureScreens.show calls",
                builders,
                secured
            )
        }
    }

    /**
     * A popup or a bare dialog would be a window that neither the count above
     * nor the lock dismiss sees: a secret screen opens none.
     */
    @Test
    fun noSecretScreenOpensAnotherKindOfWindow() {
        val otherWindows = Regex("(?<![A-Za-z])(Dialog|AppCompatDialog|ComponentDialog|PopupWindow|ListPopupWindow)\\(")
        val found = guardedFiles().flatMap { file ->
            otherWindows.findAll(file.readText()).map { "${file.name}: ${it.value}" }.toList()
        }
        assertTrue("windows not shown through SecureScreens.show: $found", found.isEmpty())
    }

    private fun guardedFiles(): List<File> {
        val rel = "src/main/kotlin/com/automatethethings/xkey/ui"
        val dir = listOf(File(rel), File("app/$rel")).first { it.isDirectory }
        val sources = dir.listFiles { f -> f.isFile && f.name.endsWith(".kt") }!!.toList()
        return sources.filter { file ->
            file.name == "AddOathDialog.kt" ||
                file.name in secretScreens ||
                passwordMarkers.any { file.readText().contains(it) }
        }.sortedBy { it.name }
    }

    private fun count(source: String, needle: String): Int {
        var n = 0
        var at = source.indexOf(needle)
        while (at >= 0) {
            n++
            at = source.indexOf(needle, at + needle.length)
        }
        return n
    }
}
