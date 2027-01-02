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

package com.automatethethings.xkey.testing

import com.automatethethings.xkey.settings.RunSettings
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Every settings store the app declares is one a device test run keeps for
 * itself ([RunSettings]).
 *
 * A store left out would still be the app's own in a run, and the tests of the
 * run would change a setting of the device they run on.
 */
class RunSettingsStoresTest {

    @Test
    fun `a run binds every settings store the app declares`() {
        assertEquals(
            "The stores declared in main and the stores of RunSettings.APP_STORES differ",
            sources().flatMap { declaredStores(it.readText()) }.sorted(),
            RunSettings.APP_STORES.map { it.name }.sorted()
        )
    }

    @Test
    fun `every declaration is read, however it is written`() {
        for (file in sources()) {
            val source = file.readText()
            assertEquals(
                "${file.name} declares a settings store whose name is not a literal; name it so this test can read it",
                DECLARATION.findAll(GateScopeScanner.codeOf(source)).count(),
                declaredStores(source).size
            )
        }
        assertEquals(
            listOf("one", "two", "three"),
            declaredStores(
                """
                val Context.a by preferencesDataStore(name = "one")
                val Context.b by preferencesDataStore("two")
                // val Context.c by preferencesDataStore(name = "comment")
                val Context.d by preferencesDataStore(
                    name = "three"
                )
                """
            )
        )
    }

    @Test
    fun `the app makes no settings store in another way`() {
        val others = sources().filter { OTHER_MAKERS.containsMatchIn(GateScopeScanner.codeOf(it.readText())) }
        assertTrue(
            "${others.map { it.name }} make a store that a device test run cannot bind; declare it with preferencesDataStore",
            others.isEmpty()
        )
    }

    /** The names of the stores [source] declares. The code is searched, and the name read from the text at that place. */
    private fun declaredStores(source: String): List<String> =
        DECLARATION.findAll(GateScopeScanner.codeOf(source))
            .mapNotNull { NAME.matchAt(source, it.range.last + 1)?.groupValues?.get(1) }
            .toList()

    private fun sources(): List<File> {
        val root = listOf(File(MAIN_SOURCES), File("app/$MAIN_SOURCES")).first { it.isDirectory }
        return root.walkTopDown().filter { it.extension == "kt" }.toList()
    }

    private companion object {
        const val MAIN_SOURCES = "src/main/kotlin"

        val DECLARATION = Regex("""\bpreferencesDataStore\s*\(""")

        val NAME = Regex("""\s*(?:name\s*=\s*)?"([^"$]+)"""")

        val OTHER_MAKERS = Regex("""\b(?:PreferenceDataStoreFactory|DataStoreFactory|dataStore\s*\(|preferencesDataStoreFile|dataStoreFile)""")
    }
}
