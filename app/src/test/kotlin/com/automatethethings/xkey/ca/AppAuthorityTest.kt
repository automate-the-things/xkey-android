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
package com.automatethethings.xkey.ca

import android.content.Context
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.mockk
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import java.io.File

/**
 * [AppAuthority] opens the app's own authority unless a test put another in its place, and
 * every other part of the app opens its authority there.
 */
class AppAuthorityTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val appOpen = AppAuthority.open
    private val context: Context = mockk()

    @After
    fun restore() {
        AppAuthority.open = appOpen
    }

    @Test
    fun `the default opens the app's own authority`() {
        val ca = AppAuthority.of(context)

        // The names under which a phone in use holds its keys and certificates.
        assertEquals("xkey_root_ca", nameOf(ca, "rootAlias"))
        assertEquals("xkey_intermediate_ca", nameOf(ca, "intermediateAlias"))
        assertEquals("xkey_ca", nameOf(ca, "prefsName"))
        assertEquals("xkey_ssh_ca", nameOf(ca, "sshAlias"))
        assertEquals("xkey_ssh_ca", nameOf(ca, "sshRecordName"))
        assertNotSame("each caller has a handle of its own", ca, AppAuthority.of(context))
    }

    @Test
    fun `a replacement is used until the former value is back`() {
        val other = AndroidCA(context, rootAlias = "other_root")
        val asked = mutableListOf<Context>()
        AppAuthority.open = { asked += it; other }

        assertSame(other, AppAuthority.of(context))
        assertEquals(listOf(context), asked)

        AppAuthority.open = appOpen
        assertEquals("xkey_root_ca", nameOf(AppAuthority.of(context), "rootAlias"))
        assertEquals("the replacement is no longer asked", listOf(context), asked)
    }

    @Test
    fun `no other source of the app builds an authority`() {
        val rel = "src/main/kotlin/com/automatethethings/xkey"
        val dir = listOf(File(rel), File("app/$rel")).first { it.isDirectory }
        val builds = Regex("""\bAndroidCA\s*\(""")
        val found = dir.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .flatMap { file ->
                file.readLines().mapIndexedNotNull { index, line ->
                    if (builds.containsMatchIn(line)) "${file.name}:${index + 1}" else null
                }
            }
            .toList()

        assertEquals("only AppAuthority builds the authority: $found", 1, found.size)
        assertTrue(found.single(), found.single().startsWith("AppAuthority.kt:"))
    }

    private fun nameOf(ca: AndroidCA, field: String): Any? =
        AndroidCA::class.java.getDeclaredField(field).apply { isAccessible = true }.get(ca)
}
