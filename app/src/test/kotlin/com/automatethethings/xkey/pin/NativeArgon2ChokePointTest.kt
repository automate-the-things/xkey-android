/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.pin

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The app has one compiled library of its own, the Argon2 reference
 * implementation, and [NativeArgon2] is the one place that loads and calls it.
 *
 * A source scan of the app's Kotlin and Java, so a second place fails here on
 * the JVM. The scan reads the app's own sources; the libraries the app depends
 * on are outside it.
 */
class NativeArgon2ChokePointTest {

    private val sources: List<File> by lazy {
        val root = listOf(File("src/main"), File("app/src/main")).first { it.isDirectory }
        root.walkTopDown().filter { it.isFile && (it.extension == "kt" || it.extension == "java") }.toList()
    }

    @Test
    fun `no other code of the app calls the library`() {
        val functions = sources
            .flatMap { file -> externalFunctions(file.readText()).map { file.name to it } }
        assertEquals("one external function, in $CHOKE_POINT", listOf(CHOKE_POINT to "external fun hash"), functions)

        val callers = sources.filter { it.name != CHOKE_POINT && usesTheLibrary(it.readText()) }.map { it.name }
        assertEquals("$CHOKE_POINT has one caller", listOf(CALLER), callers)
    }

    @Test
    fun `the app loads no other library of the project's own`() {
        val loads = sources.flatMap { file -> loads(file.readText()).map { file.name to it } }
        assertEquals("one load, in $CHOKE_POINT", listOf(CHOKE_POINT to "System.loadLibrary"), loads)

        val own = code(sources.single { it.name == CHOKE_POINT }.readText())
        assertTrue("the load names the library", own.contains("""System.loadLibrary("xkey_argon2")"""))
    }

    @Test
    fun `the scan finds a planted load, function and caller, and leaves other code alone`() {
        for (planted in listOf(
            """System.loadLibrary("other")""",
            """System.load("/data/libother.so")""",
            "System\n    .loadLibrary(name)",
            "listOf(name).forEach(System::loadLibrary)",
            """java.lang.System.loadLibrary("other")""",
            """Runtime.getRuntime().loadLibrary("other")""",
            """Runtime.getRuntime().load(path)""",
            "import java.lang.System.loadLibrary",
            "import java.lang.System as Host",
            "import java.lang.Runtime as Host"
        )) {
            assertEquals(planted, 1, loads(planted).size)
        }
        for (planted in listOf(
            "external fun hash(input: ByteArray): Int",
            "@JvmStatic private external fun hash(input: ByteArray): Int",
            "external private fun other(): Int",
            "external\n    fun other(): Int",
            "val size: Int external get",
            "static native int hash(byte[] input);",
            "public native void other();"
        )) {
            assertEquals(planted, 1, externalFunctions(planted).size)
        }
        for (planted in listOf(
            "NativeArgon2.compute(params, input, out)",
            "import com.automatethethings.xkey.pin.NativeArgon2 as Library"
        )) {
            assertTrue(planted, usesTheLibrary(planted))
        }

        val fine = """
            // System.loadLibrary("other") in a comment is not code
            /** Nor is an external fun or [NativeArgon2] in one. */
            val now = System.currentTimeMillis()
            val cores = Runtime.getRuntime().availableProcessors()
            val external = store.load(name)
            val text = "native"
        """.trimIndent()
        assertEquals(emptyList<String>(), loads(fine) + externalFunctions(fine))
        assertTrue(!usesTheLibrary(fine))
    }

    private fun loads(source: String): List<String> = LOAD.findAll(code(source)).map { it.value }.toList()

    private fun externalFunctions(source: String): List<String> =
        EXTERNAL.findAll(code(source)).map { it.value }.toList()

    private fun usesTheLibrary(source: String): Boolean = LIBRARY.containsMatchIn(code(source))

    /** [source] without its comment lines. */
    private fun code(source: String): String = source.lines()
        .filterNot { line -> COMMENT_STARTS.any { line.trim().startsWith(it) } }
        .joinToString("\n")

    private companion object {
        const val CHOKE_POINT = "NativeArgon2.kt"
        const val CALLER = "PinHasher.kt"

        val COMMENT_STARTS = listOf("//", "*", "/*")

        /** `System` and `Runtime` loading a library, or taken in under another name. */
        val LOAD = Regex(
            """\bSystem\s*(\.|::)\s*load(Library)?\b""" +
                """|\bgetRuntime\s*\(\s*\)\s*(\.|::)\s*load(Library)?\b""" +
                """|\bRuntime\s*::\s*load(Library)?\b""" +
                """|\bimport\s+java\.lang\.(System|Runtime)\s+as\b"""
        )

        /** An external function or accessor of Kotlin with its name, or a native method of Java. */
        val EXTERNAL = Regex("""\bexternal\s+(\w+\s+)*?(fun\s+\w+|get\b|set\b)|\bnative\s+[\w<>\[\].]+\s+\w+\s*\(""")

        val LIBRARY = Regex("""\bNativeArgon2\b""")
    }
}
