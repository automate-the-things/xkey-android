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
package com.automatethethings.xkey.pin

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * PBKDF2 has one choke point, [ApprovedPbkdf2]. It asks the platform for the
 * algorithm and names no provider, so the app may register none either: a
 * provider put into the process's list could take the platform's place there.
 *
 * A source scan of the app's Kotlin and Java, so a second call fails here on
 * the JVM. The scan reads the app's own sources; the libraries the app depends
 * on are outside it.
 */
class ApprovedPbkdf2ChokePointTest {

    private val sources: List<File> by lazy {
        val root = listOf(File("src/main"), File("app/src/main")).first { it.isDirectory }
        root.walkTopDown().filter { it.isFile && (it.extension == "kt" || it.extension == "java") }.toList()
    }

    @Test
    fun `no other code of the app calls PBKDF2`() {
        val others = sources
            .filter { it.name != CHOKE_POINT }
            .flatMap { file -> pbkdf2Calls(file.readText()).map { "${file.name}: $it" } }
        assertTrue("PBKDF2 outside $CHOKE_POINT: $others", others.isEmpty())

        val own = sources.single { it.name == CHOKE_POINT }.readText()
        assertEquals(
            "one factory, and no provider named",
            listOf("SecretKeyFactory.getInstance(ALGORITHM)"),
            FACTORY.findAll(code(own)).map { it.value }.toList()
        )
    }

    @Test
    fun `the app registers no security provider`() {
        val registered = sources.flatMap { file ->
            PROVIDER.findAll(code(file.readText())).map { "${file.name}: ${it.value}" }
        }
        assertTrue("security providers registered by the app: $registered", registered.isEmpty())
    }

    @Test
    fun `the scan finds a planted call and leaves the keystore's factory alone`() {
        val planted = listOf(
            """val f = SecretKeyFactory.getInstance("PBKDF2")""",
            """val f = SecretKeyFactory.getInstance(name, provider)""",
            "val f = SecretKeyFactory\n    .getInstance(\n        name\n    )",
            "import javax.crypto.SecretKeyFactory.getInstance",
            "import javax.crypto.SecretKeyFactory as Factory",
            """val name = "PBKDF2WithHmacSHA256"""",
            """val name = "pbkdf2withhmacsha1"""",
            "val spec = PBEKeySpec(characters)",
            "val generator = PKCS5S2ParametersGenerator(SHA256Digest())"
        )
        for (source in planted) assertEquals(source, 1, pbkdf2Calls(source).size)

        val fine = """
            // SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256") in a comment is not code
            /** Nor is a [PBEKeySpec] in one. */
            val factory = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE_PROVIDER)
            val algorithm = "PBKDF2"
        """.trimIndent()
        assertEquals(emptyList<String>(), pbkdf2Calls(fine))

        for (source in listOf(
            "Security.addProvider(BouncyCastleProvider())",
            "Security.insertProviderAt(provider, 1)",
            "Security\n    .insertProviderAt(provider, 1)",
            "listOf(provider).forEach(Security::addProvider)"
        )) {
            assertTrue(source, PROVIDER.containsMatchIn(code(source)))
        }
    }

    /**
     * What in [source] reaches PBKDF2: its names, its key specification, Bouncy
     * Castle's generator, and every `SecretKeyFactory` that is not the
     * AndroidKeyStore's, which reads a key's properties and derives nothing.
     */
    private fun pbkdf2Calls(source: String): List<String> {
        val code = code(source)
        return PBKDF2.findAll(code).map { it.value }.toList() +
            FACTORY.findAll(code).map { it.value }
                .filterNot { KEYSTORE_FACTORY.matches(it) || PBKDF2.containsMatchIn(it) }
    }

    /** [source] without its comment lines. */
    private fun code(source: String): String = source.lines()
        .filterNot { line -> COMMENT_STARTS.any { line.trim().startsWith(it) } }
        .joinToString("\n")

    private companion object {
        const val CHOKE_POINT = "ApprovedPbkdf2.kt"

        val COMMENT_STARTS = listOf("//", "*", "/*")

        val PBKDF2 = Regex("PBKDF2With|PBEKeySpec|PKCS5S2", RegexOption.IGNORE_CASE)

        /** A factory asked for, with its arguments, or imported under another name. */
        val FACTORY = Regex("""SecretKeyFactory(\s*\.\s*getInstance(\s*\([^)]*\))?|\s+as\b)""")

        val KEYSTORE_FACTORY = Regex("""SecretKeyFactory\.getInstance\(key\.algorithm, KEYSTORE_PROVIDER\)""")

        val PROVIDER = Regex("""\b(addProvider|insertProviderAt)\b""")
    }
}
