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
package com.automatethethings.xkey.protocol

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Key use goes through the pairing gate, isDeviceAttestationCurrent(forKeyUse = true).
 * Fails when a gated handler reads its params before the gate, or when an
 * instrumented suite that calls a gated method builds its RequestHandler without
 * a paired-device store, so its key-use calls would stop at the gate.
 */
class KeyUseGateChokePointTest {

    @get:Rule
    val temporary = TemporaryFolder()

    private val srcDir: File =
        listOf(File("src"), File("app/src")).first { File(it, "main/kotlin").isDirectory }

    private val gatedHandlers = listOf(
        "handleLocalSign",
        "handleLocalDecrypt",
        "handleLocalSymmetricEncrypt",
        "handleLocalSymmetricDecrypt",
        "handleLocalHMAC",
        "handleLocalECDH",
        "handleLocalGetPublicKey",
    )

    private val gatedMethods = listOf(
        "local.sign",
        "local.decrypt",
        "local.symmetricEncrypt",
        "local.symmetricDecrypt",
        "local.hmac",
        "local.ecdh",
        "local.getPublicKey",
    )

    private val nextMember = Regex("\n    (?:private |internal |public |override |protected )*(?:suspend )?fun ")

    /** Body of the named member function, up to the next member at class indent. */
    private fun functionBody(source: String, name: String): String {
        val start = source.indexOf("fun $name(")
        assertTrue("Handler.kt has no fun $name(", start >= 0)
        val end = nextMember.find(source, start + 1)?.range?.first ?: source.length
        return source.substring(start, end)
    }

    @Test
    fun everyGatedHandlerChecksThePairingGateBeforeItsParams() {
        val handler = File(srcDir, "main/kotlin/com/automatethethings/xkey/protocol/Handler.kt").readText()
        val ungated = gatedHandlers.filter { name ->
            val body = functionBody(handler, name)
            val gate = body.indexOf("isDeviceAttestationCurrent(forKeyUse = true)")
            val params = body.indexOf("request.params")
            gate < 0 || (params in 0 until gate)
        }
        assertEquals("key-use handlers that read params before the pairing gate", emptyList<String>(), ungated)
    }

    /** Argument lists of each `RequestHandler(` constructor call, matched by balanced parentheses. */
    private fun constructorArgs(source: String): List<String> {
        val calls = mutableListOf<String>()
        val call = Regex("(?<![A-Za-z0-9_.])RequestHandler\\(")
        for (match in call.findAll(source)) {
            val open = match.range.last
            var depth = 0
            var i = open
            while (i < source.length) {
                when (source[i]) {
                    '(' -> depth++
                    ')' -> {
                        depth--
                        if (depth == 0) break
                    }
                }
                i++
            }
            calls += source.substring(open + 1, minOf(i, source.length))
        }
        return calls
    }

    /** The folders the device tests are compiled from, below the module's `src`. */
    private val deviceTestFolders = listOf("androidTest", "sharedTest/kotlin")

    /** The name, below [src], and the text of every source of the device tests. */
    private fun deviceTestSources(src: File): List<Pair<String, String>> = deviceTestFolders.flatMap { folder ->
        File(src, folder).walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .map { it.relativeTo(src).invariantSeparatorsPath to it.readText() }
            .toList()
    }

    /** The names of the [sources] that call a gated method and build a RequestHandler without a paired-device store. */
    private fun unpairedFixtures(sources: List<Pair<String, String>>): List<String> = sources
        .filter { (_, text) ->
            gatedMethods.any { "\"$it\"" in text } &&
                constructorArgs(text).any { "pairedDeviceRepository =" !in it }
        }
        .map { (name, _) -> name }
        .sorted()

    @Test
    fun everyInstrumentedKeyUseFixtureHasAPairedDeviceStore() {
        val sources = deviceTestSources(srcDir)
        for (folder in deviceTestFolders) {
            assertTrue("no sources found in $folder", sources.any { (name, _) -> name.startsWith("$folder/") })
        }
        assertEquals(
            "instrumented suites calling a gated key-use method with an unpaired RequestHandler",
            emptyList<String>(),
            unpairedFixtures(sources)
        )
    }

    @Test
    fun aFixtureWithoutAPairedDeviceStoreIsRefusedInEveryDeviceTestFolder() {
        val unpaired = "val handler = RequestHandler(context, store(1))\nfun sign() = handler.call(\"local.sign\")"
        val paired = unpaired.replace("store(1)", "pairedDeviceRepository = store(1)")
        val ungated = unpaired.replace("local.sign", "local.listKeys")
        for (folder in listOf("androidTest/kotlin", "sharedTest/kotlin")) {
            val fixtures = File(temporary.root, "$folder/a").apply { mkdirs() }
            File(fixtures, "Unpaired.kt").writeText(unpaired)
            File(fixtures, "Paired.kt").writeText(paired)
            File(fixtures, "Ungated.kt").writeText(ungated)
        }
        assertEquals(
            listOf("androidTest/kotlin/a/Unpaired.kt", "sharedTest/kotlin/a/Unpaired.kt"),
            unpairedFixtures(deviceTestSources(temporary.root))
        )
    }
}
