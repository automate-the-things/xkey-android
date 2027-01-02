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

import com.automatethethings.xkey.password.Argon2PassphraseHasher
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * One Argon2id known-answer vector from `argon2-kat/vectors.json`.
 *
 * The vectors were made with the Argon2 reference implementation; see
 * `argon2-kat/README.md` for how. They pin the bytes that stored PIN hashes
 * and vault verifiers already hold, so a change of Argon2 implementation
 * that alters any output fails here.
 */
internal data class Argon2KatVector(
    val name: String,
    val kind: String,
    val input: String?,
    val password: ByteArray,
    val salt: ByteArray,
    val secret: ByteArray,
    val associatedData: ByteArray,
    val iterations: Int,
    val memoryKiB: Int,
    val parallelism: Int,
    val tag: ByteArray
)

/** Loads the committed Argon2id known-answer vectors from the test resources. */
internal object Argon2KatVectors {

    val all: List<Argon2KatVector> by lazy { load() }

    fun named(name: String): Argon2KatVector = all.single { it.name == name }

    fun ofKind(kind: String): List<Argon2KatVector> = all.filter { it.kind == kind }

    private fun load(): List<Argon2KatVector> {
        val stream = checkNotNull(Argon2KatVectors::class.java.getResourceAsStream("/argon2-kat/vectors.json")) {
            "argon2-kat/vectors.json is missing from the test resources"
        }
        val root = JSONObject(stream.bufferedReader(Charsets.UTF_8).use { it.readText() })
        check(root.getString("algorithm") == "Argon2id") { "vectors are not Argon2id" }
        check(root.getInt("version") == 0x13) { "vectors are not Argon2 version 1.3" }
        val array = root.getJSONArray("vectors")
        return (0 until array.length()).map { i ->
            val v = array.getJSONObject(i)
            val input = if (v.has("input")) v.getString("input") else null
            val password = if (input != null) {
                val bytes = hex(v.getString("inputUtf8Hex"))
                check(bytes.contentEquals(input.toByteArray(Charsets.UTF_8))) {
                    "${v.getString("name")}: inputUtf8Hex is not the UTF-8 of input"
                }
                bytes
            } else {
                hex(v.getString("password"))
            }
            val tag = hex(v.getString("tag"))
            check(tag.size == v.getInt("tagLength")) { "${v.getString("name")}: tag length" }
            Argon2KatVector(
                name = v.getString("name"),
                kind = v.getString("kind"),
                input = input,
                password = password,
                salt = hex(v.getString("salt")),
                secret = if (v.has("secret")) hex(v.getString("secret")) else ByteArray(0),
                associatedData = if (v.has("associatedData")) hex(v.getString("associatedData")) else ByteArray(0),
                iterations = v.getInt("iterations"),
                memoryKiB = v.getInt("memoryKiB"),
                parallelism = v.getInt("parallelism"),
                tag = tag
            )
        }
    }

    fun hex(s: String): ByteArray {
        require(s.length % 2 == 0) { "odd-length hex" }
        // toInt(16) alone would take a sign, or a digit from another script.
        require(s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "not hex" }
        return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    }
}

/**
 * Known-answer tests for Argon2id: the RFC 9106 test vector proves the
 * generator, and the PIN and vault vectors prove [PinHasher] and
 * [Argon2PassphraseHasher] still produce the bytes existing installs stored.
 */
class Argon2KnownAnswerTest {

    @Test
    fun `the vector hex reader takes hex digits only`() {
        assertArrayEquals(byteArrayOf(0x09, 0xaf.toByte(), 0xAF.toByte()), Argon2KatVectors.hex("09afAF"))
        listOf("+f", "-1", " f", "f ", "0x", "0g", "\u0661\u0661", "abc").forEach {
            assertThrows("'$it' was read as hex", IllegalArgumentException::class.java) { Argon2KatVectors.hex(it) }
        }
    }

    @Test
    fun `the vector file holds both PIN length bounds, a passphrase and the RFC vector`() {
        val pins = Argon2KatVectors.ofKind("pin")
        assertEquals(
            setOf(PinHasher.MIN_PIN_LENGTH, PinHasher.MAX_PIN_LENGTH),
            pins.map { it.password.size }.toSet()
        )
        assertTrue("one PIN is non-ASCII", pins.any { v -> v.password.any { it < 0 } })
        assertEquals(1, Argon2KatVectors.ofKind("passphrase").size)
        Argon2KatVectors.named("rfc9106-5.3")
        Argon2KatVectors.all.filter { it.kind != "raw" }.forEach {
            assertEquals("${it.name}: salt length", 16, it.salt.size)
            assertEquals("${it.name}: iterations", 3, it.iterations)
            assertEquals("${it.name}: memory", 65536, it.memoryKiB)
            assertEquals("${it.name}: parallelism", 4, it.parallelism)
            assertEquals("${it.name}: tag length", 32, it.tag.size)
        }
    }

    @Test
    fun `the RFC 9106 section 5_3 Argon2id vector matches`() {
        val v = Argon2KatVectors.named("rfc9106-5.3")
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(v.iterations)
            .withMemoryAsKB(v.memoryKiB)
            .withParallelism(v.parallelism)
            .withSalt(v.salt)
            .withSecret(v.secret)
            .withAdditional(v.associatedData)
            .build()
        val out = ByteArray(v.tag.size)
        Argon2BytesGenerator().apply { init(params) }.generateBytes(v.password, out)

        assertArrayEquals(v.tag, out)
    }

    @Test
    fun `hashPin reproduces every PIN vector`() {
        Argon2KatVectors.ofKind("pin").forEach { v ->
            assertArrayEquals(v.name, v.tag, PinHasher.hashPin(checkNotNull(v.input), v.salt))
        }
    }

    @Test
    fun `verifyPin accepts every stored PIN vector and rejects a wrong PIN`() {
        Argon2KatVectors.ofKind("pin").forEach { v ->
            val pin = checkNotNull(v.input)
            assertTrue(v.name, PinHasher.verifyPin(pin, v.salt, v.tag))
            val wrong = pin.dropLast(1) + if (pin.last() == '0') '1' else '0'
            assertFalse(v.name, PinHasher.verifyPin(wrong, v.salt, v.tag))
        }
    }

    @Test
    fun `the vault passphrase hasher reproduces the passphrase vector`() {
        val v = Argon2KatVectors.ofKind("passphrase").single()

        assertArrayEquals(v.tag, Argon2PassphraseHasher.hash(checkNotNull(v.input), v.salt))
    }
}
