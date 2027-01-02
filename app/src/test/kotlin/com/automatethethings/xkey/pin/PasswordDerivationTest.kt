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

import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A salt whose base64 holds `/` and `+`: the bytes fb ff bf over and over, 32 of them. */
internal val SLASH_AND_PLUS_SALT =
    ByteArray(32) { listOf(0xfb, 0xff, 0xbf)[it % 3].toByte() }

/** The record go-xkms writes for [SLASH_AND_PLUS_SALT]. */
internal const val SLASH_AND_PLUS_RECORD =
    """{"version":1,"algorithm":"Argon2id","salt":"+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/8=",""" +
        """"time":3,"memory_kib":65536,"threads":4,"key_length":32}"""

/** The salt of the version 2 values: the bytes e0 to ff. */
internal val VERSION_2_SALT = ByteArray(32) { (0xe0 + it).toByte() }

/** The version 2 record in go-xkms's form for [VERSION_2_SALT]. */
internal const val VERSION_2_RECORD =
    """{"version":2,"algorithm":"PBKDF2","salt":"4OHi4+Tl5ufo6err7O3u7/Dx8vP09fb3+Pn6+/z9/v8=",""" +
        """"iterations":600000,"hash":"SHA-256","key_length":32}"""

/** The record of a derivation, [PasswordKeyParams], against go-xkms's text. */
class PasswordDerivationTest {

    private val generator = PinHasher.generator
    private val platform = ApprovedPbkdf2.platform

    @After
    fun tearDown() {
        PinHasher.generator = generator
        ApprovedPbkdf2.platform = platform
    }

    /** A record with version 1's values, each of which a test can replace. */
    private fun record(
        version: Int = 1,
        algorithm: String = "Argon2id",
        salt: ByteArray = SLASH_AND_PLUS_SALT,
        time: Int = 3,
        memoryKib: Int = 65536,
        threads: Int = 4,
        keyLength: Int = 32,
        iterations: Int? = null,
        hash: String? = null
    ) = PasswordKeyParams(version, algorithm, salt, time, memoryKib, threads, keyLength, iterations, hash)

    /** A record with version 2's values, each of which a test can replace. */
    private fun record2(
        algorithm: String = "PBKDF2",
        salt: ByteArray = VERSION_2_SALT,
        time: Int? = null,
        memoryKib: Int? = null,
        threads: Int? = null,
        keyLength: Int = 32,
        iterations: Int? = 600000,
        hash: String? = "SHA-256"
    ) = PasswordKeyParams(2, algorithm, salt, time, memoryKib, threads, keyLength, iterations, hash)

    /** [SLASH_AND_PLUS_RECORD] with the member [name] set to [value], or without it when [value] is null. */
    private fun json(name: String, value: Any?) = JSONObject(SLASH_AND_PLUS_RECORD).put(name, value)

    /** [block] is refused naming [member], and nothing is derived. */
    private fun refused(member: String, what: String, block: () -> Unit) {
        PinHasher.generator = { _, _, _ -> error("derived for $what") }
        ApprovedPbkdf2.platform = { error("derived for $what") }
        val refusal = assertThrows(what, UnknownDerivationException::class.java) { block() }
        assertTrue("$what: ${refusal.message}", refusal.message.orEmpty().endsWith("member \"$member\""))
    }

    /** A record with a member at fault: refused by the check, for its text and for a derivation. */
    private fun recordRefused(member: String, what: String, record: PasswordKeyParams) {
        refused(member, what) { record.requireKnown() }
        refused(member, what) { record.text() }
        refused(member, what) { PasswordKeyParams.derive(record, ByteArray(6), "a test") }
    }

    /** The stored form [record] with [name] set to [value] is refused, naming [name]. */
    private fun jsonRefused(name: String, value: Any?, record: String = SLASH_AND_PLUS_RECORD) {
        val json = JSONObject(record).put(name, value)
        refused(name, "$name = $value") { PasswordKeyParams.fromJson(json) }
        refused(name, "$name = $value, as text") { PasswordKeyParams.parse(json.toString()) }
    }

    @Test
    fun `the text of a record is go-xkms's, byte for byte`() {
        assertEquals(SLASH_AND_PLUS_RECORD, record().text())
        assertEquals(SLASH_AND_PLUS_RECORD, PasswordKeyParams.version1(SLASH_AND_PLUS_SALT).text())
    }

    @Test
    fun `a record is read back with every member`() {
        for (read in listOf(
            PasswordKeyParams.parse(SLASH_AND_PLUS_RECORD),
            PasswordKeyParams.parse(SLASH_AND_PLUS_RECORD.replace("/", "\\/")),
            PasswordKeyParams.fromJson(JSONObject(SLASH_AND_PLUS_RECORD))
        )) {
            assertEquals(1, read.version)
            assertEquals("Argon2id", read.algorithm)
            assertArrayEquals(SLASH_AND_PLUS_SALT, read.salt)
            assertEquals(3, read.time)
            assertEquals(65536, read.memoryKib)
            assertEquals(4, read.threads)
            assertEquals(32, read.keyLength)
            assertEquals(SLASH_AND_PLUS_RECORD, read.text())
        }
    }

    @Test
    fun `a new record is version 1 with a new salt of 32 bytes`() {
        val version = PasswordKeyParams.newRecordVersion(approvedRequired = false)
        val first = PasswordKeyParams.create(version).requireKnown()
        val second = PasswordKeyParams.create(version).requireKnown()

        assertEquals(1, first.version)
        assertEquals(32, first.salt.size)
        assertFalse(first.salt.contentEquals(second.salt))
    }

    @Test
    fun `where approved algorithms are asked for, a new record is version 2 with a new salt of 32 bytes`() {
        val version = PasswordKeyParams.newRecordVersion(approvedRequired = true)
        val first = PasswordKeyParams.create(version).requireKnown()
        val second = PasswordKeyParams.create(version).requireKnown()

        assertEquals(2, first.version)
        assertEquals(32, first.salt.size)
        assertFalse(first.salt.contentEquals(second.salt))
    }

    @Test
    fun `a derivation runs with the record's salt and costs`() {
        val input = "a passphrase".toByteArray()
        PinHasher.generator = { params, given, out ->
            assertEquals(Argon2Parameters.ARGON2_id, params.type)
            assertEquals(Argon2Parameters.ARGON2_VERSION_13, params.version)
            assertEquals(3, params.iterations)
            assertEquals(65536, params.memory)
            assertEquals(4, params.lanes)
            assertEquals(32, out.size)
            assertArrayEquals(SLASH_AND_PLUS_SALT, params.salt)
            assertArrayEquals(input, given)
            out.fill(7)
        }

        assertArrayEquals(ByteArray(32) { 7 }, PasswordKeyParams.derive(record(), input, "a test"))
    }

    @Test
    fun `a record with other costs than its version's is refused`() {
        recordRefused("time", "2 passes", record(time = 2))
        recordRefused("memory_kib", "32 MiB", record(memoryKib = 32768))
        recordRefused("threads", "1 lane", record(threads = 1))
        recordRefused("key_length", "16 bytes out", record(keyLength = 16))
        for ((name, other) in listOf("time" to 4, "memory_kib" to 65535, "threads" to 5, "key_length" to 64)) {
            // Another value, the right value with another type, and no value.
            val right = JSONObject(SLASH_AND_PLUS_RECORD).getInt(name)
            for (value in listOf(other, 0, -right, right.toString(), right + 0.5, true, JSONObject.NULL, null)) {
                jsonRefused(name, value)
            }
        }
    }

    @Test
    fun `a record of an unknown version or algorithm is refused`() {
        for (version in listOf(Int.MIN_VALUE, -1, 0, 3, Int.MAX_VALUE)) {
            recordRefused("version", "version $version", record(version = version))
        }
        for (algorithm in listOf("", "argon2id", "Argon2i", "PBKDF2")) {
            recordRefused("algorithm", "algorithm $algorithm", record(algorithm = algorithm))
        }
        for (algorithm in listOf("", "pbkdf2", "PBKDF2WithHmacSHA256", "Argon2id")) {
            recordRefused("algorithm", "version 2, algorithm $algorithm", record2(algorithm = algorithm))
        }
        for (version in listOf(0, 3, "1", 1.5, 4294967297L, JSONObject.NULL, null)) jsonRefused("version", version)
        for (version in listOf("2", 2.5, 4294967298L)) jsonRefused("version", version, VERSION_2_RECORD)
        for (algorithm in listOf("PBKDF2", "", 1, JSONObject.NULL, null)) jsonRefused("algorithm", algorithm)
        for (algorithm in listOf("Argon2id", "", 1, JSONObject.NULL, null)) {
            jsonRefused("algorithm", algorithm, VERSION_2_RECORD)
        }
    }

    @Test
    fun `a record with the version number of the other one is refused`() {
        recordRefused("algorithm", "version 2 with version 1's members", record(version = 2))
        refusedAsJson("version 2 with version 1's members", JSONObject(SLASH_AND_PLUS_RECORD).put("version", 2))
        refusedAsJson("version 1 with version 2's members", JSONObject(VERSION_2_RECORD).put("version", 1))
    }

    /** [json] is refused as an object and as text, and nothing is derived. */
    private fun refusedAsJson(what: String, json: JSONObject) {
        PinHasher.generator = { _, _, _ -> error("derived for $what") }
        ApprovedPbkdf2.platform = { error("derived for $what") }
        assertThrows(what, UnknownDerivationException::class.java) { PasswordKeyParams.fromJson(json) }
        assertThrows(what, UnknownDerivationException::class.java) { PasswordKeyParams.parse(json.toString()) }
    }

    @Test
    fun `the text of a version 2 record is go-xkms's, byte for byte`() {
        assertEquals(VERSION_2_RECORD, record2().text())
        for (read in listOf(
            PasswordKeyParams.parse(VERSION_2_RECORD),
            PasswordKeyParams.parse(VERSION_2_RECORD.replace("/", "\\/")),
            PasswordKeyParams.fromJson(JSONObject(VERSION_2_RECORD))
        )) {
            assertEquals(2, read.version)
            assertEquals("PBKDF2", read.algorithm)
            assertArrayEquals(VERSION_2_SALT, read.salt)
            assertEquals(600000, read.iterations)
            assertEquals("SHA-256", read.hash)
            assertEquals(32, read.keyLength)
            assertEquals(listOf(null, null, null), listOf(read.time, read.memoryKib, read.threads))
            assertEquals(VERSION_2_RECORD, read.text())
        }
    }

    @Test
    fun `a version 2 record with another hash or iteration count is refused`() {
        for (iterations in listOf(null, 0, 1, -600000, 599999, 600001, Int.MAX_VALUE)) {
            recordRefused("iterations", "$iterations iterations", record2(iterations = iterations))
        }
        for (hash in listOf(null, "", "sha-256", "SHA256", "SHA-1", "SHA-512")) {
            recordRefused("hash", "hash $hash", record2(hash = hash))
        }
        recordRefused("key_length", "16 bytes out", record2(keyLength = 16))
        recordRefused("salt", "15 bytes of salt", record2(salt = ByteArray(15)))
        for (value in listOf(599999, 600001, 0, "600000", 600000.5, true, JSONObject.NULL, null)) {
            jsonRefused("iterations", value, VERSION_2_RECORD)
        }
        for (value in listOf("SHA-512", "sha-256", "", 256, JSONObject.NULL, null)) {
            jsonRefused("hash", value, VERSION_2_RECORD)
        }
        for (value in listOf(16, 64, "32", null)) jsonRefused("key_length", value, VERSION_2_RECORD)
    }

    @Test
    fun `a member that version 2 does not have is refused`() {
        recordRefused("time", "a time", record2(time = 3))
        recordRefused("memory_kib", "a memory size", record2(memoryKib = 65536))
        recordRefused("threads", "threads", record2(threads = 4))
        for ((name, value) in listOf(
            "time" to 3, "memory_kib" to 65536, "threads" to 4, "time" to 0, "time" to JSONObject.NULL, "extra" to 1
        )) {
            refusedAsJson("$name = $value", JSONObject(VERSION_2_RECORD).put(name, value))
        }
    }

    @Test
    fun `a member that version 1 does not have is refused`() {
        recordRefused("iterations", "iterations", record(iterations = 600000))
        recordRefused("hash", "a hash", record(hash = "SHA-256"))
        for ((name, value) in listOf("iterations" to 600000, "iterations" to 0, "hash" to "SHA-256", "extra" to 1)) {
            val json = json(name, value)
            PinHasher.generator = { _, _, _ -> error("derived") }
            assertThrows(name, UnknownDerivationException::class.java) { PasswordKeyParams.fromJson(json) }
        }
    }

    @Test
    fun `a salt under 16 bytes is refused`() {
        for (size in listOf(0, 1, 15)) {
            recordRefused("salt", "$size bytes", record(salt = ByteArray(size)))
            recordRefused("salt", "$size bytes", PasswordKeyParams.version1(ByteArray(size)))
        }
        jsonRefused("salt", "AAAAAAAAAAAAAAAAAAAA")
        for (size in listOf(16, 32, 64)) {
            assertEquals(size, PasswordKeyParams.parse(record(salt = ByteArray(size)).text()).salt.size)
        }
    }

    @Test
    fun `a salt that is not standard base64 with padding is refused`() {
        val salts = listOf(
            "not base64!", "+/+/+/+/+/+/+/+/+/+/+w", "-_-_-_-_-_-_-_-_-_-_-w==", "+/+/+/+/+/+/+/+/+/+/+x==",
            1, JSONObject.NULL, null
        )
        for (salt in salts) jsonRefused("salt", salt)
    }

    @Test
    fun `a text that is not a JSON object is refused without being quoted`() {
        for (text in listOf("", "example", "[1]", SLASH_AND_PLUS_RECORD.dropLast(1))) {
            val refusal = assertThrows(text, UnknownDerivationException::class.java) { PasswordKeyParams.parse(text) }
            assertEquals("the record of a password derivation is not a JSON object", refusal.message)
            assertEquals(null, refusal.cause)
        }
    }
}
