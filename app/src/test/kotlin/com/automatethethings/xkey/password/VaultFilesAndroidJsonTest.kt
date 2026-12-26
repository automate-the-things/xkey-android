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
package com.automatethethings.xkey.password

import android.app.Application
import java.io.File
import kotlinx.coroutines.runBlocking
import org.json.JSONException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The vault's files read through Android's own `org.json`, which is another
 * implementation than the one the plain JVM tests use: it ignores what
 * follows a value, and takes comments for whitespace.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class VaultFilesAndroidJsonTest {

    @get:Rule
    val folder = TemporaryFolder()

    /** [file] holds a text with the label "example label", which [labels] reads. */
    private fun assertStrict(file: File, labels: suspend () -> List<String?>) {
        val whole = file.readBytes()
        fun refused(what: String, content: ByteArray) {
            file.writeBytes(content)
            assertThrows(what, PasswordVaultFactorsUnreadableException::class.java) { runBlocking { labels() } }
        }
        for (tail in listOf("x", "{}", "[]", "# x", "// x", "/* x */", "\u0000", "\n\u0000\u0000")) {
            refused("followed by $tail", whole + tail.toByteArray())
        }
        val label = String(whole, Charsets.UTF_8).indexOf("example label")
        refused("not UTF-8", whole.clone().also { it[label] = 0xff.toByte() })
        refused("cut short", whole.copyOf(whole.size - 1))
        refused("empty", ByteArray(0))
        val text = String(whole, Charsets.UTF_8)
        val fields = listOf(
            "\"label\":\"example label\"",
            "\"label\":\"another label\"",
            "\"l\\u0061bel\":\"another label\"",
            "\"extra\":{\"a\":1,\"a\":2}",
            "\"extra\":[{\"a\":{\"b\":1,\"b\":1}}]",
            // Not JSON, though Android's parser takes them.
            "\"extra\"=1",
            "\"extra\"=>1",
            "\"extra\":1;\"more\":1",
            "\"extra\":'a:b'",
            "\"extra\":a",
            "\"extra\":0x1",
            "\"extra\":1/* : */",
            "extra:1"
        )
        // The first object is the record, in both files.
        for (field in fields) refused("with $field", text.replaceFirst("{", "{$field,").toByteArray())
        // Not JSON either, in the label and in an unknown field.
        val forgiven = listOf("\\q", "\\'", "\\u12", "\\u12G4", "\\u+061", "\t", "\n")
            .associateWith { text.replace("example label", "example label$it") } +
            listOf("[1,,2]", "[1,]", "[,1]", "[,]", "[1,[2,]]", "{\"a\":1,}")
                .associateWith { text.replaceFirst("{", "{\"extra\":$it,") }
        val loaded = forgiven.filterValues { content ->
            file.writeText(content)
            runCatching { runBlocking { labels() } }.exceptionOrNull() !is PasswordVaultFactorsUnreadableException
        }
        assertEquals("read though not JSON", emptySet<String>(), loaded.keys)
        file.writeText(text.replaceFirst("{", "{\"extra\":[{\"a\":-1.5e3},{\"a\":[true,false,null,{}]}] ,"))
        assertEquals(listOf("example label"), runBlocking { labels() })
        for (tail in listOf("", "\n", " \t\r\n")) {
            file.writeBytes(whole + tail.toByteArray())
            assertEquals(listOf("example label"), runBlocking { labels() })
        }
    }

    @Test
    fun `the parser under test is Android's`() {
        assertFalse(RuntimeException::class.java.isAssignableFrom(JSONException::class.java))
    }

    /** A keyring record of a new factor, labelled [label]. */
    private suspend fun VaultKeyring.record(label: String) = wrapRecovery(ByteArray(32), ByteArray(32))
        .run { VaultFactorRecord(id, type, label, createdAt, key, salt, wrappedDek) }

    private fun factor(label: String) =
        PasswordVaultFactorRecord("factor-1", "passphrase", label, 5, ByteArray(16), ByteArray(32))

    @Test
    fun `a keyring record is read whole or not at all`() = runBlocking {
        val keyring = VaultKeyring(folder.root, "tenant-a", "ab".repeat(32))
        val record = keyring.record("example label")
        keyring.put(record)

        assertStrict(File(folder.root, "${"ab".repeat(32)}/${record.id}.json")) { keyring.list().map { it.label } }
    }

    @Test
    fun `the factor file is read whole or not at all`() = runBlocking {
        val store = FilePasswordVaultFactorStore(folder.root)
        store.add(factor("example label"))

        assertStrict(File(folder.root, "factors.json")) { store.list().map { it.label } }
    }

    /** [file] is as in [assertStrict]. */
    private fun assertReadsAllOfJson(file: File, labels: suspend () -> List<String?>) {
        val text = file.readText()
        file.writeText(text.replace("example label", """\" \\ \/ \b \f \n \r \t é é"""))
        assertEquals(listOf("\" \\ / \b \u000c \n \r \t é é"), runBlocking { labels() })
        for (value in listOf("[]", "{}", "[ ]", "{ }", "[[],{}]", "[[1, [2 , {\"a\":[]}]],{\"b\":{\"c\":\"\"}}]")) {
            file.writeText(text.replaceFirst("{", "{\"extra\" : $value , "))
            assertEquals(value, listOf("example label"), runBlocking { labels() })
        }
    }

    @Test
    fun `every legal escape and empty and nested values are read`() = runBlocking {
        val keyring = VaultKeyring(folder.root, "tenant-a", "ab".repeat(32))
        val record = keyring.record("example label")
        keyring.put(record)
        assertReadsAllOfJson(File(folder.root, "${"ab".repeat(32)}/${record.id}.json")) { keyring.list().map { it.label } }

        val store = FilePasswordVaultFactorStore(folder.root)
        store.add(factor("example label"))
        assertReadsAllOfJson(File(folder.root, "factors.json")) { store.list().map { it.label } }
    }

    @Test
    fun `a label may hold what JSON is made of`() = runBlocking {
        for (label in listOf("a:b", "{\"a\":1,\"a\":2}", "it's", "\\\"", "ends in \\", "\\u003a", "é // # = ; \n")) {
            val keyring = VaultKeyring(folder.newFolder(), "tenant-a", "ab".repeat(32))
            keyring.put(keyring.record(label))
            assertEquals(label, keyring.list().single().label)

            val store = FilePasswordVaultFactorStore(folder.newFolder())
            store.add(factor(label))
            assertEquals(label, store.list().single().label)
        }
    }
}
