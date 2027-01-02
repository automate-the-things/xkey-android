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
package com.automatethethings.xkey.media

import com.automatethethings.xkey.testing.ReleaseMocks
import android.content.ContentResolver
import android.net.Uri
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import org.json.JSONException
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * The app may not write to a camera's files, so the automatic
 * signer's in-file write is refused (EACCES). The signature must then be
 * kept where verification still finds it, never dropped with a log line.
 */
class PrivateSignatureStoreTest {
    private companion object {
        /** The longest a test waits for another thread, in seconds. */
        const val WAIT_S = 60L
    }

    @get:Rule
    val releaseMocks = ReleaseMocks()


    @get:Rule
    val tempFolder = TemporaryFolder()

    private val video = ByteArray(256) { it.toByte() }

    @Before
    fun setUp() {
        XmpMetadataHelper.privateStore = PrivateSignatureStore(tempFolder.newFolder("media-signatures"))
    }

    @After
    fun tearDown() {
        XmpMetadataHelper.privateStore = null
    }

    private fun data() = ContentAuthenticityData(
        contentHash = MediaHasher.hashBytes(video),
        signatures = listOf(
            SignatureEntry(
                keyFingerprint = "fp",
                signerName = "Camera key",
                algorithm = "ES256",
                value = "sig",
                timestamp = "2026-11-24T00:00:00Z",
                role = SignerRole.CREATOR
            )
        )
    )

    private fun resolver(uri: Uri): ContentResolver = mockk {
        every { getType(uri) } returns "video/mp4"
        every { openInputStream(uri) } answers { ByteArrayInputStream(video) }
    }

    @Test
    fun `a refused in-file write leaves a signature verification reads from the URI`() {
        val uri = mockk<Uri>()
        val data = data()

        val where = XmpMetadataHelper.persistSignature(data) { throw IOException("open failed: EACCES") }

        assertEquals(XmpMetadataHelper.SignatureLocation.PRIVATE_STORE, where)
        assertEquals(data, XmpMetadataHelper.readSignatureFromUri(resolver(uri), uri, "video/mp4"))
    }

    @Test
    fun `a refused write with a SecurityException also falls back`() {
        val data = data()

        val where = XmpMetadataHelper.persistSignature(data) { throw SecurityException("no write access") }

        assertEquals(XmpMetadataHelper.SignatureLocation.PRIVATE_STORE, where)
        assertEquals(data, XmpMetadataHelper.privateStore!!.get(data.contentHash))
    }

    @Test
    fun `an in-file write that succeeds keeps nothing in the store`() {
        val data = data()

        val where = XmpMetadataHelper.persistSignature(data) { }

        assertEquals(XmpMetadataHelper.SignatureLocation.IN_FILE, where)
        assertNull(XmpMetadataHelper.privateStore!!.get(data.contentHash))
    }

    @Test
    fun `nowhere to keep the signature throws so the caller audits a failure`() {
        XmpMetadataHelper.privateStore = null
        try {
            XmpMetadataHelper.persistSignature(data()) { throw IOException("open failed: EACCES") }
            fail("a signature with nowhere to go must not pass silently")
        } catch (_: IOException) {
        }
    }

    @Test
    fun `a content hash that is not hex is refused as a store key`() {
        val store = XmpMetadataHelper.privateStore!!
        assertNull(store.get("../../shared_prefs/x"))
        try {
            store.put(data().copy(contentHash = "../escape"))
            fail("a non-hex key must be refused")
        } catch (_: IllegalArgumentException) {
        }
    }

    // --- writes at the same time ----------------------------------------

    /** Two writers replace one entry again and again; each round starts them together. */
    @Test
    fun `writes at the same time each store a whole entry and leave no temporary file`() {
        val rounds = 200
        val hash = data().contentHash
        val dir = File(tempFolder.root, "created-by-the-first-write")
        val store = PrivateSignatureStore(dir)
        // Of different lengths, so that a mix of the two cannot be read as one of them.
        val versions = listOf(20_000, 60_000).map { size ->
            data().run { copy(signatures = signatures.map { it.copy(value = "s".repeat(size)) }) }
        }
        val together = CyclicBarrier(versions.size + 1)
        val refused = ConcurrentLinkedQueue<String>()
        val writers = Executors.newFixedThreadPool(versions.size)
        try {
            versions.forEach { version ->
                writers.execute {
                    repeat(rounds) {
                        together.await(WAIT_S, TimeUnit.SECONDS)
                        runCatching { store.put(version) }.onFailure { refused += "$it, cause: ${it.cause}" }
                        together.await(WAIT_S, TimeUnit.SECONDS)
                    }
                }
            }
            repeat(rounds) {
                together.await(WAIT_S, TimeUnit.SECONDS)
                together.await(WAIT_S, TimeUnit.SECONDS)
                assertEquals("a write was refused", emptyList<String>(), refused.toList())
                assertTrue("the entry is neither of the two", store.get(hash) in versions)
                assertEquals("only the entry is left", listOf("$hash.json"), dir.list()!!.toList())
            }
        } finally {
            writers.shutdownNow()
        }
    }

    @Test
    fun `a refused write leaves no temporary file`() {
        val inTheWay = File(storeDir, "${data().contentHash}.json/entry")
        assertTrue(inTheWay.mkdirs())

        assertThrows(IOException::class.java) { XmpMetadataHelper.privateStore!!.put(data()) }

        assertEquals(listOf("${data().contentHash}.json"), storeDir.list()!!.toList())
        assertTrue("what was in the way is still there", inTheWay.isDirectory)
    }

    @Test
    fun `a content hash in upper case has the same lock, and its holder may take it again`() {
        val hash = data().contentHash
        val entered = CountDownLatch(1)
        val other = Thread { XmpMetadataHelper.withContentLock(hash.uppercase()) { entered.countDown() } }

        XmpMetadataHelper.withContentLock(hash) {
            other.start()
            assertFalse("two threads hold the lock", entered.await(300, TimeUnit.MILLISECONDS))
            XmpMetadataHelper.persistSignature(data()) { throw IOException("open failed: EACCES") }
        }

        assertTrue("the lock was not given back", entered.await(WAIT_S, TimeUnit.SECONDS))
        assertEquals(data(), XmpMetadataHelper.privateStore!!.get(hash))
    }

    @Test
    fun `an unsigned URI reads as no signature`() {
        val uri = mockk<Uri>()
        assertNull(XmpMetadataHelper.readSignatureFromUri(resolver(uri), uri, "video/mp4"))
    }

    // --- entries that are there but cannot be read ----------------------

    private val storeDir get() = File(tempFolder.root, "media-signatures")

    @Test
    fun `a missing entry and a missing directory are no signature`() {
        assertTrue(XmpMetadataHelper.privateStore!!.isEmpty())
        assertNull(XmpMetadataHelper.privateStore!!.get(data().contentHash))

        val absent = PrivateSignatureStore(File(tempFolder.root, "absent"))
        assertTrue(absent.isEmpty())
        assertNull(absent.get(data().contentHash))
    }

    @Test
    fun `a damaged entry is a read error, also from the URI`() {
        val uri = mockk<Uri>()
        File(storeDir, "${data().contentHash}.json").writeText("{ damaged")

        assertThrows(JSONException::class.java) { XmpMetadataHelper.privateStore!!.get(data().contentHash) }
        assertThrows(JSONException::class.java) {
            XmpMetadataHelper.readSignatureFromUri(resolver(uri), uri, "video/mp4")
        }
    }

    @Test
    fun `an entry that cannot be read is a read error`() {
        assertTrue("a directory in the entry's place", File(storeDir, "${data().contentHash}.json").mkdir())

        assertThrows(IOException::class.java) { XmpMetadataHelper.privateStore!!.get(data().contentHash) }
    }

    @Test
    fun `a store directory that cannot be listed is a read error, also from the URI`() {
        val uri = mockk<Uri>()
        XmpMetadataHelper.privateStore = PrivateSignatureStore(tempFolder.newFile("no-directory"))

        assertThrows(IOException::class.java) { XmpMetadataHelper.privateStore!!.isEmpty() }
        assertThrows(IOException::class.java) { XmpMetadataHelper.privateStore!!.get(data().contentHash) }
        assertThrows(IOException::class.java) {
            XmpMetadataHelper.readSignatureFromUri(resolver(uri), uri, "video/mp4")
        }
    }

    @Test
    fun `media that cannot be opened is a read error with an empty store too`() {
        val uri = mockk<Uri>()
        val refused = mockk<ContentResolver> { every { openInputStream(uri) } throws SecurityException("refused") }
        val noStream = mockk<ContentResolver> { every { openInputStream(uri) } returns null }

        assertThrows(SecurityException::class.java) {
            XmpMetadataHelper.readSignatureFromUri(refused, uri, "video/mp4")
        }
        assertThrows(IOException::class.java) { XmpMetadataHelper.readSignatureFromUri(noStream, uri, "video/mp4") }
    }

    @Test
    fun `media that cannot be hashed for the store is a read error`() {
        val uri = mockk<Uri>()
        XmpMetadataHelper.privateStore!!.put(data().copy(contentHash = "0".repeat(64)))
        // The first stream shows the head, the second one, for the hash, fails.
        val resolver = mockk<ContentResolver> {
            every { getType(uri) } returns "video/mp4"
            every { openInputStream(uri) } returns ByteArrayInputStream(video) andThen null
        }

        assertThrows(IllegalArgumentException::class.java) {
            XmpMetadataHelper.readSignatureFromUri(resolver, uri, "video/mp4")
        }
    }

    @Test
    fun `a JPEG the signer refuses as too large is not looked for in the store`() {
        val uri = mockk<Uri>()
        XmpMetadataHelper.privateStore!!.put(data())
        mockkObject(AutoSignHash)
        every { AutoSignHash.contentHashUri(any(), any(), any(), any()) } throws AutoSignHash.TooLargeException(1)

        assertNull(XmpMetadataHelper.readSignatureFromUri(resolver(uri), uri, "video/mp4"))
    }
}
