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

package com.automatethethings.xkey.ca

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.crypto.KeyDeletionException
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import io.mockk.verifyOrder
import java.io.File
import java.security.KeyStore
import java.security.KeyStoreException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * [AndroidCA.reset] that cannot delete a CA key fails, the key that signs SSH
 * certificates included: the private key may still be on the device, so the
 * reset is never reported complete and the stored certificates stay with it.
 * The SSH key goes first, so its failure leaves the X.509 authority as it was.
 */
class AndroidCAResetFailureTest {

    @get:Rule
    val folder = TemporaryFolder()

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.i(any(), any()) } returns 0
        every { Log.e(any(), any(), any()) } returns 0
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    @Test
    fun aCaKeyThatCannotBeDeletedFailsTheReset() = runBlocking<Unit> {
        val prefs = mockk<SharedPreferences>(relaxed = true)
        val context = mockk<Context>(relaxed = true)
        every { context.getSharedPreferences(any(), any()) } returns prefs
        every { context.noBackupFilesDir } returns folder.root
        val keyStore = mockk<KeyStore>(relaxed = true)
        every { keyStore.containsAlias(any()) } returns true
        every { keyStore.deleteEntry(any()) } throws KeyStoreException("entry is busy")
        val ca = AndroidCA(context) { keyStore }

        val outcome = runCatching { ca.reset() }

        assertTrue("a failed CA key delete must fail the reset, got $outcome", outcome.isFailure)
        verify(exactly = 0) { prefs.edit() }
    }

    private val certificates = mockk<SharedPreferences>(relaxed = true)
    private val keyStore = mockk<KeyStore>(relaxed = true)

    /** The record of the SSH key. */
    private val record: File
        get() = File(folder.root, "xkey_ssh_ca")

    /** An authority with all its keys, whose SSH key has signed. */
    private fun authority(): AndroidCA {
        record.writeText("ready AAAA\n")
        val context = mockk<Context>(relaxed = true)
        every { context.getSharedPreferences("xkey_ca", any()) } returns certificates
        every { context.noBackupFilesDir } returns folder.root
        every { keyStore.containsAlias(any()) } returns true
        return AndroidCA(context) { keyStore }
    }

    /** Asserts that the reset of [ca] fails and that the X.509 authority is as it was. */
    private suspend fun assertOnlyTheSshPartFails(ca: AndroidCA) {
        val failure = runCatching { ca.reset() }.exceptionOrNull()

        assertTrue("got $failure", failure is KeyDeletionException)
        verify(exactly = 0) { keyStore.deleteEntry(AndroidCA.ROOT_CA_ALIAS) }
        verify(exactly = 0) { keyStore.deleteEntry(AndroidCA.INTERMEDIATE_CA_ALIAS) }
        verify(exactly = 0) { certificates.edit() }
        verify(exactly = 0) { Log.i(any(), any()) }
    }

    /** Asserts that [ca] can be reset now, with nothing left of it. */
    private suspend fun assertResets(ca: AndroidCA) {
        ca.reset()

        assertEquals("a record is left", emptyList<String>(), folder.root.list().orEmpty().toList())
        verify(exactly = 1) { keyStore.deleteEntry(AndroidCA.INTERMEDIATE_CA_ALIAS) }
        verify(exactly = 1) { certificates.edit() }
    }

    @Test
    fun anSshKeyThatCannotBeDeletedFailsTheResetAndKeepsTheRest() = runBlocking<Unit> {
        val ca = authority()
        every { keyStore.deleteEntry("xkey_ssh_ca") } throws KeyStoreException("entry is busy")
        assertOnlyTheSshPartFails(ca)
        assertTrue("the record is gone", record.isFile)

        every { keyStore.deleteEntry("xkey_ssh_ca") } just Runs
        assertResets(ca)
    }

    @Test
    fun aRecordThatCannotBeWrittenFailsTheResetBeforeAnyKeyIsDeleted() = runBlocking<Unit> {
        val ca = authority()
        // A directory with a file in it, where the next record is written before it is moved.
        val blocked = File(folder.root, "xkey_ssh_ca.new")
        assertTrue(File(blocked, "file").mkdirs())
        assertOnlyTheSshPartFails(ca)
        verify(exactly = 0) { keyStore.deleteEntry(any()) }
        assertEquals("ready AAAA\n", record.readText())

        assertTrue(blocked.deleteRecursively())
        assertResets(ca)
    }

    @Test
    fun aRecordThatCannotBeRemovedFailsTheReset() = runBlocking<Unit> {
        val ca = authority()
        every { keyStore.deleteEntry("xkey_ssh_ca") } answers {
            // A directory with a file in it cannot be removed as a file.
            assertTrue(record.delete() && File(record, "file").mkdirs())
        }
        assertOnlyTheSshPartFails(ca)

        assertTrue(record.deleteRecursively())
        every { keyStore.deleteEntry("xkey_ssh_ca") } just Runs
        assertResets(ca)
    }

    @Test
    fun anX509KeyThatCannotBeDeletedKeepsTheCertificates() = runBlocking<Unit> {
        val ca = authority()
        every { keyStore.deleteEntry(AndroidCA.INTERMEDIATE_CA_ALIAS) } throws KeyStoreException("entry is busy")

        val failure = runCatching { ca.reset() }.exceptionOrNull()

        assertTrue("got $failure", failure is KeyDeletionException)
        verify(exactly = 0) { certificates.edit() }
        verify(exactly = 0) { Log.i(any(), any()) }
    }

    @Test
    fun aResetRemovesTheSshKeyAndItsRecordThenTheKeysThenTheCertificates() = runBlocking<Unit> {
        val ca = authority()
        val records = mutableListOf<String?>()
        every { keyStore.deleteEntry(any()) } answers {
            records += if (record.exists()) record.readText() else null
        }

        ca.reset()

        verifyOrder {
            keyStore.deleteEntry("xkey_ssh_ca")
            keyStore.deleteEntry(AndroidCA.ROOT_CA_ALIAS)
            keyStore.deleteEntry(AndroidCA.INTERMEDIATE_CA_ALIAS)
            certificates.edit()
        }
        assertEquals("the record at each deletion", listOf("removing\n", null, null), records)
    }
}
