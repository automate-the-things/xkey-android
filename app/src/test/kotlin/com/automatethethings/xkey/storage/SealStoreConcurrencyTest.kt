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
package com.automatethethings.xkey.storage

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.AppSealRecordTransform
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Two [SealStore] instances on one directory (the v2 move's and the USB
 * service's) share one lock: a delete or put from one never lands between
 * the other's read of a record and its write back in [SealStore.reencryptAll],
 * so a deleted secret stays deleted and a new one is never rolled back.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SealStoreConcurrencyTest {

    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var dir: File

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        KeystoreAeadCipher.clearMigratedForTest()
        dir = File(context.noBackupFilesDir, "seal_store_concurrency_test").apply { deleteRecursively() }
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
        KeystoreAeadCipher.clearMigratedForTest()
        FakeAndroidKeyStore.clear()
    }

    /**
     * A pass that, on its first record, lets [other] run and then waits up to
     * [WAIT_MS] for it before writing the record back. With a shared lock
     * [other] cannot run until the pass ends, so the wait runs out.
     */
    private fun interleaving(other: suspend () -> Unit): Pair<AppSealRecordTransform, suspend () -> Unit> {
        val inPass = CountDownLatch(1)
        val otherDone = CountDownLatch(1)
        val transform = AppSealRecordTransform { record, decrypt, encrypt ->
            inPass.countDown()
            otherDone.await(WAIT_MS, TimeUnit.MILLISECONDS)
            AppSealRecordTransform.REENCRYPT.apply(record, decrypt, encrypt)
        }
        val run: suspend () -> Unit = {
            inPass.await(WAIT_MS * 10, TimeUnit.MILLISECONDS)
            other()
            otherDone.countDown()
        }
        return transform to run
    }

    @Test
    fun `a delete from another instance during the move is not undone`() = runBlocking {
        val migrating = SealStore(dir)
        val service = SealStore(File(dir.path))
        service.put("deleted", "old secret".toByteArray())
        val (transform, delete) = interleaving { assertTrue(service.delete("deleted")) }

        val other = async(Dispatchers.Default) { delete() }
        val rewritten = async(Dispatchers.Default) { migrating.reencryptAll(transform) }
        rewritten.await()
        other.await()

        assertNull("the deleted secret stays deleted", service.get("deleted"))
        assertNull(migrating.get("deleted"))
        assertEquals(emptyList<String>(), service.list())
        assertTrue("no ciphertext is left", dir.listFiles().orEmpty().none { it.name.endsWith(".sealed") })
    }

    @Test
    fun `a put from another instance during the move is not rolled back`() = runBlocking {
        val migrating = SealStore(dir)
        val service = SealStore(File(dir, "../${dir.name}"))
        service.put("replaced", "old secret".toByteArray())
        val (transform, put) = interleaving { service.put("replaced", "new secret".toByteArray()) }

        val other = async(Dispatchers.Default) { put() }
        val rewritten = async(Dispatchers.Default) { migrating.reencryptAll(transform) }
        rewritten.await()
        other.await()

        assertArrayEquals("new secret".toByteArray(), service.get("replaced"))
        assertArrayEquals("new secret".toByteArray(), migrating.get("replaced"))
    }

    private companion object {
        const val WAIT_MS = 500L
    }
}
