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

package com.automatethethings.xkey.ca

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import com.automatethethings.xkey.crypto.KeyDeletionException
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import io.mockk.verifyOrder
import java.security.KeyStore
import java.security.KeyStoreException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * [AndroidCA.reset] that cannot delete a CA key fails, the key that signs SSH
 * certificates included: the private key may still be on the device, so the
 * reset is never reported complete and the stored certificates stay with it.
 */
class AndroidCAResetFailureTest {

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
        val keyStore = mockk<KeyStore>(relaxed = true)
        every { keyStore.containsAlias(any()) } returns true
        every { keyStore.deleteEntry(any()) } throws KeyStoreException("entry is busy")
        val ca = AndroidCA(context) { keyStore }

        val outcome = runCatching { ca.reset() }

        assertTrue("a failed CA key delete must fail the reset, got $outcome", outcome.isFailure)
        verify(exactly = 0) { prefs.edit() }
    }

    private val certificates = mockk<SharedPreferences>(relaxed = true)
    private val markerEditor = mockk<SharedPreferences.Editor>(relaxed = true)
    private val keyStore = mockk<KeyStore>(relaxed = true)

    /** An authority with all its keys, whose SSH key's marker is removed when [markerRemoved]. */
    private fun authority(markerRemoved: Boolean): AndroidCA {
        val context = mockk<Context>(relaxed = true)
        every { context.getSharedPreferences("xkey_ca", any()) } returns certificates
        every { context.getSharedPreferences("xkey_ssh_ca", any()) } returns mockk(relaxed = true) {
            every { edit() } returns markerEditor
        }
        every { markerEditor.clear() } returns markerEditor
        every { markerEditor.commit() } returns markerRemoved
        every { keyStore.containsAlias(any()) } returns true
        return AndroidCA(context) { keyStore }
    }

    @Test
    fun anSshKeyThatCannotBeDeletedFailsTheResetAndKeepsTheRest() = runBlocking<Unit> {
        every { keyStore.deleteEntry("xkey_ssh_ca") } throws KeyStoreException("entry is busy")

        val failure = runCatching { authority(markerRemoved = true).reset() }.exceptionOrNull()

        assertTrue("got $failure", failure is KeyDeletionException)
        verify(exactly = 0) { markerEditor.commit() }
        verify(exactly = 0) { certificates.edit() }
        verify(exactly = 0) { Log.i(any(), any()) }
    }

    @Test
    fun aMarkerThatCannotBeRemovedFailsTheReset() = runBlocking<Unit> {
        val failure = runCatching { authority(markerRemoved = false).reset() }.exceptionOrNull()

        assertTrue("got $failure", failure is KeyDeletionException)
        verify(exactly = 0) { certificates.edit() }
        verify(exactly = 0) { Log.i(any(), any()) }
    }

    @Test
    fun aResetDeletesTheSshKeyThenItsMarkerThenTheCertificates() = runBlocking<Unit> {
        authority(markerRemoved = true).reset()

        verifyOrder {
            keyStore.deleteEntry(AndroidCA.ROOT_CA_ALIAS)
            keyStore.deleteEntry(AndroidCA.INTERMEDIATE_CA_ALIAS)
            keyStore.deleteEntry("xkey_ssh_ca")
            markerEditor.commit()
            certificates.edit()
        }
    }
}
