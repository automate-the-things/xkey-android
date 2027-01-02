// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.credential

import android.app.Application
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.automatethethings.xkey.credential.handler.CreateCredentialHandler
import com.automatethethings.xkey.credential.handler.GetCredentialHandler
import com.automatethethings.xkey.crypto.AppDataKey
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.lock.AppSeal
import com.automatethethings.xkey.lock.SealReason
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import com.automatethethings.xkey.testing.ThreadWait
import com.automatethethings.xkey.testing.WatchedDispatcher
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.Dispatchers
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config

/**
 * A sealed app offers the credential manager nothing: both begin calls answer
 * with no entries, and neither handler runs, even with the provider switched
 * on. Once unsealed, the handlers answer as before.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class XKeyCredentialServiceSealTest {

    private val createEntry = mockk<CreateEntry>()
    private val passkeyEntry = mockk<PublicKeyCredentialEntry>()
    private val keyring = mockk<AppSealKeyring>()
    private val serviceWork = WatchedDispatcher(Dispatchers.IO)

    private lateinit var service: XKeyCredentialService

    @Before
    fun setUp() {
        AppSealKeyring.uninstallForTest()
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        val database = mockk<XKeyDatabase>(relaxed = true)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        mockkConstructor(CredentialProviderSettingsRepository::class)
        mockkConstructor(CreateCredentialHandler::class)
        mockkConstructor(GetCredentialHandler::class)
        coEvery { anyConstructed<CredentialProviderSettingsRepository>().isEnabled() } returns true
        coEvery { anyConstructed<CreateCredentialHandler>().handleBeginCreateCredential(any()) } returns
            BeginCreateCredentialResponse(createEntries = listOf(createEntry))
        coEvery { anyConstructed<GetCredentialHandler>().handleBeginGetCredential(any()) } returns
            BeginGetCredentialResponse(credentialEntries = listOf(passkeyEntry))

        AppSealKeyring.install(keyring)
        service = ServiceController.of(XKeyCredentialService(serviceWork), null).create().get()
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        releaseMocks()
    }

    private fun sealed(on: Boolean) {
        every { keyring.dataKey } returns if (on) null else mockk<AppDataKey>()
    }

    @Test
    fun `sealed, begin-create answers no entries and never calls the handler`() {
        sealed(true)
        val callback = Recorder<BeginCreateCredentialResponse, CreateCredentialException>()

        service.onBeginCreateCredentialRequest(mockk<BeginCreateCredentialRequest>(), CancellationSignal(), callback)

        callback.await()
        assertEquals(0, callback.errors.size)
        assertTrue(callback.results.single().createEntries.isEmpty())
        coVerify(exactly = 0) { anyConstructed<CreateCredentialHandler>().handleBeginCreateCredential(any()) }
    }

    @Test
    fun `sealed, begin-get answers no entries and never calls the handler`() {
        sealed(true)
        val callback = Recorder<BeginGetCredentialResponse, GetCredentialException>()

        service.onBeginGetCredentialRequest(mockk<BeginGetCredentialRequest>(), CancellationSignal(), callback)

        callback.await()
        assertEquals(0, callback.errors.size)
        val response = callback.results.single()
        assertTrue(response.credentialEntries.isEmpty())
        assertTrue(response.actions.isEmpty())
        assertTrue(response.authenticationActions.isEmpty())
        coVerify(exactly = 0) { anyConstructed<GetCredentialHandler>().handleBeginGetCredential(any()) }
    }

    @Test
    fun `an elapsed seal timeout answers no entries with no screen start or service tick`() {
        unmockkStatic(KeyStore::class)
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        AppSeal.resetForTest()
        val dir = java.nio.file.Files.createTempDirectory("app_seal").toFile()
        try {
            assertTrue(AppSeal.createAtLaunch(AppSealKeyring(dir, bootCount = { 1 })))
            assertFalse(AppSeal.isSealed)
            AppSeal.sealTimeoutMs = 0L
            val create = Recorder<BeginCreateCredentialResponse, CreateCredentialException>()
            val get = Recorder<BeginGetCredentialResponse, GetCredentialException>()

            service.onBeginCreateCredentialRequest(mockk<BeginCreateCredentialRequest>(), CancellationSignal(), create)
            create.await()
            service.onBeginGetCredentialRequest(mockk<BeginGetCredentialRequest>(), CancellationSignal(), get)
            get.await()

            assertTrue(create.results.single().createEntries.isEmpty())
            assertTrue(get.results.single().credentialEntries.isEmpty())
            coVerify(exactly = 0) { anyConstructed<CreateCredentialHandler>().handleBeginCreateCredential(any()) }
            coVerify(exactly = 0) { anyConstructed<GetCredentialHandler>().handleBeginGetCredential(any()) }
            assertTrue(AppSeal.isSealed)
            assertEquals(SealReason.TIMEOUT, AppSeal.state.reason)
        } finally {
            AppSeal.resetForTest()
            FakeAndroidKeyStore.clear()
            dir.deleteRecursively()
        }
    }

    @Test
    fun `unsealed, both begin calls answer the handlers' entries`() {
        sealed(false)
        val create = Recorder<BeginCreateCredentialResponse, CreateCredentialException>()
        val get = Recorder<BeginGetCredentialResponse, GetCredentialException>()

        service.onBeginCreateCredentialRequest(mockk<BeginCreateCredentialRequest>(), CancellationSignal(), create)
        create.await()
        service.onBeginGetCredentialRequest(mockk<BeginGetCredentialRequest>(), CancellationSignal(), get)
        get.await()

        assertEquals(listOf(createEntry), create.results.single().createEntries)
        assertEquals(listOf(passkeyEntry), get.results.single().credentialEntries)
    }

    private inner class Recorder<R, E : Throwable> : OutcomeReceiver<R, E> {
        val results = java.util.Collections.synchronizedList(mutableListOf<R>())
        val errors = java.util.Collections.synchronizedList(mutableListOf<E>())
        private val first = CountDownLatch(1)

        override fun onResult(result: R) {
            results += result
            first.countDown()
        }

        override fun onError(error: E) {
            errors += error
            first.countDown()
        }

        fun await() {
            ThreadWait.await(first, "the callback never fired")
            serviceWork.awaitIdle("the service's work for the request never ended")
        }
    }
}
