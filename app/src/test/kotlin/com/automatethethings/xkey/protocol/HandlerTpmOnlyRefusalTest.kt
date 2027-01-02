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

package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The local TCG family is TPM2-only and a phone has no TPM, so each of its five
 * methods is answered NOT_APPLICABLE, naming the method a desktop should ask
 * instead, rather than falling through to METHOD_NOT_FOUND, which a caller
 * reads as a version mismatch to retry past.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class HandlerTpmOnlyRefusalTest {

    private lateinit var handler: RequestHandler

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)

        val database = mockk<XKeyDatabase>(relaxed = true)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.isDeviceKnown(any()) } returns true
        every { pairedDevices.lookupDevice(any()) } returns
            DeviceLookup.Paired(mockk<PairedDeviceData>(relaxed = true))

        handler = RequestHandler(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices
        )
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test
    fun getTCGCSRIDevIDIsNotApplicable() = assertNotApplicable(MethodNames.LOCAL_GET_TCG_CSR_IDEVID)

    @Test
    fun activateCredentialIsNotApplicable() = assertNotApplicable(MethodNames.LOCAL_ACTIVATE_CREDENTIAL)

    @Test
    fun getAttestationQuoteIsNotApplicable() = assertNotApplicable(MethodNames.LOCAL_GET_ATTESTATION_QUOTE)

    @Test
    fun getIAKPublicKeyIsNotApplicable() = assertNotApplicable(MethodNames.LOCAL_GET_IAK_PUBLIC_KEY)

    @Test
    fun storeEnrollmentCertsIsNotApplicable() = assertNotApplicable(MethodNames.LOCAL_STORE_ENROLLMENT_CERTS)

    private fun assertNotApplicable(method: String) = runTest {
        val raw = handler.handleRawRequest(
            Request(id = 1, method = method, params = JSONObject()).toJson(),
            binding,
            PEER
        )
        val error = Response.fromJson(raw).error

        assertEquals("$method error code", ErrorCodes.NOT_APPLICABLE, error?.code)
        assertTrue(
            "$method should name ${MethodNames.LOCAL_GET_DEVICE_ENROLLMENT_REQUEST}: ${error?.message}",
            error!!.message.contains(MethodNames.LOCAL_GET_DEVICE_ENROLLMENT_REQUEST)
        )
    }

    private companion object {
        const val PEER = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"

        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 1 }, ByteArray(32) { 2 }, ByteArray(0))
        }
    }
}
