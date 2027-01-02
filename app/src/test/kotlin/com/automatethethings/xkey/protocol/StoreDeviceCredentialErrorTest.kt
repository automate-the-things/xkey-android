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

import android.app.Application
import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import com.automatethethings.xkey.ca.DeviceIdentity
import com.automatethethings.xkey.ca.DeviceIdentityException
import com.automatethethings.xkey.ca.DeviceIdentitySaveException
import com.automatethethings.xkey.enterprise.withNoEnterprisePolicy
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.Base64
import java.util.Date
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * local.storeDeviceCredential tells a credential that does not fit, which the
 * caller has to replace (INVALID_PARAMS), from one that this device could not
 * save, which the caller can send again (INTERNAL_ERROR).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class StoreDeviceCredentialErrorTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler

    @Before
    fun setUp() {
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)
        // DeviceIdentity opens the AndroidKeyStore when it is built.
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(DeviceIdentity::class)

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.lookupDevice(PEER) } returns DeviceLookup.Paired(mockk(relaxed = true))
        every { pairedDevices.isDeviceKnown(PEER) } returns true

        handler = RequestHandler(
            context = context,
            keystoreManager = mockk(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices
        ).withNoEnterprisePolicy()
        unlockAppLockForTest()
    }

    @Test
    fun `a credential the device cannot save is an internal error`() = runTest {
        assertError(
            ErrorCodes.INTERNAL_ERROR,
            DeviceIdentitySaveException("The issued certificate could not be saved on this device")
        )
    }

    @Test
    fun `a credential that does not fit is the caller's error`() = runTest {
        assertError(
            ErrorCodes.INVALID_PARAMS,
            DeviceIdentityException("No enrollment is pending; request one before storing a credential")
        )
    }

    private suspend fun assertError(code: Int, thrown: DeviceIdentityException) {
        every { anyConstructed<DeviceIdentity>().storeCredential(any(), any()) } throws thrown

        val request = JSONObject()
            .put("id", 1)
            .put("method", MethodNames.LOCAL_STORE_DEVICE_CREDENTIAL)
            .put("params", JSONObject().put("certificate", certificate()))
        val binding = SessionBindingProvider { SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0)) }
        val raw = withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            handler.handleRawRequest(request.toString().toByteArray(Charsets.UTF_8))
        }
        val response = JSONObject(String(raw, Charsets.UTF_8))

        verify(exactly = 1) { anyConstructed<DeviceIdentity>().storeCredential(any(), any()) }
        assertFalse(response.toString(), response.has("result"))
        val error = response.getJSONObject("error")
        assertEquals(response.toString(), code, error.getInt("code"))
        assertEquals(thrown.message, error.getString("message"))
    }

    /** A self-signed certificate, base64 DER. */
    private fun certificate(): String {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val name = X500Name("CN=Phone")
        val now = System.currentTimeMillis()
        val holder = JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date(now - DAY_MS), Date(now + DAY_MS), name, pair.public
        ).build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
        return Base64.getEncoder().encodeToString(holder.encoded)
    }

    private companion object {
        const val PEER = "aa01"
        const val DAY_MS = 86_400_000L
    }
}
