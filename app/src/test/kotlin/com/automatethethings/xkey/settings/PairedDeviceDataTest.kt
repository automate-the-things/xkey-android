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
package com.automatethethings.xkey.settings

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.protocol.SessionBindingProvider
import com.automatethethings.xkey.storage.XKeyDatabase
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [PairedDeviceData], the record persisted for every paired
 * desktop.
 *
 * The JSON form is what actually lands in EncryptedSharedPreferences, so the
 * round trip is tested for both a minimal record and a fully populated one
 * (including the DER byte arrays, which the hand-written `equals`/`hashCode`
 * must compare by content). The optional-field behaviour matters because a
 * record written by an older build must still load.
 *
 * `android.util.Base64` is delegated to `java.util.Base64`, matching the
 * NO_WRAP encoding the production code requests.
 *
 * [PairedDeviceRepository] itself needs EncryptedSharedPreferences (Android
 * Keystore) and requires an instrumented test; where the stored record meets
 * the key-use gate it runs here over [InMemorySharedPreferences].
 */
class PairedDeviceDataTest {

    @Before
    fun setUp() {
        mockkStatic(Base64::class)
        every { Base64.encodeToString(any(), any()) } answers {
            java.util.Base64.getEncoder().encodeToString(firstArg())
        }
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }
    }

    @After
    fun tearDown() {
        releaseMocks()
    }

    private fun minimal() = PairedDeviceData(
        publicKeyHex = "0a1b2c",
        deviceName = "workstation",
        pairedAt = 1_700_000_000_000L
    )

    private fun full() = PairedDeviceData(
        publicKeyHex = "0a1b2c",
        deviceName = "workstation",
        pairedAt = 1_700_000_000_000L,
        bleAddress = "AA:BB:CC:DD:EE:FF",
        lastAttestationTime = 1_700_000_100_000L,
        bootHashHex = "deadbeef",
        bootStateVerified = true,
        securityLevel = "strongbox",
        deviceFingerprint = "fp-sha256",
        requireAttestationForKeyUse = true,
        requireAttestationForKeyAttestation = false,
        attestationGracePeriodMinutes = 30,
        lastConnectedAt = 1_700_000_200_000L,
        connectionCount = 17L,
        idevidCertificateDER = byteArrayOf(0x30, 0x01, 0x02, 0x7F, -128),
        idevidCertificateChain = listOf(byteArrayOf(1, 2, 3), byteArrayOf(4, 5)),
        idevidVerifiedAt = 1_700_000_300_000L,
        idevidTrustLevel = "android-ca",
        idevidSubjectDN = "CN=workstation,O=ATT",
        idevidNotAfter = 4_000_000_000_000L
    )

    // -------------------------------------------------------------------------
    // Defaults
    // -------------------------------------------------------------------------

    @Test
    fun `a newly paired device has no attestation or IDevID state`() {
        val device = minimal()

        assertNull(device.bleAddress)
        assertNull(device.lastAttestationTime)
        assertNull(device.securityLevel)
        assertFalse(device.bootStateVerified)
        assertEquals(0L, device.connectionCount)
        assertNull(device.idevidCertificateDER)
        assertNull(device.idevidCertificateChain)
    }

    @Test
    fun `per-device attestation defaults require attestation only for key attestation`() {
        val device = minimal()

        assertFalse(device.requireAttestationForKeyUse)
        assertTrue(device.requireAttestationForKeyAttestation)
        assertEquals(5, device.attestationGracePeriodMinutes)
    }

    // -------------------------------------------------------------------------
    // hasVerifiedIDevID
    // -------------------------------------------------------------------------

    @Test
    fun `hasVerifiedIDevID needs both a certificate and a trust level`() {
        assertFalse(minimal().hasVerifiedIDevID())
        assertFalse(minimal().copy(idevidCertificateDER = byteArrayOf(1)).hasVerifiedIDevID())
        assertFalse(minimal().copy(idevidTrustLevel = "android-ca").hasVerifiedIDevID())
        assertTrue(
            minimal().copy(
                idevidCertificateDER = byteArrayOf(1), idevidTrustLevel = "android-ca"
            ).hasVerifiedIDevID()
        )
    }

    @Test
    fun `an untrusted IDevID still counts as verified state`() {
        // "untrusted" is a recorded outcome, not the absence of one.
        val device = minimal().copy(
            idevidCertificateDER = byteArrayOf(1), idevidTrustLevel = "untrusted"
        )

        assertTrue(device.hasVerifiedIDevID())
    }

    // -------------------------------------------------------------------------
    // isIDevIDExpired
    // -------------------------------------------------------------------------

    @Test
    fun `a missing expiry is treated as expired`() {
        assertTrue("the conservative default must be 'expired'", minimal().isIDevIDExpired())
    }

    @Test
    fun `a past expiry is expired and a future one is not`() {
        val past = minimal().copy(idevidNotAfter = System.currentTimeMillis() - 60_000L)
        val future = minimal().copy(idevidNotAfter = System.currentTimeMillis() + 600_000L)

        assertTrue(past.isIDevIDExpired())
        assertFalse(future.isIDevIDExpired())
    }

    // -------------------------------------------------------------------------
    // JSON round trip
    // -------------------------------------------------------------------------

    @Test
    fun `a minimal record round-trips and omits every optional key`() {
        val json = minimal().toJson()

        assertFalse(json.has("bleAddress"))
        assertFalse(json.has("lastAttestationTime"))
        assertFalse(json.has("securityLevel"))
        assertFalse(json.has("idevidCertificateDER"))
        assertFalse(json.has("idevidCertificateChain"))
        assertFalse(json.has("idevidNotAfter"))
        assertEquals(minimal(), PairedDeviceData.fromJson(json))
    }

    @Test
    fun `a fully populated record round-trips including the DER byte arrays`() {
        val original = full()

        val restored = PairedDeviceData.fromJson(original.toJson())

        assertEquals(original, restored)
        assertTrue(original.idevidCertificateDER!!.contentEquals(restored.idevidCertificateDER!!))
        assertEquals(2, restored.idevidCertificateChain!!.size)
        assertTrue(byteArrayOf(4, 5).contentEquals(restored.idevidCertificateChain!![1]))
    }

    @Test
    fun `toJson writes the identity and counter fields verbatim`() {
        val json = full().toJson()

        assertEquals("0a1b2c", json.getString("publicKeyHex"))
        assertEquals("workstation", json.getString("deviceName"))
        assertEquals(1_700_000_000_000L, json.getLong("pairedAt"))
        assertEquals("AA:BB:CC:DD:EE:FF", json.getString("bleAddress"))
        assertEquals(17L, json.getLong("connectionCount"))
        assertEquals(30, json.getInt("attestationGracePeriodMinutes"))
        assertTrue(json.getBoolean("bootStateVerified"))
        assertFalse(json.getBoolean("requireAttestationForKeyAttestation"))
        assertEquals("android-ca", json.getString("idevidTrustLevel"))
    }

    @Test
    fun `fromJson applies the documented defaults for absent optional fields`() {
        val json = JSONObject()
            .put("publicKeyHex", "ff00")
            .put("deviceName", "laptop")
            .put("pairedAt", 42L)

        val device = PairedDeviceData.fromJson(json)

        assertEquals("ff00", device.publicKeyHex)
        assertEquals(42L, device.pairedAt)
        assertFalse(device.bootStateVerified)
        assertFalse(device.requireAttestationForKeyUse)
        assertTrue(device.requireAttestationForKeyAttestation)
        assertEquals(5, device.attestationGracePeriodMinutes)
        assertEquals(0L, device.connectionCount)
        assertNull(device.idevidCertificateDER)
        assertNull(device.idevidCertificateChain)
        assertNull(device.lastConnectedAt)
    }

    @Test
    fun `fromJson treats an empty certificate string as no certificate`() {
        val json = minimal().toJson().put("idevidCertificateDER", "")

        assertNull(PairedDeviceData.fromJson(json).idevidCertificateDER)
    }

    @Test
    fun `fromJson restores an empty certificate chain as an empty list`() {
        val json = minimal().toJson().put("idevidCertificateChain", org.json.JSONArray())

        val device = PairedDeviceData.fromJson(json)

        assertEquals(0, device.idevidCertificateChain!!.size)
    }

    // -------------------------------------------------------------------------
    // The attestation version
    // -------------------------------------------------------------------------

    @Test
    fun `an attestation from before the version existed is dropped and the pairing stays`() {
        val old = full().toJson().apply { remove("attestationVersion") }

        val device = PairedDeviceData.fromJson(old)

        assertAttestationDropped(device)
    }

    @Test
    fun `an attestation of a lower version is dropped and the pairing stays`() {
        val old = full().toJson().put(
            "attestationVersion", PairedDeviceData.CURRENT_ATTESTATION_VERSION - 1
        )

        assertAttestationDropped(PairedDeviceData.fromJson(old))
    }

    @Test
    fun `a dropped attestation stays dropped when the record is written again`() {
        val old = full().toJson().apply { remove("attestationVersion") }

        val rewritten = PairedDeviceData.fromJson(old).toJson()

        assertAttestationDropped(PairedDeviceData.fromJson(rewritten))
    }

    private fun assertAttestationDropped(device: PairedDeviceData) {
        assertNull(device.lastAttestationTime)
        assertNull(device.bootHashHex)
        assertNull(device.securityLevel)
        assertFalse(device.bootStateVerified)
        assertEquals(
            "everything else of the pairing stays",
            full().copy(
                lastAttestationTime = null,
                bootHashHex = null,
                securityLevel = null,
                bootStateVerified = false
            ),
            device
        )
    }

    @Test
    fun `a stored attestation without the version no longer allows key use`() = runTest {
        val prefs = InMemorySharedPreferences()
        val key = "a1".repeat(32)
        PairedDeviceRepository(prefs).apply {
            addDevice(key, "workstation")
            updateDeviceSettings(key, true, true, 30)
            assertTrue(updateDeviceAttestation(key, pairingGeneration(key), "deadbeef", "tee", true, "fp"))
        }

        assertEquals(
            "a current attestation passes the gate; the empty request is refused after it",
            ErrorCodes.INVALID_PARAMS, keyUseError(PairedDeviceRepository(prefs), key)
        )

        val stored = JSONArray(prefs.getString("paired_devices", null))
        stored.getJSONObject(0).remove("attestationVersion")
        prefs.edit().putString("paired_devices", stored.toString()).commit()

        val reloaded = PairedDeviceRepository(prefs)
        assertEquals("fp", reloaded.getDevice(key)!!.deviceFingerprint)
        assertEquals(ErrorCodes.DEVICE_ATTESTATION_REQUIRED, keyUseError(reloaded, key))
    }

    /** The error of a `local.hmac` with no parameters from [peer]: the gate answers before they are read. */
    private suspend fun keyUseError(repository: PairedDeviceRepository, peer: String): Int {
        mockkStatic(Log::class)
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true)
        unlockAppLockForTest()
        val context = mockk<Context>(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
        val handler = RequestHandler(
            context = context,
            keystoreManager = mockk<KeystoreManager>(relaxed = true),
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = repository,
            pinManager = mockk<PinManager>(relaxed = true)
        )
        val request = JSONObject().put("id", 1).put("method", MethodNames.LOCAL_HMAC)
        val connection = RequestHandler.servedConnection(SessionBindingProvider { null }, peer, "test:connection")
        val answer = withContext(connection) {
            handler.handleRawRequest(request.toString().toByteArray(Charsets.UTF_8))
        }
        return JSONObject(String(answer, Charsets.UTF_8)).getJSONObject("error").getInt("code")
    }

    // -------------------------------------------------------------------------
    // updateDeviceAttestation
    // -------------------------------------------------------------------------

    @Test
    fun `an attestation of an unknown peer changes nothing and says so`() {
        val prefs = InMemorySharedPreferences()
        val repository = PairedDeviceRepository(prefs)
        repository.addDevice("0a1b2c", "workstation")
        val before = prefs.getString("paired_devices", null)

        assertFalse(repository.updateDeviceAttestation("ffffff", 0L, "deadbeef", "tee", true))
        assertFalse(repository.updateDeviceAttestation("ffffff", null, "deadbeef", "tee", true))

        assertEquals(before, prefs.getString("paired_devices", null))
    }

    @Test
    fun `an attestation of a paired device is recorded and survives a reload`() {
        val prefs = InMemorySharedPreferences()
        val repository = PairedDeviceRepository(prefs)
        repository.addDevice("0a1b2c", "workstation")

        val pairing = repository.pairingGeneration("0a1b2c")
        assertTrue(repository.updateDeviceAttestation("0a1b2c", pairing, "deadbeef", "tee", true))

        val device = PairedDeviceRepository(prefs).getDevice("0a1b2c")!!
        assertTrue(device.lastAttestationTime!! > 0)
        assertEquals("deadbeef", device.bootHashHex)
        assertEquals("tee", device.securityLevel)
        assertTrue(device.bootStateVerified)
        assertEquals(PairedDeviceData.CURRENT_ATTESTATION_VERSION, device.attestationVersion)
    }

    // -------------------------------------------------------------------------
    // equals / hashCode (hand-written because of the ByteArray fields)
    // -------------------------------------------------------------------------

    @Test
    fun `equality compares certificate bytes by content not identity`() {
        val a = minimal().copy(idevidCertificateDER = byteArrayOf(9, 8, 7))
        val b = minimal().copy(idevidCertificateDER = byteArrayOf(9, 8, 7))

        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertNotEquals(a, minimal().copy(idevidCertificateDER = byteArrayOf(9, 8, 6)))
    }

    @Test
    fun `equality compares the certificate chain element by element`() {
        val a = minimal().copy(idevidCertificateChain = listOf(byteArrayOf(1), byteArrayOf(2)))
        val b = minimal().copy(idevidCertificateChain = listOf(byteArrayOf(1), byteArrayOf(2)))

        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())
        assertNotEquals(a, minimal().copy(idevidCertificateChain = listOf(byteArrayOf(1))))
        assertNotEquals(
            a,
            minimal().copy(idevidCertificateChain = listOf(byteArrayOf(1), byteArrayOf(3)))
        )
    }

    @Test
    fun `a present certificate never equals an absent one`() {
        val withCert = minimal().copy(idevidCertificateDER = byteArrayOf(1))
        val withChain = minimal().copy(idevidCertificateChain = listOf(byteArrayOf(1)))

        assertNotEquals(withCert, minimal())
        assertNotEquals(minimal(), withCert)
        assertNotEquals(withChain, minimal())
        assertNotEquals(minimal(), withChain)
    }

    @Test
    fun `equality is sensitive to every scalar field`() {
        val base = minimal()

        assertNotEquals(base, base.copy(publicKeyHex = "other"))
        assertNotEquals(base, base.copy(deviceName = "other"))
        assertNotEquals(base, base.copy(pairedAt = 1L))
        assertNotEquals(base, base.copy(bleAddress = "AA:BB"))
        assertNotEquals(base, base.copy(bootStateVerified = true))
        assertNotEquals(base, base.copy(connectionCount = 1L))
        assertNotEquals(base, base.copy(attestationGracePeriodMinutes = 6))
        assertNotEquals(base, base.copy(idevidSubjectDN = "CN=x"))
        assertNotEquals(base, base.copy(idevidNotAfter = 1L))
        assertNotEquals(base, base.copy(attestationVersion = 0))
    }

    @Test
    fun `a device never equals an unrelated type`() {
        val unrelated: Any = "0a1b2c"
        val nothing: Any? = null

        assertNotEquals(minimal(), unrelated)
        assertFalse(minimal().equals(nothing))
    }
}
