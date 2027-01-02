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
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.room.Room
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.credential.handler.CreateCredentialHandler
import com.automatethethings.xkey.credential.handler.GetCredentialHandler
import com.automatethethings.xkey.crypto.BiometricHelper
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.policyOf
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.spyk
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import kotlinx.coroutines.test.runTest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * A whole registration and the sign-ins that follow it, checked the way a
 * relying party checks them: from the bytes of the responses alone.
 *
 * The requests, the caller and the library's caller check are real, and so are
 * the key manager and the database. The platform's keystore is a fake that
 * holds real EC P-256 key pairs, so a signature here verifies or it does not.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class PasskeyCeremonyTest {

    /** What the platform's keystore holds. */
    private val entries = mutableMapOf<String, KeyPair>()

    private lateinit var keystoreManager: KeystoreManager
    private lateinit var settings: BiometricSettingsRepository
    private lateinit var biometricHelper: BiometricHelper

    @Before
    fun setUp() {
        val app = RuntimeEnvironment.getApplication()
        fakePlatformKeystore()
        XKeyDatabase.installForTest(
            Room.inMemoryDatabaseBuilder(app, XKeyDatabase::class.java).allowMainThreadQueries().build()
        )
        mockkObject(AuditLogger)
        every { AuditLogger.logKeyCreated(any(), any(), any(), any(), any(), any(), any(), any()) } returns Unit
        every { AuditLogger.logFido2Registration(any(), any(), any(), any()) } returns Unit
        every { AuditLogger.logFido2Authentication(any(), any(), any(), any(), any(), any()) } returns Unit
        TestCallers.shipTestList()

        PqcSoftwareKeyStore.clearSharedForTest()
        keystoreManager = spyk(KeystoreManager(app))
        // The store of Ed25519 keys is encrypted under a key of the platform's
        // keystore, which only a device has. Here it is plain, and empty.
        every { keystoreManager.ed25519Prefs() } returns app.getSharedPreferences("ed25519", Context.MODE_PRIVATE)
        settings = mockk { coEvery { getSettings() } returns BiometricSettingsData() }
        biometricHelper = mockk(relaxed = true)
    }

    @After
    fun tearDown() {
        XKeyDatabase.closeAndClear()
        PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    @Test
    fun `a relying party accepts a registration and the sign-ins that follow it`() = runTest {
        val registration = JSONObject(create(challenge(1)))
        val created = response(registration)
        val clientData = bytes(created, "clientDataJSON")
        assertClientData(clientData, "webauthn.create", challenge(1))
        val credential = register(registration)

        val counters = (2..3).map { n ->
            val signIn = JSONObject(get(credential, challenge(n)))
            val signedClientData = bytes(response(signIn), "clientDataJSON")
            assertClientData(signedClientData, "webauthn.get", challenge(n))
            assertSignIn(credential, signIn, sha256(signedClientData), userVerified = false)
        }

        assertRising(credential.counter, counters)
    }

    @Test
    fun `a relying party accepts both when the browser gives the hash of its own client data`() = runTest {
        val createClientData = browserClientData("webauthn.create", challenge(1))
        val registration = JSONObject(create(challenge(1), clientDataHash = sha256(createClientData)))
        // The browser sends its own client data; one from here would be another.
        assertFalse(response(registration).has("clientDataJSON"))
        val credential = register(registration)

        val counters = (2..3).map { n ->
            val clientData = browserClientData("webauthn.get", challenge(n))
            val signIn = JSONObject(get(credential, challenge(n), clientDataHash = sha256(clientData)))
            assertFalse(response(signIn).has("clientDataJSON"))
            assertSignIn(credential, signIn, sha256(clientData), userVerified = false)
        }

        assertRising(credential.counter, counters)
    }

    @Test
    fun `both responses report the verification of a user who was verified`() = runTest {
        every { biometricHelper.isBiometricAvailable() } returns true
        val registration = JSONObject(create(challenge(1), userVerification = "required", userVerified = true))
        val credential = register(registration, userVerified = true)

        val signIn = JSONObject(get(credential, challenge(2), userVerification = "required"))

        val signedClientData = bytes(response(signIn), "clientDataJSON")
        val counter = assertSignIn(credential, signIn, sha256(signedClientData), userVerified = true)
        assertRising(credential.counter, listOf(counter))
    }

    @Test
    fun `two registrations give two credentials with keys of their own`() = runTest {
        val first = register(JSONObject(create(challenge(1))))
        val second = register(JSONObject(create(challenge(2))))

        assertFalse(first.id.contentEquals(second.id))
        val signIn = JSONObject(get(second, challenge(3)))
        val clientDataHash = sha256(bytes(response(signIn), "clientDataJSON"))
        assertSignIn(second, signIn, clientDataHash, userVerified = false)
        val signed = bytes(response(signIn), "authenticatorData") + clientDataHash
        assertFalse(verifies(first.publicKey, signed, bytes(response(signIn), "signature")))
    }

    // ---------------------------------------------------------------
    // The relying party
    // ---------------------------------------------------------------

    /** What a relying party keeps of a registration. */
    private class Registered(val id: ByteArray, val publicKey: PublicKey, val counter: Long)

    /** Checks a registration response and keeps what its attestation object says. */
    private fun register(registration: JSONObject, userVerified: Boolean = false): Registered {
        assertEquals("public-key", registration.getString("type"))
        val attestation = Cbor(bytes(response(registration), "attestationObject")).readAll() as Map<*, *>
        assertEquals("none", attestation["fmt"])
        assertEquals(emptyMap<Any, Any>(), attestation["attStmt"])
        val authData = attestation["authData"] as ByteArray
        assertArrayEquals(authData, bytes(response(registration), "authenticatorData"))

        assertArrayEquals(sha256(RP_ID.toByteArray()), authData.copyOfRange(0, 32))
        assertEquals(UP or AT or (if (userVerified) UV else 0), flagsOf(authData))
        // After the counter: the AAGUID (16 bytes), the id's length and the id.
        val idLength = (authData[53].toInt() and 0xFF shl 8) or (authData[54].toInt() and 0xFF)
        val id = authData.copyOfRange(55, 55 + idLength)
        assertArrayEquals(id, Base64.getUrlDecoder().decode(registration.getString("id")))
        assertArrayEquals(id, Base64.getUrlDecoder().decode(registration.getString("rawId")))

        // The key is the last thing there: nothing may follow it.
        val publicKey = publicKeyOf(Cbor(authData.copyOfRange(55 + idLength, authData.size)).readAll() as Map<*, *>)
        assertArrayEquals(publicKey.encoded, bytes(response(registration), "publicKey"))
        assertEquals(ES256, response(registration).getLong("publicKeyAlgorithm"))
        return Registered(id, publicKey, counterOf(authData))
    }

    /** Checks a sign-in response against the registered key; returns its counter. */
    private fun assertSignIn(
        credential: Registered,
        signIn: JSONObject,
        clientDataHash: ByteArray,
        userVerified: Boolean,
    ): Long {
        assertEquals("public-key", signIn.getString("type"))
        assertArrayEquals(credential.id, Base64.getUrlDecoder().decode(signIn.getString("id")))
        assertArrayEquals(credential.id, Base64.getUrlDecoder().decode(signIn.getString("rawId")))
        assertEquals(USER_ID, response(signIn).getString("userHandle"))
        val authData = bytes(response(signIn), "authenticatorData")
        assertEquals(37, authData.size)
        assertArrayEquals(sha256(RP_ID.toByteArray()), authData.copyOfRange(0, 32))
        assertEquals(UP or (if (userVerified) UV else 0), flagsOf(authData))
        assertTrue(
            "the registered key does not verify the sign-in",
            verifies(credential.publicKey, authData + clientDataHash, bytes(response(signIn), "signature"))
        )
        return counterOf(authData)
    }

    private fun assertClientData(clientData: ByteArray, type: String, challenge: String) {
        val json = JSONObject(String(clientData, Charsets.UTF_8))
        assertEquals(type, json.getString("type"))
        assertEquals(challenge, json.getString("challenge"))
        assertEquals(ORIGIN, json.getString("origin"))
    }

    private fun assertRising(registered: Long, signIns: List<Long>) {
        val all = listOf(registered) + signIns
        assertTrue("the counter does not rise: $all", all.zipWithNext().all { (before, after) -> after > before })
    }

    private fun verifies(key: PublicKey, data: ByteArray, signature: ByteArray): Boolean =
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(data)
            verify(signature)
        }

    /** The P-256 key a COSE_Key names. */
    private fun publicKeyOf(cose: Map<*, *>): PublicKey {
        assertEquals("kty EC2", 2L, cose[1L])
        assertEquals("alg", ES256, cose[3L])
        assertEquals("crv P-256", 1L, cose[-1L])
        val x = cose[-2L] as ByteArray
        val y = cose[-3L] as ByteArray
        assertEquals(32, x.size)
        assertEquals(32, y.size)
        val p256 = AlgorithmParameters.getInstance("EC")
            .apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        return KeyFactory.getInstance("EC")
            .generatePublic(ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), p256))
    }

    private fun flagsOf(authData: ByteArray): Int = authData[32].toInt() and 0xFF

    private fun counterOf(authData: ByteArray): Long =
        (33..36).fold(0L) { acc, i -> (acc shl 8) or (authData[i].toLong() and 0xFF) }

    private fun response(credential: JSONObject): JSONObject = credential.getJSONObject("response")

    private fun bytes(json: JSONObject, name: String): ByteArray =
        Base64.getUrlDecoder().decode(json.getString(name))

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** Reads the CBOR a WebAuthn response uses: integers, byte and text strings, and maps. */
    private class Cbor(private val data: ByteArray) {
        private var at = 0

        /** The one item [data] holds. */
        fun readAll(): Any = read().also { assertEquals("bytes after the CBOR item", data.size, at) }

        private fun read(): Any {
            val head = next()
            val length = when (val info = head and 0x1F) {
                in 0..23 -> info.toLong()
                24 -> number(1)
                25 -> number(2)
                26 -> number(4)
                else -> throw AssertionError("CBOR length form $info")
            }
            return when (val major = head shr 5) {
                0 -> length
                1 -> -1L - length
                2 -> take(length.toInt())
                3 -> String(take(length.toInt()), Charsets.UTF_8)
                5 -> buildMap { repeat(length.toInt()) { put(read(), read()) } }
                else -> throw AssertionError("CBOR major type $major")
            }
        }

        private fun next(): Int = data[at++].toInt() and 0xFF

        private fun number(size: Int): Long = (1..size).fold(0L) { acc, _ -> (acc shl 8) or next().toLong() }

        private fun take(size: Int): ByteArray = data.copyOfRange(at, at + size).also { at += size }
    }

    // ---------------------------------------------------------------
    // The browser
    // ---------------------------------------------------------------

    private suspend fun create(
        challenge: String,
        clientDataHash: ByteArray? = null,
        userVerification: String = "discouraged",
        userVerified: Boolean = false,
    ): String {
        val json = JSONObject()
            .put("rp", JSONObject().put("id", RP_ID).put("name", "Example"))
            .put("user", JSONObject().put("id", USER_ID).put("name", "user").put("displayName", "User"))
            .put("challenge", challenge)
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", ES256)))
            .put("authenticatorSelection", JSONObject().put("userVerification", userVerification))
            .toString()
        val request = ProviderCreateCredentialRequest(
            CreatePublicKeyCredentialRequest(json, clientDataHash = clientDataHash),
            browser()
        )
        val handler = CreateCredentialHandler(
            RuntimeEnvironment.getApplication(), keystoreManager, settings, policyOf(EffectivePolicy.None)
        )
        return handler.handleCreateCredential(request, userVerified)
    }

    private suspend fun get(
        credential: Registered,
        challenge: String,
        clientDataHash: ByteArray? = null,
        userVerification: String = "discouraged",
    ): String {
        val id = Base64.getUrlEncoder().withoutPadding().encodeToString(credential.id)
        val json = JSONObject()
            .put("rpId", RP_ID)
            .put("challenge", challenge)
            .put("allowCredentials", JSONArray().put(JSONObject().put("type", "public-key").put("id", id)))
            .put("userVerification", userVerification)
            .toString()
        val request = ProviderGetCredentialRequest(
            listOf(GetPublicKeyCredentialOption(json, clientDataHash = clientDataHash)),
            browser()
        )
        val handler =
            GetCredentialHandler(RuntimeEnvironment.getApplication(), biometricHelper, keystoreManager, settings)
        return handler.handleGetCredential(request, id)
    }

    private fun browser(): CallingAppInfo = TestCallers.listedBrowser(ORIGIN)

    /** The client data a browser that gives only its hash sends to the relying party itself. */
    private fun browserClientData(type: String, challenge: String): ByteArray =
        """{"type":"$type","challenge":"$challenge","origin":"$ORIGIN","crossOrigin":false}""".toByteArray()

    /** A challenge of its own for each ceremony. */
    private fun challenge(n: Int): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { (it * 7 + n).toByte() })

    // ---------------------------------------------------------------
    // The platform's keystore
    // ---------------------------------------------------------------

    /** Makes and keeps real P-256 key pairs under the alias each is asked for. */
    private fun fakePlatformKeystore() {
        val keyStore = mockk<KeyStore>(relaxed = true) {
            every { containsAlias(any()) } answers { firstArg<String>() in entries }
            every { getKey(any(), any()) } answers { entries[firstArg()]?.private }
            every { getCertificate(any()) } answers {
                entries[firstArg()]?.let { pair -> mockk<Certificate> { every { publicKey } returns pair.public } }
            }
            every { deleteEntry(any()) } answers { entries.remove(firstArg<String>()) }
        }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        var alias = ""
        val p256 = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val generator = mockk<KeyPairGenerator>(relaxed = true) {
            every { initialize(any<AlgorithmParameterSpec>()) } answers {
                alias = firstArg<KeyGenParameterSpec>().keystoreAlias
            }
            every { generateKeyPair() } answers { p256.generateKeyPair().also { entries[alias] = it } }
        }
        mockkStatic(KeyPairGenerator::class)
        every { KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") } returns generator
    }

    private companion object {
        const val RP_ID = "example.com"
        const val ORIGIN = "https://login.example.com"
        const val USER_ID = "dXNlcg"
        const val ES256 = -7L

        /** The flags of authenticator data: user present, user verified, attested credential data. */
        const val UP = 0x01
        const val UV = 0x04
        const val AT = 0x40
    }
}
