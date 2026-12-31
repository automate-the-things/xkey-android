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
package com.automatethethings.xkey.protocol

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.crypto.DecryptResult
import com.automatethethings.xkey.crypto.HmacResult
import com.automatethethings.xkey.crypto.KeyNotFoundException
import com.automatethethings.xkey.crypto.KeystoreCapabilities
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareKey
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.ThreadWait
import com.automatethethings.xkey.testing.unlockAppLockForTest
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.coroutines.ContinuationInterceptor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * The handlers that use a stored key for a desktop: local.decrypt,
 * local.symmetricEncrypt, local.symmetricDecrypt, local.hmac, local.ecdh and
 * local.getPublicKey, driven through handleRawRequest for Keystore-backed
 * keys (a mocked KeystoreManager) and software keys (real material run by
 * javax.crypto): their results, parameter errors, the attestation gate, the
 * audit entries and the zeroing of software key material.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyUseHandlerTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var context: Context
    private lateinit var keystore: KeystoreManager
    private lateinit var pairedDevices: PairedDeviceRepository
    private val inserted = mutableListOf<AuditLogEntity>()

    /** The trusted computing settings the handler reads; disabled unless a test sets them. */
    private var trustedComputing = TrustedComputingSettingsData()

    /** When set, reading the trusted computing settings throws it. */
    private var trustedComputingFailure: Exception? = null

    /** The settings source every handler of this class reads. */
    private val trustedComputingSource: suspend () -> TrustedComputingSettingsData = {
        trustedComputingFailure?.let { throw it }
        trustedComputing
    }

    /** Every material array the mocked SoftwareKeyStore.get handed out. */
    private val handedMaterial = mutableListOf<ByteArray>()

    private val aesMaterial = ByteArray(32) { (it * 7 + 1).toByte() }

    /** Software keys by id: (stored algorithm, stored type, material). */
    private val softwareKeys = mapOf(
        SW_AES to Triple("AES-256-GCM", "symmetric", aesMaterial),
        SW_HMAC_256 to Triple("HMAC-SHA256", "symmetric", RFC4231_KEY),
        SW_HMAC_384 to Triple("HMAC-SHA384", "symmetric", RFC4231_KEY),
        SW_HMAC_512 to Triple("HMAC-SHA512", "symmetric", RFC4231_KEY),
        SW_ODD_AES to Triple("AES-XTS", "symmetric", aesMaterial),
        SW_ODD_HMAC to Triple("HMAC-SHA224", "symmetric", RFC4231_KEY),
        SW_ODD_NAME to Triple("XYZ", "symmetric", aesMaterial),
        SW_SHORT_AES to Triple("AES-256-GCM", "symmetric", ByteArray(5) { 1 })
    )

    private val hwCiphertext = ByteArray(44) { 0x41 }
    private val hwPlaintext = ByteArray(16) { 0x42 }
    private val hwMac = ByteArray(32) { 0x43 }
    private val sharedSecret = ByteArray(32) { 0x44 }
    private val publicDer = ByteArray(91) { 0x45 }
    private val publicCose = ByteArray(77) { 0x46 }
    private val publicPem = "-----BEGIN PUBLIC KEY-----\nRUVF\n-----END PUBLIC KEY-----\n"
    private val publicSsh = "ecdsa-sha2-nistp256 AAAAE2VjZHNh"
    private val peerKey = b64(ByteArray(91) { (it + 7).toByte() })
    private val data = b64("payload".toByteArray())

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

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

        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        listOf(
            KeyEntity(keyId = HW_AES, keyType = "secret", algorithm = "AES-256-GCM", label = "aes", keySizeBits = 256, source = "local"),
            KeyEntity(keyId = HW_HMAC, keyType = "secret", algorithm = "HMAC-SHA256", label = "hmac", keySizeBits = 256, source = "local"),
            KeyEntity(keyId = HW_EC, keyType = "signing", algorithm = "ES256", label = "ec", keySizeBits = 256, source = "local"),
            KeyEntity(keyId = HW_RSA, keyType = "encryption", algorithm = "RSA-OAEP", label = "rsa", keySizeBits = 2048, source = "local")
        ).forEach { entity -> coEvery { keyDao.getByKeyId(entity.keyId) } returns entity }
        // Each software key carries the row local.generateKey writes beside its
        // material: exportable, shareable to every peer, no user verification.
        softwareKeys.forEach { (id, stored) ->
            val (algorithm, _, material) = stored
            coEvery { keyDao.getByKeyId(id) } returns KeyEntity(
                keyId = id, keyType = "secret", algorithm = algorithm, label = id,
                keySizeBits = material.size * 8, strongBoxBacked = false,
                biometricRequired = false, authDurationSeconds = 0,
                exportable = true, shareable = true,
                sharingPolicy = com.automatethethings.xkey.storage.entity.SharingPolicyType.ALL_PEERS,
                source = "local"
            )
        }
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        // No key here is deleted or carries a stored policy.
        every { database.keyPolicyDao() } returns mockk<com.automatethethings.xkey.storage.dao.KeyPolicyDao>(relaxed = true) {
            coEvery { deletion(any()) } returns null
            coEvery { policyRow(any()) } returns null
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        // local.ecdh runs only from API 31; SDK_INT reads 0 on the JVM.
        mockkObject(KeystoreCapabilities)
        every { KeystoreCapabilities.supportsEcdh(any()) } returns true

        Dispatchers.setMain(UnconfinedTestDispatcher())

        inserted.clear()
        val dao = mockk<AuditLogDao>(relaxed = true)
        coEvery { dao.insert(any()) } answers {
            inserted += firstArg<AuditLogEntity>()
            inserted.size.toLong()
        }
        holder<AuditLogDao>("daoRef").set(dao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))

        // SoftwareKeyStore's default cipher opens AndroidKeyStore on construction.
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        handedMaterial.clear()
        // Each get decrypts a fresh copy of the material, as the real store does.
        every { anyConstructed<SoftwareKeyStore>().get(any()) } answers {
            val id = firstArg<String>()
            softwareKeys[id]?.let { (algorithm, type, material) ->
                val copy = material.copyOf().also { handedMaterial += it }
                SoftwareKey(
                    keyId = id, algorithm = algorithm, keyType = type, keySize = copy.size * 8,
                    exportable = true, shareable = true, material = copy
                )
            }
        }

        context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.NotPaired
        every { pairedDevices.lookupDevice(PEER_OK) } returns
            DeviceLookup.Paired(device("Desktop A", requireAttestation = false, lastAttested = null))
        // Requires attestation for key use; last attested an hour ago, 5 minutes of grace.
        every { pairedDevices.lookupDevice(PEER_STALE) } returns DeviceLookup.Paired(
            PairedDeviceData(
                publicKeyHex = PEER_STALE, deviceName = "Desktop S", pairedAt = 0L,
                lastAttestationTime = System.currentTimeMillis() - 3_600_000L,
                requireAttestationForKeyUse = true, attestationGracePeriodMinutes = 5
            )
        )
        every { pairedDevices.lookupDevice(PEER_UNREADABLE) } returns
            DeviceLookup.Unreadable(IllegalStateException("store locked"))
        // Completed the TCG enrollment ceremony.
        every { pairedDevices.lookupDevice(PEER_ONBOARDED) } returns DeviceLookup.Paired(
            device("Desktop E", requireAttestation = false, lastAttested = null).also {
                every { it.idevidCertificateDER } returns byteArrayOf(1)
                every { it.idevidTrustLevel } returns TrustedComputingPolicy.ONBOARDED_TRUST_LEVEL
            }
        )

        // The Keystore answers KeyNotFoundException for a key it does not
        // hold, or one of another type (KeystoreManager casts the entry to
        // the key class the operation needs).
        keystore = mockk(relaxed = true)
        // Every key here is a general key, never a credential.
        every { keystore.exportKind(any()) } returns com.automatethethings.xkey.crypto.UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns com.automatethethings.xkey.crypto.UserKeyKind.GENERAL
        coEvery { keystore.rsaDecryptWithAlgorithm(any(), any()) } answers { throw KeyNotFoundException(firstArg()) }
        coEvery { keystore.symmetricEncrypt(any(), any(), any()) } answers { throw KeyNotFoundException(firstArg()) }
        coEvery { keystore.symmetricDecrypt(any(), any(), any()) } answers { throw KeyNotFoundException(firstArg()) }
        coEvery { keystore.computeHMACWithAlgorithm(any(), any()) } answers { throw KeyNotFoundException(firstArg()) }
        coEvery { keystore.performECDH(any(), any()) } answers { throw KeyNotFoundException(firstArg()) }
        every { keystore.getPublicKeyDER(any(), any(), any()) } returns null
        every { keystore.getPublicKeyPEM(any(), any(), any()) } returns null
        every { keystore.getPublicKeySSH(any(), any()) } returns null
        every { keystore.getCOSEPublicKey(any(), any()) } returns null

        coEvery { keystore.rsaDecryptWithAlgorithm(HW_RSA, any()) } returns
            DecryptResult(hwPlaintext, "RSA-OAEP-SHA-256-MGF1-SHA-1")
        coEvery { keystore.symmetricEncrypt(HW_AES, any(), any()) } returns hwCiphertext
        coEvery { keystore.symmetricDecrypt(HW_AES, any(), any()) } returns hwPlaintext
        coEvery { keystore.computeHMACWithAlgorithm(HW_HMAC, any()) } returns HmacResult(hwMac, "HMAC-SHA256")
        coEvery { keystore.performECDH(HW_EC, any()) } returns sharedSecret
        every { keystore.getPublicKeyDER(HW_EC, any(), any()) } returns publicDer
        every { keystore.getPublicKeyPEM(HW_EC, any(), any()) } returns publicPem
        every { keystore.getPublicKeySSH(HW_EC, any()) } returns publicSsh
        every { keystore.getCOSEPublicKey(HW_EC, any()) } returns publicCose

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true),
            trustedComputingSettings = trustedComputingSource
        )
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        Dispatchers.resetMain()
    }

    // ---------------------------------------------------------------------
    // Results
    // ---------------------------------------------------------------------

    @Test
    fun `software symmetric encrypt then decrypt round-trips without aad`() = runTest {
        val plaintext = "software round trip".toByteArray()
        val encrypted = result(call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, """{"keyId":"$SW_AES","plaintext":"${b64(plaintext)}"}"""))
        val ciphertext = encrypted.getString("ciphertext")
        assertEquals("the older peer's field carries the same bytes", ciphertext, encrypted.getString("data"))
        // iv(12) || ciphertext || tag(16), under the key's own material.
        val raw = unb64(ciphertext)
        assertEquals(12 + plaintext.size + 16, raw.size)
        assertArrayEquals(plaintext, javaxGcmDecrypt(aesMaterial, raw, null))

        val decrypted = result(call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$SW_AES","ciphertext":"$ciphertext"}"""))
        assertArrayEquals(plaintext, unb64(decrypted.getString("plaintext")))
        assertEquals(decrypted.getString("plaintext"), decrypted.getString("data"))
    }

    @Test
    fun `software symmetric encrypt then decrypt round-trips with aad`() = runTest {
        val plaintext = "bound to a context".toByteArray()
        val aad = b64("context-1".toByteArray())
        val ciphertext = result(
            call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, """{"keyId":"$SW_AES","plaintext":"${b64(plaintext)}","aad":"$aad"}""")
        ).getString("ciphertext")
        assertArrayEquals(plaintext, javaxGcmDecrypt(aesMaterial, unb64(ciphertext), unb64(aad)))

        val decrypted = result(
            call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$SW_AES","ciphertext":"$ciphertext","aad":"$aad"}""")
        )
        assertArrayEquals(plaintext, unb64(decrypted.getString("plaintext")))
    }

    @Test
    fun `software symmetric encrypt uses a fresh iv each call`() = runTest {
        val request = """{"keyId":"$SW_AES","plaintext":"$data"}"""
        val first = result(call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, request)).getString("ciphertext")
        val second = result(call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, request)).getString("ciphertext")
        assertNotEquals(first, second)
    }

    @Test
    fun `software symmetric decrypt fails on a flipped ciphertext byte`() = runTest {
        val ciphertext = result(
            call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, """{"keyId":"$SW_AES","plaintext":"$data"}""")
        ).getString("ciphertext")
        val raw = unb64(ciphertext)
        listOf(0, 12, raw.size - 1).forEach { index ->
            val flipped = raw.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            val response = call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$SW_AES","ciphertext":"${b64(flipped)}"}""")
            assertTrue("byte $index: $response", response.has("error"))
            assertFalse(response.has("result"))
        }
    }

    @Test
    fun `software symmetric decrypt fails on a wrong or missing aad`() = runTest {
        val ciphertext = result(
            call(
                MethodNames.LOCAL_SYMMETRIC_ENCRYPT,
                """{"keyId":"$SW_AES","plaintext":"$data","aad":"${b64("context-1".toByteArray())}"}"""
            )
        ).getString("ciphertext")
        val wrong = call(
            MethodNames.LOCAL_SYMMETRIC_DECRYPT,
            """{"keyId":"$SW_AES","ciphertext":"$ciphertext","aad":"${b64("context-2".toByteArray())}"}"""
        )
        val missing = call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$SW_AES","ciphertext":"$ciphertext"}""")
        assertTrue(wrong.toString(), wrong.has("error"))
        assertTrue(missing.toString(), missing.has("error"))
    }

    @Test
    fun `software symmetric decrypt reads a ciphertext javax produced`() = runTest {
        val iv = ByteArray(12) { 9 }
        val plaintext = "made elsewhere".toByteArray()
        val ct = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesMaterial, "AES"), GCMParameterSpec(128, iv))
            iv + doFinal(plaintext)
        }
        val decrypted = result(call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$SW_AES","ciphertext":"${b64(ct)}"}"""))
        assertArrayEquals(plaintext, unb64(decrypted.getString("plaintext")))
    }

    @Test
    fun `keystore symmetric encrypt and decrypt return the keystore bytes`() = runTest {
        val aad = b64("context".toByteArray())
        val encrypted = result(
            call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, """{"keyId":"$HW_AES","plaintext":"$data","aad":"$aad"}""")
        )
        assertEquals(b64(hwCiphertext), encrypted.getString("ciphertext"))
        val decrypted = result(
            call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$HW_AES","ciphertext":"${b64(hwCiphertext)}","aad":"$aad"}""")
        )
        assertEquals(b64(hwPlaintext), decrypted.getString("plaintext"))
        io.mockk.coVerify {
            keystore.symmetricEncrypt(HW_AES, match { it.contentEquals(unb64(data)) }, match { it.contentEquals(unb64(aad)) })
            keystore.symmetricDecrypt(HW_AES, match { it.contentEquals(hwCiphertext) }, match { it.contentEquals(unb64(aad)) })
        }
    }

    @Test
    fun `software hmac matches the RFC 4231 vector for each algorithm`() = runTest {
        val message = b64(RFC4231_DATA)
        mapOf(
            SW_HMAC_256 to RFC4231_SHA256,
            SW_HMAC_384 to RFC4231_SHA384,
            SW_HMAC_512 to RFC4231_SHA512
        ).forEach { (keyId, expected) ->
            val mac = result(call(MethodNames.LOCAL_HMAC, """{"keyId":"$keyId","data":"$message"}""")).getString("mac")
            assertEquals(keyId, expected, unb64(mac).joinToString("") { "%02x".format(it) })
        }
    }

    @Test
    fun `keystore hmac returns the keystore mac`() = runTest {
        val mac = result(call(MethodNames.LOCAL_HMAC, """{"keyId":"$HW_HMAC","data":"$data"}""")).getString("mac")
        assertEquals(b64(hwMac), mac)
    }

    @Test
    fun `ecdh returns the keystore shared secret`() = runTest {
        val secret = result(call(MethodNames.LOCAL_ECDH, """{"keyId":"$HW_EC","peerPublicKey":"$peerKey"}"""))
            .getString("sharedSecret")
        assertEquals(b64(sharedSecret), secret)
        io.mockk.coVerify { keystore.performECDH(HW_EC, match { it.contentEquals(unb64(peerKey)) }) }
    }

    @Test
    fun `getPublicKey answers each format`() = runTest {
        val expected = mapOf(
            ExportFormats.DER to b64(publicDer),
            ExportFormats.PEM to publicPem,
            ExportFormats.SSH to publicSsh,
            ExportFormats.COSE to b64(publicCose)
        )
        expected.forEach { (format, publicKey) ->
            val answer = result(call(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$HW_EC","format":"$format"}"""))
            assertEquals(format, publicKey, answer.getString("publicKey"))
            assertEquals(format, answer.getString("format"))
            assertEquals("the stored key's algorithm", "ES256", answer.getString("algorithm"))
        }
        // No format: DER.
        val default = result(call(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$HW_EC"}"""))
        assertEquals(b64(publicDer), default.getString("publicKey"))
        assertEquals(ExportFormats.DER, default.getString("format"))
    }

    @Test
    fun `getPublicKey refuses an unknown format`() = runTest {
        val response = call(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$HW_EC","format":"jwk"}""")
        assertEquals(ErrorCodes.UNSUPPORTED_FORMAT, errorCode(response))
    }

    @Test
    fun `getPublicKey answers EXPORT_FAILED when the keystore has no public key`() = runTest {
        every { keystore.getPublicKeyDER(HW_EC, any(), any()) } returns null
        val response = call(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$HW_EC","format":"der"}""")
        assertEquals(ErrorCodes.EXPORT_FAILED, errorCode(response))
    }

    @Test
    fun `decrypt returns the keystore plaintext for each OAEP result`() = runTest {
        listOf(
            "RSA-OAEP-SHA-256-MGF1-SHA-1",
            "RSA-OAEP-SHA-256-MGF1-SHA-256",
            "RSA-OAEP-SHA-1-MGF1-SHA-1"
        ).forEachIndexed { i, algorithm ->
            val plaintext = ByteArray(16 + i) { (i + 1).toByte() }
            coEvery { keystore.rsaDecryptWithAlgorithm(HW_RSA, any()) } returns DecryptResult(plaintext, algorithm)
            val ciphertext = b64(ByteArray(256) { 5 })
            val answer = result(call(MethodNames.LOCAL_DECRYPT, """{"keyId":"$HW_RSA","ciphertext":"$ciphertext"}"""))
            assertEquals(algorithm, b64(plaintext), answer.getString("plaintext"))
        }
    }

    // ---------------------------------------------------------------------
    // Parameter errors
    // ---------------------------------------------------------------------

    @Test
    fun `an unknown key id answers KEY_NOT_FOUND for each method`() = runTest {
        allRequests().forEach { (method, params) ->
            val response = call(method, withField(params, "keyId", "no-such-key"))
            assertCleanError(method, ErrorCodes.KEY_NOT_FOUND, response)
        }
    }

    @Test
    fun `an empty key id answers KEY_NOT_FOUND for each method`() = runTest {
        allRequests().forEach { (method, params) ->
            val response = call(method, withField(params, "keyId", ""))
            assertCleanError(method, ErrorCodes.KEY_NOT_FOUND, response)
        }
    }

    @Test
    fun `a keystore key of the wrong type is refused for each method`() = runTest {
        // The Keystore holds each key under its own class: an AES key is no
        // private key and an EC key no secret key.
        listOf(
            MethodNames.LOCAL_DECRYPT to """{"keyId":"$HW_AES","ciphertext":"${b64(ByteArray(256) { 5 })}"}""",
            MethodNames.LOCAL_SYMMETRIC_ENCRYPT to """{"keyId":"$HW_EC","plaintext":"$data"}""",
            MethodNames.LOCAL_SYMMETRIC_DECRYPT to """{"keyId":"$HW_RSA","ciphertext":"${b64(hwCiphertext)}"}""",
            MethodNames.LOCAL_HMAC to """{"keyId":"$HW_AES","data":"$data"}""",
            MethodNames.LOCAL_ECDH to """{"keyId":"$HW_AES","peerPublicKey":"$peerKey"}"""
        ).forEach { (method, params) ->
            assertCleanError(method, ErrorCodes.KEY_NOT_FOUND, call(method, params))
        }
        // A secret key has no public key to export.
        val export = call(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$HW_AES","format":"der"}""")
        assertCleanError(MethodNames.LOCAL_GET_PUBLIC_KEY, ErrorCodes.EXPORT_FAILED, export)
    }

    @Test
    fun `a software key of the wrong type is refused as a keystore key is`() = runTest {
        // An HMAC key's material is no AES key, and an AES key's no MAC key:
        // refused with the code a Keystore key of the wrong type answers.
        listOf(
            MethodNames.LOCAL_SYMMETRIC_ENCRYPT to """{"keyId":"$SW_HMAC_256","plaintext":"$data"}""",
            MethodNames.LOCAL_SYMMETRIC_DECRYPT to """{"keyId":"$SW_HMAC_256","ciphertext":"${b64(swCiphertext(unb64(data)))}"}""",
            MethodNames.LOCAL_HMAC to """{"keyId":"$SW_AES","data":"$data"}"""
        ).forEach { (method, params) ->
            assertCleanError(method, ErrorCodes.KEY_NOT_FOUND, call(method, params))
        }
        assertTrue("no key-use entry: $inserted", inserted.none { it.success && it.keyId != null })
    }

    @Test
    fun `a missing field answers INVALID_PARAMS for each method`() = runTest {
        allRequests().forEach { (method, params) ->
            JSONObject(params).keys().asSequence().toList()
                // aad is optional, and format defaults to DER.
                .filter { it != "aad" && it != "format" }
                .forEach { field ->
                    val response = call(method, JSONObject(params).apply { remove(field) }.toString())
                    assertCleanError("$method without $field", ErrorCodes.INVALID_PARAMS, response)
                }
        }
    }

    @Test
    fun `a request with no params answers INVALID_PARAMS for each method`() = runTest {
        allRequests().forEach { (method, _) ->
            val request = """{"id":1,"method":"$method"}"""
            val response = servedBy(PEER_OK) {
                JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
            }
            assertCleanError(method, ErrorCodes.INVALID_PARAMS, response)
        }
    }

    @Test
    fun `malformed base64 in each byte field answers INVALID_PARAMS before any key operation`() = runTest {
        gatedRequests().forEach { (method, params) ->
            JSONObject(params).keys().asSequence().toList()
                .filter { it != "keyId" }
                .forEach { field ->
                    val response = call(method, withField(params, field, "not*base64!"))
                    assertCleanError("$method $field", ErrorCodes.INVALID_PARAMS, response)
                    assertTrue(
                        "$method $field: the message names the field: ${errorMessage(response)}",
                        errorMessage(response).contains(field)
                    )
                }
        }
        assertNoKeyOperation()
    }

    @Test
    fun `a software key decrypt that fails answers DECRYPTION_FAILED`() = runTest {
        val good = swCiphertext(unb64(data))
        val flipped = good.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        mapOf(
            "a flipped tag byte" to """{"keyId":"$SW_AES","ciphertext":"${b64(flipped)}","aad":"$data"}""",
            "a wrong aad" to """{"keyId":"$SW_AES","ciphertext":"${b64(good)}","aad":"${b64("other".toByteArray())}"}""",
            "a missing aad" to """{"keyId":"$SW_AES","ciphertext":"${b64(good)}"}""",
            "a ciphertext shorter than the iv" to """{"keyId":"$SW_AES","ciphertext":"${b64(ByteArray(5))}"}""",
            "an empty ciphertext" to """{"keyId":"$SW_AES","ciphertext":""}"""
        ).forEach { (case, params) ->
            assertCleanError(case, ErrorCodes.DECRYPTION_FAILED, call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, params))
        }
    }

    @Test
    fun `a software AES key with bad material answers ENCRYPTION_FAILED`() = runTest {
        val params = """{"keyId":"$SW_SHORT_AES","plaintext":"$data"}"""
        assertCleanError("5-byte AES material", ErrorCodes.ENCRYPTION_FAILED, call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, params))
        assertTrue("no key-use entry: $inserted", inserted.none { it.success && it.keyId != null })
    }

    @Test
    fun `symmetricDecrypt refuses a payload sent as plaintext`() = runTest {
        val ciphertext = b64(swCiphertext(unb64(data)))
        listOf(SW_AES, HW_AES).forEach { keyId ->
            val response = call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$keyId","plaintext":"$ciphertext"}""")
            assertCleanError(keyId, ErrorCodes.INVALID_PARAMS, response)
            assertTrue(errorMessage(response), errorMessage(response).contains("plaintext"))
        }
        assertNoKeyOperation()
    }

    @Test
    fun `symmetricEncrypt refuses a payload sent as ciphertext`() = runTest {
        listOf(SW_AES, HW_AES).forEach { keyId ->
            val response = call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, """{"keyId":"$keyId","ciphertext":"$data"}""")
            assertCleanError(keyId, ErrorCodes.INVALID_PARAMS, response)
            assertTrue(errorMessage(response), errorMessage(response).contains("ciphertext"))
        }
        assertNoKeyOperation()
    }

    @Test
    fun `symmetric requests still take the older data field`() = runTest {
        val encrypted = result(call(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, """{"keyId":"$SW_AES","data":"$data"}"""))
        val decrypted = result(
            call(MethodNames.LOCAL_SYMMETRIC_DECRYPT, """{"keyId":"$SW_AES","data":"${encrypted.getString("ciphertext")}"}""")
        )
        assertEquals(data, decrypted.getString("plaintext"))
    }

    // ---------------------------------------------------------------------
    // Attestation gate
    // ---------------------------------------------------------------------

    @Test
    fun `a paired desktop with stale attestation is refused before any key operation`() = runTest {
        allRequests().forEach { (method, params) ->
            val response = servedBy(PEER_STALE) { call(method, params) }
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        }
        assertNoKeyOperation()
    }

    @Test
    fun `an unreadable paired-device store is refused before any key operation`() = runTest {
        allRequests().forEach { (method, params) ->
            val response = servedBy(PEER_UNREADABLE) { call(method, params) }
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        }
        assertNoKeyOperation()
    }

    @Test
    fun `a desktop that must have a recent check is served from its ceremony until the minutes run out`() = runTest {
        mockkStatic(android.util.Base64::class)
        every { android.util.Base64.encodeToString(any(), any()) } answers { b64(firstArg()) }
        every { android.util.Base64.decode(any<String>(), any()) } answers { unb64(firstArg()) }
        val store = PairedDeviceRepository(InMemorySharedPreferences())
        store.addDevice(publicKeyHex = PEER_STORED, deviceName = "Desktop C")
        store.updateDeviceSettings(
            PEER_STORED, requireAttestationForKeyUse = true, requireAttestationForKeyAttestation = false,
            attestationGracePeriodMinutes = 5
        )
        every { pairedDevices.lookupDevice(PEER_STORED) } answers { store.lookupDevice(PEER_STORED) }
        suspend fun ask() = servedBy(PEER_STORED) { call(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS) }
        fun ceremonyCompleted(minutesAgo: Int) = store.updateDeviceIDevID(
            publicKeyHex = PEER_STORED, certificateDER = byteArrayOf(0x30, 0x00), certificateChain = null,
            trustLevel = TrustedComputingPolicy.ONBOARDED_TRUST_LEVEL, subjectDN = "CN=desk", notAfter = Long.MAX_VALUE,
            quoteVerifiedAt = System.currentTimeMillis() - minutesAgo * 60_000L
        )

        assertCleanError("never checked", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, ask())
        assertNoKeyOperation()

        ceremonyCompleted(minutesAgo = 4)
        result(ask())

        ceremonyCompleted(minutesAgo = 6)
        assertCleanError("minutes run out", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, ask())
    }

    @Test
    fun `on a connection that can make no check a recent one is served and a fresh one is refused`() = runTest {
        val store = storedDesktop(checkedMinutesAgo = 1)
        result(servedBy(PEER_STORED) { call(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS) })
        inserted.clear()

        store.setRequirements(freshCheck = true)
        allRequests().forEach { (method, params) ->
            val response = servedBy(PEER_STORED) { call(method, params) }
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        }
        assertTrue("no key-use entry: $inserted", inserted.none { it.success && it.keyId != null })
    }

    @Test
    fun `a covered operation makes one check on its connection and is served only when it verifies`() = runTest {
        val outcomes = listOf(
            AttestationHelper.AttestationResult.Verified(1L) to true,
            AttestationHelper.AttestationResult.NotVerified(1) to false,
            AttestationHelper.AttestationResult.Failure("no answer") to false
        )
        storedDesktop(checkedMinutesAgo = 6)
        outcomes.forEach { (outcome, served) ->
            allRequests().forEach { (method, params) ->
                var checks = 0
                val response = servedBy(PEER_STORED, { checks++; outcome }) { call(method, params) }
                assertEquals("$method, $outcome: one check", 1, checks)
                if (served) result(response)
                else assertCleanError("$method, $outcome", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
            }
        }
    }

    @Test
    fun `no check is made within the accepted age unless each operation needs its own`() = runTest {
        val store = storedDesktop(checkedMinutesAgo = 1)
        var checks = 0
        suspend fun ask() = servedBy(PEER_STORED, { checks++; AttestationHelper.AttestationResult.Verified(1L) }) {
            result(call(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS))
        }

        ask()
        assertEquals("within the accepted age", 0, checks)

        store.setRequirements(freshCheck = true)
        ask()
        ask()
        assertEquals("one for each operation", 2, checks)
    }

    @Test
    fun `an operation the requirements do not cover makes no check`() = runTest {
        val store = storedDesktop(checkedMinutesAgo = 6)
        var checks = 0
        val check: suspend () -> AttestationHelper.AttestationResult = {
            checks++
            AttestationHelper.AttestationResult.Failure("no answer")
        }

        store.setRequirements(forKeyUse = false, forKeyAttestation = true, freshCheck = true)
        allRequests().forEach { (method, params) -> result(servedBy(PEER_STORED, check) { call(method, params) }) }

        store.setRequirements(forKeyUse = true, forKeyAttestation = false, freshCheck = true)
        val attested = servedBy(PEER_STORED, check) { call(MethodNames.LOCAL_ATTEST_KEY, "{}") }

        assertNotEquals(ErrorCodes.DEVICE_ATTESTATION_REQUIRED, errorCode(attested))
        assertEquals(0, checks)
    }

    @Test
    fun `sign and attestKey make their check off the main thread and are refused when it fails`() = runTest {
        storedDesktop(checkedMinutesAgo = 6)
        listOf(MethodNames.LOCAL_SIGN, MethodNames.LOCAL_ATTEST_KEY).forEach { method ->
            val dispatchers = mutableListOf<Any?>()
            val response = servedBy(PEER_STORED, {
                dispatchers += currentCoroutineContext()[ContinuationInterceptor]
                AttestationHelper.AttestationResult.Failure("no answer")
            }) { call(method, "{}") }

            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
            assertEquals("$method: one check", listOf<Any?>(Dispatchers.IO), dispatchers)
        }
    }

    @Test
    fun `a check dated later than now does not count`() = runTest {
        storedDesktop(checkedMinutesAgo = -2)
        allRequests().forEach { (method, params) ->
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, servedBy(PEER_STORED) { call(method, params) })
        }
        assertNoKeyOperation()

        // It needs a check of its own, like one that is too old.
        var checks = 0
        result(
            askOn("test:first") {
                checks++
                AttestationHelper.AttestationResult.Verified(1L)
            }
        )
        assertEquals(1, checks)
    }

    @Test
    fun `operations that wait together share one check`() = runTest {
        storedDesktop(checkedMinutesAgo = 6)
        val first = HeldCheck()
        val joined = HeldCheck()

        val operations = listOf(
            async { askOn("ble", first::run) },
            async { until("the first check runs, before tcp") { first.runs == 1 }; askOn("tcp", joined::run) },
            async { until("the first check runs, before usb") { first.runs == 1 }; askOn("usb", joined::run) }
        )
        val button = async { until("the first check runs, before the button") { first.runs == 1 }; checkAgain(joined) }
        until("all four wait for the first check") { handler.desktopCheckWaitersForTest(PEER_STORED) == 4 }
        first.outcome.complete(AttestationHelper.AttestationResult.Verified(1L))

        operations.awaitAll().forEach { result(it) }
        assertEquals(AttestationHelper.AttestationResult.Verified(1L), button.await())
        assertEquals("the check that ran", 1, first.runs)
        assertEquals("the checks of those that waited for it", 0, joined.runs)

        // The check that ended is not used again.
        joined.outcome.complete(AttestationHelper.AttestationResult.NotVerified(1))
        assertCleanError("after it", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, askOn("tcp", joined::run))
        assertEquals(1, joined.runs)
    }

    @Test
    fun `operations that wait together are all refused when their check does not verify`() = runTest {
        storedDesktop(checkedMinutesAgo = 6)
        val check = HeldCheck()

        val operations = List(2) { async { askOn("test:$it", check::run) } }
        until("both operations wait for the check") { handler.desktopCheckWaitersForTest(PEER_STORED) == 2 }
        check.outcome.complete(AttestationHelper.AttestationResult.NotVerified(1))

        operations.awaitAll().forEach { assertCleanError("both", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, it) }
        assertEquals(1, check.runs)
        assertNoKeyOperation()
    }

    @Test
    fun `an operation that needs its own check joins none and lets none join`() = runTest {
        val store = storedDesktop(checkedMinutesAgo = 6)
        val shared = HeldCheck()
        val sharing = async { askOn("ble", shared::run) }
        until("the shared check runs") { shared.runs == 1 }

        store.setRequirements(freshCheck = true)
        val own = listOf(HeldCheck(), HeldCheck())
        val owning = own.map { check -> async { askOn("tcp", check::run) } }
        until("both operations run their own check") { own.all { it.runs == 1 } }
        assertEquals("only the first waits for the shared check", 1, handler.desktopCheckWaitersForTest(PEER_STORED))
        shared.outcome.complete(AttestationHelper.AttestationResult.Verified(1L))
        result(sharing.await())

        // Their checks still run: an operation that may share finds none to join.
        store.setRequirements(freshCheck = false)
        val later = HeldCheck().apply { outcome.complete(AttestationHelper.AttestationResult.Verified(1L)) }
        result(askOn("usb", later::run))
        assertEquals(1, later.runs)

        // Each of the two gets what its own check came to.
        own[0].outcome.complete(AttestationHelper.AttestationResult.NotVerified(1))
        assertCleanError("refused by its own check", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, owning[0].await())
        own[1].outcome.complete(AttestationHelper.AttestationResult.Verified(1L))
        result(owning[1].await())
    }

    @Test
    fun `a desktop removed or paired again while its check runs is not served on it`() = runTest {
        val changes = mapOf<String, (PairedDeviceRepository) -> Unit>(
            "removed" to { it.removeDevice(PEER_STORED) },
            "paired again" to {
                it.removeDevice(PEER_STORED)
                it.addDevice(publicKeyHex = PEER_STORED, deviceName = "Desktop C")
                it.setRequirements()
            }
        )
        listOf(false, true).forEach { fresh ->
            changes.forEach { (what, change) ->
                val store = storedDesktop(checkedMinutesAgo = 6)
                store.setRequirements(freshCheck = fresh)
                val check = HeldCheck()
                val operation = async { askOn("ble", check::run) }
                until("the check runs, $what, fresh $fresh") { check.runs == 1 }

                change(store)
                check.outcome.complete(AttestationHelper.AttestationResult.Verified(1L))

                assertCleanError("$what, fresh $fresh", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, operation.await())
            }
        }
        assertNoKeyOperation()
    }

    @Test
    fun `the check again button makes its own check of a desktop that needs one for each operation`() = runTest {
        val store = storedDesktop(checkedMinutesAgo = 6)
        store.setRequirements(freshCheck = true)
        val operationCheck = HeldCheck()
        val operation = async { askOn("tcp", operationCheck::run) }
        until("the operation's check runs") { operationCheck.runs == 1 }

        val buttonCheck = HeldCheck().apply { outcome.complete(AttestationHelper.AttestationResult.NotVerified(2)) }
        assertEquals(AttestationHelper.AttestationResult.NotVerified(2), checkAgain(buttonCheck))
        assertEquals(1, buttonCheck.runs)

        operationCheck.outcome.complete(AttestationHelper.AttestationResult.Verified(1L))
        result(operation.await())
    }

    @Test
    fun `a cancelled check is passed on to the button it was made for and refuses the operation that joined`() = runTest {
        storedDesktop(checkedMinutesAgo = 6)
        val check = HeldCheck()
        val button = async { runCatching { checkAgain(check) } }
        until("the button's check runs") { check.runs == 1 }
        val joined = HeldCheck()
        val operation = async { askOn("usb", joined::run) }
        until("the operation joins the button's check") { handler.desktopCheckWaitersForTest(PEER_STORED) == 2 }

        check.outcome.completeExceptionally(CancellationException("the screen was left"))

        assertTrue(button.await().exceptionOrNull() is CancellationException)
        assertCleanError("the operation", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, operation.await())
        assertEquals(0, joined.runs)
        assertNoKeyOperation()
    }

    /** What the button that checks the desktop again gets, with [check] for its own. */
    private suspend fun checkAgain(check: HeldCheck): AttestationHelper.AttestationResult =
        handler.checkDesktopNow((pairedDevices.lookupDevice(PEER_STORED) as DeviceLookup.Paired).device, check::run)

    /** A check that counts its runs and ends when the test completes [outcome]. */
    private class HeldCheck {
        val outcome = CompletableDeferred<AttestationHelper.AttestationResult>()
        private val started = AtomicInteger()
        val runs: Int get() = started.get()

        suspend fun run(): AttestationHelper.AttestationResult {
            started.incrementAndGet()
            return outcome.await()
        }
    }

    /**
     * Lets the others run until [condition] holds; fails with [what] if it never did within
     * [ThreadWait.HANG_GUARD_MILLIS] of real time. [ThreadWait.until] would park the thread the others run on.
     */
    private suspend fun until(what: String, condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(ThreadWait.HANG_GUARD_MILLIS)
        while (!condition()) {
            if (System.nanoTime() - deadline > 0) {
                throw AssertionError("$what: not within ${ThreadWait.HANG_GUARD_MILLIS} ms")
            }
            yield()
        }
    }

    /** One local.getPublicKey of [PEER_STORED] on [connection], which can make [check]. Safe to run beside another. */
    private suspend fun askOn(
        connection: String,
        check: suspend () -> AttestationHelper.AttestationResult
    ): JSONObject =
        withContext(RequestHandler.servedConnection(binding, PEER_STORED, connection, checkDesktop = check)) {
            rawCall(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS)
        }

    /** Pairs [PEER_STORED] in a real store, checked so long ago, with both requirements on and 5 minutes accepted. */
    private fun storedDesktop(checkedMinutesAgo: Int): PairedDeviceRepository {
        mockkStatic(android.util.Base64::class)
        every { android.util.Base64.encodeToString(any(), any()) } answers { b64(firstArg()) }
        every { android.util.Base64.decode(any<String>(), any()) } answers { unb64(firstArg()) }
        val store = PairedDeviceRepository(InMemorySharedPreferences())
        store.addDevice(publicKeyHex = PEER_STORED, deviceName = "Desktop C")
        store.setRequirements()
        val checkedAt = System.currentTimeMillis() - checkedMinutesAgo * 60_000L
        assertTrue(store.updateDeviceAttestation(PEER_STORED, store.pairingGeneration(PEER_STORED)!!, checkedAt))
        every { pairedDevices.lookupDevice(PEER_STORED) } answers { store.lookupDevice(PEER_STORED) }
        every { pairedDevices.pairingGeneration(PEER_STORED) } answers { store.pairingGeneration(PEER_STORED) }
        return store
    }

    private fun PairedDeviceRepository.setRequirements(
        forKeyUse: Boolean = true,
        forKeyAttestation: Boolean = true,
        freshCheck: Boolean = false
    ) = updateDeviceSettings(
        PEER_STORED, requireAttestationForKeyUse = forKeyUse, requireAttestationForKeyAttestation = forKeyAttestation,
        attestationGracePeriodMinutes = 5, freshCheckForEveryOperation = freshCheck
    )

    // Trusted computing policy: requireTrustedIDevID and requireFullAttestation

    @Test
    fun `requireTrustedIDevID refuses a desktop without a trusted IDevID`() = runTest {
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireTrustedIDevID = true)
        assertRefusedByPolicy(TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID)
    }

    @Test
    fun `requireTrustedIDevID allows a desktop whose ceremony completed`() = runTest {
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireTrustedIDevID = true)
        allRequests().forEach { (method, params) -> servedBy(PEER_ONBOARDED) { result(call(method, params)) } }
        assertTrue("no policy refusal: $inserted", policyRefusals().isEmpty())
    }

    @Test
    fun `requireFullAttestation refuses a desktop not yet onboarded`() = runTest {
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireFullAttestation = true)
        assertRefusedByPolicy(TrustedComputingPolicy.SETTING_REQUIRE_FULL_ATTESTATION)
    }

    @Test
    fun `requireFullAttestation allows a desktop whose ceremony completed`() = runTest {
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireFullAttestation = true)
        allRequests().forEach { (method, params) -> servedBy(PEER_ONBOARDED) { result(call(method, params)) } }
        assertTrue("no policy refusal: $inserted", policyRefusals().isEmpty())
    }

    @Test
    fun `with trusted computing disabled both requirements are ignored`() = runTest {
        trustedComputing = TrustedComputingSettingsData(
            enabled = false,
            requireTrustedIDevID = true,
            requireFullAttestation = true,
            trustNewDevices = false
        )
        allRequests().forEach { (method, params) -> servedBy(PEER_OK) { result(call(method, params)) } }
        assertTrue("no policy refusal: $inserted", policyRefusals().isEmpty())
    }

    /**
     * [PEER_OK], paired but never enrolled, is refused every request before
     * any key operation, each refusal audited once under [setting].
     */
    private suspend fun assertRefusedByPolicy(setting: String) {
        val requests = allRequests()
        requests.forEach { (method, params) ->
            val response = servedBy(PEER_OK) { call(method, params) }
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        }
        assertNoKeyOperation()
        val refusals = policyRefusals()
        assertEquals("$inserted", requests.size, refusals.size)
        refusals.forEach {
            assertEquals(PEER_OK, it.deviceId)
            assertTrue(it.details, JSONObject(it.details!!).getString("refusalCase") == setting)
        }
    }

    /** The audit rows of enrollment refusals, which a policy refusal writes. */
    private fun policyRefusals(): List<AuditLogEntity> =
        inserted.filter { it.operationType == AuditOperationType.DEVICE_ATTESTED && !it.success }

    /** The refusal case an enrollment refusal's audit row names. */
    private fun refusalCase(entry: AuditLogEntity): String = JSONObject(entry.details!!).getString("refusalCase")

    // The dispatch gate: the whole handler table

    @Test
    fun `under a requirement every method but the exempt ones is refused before its handler runs`() = runTest {
        // The table includes the stored-secret reads the app lock gates first;
        // unlocked, each of them reaches the onboarding gate.
        unlockAppLockForTest()
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireTrustedIDevID = true)
        val methods = handler.methodNames
        val exempt = RequestHandler.ONBOARDING_EXEMPT_METHODS
        assertTrue("every exempt method is in the table: $exempt", methods.containsAll(exempt))
        // Every method answered by a stand-in that records it ran, so a
        // method the gate lets through shows here whatever its params.
        val ran = mutableListOf<String>()
        handler = RequestHandler.withStandIns(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true),
            stubHandlers = methods.associateWith<String, suspend (Request) -> Response> { method ->
                { request ->
                    ran += method
                    Response.success(request.id, JSONObject())
                }
            },
            trustedComputingSettings = trustedComputingSource
        )
        assertEquals(methods, handler.methodNames)

        methods.forEach { method ->
            val response = call(method, "{}")
            if (method in exempt) {
                result(response)
            } else {
                assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
            }
        }

        assertEquals("only the exempt methods reach a handler", exempt.sorted(), ran.sorted())
        val refusals = policyRefusals()
        assertEquals("$inserted", methods.size - exempt.size, refusals.size)
        refusals.forEach {
            assertEquals(PEER_OK, it.deviceId)
            assertEquals(TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID, refusalCase(it))
        }
    }

    @Test
    fun `the methods the review names are in the gated table`() {
        val named = listOf(
            "sign", "generateKey", "deleteKey", "getInfo",
            MethodNames.LOCAL_PIV_SIGN, MethodNames.COSIGN_REQUEST, MethodNames.LOCAL_GENERATE_KEY,
            MethodNames.LOCAL_PIV_GENERATE_KEY, MethodNames.LOCAL_DELETE_KEY, MethodNames.LOCAL_SHARE_PUBLIC_KEY,
            MethodNames.LOCAL_SHARE_SYMMETRIC, MethodNames.LOCAL_IMPORT_SHARED_KEY, MethodNames.LOCAL_CREATE_BACKUP,
            MethodNames.LOCAL_RESTORE_BACKUP, MethodNames.LOCAL_SYNC_TRUST_STORE, MethodNames.LOCAL_SYNC_PASSWORDS,
            MethodNames.LOCAL_SET_POLICY
        )
        named.forEach { method ->
            assertTrue("$method is in the table", method in handler.methodNames)
            assertFalse("$method is not exempt", method in RequestHandler.ONBOARDING_EXEMPT_METHODS)
        }
    }

    @Test
    fun `under a requirement an unreadable paired-device store is refused`() = runTest {
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireFullAttestation = true)
        val response = servedBy(PEER_UNREADABLE) { call(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS) }
        assertCleanError("unreadable store", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        assertNoKeyOperation()
        val refusal = policyRefusals().single()
        assertEquals(PEER_UNREADABLE, refusal.deviceId)
        assertEquals(TrustedComputingPolicy.SETTING_REQUIRE_FULL_ATTESTATION, refusalCase(refusal))
    }

    @Test
    fun `under a requirement a request with no authenticated peer is refused`() = runTest {
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireTrustedIDevID = true)
        val response = rawCall(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS)
        assertCleanError("no peer", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        assertNoKeyOperation()
        val refusal = policyRefusals().single()
        assertEquals(RequestHandler.UNKNOWN_PEER, refusal.deviceId)
        assertEquals(TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID, refusalCase(refusal))
    }

    @Test
    fun `under a requirement a peer that is not paired is refused`() = runTest {
        trustedComputing = TrustedComputingSettingsData(enabled = true, requireTrustedIDevID = true)
        val response = servedBy(PEER_UNPAIRED) { call(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS) }
        assertCleanError("unpaired", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        assertEquals(PEER_UNPAIRED, policyRefusals().single().deviceId)
    }

    @Test
    fun `settings that cannot be read refuse every gated method and are audited`() = runTest {
        trustedComputingFailure = IllegalStateException("settings store locked")
        val response = servedBy(PEER_ONBOARDED) { call(MethodNames.LOCAL_GET_PUBLIC_KEY, GET_PUBLIC_KEY_PARAMS) }
        assertCleanError("unreadable settings", ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        assertNoKeyOperation()
        val refusal = policyRefusals().single()
        assertEquals(PEER_ONBOARDED, refusal.deviceId)
        assertEquals(RequestHandler.TRUSTED_COMPUTING_SETTINGS_UNREADABLE, refusalCase(refusal))
    }

    @Test
    fun `settings that cannot be read still let an exempt method through`() = runTest {
        trustedComputingFailure = IllegalStateException("settings store locked")
        result(call("ping", "{}"))
        assertTrue("no policy refusal: $inserted", policyRefusals().isEmpty())
    }

    @Test
    fun `a paired desktop with current attestation is served`() = runTest {
        allRequests().forEach { (method, params) ->
            servedBy(PEER_OK) { result(call(method, params)) }
        }
    }

    @Test
    fun `an unpaired peer is refused before any key operation`() = runTest {
        allRequests().forEach { (method, params) ->
            val response = servedBy(PEER_UNPAIRED) { call(method, params) }
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        }
        assertNoKeyOperation()
    }

    @Test
    fun `a served connection with no authenticated peer is refused before any key operation`() = runTest {
        allRequests().forEach { (method, params) ->
            val response = withContext(RequestHandler.servedConnection(binding, null, "test:anonymous")) {
                rawCall(method, params)
            }
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, response)
        }
        assertNoKeyOperation()
    }

    @Test
    fun `a request outside any session with no connected desktop is refused before any key operation`() = runTest {
        allRequests().forEach { (method, params) ->
            assertCleanError(method, ErrorCodes.DEVICE_ATTESTATION_REQUIRED, rawCall(method, params))
        }
        assertNoKeyOperation()
    }

    // ---------------------------------------------------------------------
    // Audit entries and key material
    // ---------------------------------------------------------------------

    @Test
    fun `each keystore key use writes one entry naming the key and the desktop`() = runTest {
        gatedRequests().filter { (_, params) -> JSONObject(params).getString("keyId").startsWith("hw-") }
            .forEach { (method, params) -> assertOneKeyUseEntry(method, params) }
    }

    @Test
    fun `a software hmac writes one entry naming the key and the desktop`() = runTest {
        assertOneKeyUseEntry(MethodNames.LOCAL_HMAC, """{"keyId":"$SW_HMAC_256","data":"$data"}""")
    }

    @Test
    fun `a software symmetric encrypt and decrypt each write one entry naming the key and the desktop`() = runTest {
        gatedRequests().filter { (method, params) ->
            method != MethodNames.LOCAL_HMAC && JSONObject(params).getString("keyId") == SW_AES
        }.also { assertEquals(2, it.size) }
            .forEach { (method, params) ->
                assertOneKeyUseEntry(method, params)
                // Filed under the type its row stores, as a Keystore key is.
                assertEquals(method, "secret", inserted.single { it.success && it.keyId != null }.keyType)
            }
    }

    @Test
    fun `software key material is zeroed after each AES-GCM use`() = runTest {
        val flipped = swCiphertext(unb64(data)).also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x01).toByte() }
        val requests = gatedRequests().filter { (method, params) ->
            method != MethodNames.LOCAL_HMAC && JSONObject(params).getString("keyId").startsWith("sw-")
        } + listOf(
            // A failed decrypt and a key refused for its type.
            MethodNames.LOCAL_SYMMETRIC_DECRYPT to """{"keyId":"$SW_AES","ciphertext":"${b64(flipped)}","aad":"$data"}""",
            MethodNames.LOCAL_SYMMETRIC_ENCRYPT to """{"keyId":"$SW_HMAC_256","plaintext":"$data"}"""
        )
        requests.forEach { (method, params) ->
            handedMaterial.clear()
            call(method, params)
            assertTrue("$method $params: the store handed out material", handedMaterial.isNotEmpty())
            handedMaterial.forEach { material ->
                assertTrue("$method $params: the key material is zeroed", material.all { it == 0.toByte() })
            }
        }
    }

    @Test
    fun `software key material is zeroed after each HMAC use`() = runTest {
        val requests = listOf(SW_HMAC_256, SW_HMAC_384, SW_HMAC_512).map { keyId ->
            MethodNames.LOCAL_HMAC to """{"keyId":"$keyId","data":"$data"}"""
        } + listOf(
            // A key refused for its type.
            MethodNames.LOCAL_HMAC to """{"keyId":"$SW_AES","data":"$data"}"""
        )
        requests.forEach { (method, params) ->
            handedMaterial.clear()
            call(method, params)
            assertTrue("$method $params: the store handed out material", handedMaterial.isNotEmpty())
            handedMaterial.forEach { material ->
                assertTrue("$method $params: the key material is zeroed", material.all { it == 0.toByte() })
            }
        }
    }

    @Test
    fun `a software key with an unrecognised algorithm is refused for AES and HMAC`() = runTest {
        val ciphertext = b64(swCiphertext(unb64(data)))
        fun aes(keyId: String) = listOf(
            MethodNames.LOCAL_SYMMETRIC_ENCRYPT to """{"keyId":"$keyId","plaintext":"$data"}""",
            MethodNames.LOCAL_SYMMETRIC_DECRYPT to """{"keyId":"$keyId","ciphertext":"$ciphertext"}"""
        )
        fun hmac(keyId: String) = listOf(MethodNames.LOCAL_HMAC to """{"keyId":"$keyId","data":"$data"}""")
        val requests = aes(SW_ODD_AES) + hmac(SW_ODD_HMAC) + aes(SW_ODD_NAME) + hmac(SW_ODD_NAME)
        requests.forEach { (method, params) ->
            handedMaterial.clear()
            assertCleanError("$method $params", ErrorCodes.INVALID_PARAMS, call(method, params))
            handedMaterial.forEach { material ->
                assertTrue("$method $params: the key material is zeroed", material.all { it == 0.toByte() })
            }
        }
        io.mockk.coVerify(exactly = 0) { keystore.symmetricEncrypt(any(), any(), any()) }
        io.mockk.coVerify(exactly = 0) { keystore.symmetricDecrypt(any(), any(), any()) }
        io.mockk.coVerify(exactly = 0) { keystore.computeHMACWithAlgorithm(any(), any()) }
        assertTrue("no key-use entry: $inserted", inserted.none { it.success && it.keyId != null })
    }

    @Test
    fun `getPublicKey writes one entry naming the key, the format and the desktop`() = runTest {
        listOf("der", "pem", "ssh", "cose").forEach { format ->
            assertOneKeyUseEntry(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$HW_EC","format":"$format"}""")
            val entry = inserted.single { it.success && it.keyId != null }
            assertEquals(format, "signing", entry.keyType)
            assertTrue("$format: ${entry.details}", entry.details.orEmpty().contains(format))
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /** The audit operation each key-use method records. */
    private fun operationOf(method: String): AuditOperationType = when (method) {
        MethodNames.LOCAL_DECRYPT, MethodNames.LOCAL_SYMMETRIC_DECRYPT -> AuditOperationType.DECRYPTION_REQUEST
        MethodNames.LOCAL_SYMMETRIC_ENCRYPT -> AuditOperationType.ENCRYPTION_REQUEST
        MethodNames.LOCAL_HMAC -> AuditOperationType.HMAC_REQUEST
        MethodNames.LOCAL_ECDH -> AuditOperationType.KEY_DERIVATION_REQUEST
        MethodNames.LOCAL_GET_PUBLIC_KEY -> AuditOperationType.KEY_EXPORTED
        else -> error("no key-use operation for $method")
    }

    /** [method] served for desktop A succeeds and leaves exactly one success entry for its key. */
    private suspend fun assertOneKeyUseEntry(method: String, params: String) {
        inserted.clear()
        val keyId = JSONObject(params).getString("keyId")
        servedBy(PEER_OK) { result(call(method, params)) }
        val entries = inserted.filter { it.success && it.keyId != null }
        assertEquals("$method $keyId: $inserted", 1, entries.size)
        val entry = entries.single()
        assertEquals("$method $keyId", operationOf(method), entry.operationType)
        assertEquals("$method $keyId", keyId, entry.keyId)
        assertEquals("$method $keyId", PEER_OK, entry.deviceId)
        assertEquals("$method $keyId", "Desktop A", entry.deviceName)
        val details = entry.details.orEmpty()
        listOf(data, peerKey, b64(aesMaterial), b64(RFC4231_KEY)).forEach { secret ->
            assertFalse("$method $keyId: the entry carries request or key bytes", details.contains(secret))
        }
    }

    /** A Keystore-key request and, where the method has one, a software-key request per method. */
    private fun gatedRequests(): List<Pair<String, String>> = listOf(
        MethodNames.LOCAL_DECRYPT to """{"keyId":"$HW_RSA","ciphertext":"${b64(ByteArray(256) { 5 })}"}""",
        MethodNames.LOCAL_SYMMETRIC_ENCRYPT to """{"keyId":"$HW_AES","plaintext":"$data","aad":"$data"}""",
        MethodNames.LOCAL_SYMMETRIC_ENCRYPT to """{"keyId":"$SW_AES","plaintext":"$data","aad":"$data"}""",
        MethodNames.LOCAL_SYMMETRIC_DECRYPT to """{"keyId":"$HW_AES","ciphertext":"${b64(hwCiphertext)}","aad":"$data"}""",
        MethodNames.LOCAL_SYMMETRIC_DECRYPT to """{"keyId":"$SW_AES","ciphertext":"${b64(swCiphertext(unb64(data)))}","aad":"$data"}""",
        MethodNames.LOCAL_HMAC to """{"keyId":"$HW_HMAC","data":"$data"}""",
        MethodNames.LOCAL_HMAC to """{"keyId":"$SW_HMAC_256","data":"$data"}""",
        MethodNames.LOCAL_ECDH to """{"keyId":"$HW_EC","peerPublicKey":"$peerKey"}"""
    )

    /** [gatedRequests] and local.getPublicKey. */
    private fun allRequests(): List<Pair<String, String>> =
        gatedRequests() + (MethodNames.LOCAL_GET_PUBLIC_KEY to """{"keyId":"$HW_EC","format":"der"}""")

    /** A software-key ciphertext of [plaintext] under [aesMaterial], bound to `data` as AAD. */
    private fun swCiphertext(plaintext: ByteArray): ByteArray {
        val iv = ByteArray(12) { 1 }
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesMaterial, "AES"), GCMParameterSpec(128, iv))
            updateAAD(unb64(data))
            iv + doFinal(plaintext)
        }
    }

    private fun withField(params: String, field: String, value: String): String =
        JSONObject(params).apply { put(field, value) }.toString()

    /** [response] is an error with [code], and its message carries no exception text. */
    private fun assertCleanError(what: String, code: Int, response: JSONObject) {
        assertEquals("$what: $response", code, errorCode(response))
        val message = errorMessage(response)
        listOf("Internal error", "Exception", "Illegal", "javax.", "java.").forEach { text ->
            assertFalse("$what: the message carries exception text: $message", message.contains(text))
        }
    }

    /** No Keystore or software key was touched and no key use was audited. */
    private fun assertNoKeyOperation() {
        io.mockk.coVerify(exactly = 0) { keystore.rsaDecryptWithAlgorithm(any(), any()) }
        io.mockk.coVerify(exactly = 0) { keystore.symmetricEncrypt(any(), any(), any()) }
        io.mockk.coVerify(exactly = 0) { keystore.symmetricDecrypt(any(), any(), any()) }
        io.mockk.coVerify(exactly = 0) { keystore.computeHMACWithAlgorithm(any(), any()) }
        io.mockk.coVerify(exactly = 0) { keystore.performECDH(any(), any()) }
        io.mockk.coVerify(exactly = 0) { keystore.getPublicKeyDER(any(), any(), any()) }
        io.mockk.verify(exactly = 0) { anyConstructed<SoftwareKeyStore>().get(any()) }
        assertTrue("no key-use entry: $inserted", inserted.none { it.success && it.keyId != null })
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun unb64(text: String): ByteArray = Base64.getDecoder().decode(text)

    private fun javaxGcmDecrypt(key: ByteArray, ivAndCiphertext: ByteArray, aad: ByteArray?): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, ivAndCiphertext.copyOfRange(0, 12)))
            aad?.let { updateAAD(it) }
            doFinal(ivAndCiphertext.copyOfRange(12, ivAndCiphertext.size))
        }

    private fun result(response: JSONObject): JSONObject {
        assertFalse(response.toString(), response.has("error"))
        return response.getJSONObject("result")
    }

    private fun errorCode(response: JSONObject): Int {
        assertTrue(response.toString(), response.has("error"))
        return response.getJSONObject("error").getInt("code")
    }

    private fun errorMessage(response: JSONObject): String =
        response.getJSONObject("error").getString("message")

    private fun algorithmOf(entry: AuditLogEntity): String? =
        entry.details?.let { JSONObject(it).optString("algorithm", "").ifEmpty { null } }

    /** Whether a [servedBy] block is running, so [call] keeps its peer. */
    private var served = false

    /** Runs [block] on a connection of [peer]; [check] is the check it can make there, if it can make one. */
    private suspend fun <T> servedBy(
        peer: String,
        check: (suspend () -> AttestationHelper.AttestationResult)? = null,
        block: suspend () -> T
    ): T =
        withContext(RequestHandler.servedConnection(binding, peer, "test:connection", checkDesktop = check)) {
            val outer = served
            served = true
            try {
                block()
            } finally {
                served = outer
            }
        }

    private fun device(name: String, requireAttestation: Boolean, lastAttested: Long?): PairedDeviceData =
        mockk(relaxed = true) {
            every { deviceName } returns name
            every { requireAttestationForKeyUse } returns requireAttestation
            every { lastAttestationTime } returns lastAttested
            every { attestationGracePeriodMinutes } returns 5
        }

    /** Sends [method] from the paired [PEER_OK] unless a [servedBy] block names another peer. */
    private suspend fun call(method: String, params: String): JSONObject =
        if (served) rawCall(method, params) else servedBy(PEER_OK) { rawCall(method, params) }

    /** Sends [method] with no session, as a caller outside any desktop connection. */
    private suspend fun rawCall(method: String, params: String): JSONObject {
        val request = """{"id":1,"method":"$method","params":$params}"""
        return JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
    }

    private companion object {
        const val SW_AES = "sw-aes"
        const val SW_HMAC_256 = "sw-hmac-256"
        const val SW_HMAC_384 = "sw-hmac-384"
        const val SW_HMAC_512 = "sw-hmac-512"
        const val SW_ODD_AES = "sw-odd-aes"
        const val SW_ODD_HMAC = "sw-odd-hmac"
        const val SW_ODD_NAME = "sw-odd-name"
        const val SW_SHORT_AES = "sw-short-aes"
        const val HW_AES = "hw-aes"
        const val HW_HMAC = "hw-hmac"
        const val HW_EC = "hw-ec"
        const val HW_RSA = "hw-rsa"

        const val PEER_OK = "aa01"
        const val PEER_STALE = "cc03"
        const val PEER_UNREADABLE = "dd04"
        const val PEER_UNPAIRED = "ee05"
        const val PEER_ONBOARDED = "ab07"
        const val PEER_STORED = "ac08"

        /** A local.getPublicKey request for the hardware EC key. */
        const val GET_PUBLIC_KEY_PARAMS = """{"keyId":"$HW_EC","format":"der"}"""

        // RFC 4231 test case 2.
        val RFC4231_KEY = "Jefe".toByteArray(Charsets.US_ASCII)
        val RFC4231_DATA = "what do ya want for nothing?".toByteArray(Charsets.US_ASCII)
        const val RFC4231_SHA256 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        const val RFC4231_SHA384 =
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        const val RFC4231_SHA512 =
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"

        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
