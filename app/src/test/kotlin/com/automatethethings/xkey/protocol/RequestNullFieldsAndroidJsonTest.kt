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
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.SoftwareKey
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.SyncCodec
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.enterprise.withNoEnterprisePolicy
import com.automatethethings.xkey.oath.OathCredentialDao
import com.automatethethings.xkey.oath.OathCredentialEntity
import com.automatethethings.xkey.oath.OathSecretManager
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.piv.PivAlgorithm
import com.automatethethings.xkey.piv.PivKeyManager
import com.automatethethings.xkey.piv.PivSlot
import com.automatethethings.xkey.piv.PivSlotInfo
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.ContactDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.ContactEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.Called
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import io.mockk.verify
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A JSON null in a text field of a request counts as a field that was left
 * out. The requests are read through Android's own `org.json`, whose
 * `optString` gives the text "null" for a JSON null; the plain JVM tests use
 * another implementation, which gives the default.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class RequestNullFieldsAndroidJsonTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private val database = mockk<XKeyDatabase>(relaxed = true)
    private val oathDao = mockk<OathCredentialDao>(relaxed = true)
    private val keystoreManager = mockk<KeystoreManager>(relaxed = true)
    private val pinManager = mockk<PinManager>(relaxed = true)
    private val pivKeyManager = mockk<PivKeyManager>()
    private val keyDao = mockk<KeyDao>(relaxed = true)
    private val contactDao = mockk<ContactDao>(relaxed = true)
    private val keyPolicyDao = mockk<KeyPolicyDao>(relaxed = true)
    private val audited = mutableListOf<AuditLogEntity>()
    private val oathInserted = mutableListOf<OathCredentialEntity>()

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database
        every { database.oathCredentialDao() } returns oathDao
        coEvery { oathDao.insert(any()) } answers { oathInserted += firstArg<OathCredentialEntity>(); 1L }

        every { database.keyDao() } returns keyDao
        coEvery { keyDao.getByKeyId(any()) } returns null
        every { database.contactDao() } returns contactDao
        coEvery { contactDao.getByFingerprint(any()) } returns null
        // No key's delete is pending: a relaxed DAO would report one.
        every { database.keyPolicyDao() } returns keyPolicyDao
        coEvery { keyPolicyDao.deletion(any()) } returns null
        coEvery { keyPolicyDao.policyRow(any()) } returns null

        // No Keystore key holds an id.
        every { keystoreManager.getPublicKeyPEM(any(), any(), any()) } returns null
        every { keystoreManager.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystoreManager.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        PqcSoftwareKeyStore.clearSharedForTest()

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val auditDao = mockk<AuditLogDao>(relaxed = true)
        coEvery { auditDao.insert(any()) } answers {
            audited += firstArg<AuditLogEntity>()
            audited.size.toLong()
        }
        holder<AuditLogDao>("daoRef").set(auditDao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        handler = RequestHandler(
            context = context,
            keystoreManager = keystoreManager,
            biometricLauncher = null,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices(),
            pinManager = pinManager,
            pivKeyManager = pivKeyManager
        ).withNoEnterprisePolicy()
        // The app lock starts locked, and locked it refuses these requests.
        unlockAppLockForTest()
    }

    /** Key use is served only to a paired peer; [PEER] is paired with no attestation required. */
    private fun pairedDevices(): PairedDeviceRepository {
        val repo = mockk<PairedDeviceRepository>(relaxed = true)
        every { repo.lookupDevice(PEER) } returns DeviceLookup.Paired(
            mockk(relaxed = true) { every { requireAttestationForKeyUse } returns false }
        )
        every { repo.isDeviceKnown(PEER) } returns true
        return repo
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        Dispatchers.resetMain()
        PqcSoftwareKeyStore.clearSharedForTest()
    }

    @Test
    fun `the parser under test is Android's`() = assertParserIsAndroids()

    // -----------------------------------------------------------------
    // OATH
    // -----------------------------------------------------------------

    @Test
    fun `oathAdd with a null secret, name or account_name is refused and stores nothing`() = runTest {
        oathSecretsPassThrough()
        for (field in listOf("secret", "name", "account_name")) {
            val response = oathAdd(mapOf(field to null))
            assertRefused(field, "Missing required credential fields", response)
        }
        assertTrue(oathInserted.isEmpty())
    }

    @Test
    fun `oathAdd with a null issuer, type and algorithm stores what leaving them out stores`() = runTest {
        oathSecretsPassThrough()
        for (extra in listOf(emptyMap(), mapOf("issuer" to null), mapOf("type" to null), mapOf("algorithm" to null))) {
            val response = oathAdd(extra)
            assertTrue("$extra: $response", response.has("result"))
        }

        assertEquals(4, oathInserted.size)
        for (stored in oathInserted) {
            assertNull(stored.issuer)
            assertEquals("alice", stored.accountName)
            assertEquals("TOTP", stored.oathType)
            assertEquals("SHA1", stored.algorithm)
        }
    }

    @Test
    fun `oathGenerate and oathRemove report a null credential_id as missing`() = runTest {
        oathSecretsPassThrough()
        for (method in listOf(MethodNames.LOCAL_OATH_GENERATE, MethodNames.LOCAL_OATH_REMOVE)) {
            assertRefused(method, "Missing credential_id", call(method, """{"credential_id":null}"""))
        }
        coVerify(exactly = 0) { oathDao.getByOathId(any()) }
    }

    /** OathSecretManager opens the AndroidKeyStore when it is built. */
    private fun oathSecretsPassThrough() {
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance(any<String>()) } returns mockk(relaxed = true)
        mockkConstructor(OathSecretManager::class)
        every { anyConstructed<OathSecretManager>().encryptSecret(any()) } answers { firstArg() }
    }

    private suspend fun oathAdd(fields: Map<String, String?>): JSONObject {
        val credential = JSONObject(mapOf("name" to "chosen", "account_name" to "alice", "secret" to "JBSWY3DPEHPK3PXP"))
        for ((name, value) in fields) credential.put(name, value ?: JSONObject.NULL)
        return call(MethodNames.LOCAL_OATH_ADD, JSONObject().put("credential", credential).toString())
    }

    // -----------------------------------------------------------------
    // Key ids: the deleted-key gate and local.deleteKey
    // -----------------------------------------------------------------

    @Test
    fun `a null key id beside a named one is no key id for the deleted-key gate`() = runTest {
        noSoftwareKeys()
        call(MethodNames.LOCAL_IMPORT_SHARED_KEY, """{"keyId":null,"credentialId":null,"key_id":"k2"}""")

        coVerify { keyPolicyDao.deletion("k2") }
        coVerify(exactly = 0) { keyPolicyDao.deletion("null") }
    }

    @Test
    fun `deleteKey with a null keyId deletes the key that credentialId names`() = runTest {
        // A key of the KMS daemon is a reference: its delete reads no local key store.
        coEvery { keyDao.getByKeyId("cred-1") } returns
            KeyEntity(keyId = "cred-1", keyType = KeyTypes.SIGNING, algorithm = "ES256", label = "", keySizeBits = 256, source = "xkmsd")

        // The store's transaction runs inline: a mock database has no
        // transaction executor, so withTransaction would never return.
        mockkObject(KeyPolicyStore.Companion)
        every { KeyPolicyStore.of(any(), any(), any()) } returns KeyPolicyStore(
            keyPolicyDao,
            object : KeyPolicyStore.Transactor {
                override suspend fun <T> run(block: suspend () -> T): T = block()
            },
            ConcurrentHashMap()
        )
        coEvery { keyPolicyDao.keyInstance("cred-1") } returns 0L
        coEvery { keyPolicyDao.deleteKey("cred-1") } returns 1

        val response = call(MethodNames.LOCAL_DELETE_KEY, """{"keyId":null,"credentialId":"cred-1"}""")

        assertTrue("$response", response.getJSONObject("result").getBoolean("deleted"))
        coVerify(exactly = 1) { keyPolicyDao.deleteKey("cred-1") }
        coVerify(exactly = 0) { keyDao.getByKeyId("null") }
    }

    @Test
    fun `deleteKey with a null keyId and credentialId is refused`() = runTest {
        val response = call(MethodNames.LOCAL_DELETE_KEY, """{"keyId":null,"credentialId":null}""")

        assertRefused("keyId", "Missing 'keyId' parameter", response)
        coVerify(exactly = 0) { keyDao.getByKeyId(any()) }
    }

    // -----------------------------------------------------------------
    // Key sharing
    // -----------------------------------------------------------------

    @Test
    fun `sharePublicKey with a null public_key_pem is refused`() = runTest {
        val response = call(MethodNames.LOCAL_SHARE_PUBLIC_KEY, """{"public_key_pem":null}""")

        assertRefused("public_key_pem", "Missing public_key_pem", response)
        coVerify(exactly = 0) { contactDao.insert(any()) }
    }

    @Test
    fun `sharePublicKey with null names stores what leaving them out stores`() = runTest {
        val stored = mutableListOf<ContactEntity>()
        coEvery { contactDao.insert(any()) } answers { stored += firstArg<ContactEntity>(); 1L }
        val der = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().public.encoded
        val base64 = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der)
        val params = JSONObject().put("public_key_pem", "-----BEGIN PUBLIC KEY-----\n$base64\n-----END PUBLIC KEY-----\n")
        for (field in listOf("key_id", "label", "algorithm", "backend")) params.put(field, JSONObject.NULL)

        val response = call(MethodNames.LOCAL_SHARE_PUBLIC_KEY, params.toString())

        assertTrue(response.toString(), response.has("result"))
        assertEquals(SyncCodec.sha256Hex(der), response.getJSONObject("result").getString("import_id"))
        val contact = stored.single()
        assertEquals("shared-key", contact.name)
        assertEquals("unknown", contact.algorithm)
        assertNull(contact.notes)
    }

    @Test
    fun `shareSymmetric with a null wrapped_key is refused and stores nothing`() = runTest {
        noSoftwareKeys()

        val response = call(MethodNames.LOCAL_SHARE_SYMMETRIC, """{"wrapped_key":null,"key_id":"k1"}""")

        assertRefused("wrapped_key", "Missing wrapped_key", response)
        verify(exactly = 0) { anyConstructed<SoftwareKeyStore>().put(any()) }
    }

    @Test
    fun `shareSymmetric with null names stores what leaving them out stores`() = runTest {
        noSoftwareKeys()
        val stored = mutableListOf<SoftwareKey>()
        every { anyConstructed<SoftwareKeyStore>().put(any()) } answers { stored += firstArg<SoftwareKey>() }
        val wrapped = Base64.getEncoder().encodeToString(ByteArray(32) { 7 })

        val named = call(
            MethodNames.LOCAL_SHARE_SYMMETRIC,
            """{"wrapped_key":"$wrapped","label":null,"key_id":"k1","algorithm":null}"""
        )
        val unnamed = call(
            MethodNames.LOCAL_SHARE_SYMMETRIC,
            """{"wrapped_key":"$wrapped","label":null,"key_id":null}"""
        )

        assertEquals(named.toString(), "k1", named.getJSONObject("result").getString("import_id"))
        val generated = unnamed.getJSONObject("result").getString("import_id")
        assertTrue(generated, generated.startsWith("shared-sym-"))
        assertEquals(listOf("k1", generated), stored.map { it.keyId })
        assertEquals(listOf("AES", "AES"), stored.map { it.algorithm })
    }

    @Test
    fun `importSharedKey with a null key_id is refused`() = runTest {
        val response = call(MethodNames.LOCAL_IMPORT_SHARED_KEY, """{"key_id":null}""")

        assertRefused("key_id", "Missing key_id", response)
    }

    /** A software key store that holds nothing; building one opens the AndroidKeyStore. */
    private fun noSoftwareKeys() {
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } returns false
        every { anyConstructed<SoftwareKeyStore>().put(any()) } just runs
    }

    // -----------------------------------------------------------------
    // Co-signing
    // -----------------------------------------------------------------

    @Test
    fun `cosignRequest with a null hash is refused`() = runTest {
        val response = call(MethodNames.COSIGN_REQUEST, """{"hash":null}""")

        assertRefused("hash", "Missing content hash", response)
    }

    /** The request passes every check up to the owner's prompt, which this handler has none of. */
    @Test
    fun `cosignRequest with a null hashAlgorithm and keyId takes SHA-256 and the phone's own choice of key`() = runTest {
        coEvery { keyDao.getAll() } returns
            listOf(KeyEntity(keyId = "sign-1", keyType = KeyTypes.SIGNING, algorithm = "ES256", label = "", keySizeBits = 256, source = "local"))
        val hash = "ab".repeat(32)

        for (nulls in listOf(""""hashAlgorithm":null""", """"keyId":null""")) {
            val response = call(MethodNames.COSIGN_REQUEST, """{"hash":"$hash",$nulls}""")
            assertRefused(
                nulls,
                "Co-signing needs the owner's approval and no prompt is available",
                response,
                ErrorCodes.BIOMETRIC_FAILED
            )
        }
        coVerify(exactly = 0) { keyDao.getByKeyId(any()) }
    }

    @Test
    fun `cosignResponse with a null signature or keyFingerprint is refused`() = runTest {
        for (params in listOf(
            """{"signature":null,"keyFingerprint":"ab"}""",
            """{"signature":"ab","keyFingerprint":null}"""
        )) {
            assertRefused(params, "Missing signature or fingerprint", call(MethodNames.COSIGN_RESPONSE, params))
        }
    }

    // -----------------------------------------------------------------
    // PIN
    // -----------------------------------------------------------------

    @Test
    fun `a null pin, newPin or soPin never reaches the PIN manager`() = runTest {
        assertRefused(
            "verify", "PIN is required",
            call(MethodNames.LOCAL_PIN_VERIFY, """{"pin":null}"""), ErrorCodes.PIN_REQUIRED
        )
        assertRefused(
            "set newPin", "New PIN is required",
            call(MethodNames.LOCAL_PIN_SET, """{"pinType":"SO_PIN","newPin":null}""")
        )
        assertRefused(
            "set soPin", "SO PIN required to set User PIN",
            call(MethodNames.LOCAL_PIN_SET, """{"pinType":"USER_PIN","newPin":"$NEW_PIN","soPin":null}"""),
            ErrorCodes.PIN_REQUIRED
        )
        assertRefused(
            "change newPin", "New PIN required",
            call(MethodNames.LOCAL_PIN_CHANGE, """{"pinType":"USER_PIN","currentPin":"$PIN","newPin":null}""")
        )
        assertRefused(
            "change currentPin", "Current PIN required",
            call(MethodNames.LOCAL_PIN_CHANGE, """{"pinType":"USER_PIN","currentPin":null,"newPin":"$NEW_PIN"}"""),
            ErrorCodes.PIN_REQUIRED
        )
        assertRefused(
            "reset soPin", "SO PIN required",
            call(MethodNames.LOCAL_PIN_RESET_LOCKOUT, """{"soPin":null}"""), ErrorCodes.PIN_REQUIRED
        )
        verify { pinManager wasNot Called }
    }

    @Test
    fun `a null currentPin sets the first SO PIN`() = runTest {
        val response = call(MethodNames.LOCAL_PIN_SET, """{"pinType":"SO_PIN","currentPin":null,"newPin":"$NEW_PIN"}""")

        assertTrue(response.toString(), response.has("result"))
        coVerify { pinManager.setSOPIN(null, NEW_PIN) }
    }

    @Test
    fun `a null pinType verifies the user PIN and is refused where one must be named`() = runTest {
        coEvery { pinManager.verifyUserPIN(PIN) } returns true

        val verified = call(MethodNames.LOCAL_PIN_VERIFY, """{"pin":"$PIN","pinType":null}""")
        assertTrue(verified.toString(), verified.has("result"))

        val set = call(MethodNames.LOCAL_PIN_SET, """{"pinType":null,"newPin":"$NEW_PIN"}""")
        assertRefused("set", "Invalid pinType: ", set)
        val change = call(MethodNames.LOCAL_PIN_CHANGE, """{"pinType":null,"currentPin":"$PIN","newPin":"$NEW_PIN"}""")
        assertRefused("change", "Invalid pinType: ", change)
    }

    // -----------------------------------------------------------------
    // PIV
    // -----------------------------------------------------------------

    @Test
    fun `pivSign with null data is refused and signs nothing`() = runTest {
        val response = call(MethodNames.LOCAL_PIV_SIGN, """{"slot":"9A","data":null}""")

        assertRefused("data", "Data is required", response)
        coVerify(exactly = 0) { pivKeyManager.sign(any(), any(), any()) }
    }

    @Test
    fun `pivSign with a null algorithm signs with the slot's own`() = runTest {
        coEvery { pivKeyManager.sign(any(), any(), any()) } returns ByteArray(64)

        val response = call(MethodNames.LOCAL_PIV_SIGN, """{"slot":"9A","data":"AAEC","algorithm":null}""")

        assertTrue(response.toString(), response.has("result"))
        coVerify(exactly = 1) { pivKeyManager.sign(PivSlot.AUTHENTICATION, any(), isNull()) }
    }

    @Test
    fun `pivGenerateKey with a null algorithm makes an ES256 key`() = runTest {
        coEvery { pivKeyManager.generateKey(any(), any()) } returns
            PivSlotInfo(PivSlot.AUTHENTICATION, PivAlgorithm.ES256, true, false, null, null, null, 0)

        val response = call(MethodNames.LOCAL_PIV_GENERATE_KEY, """{"slot":"9A","algorithm":null}""")

        assertTrue(response.toString(), response.has("result"))
        coVerify(exactly = 1) { pivKeyManager.generateKey(PivSlot.AUTHENTICATION, PivAlgorithm.ES256) }
    }

    @Test
    fun `pivImportCert reads slotId and certificate past a null slot and certificate_der`() = runTest {
        val imported = mutableListOf<ByteArray>()
        coEvery { pivKeyManager.importCertificate(PivSlot.AUTHENTICATION, any()) } answers { imported += secondArg<ByteArray>() }

        for (params in listOf(
            """{"slot":null,"slotId":"9A","certificate":"AAEC"}""",
            """{"slot":"9A","certificate_der":null,"certificate":"AAEC"}"""
        )) {
            val response = call(MethodNames.LOCAL_PIV_IMPORT_CERT, params)
            assertTrue("$params: $response", response.has("result"))
        }
        assertEquals(listOf(listOf<Byte>(0, 1, 2), listOf<Byte>(0, 1, 2)), imported.map { it.toList() })

        assertRefused(
            "certificate", "Certificate is required",
            call(MethodNames.LOCAL_PIV_IMPORT_CERT, """{"slot":"9A","certificate_der":null,"certificate":null}""")
        )
    }

    // -----------------------------------------------------------------
    // The one way to read a text field
    // -----------------------------------------------------------------

    @Test
    fun `Handler reads no text field with optString`() {
        val rel = "src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt"
        val source = listOf(File(rel), File("app/$rel")).firstOrNull { it.isFile }
            ?: error("$rel not found from ${File(".").absolutePath}")
        val found = source.readLines().withIndex()
            .filter { "optString(" in it.value }
            .map { "${it.index + 1}: ${it.value.trim()}" }
        assertTrue(
            "optString reads a JSON null as the text \"null\"; use getStringOrNull and a default:\n" + found.joinToString("\n"),
            found.isEmpty()
        )
    }

    // -----------------------------------------------------------------

    private fun assertRefused(
        what: String,
        message: String,
        response: JSONObject,
        code: Int = ErrorCodes.INVALID_PARAMS
    ) {
        assertFalse("$what: $response", response.has("result"))
        val error = response.getJSONObject("error")
        assertEquals("$what: $response", code, error.getInt("code"))
        assertEquals(what, message, error.getString("message"))
    }

    private suspend fun call(method: String, params: String): JSONObject {
        // Every test goes through here: it means nothing with another parser.
        assertParserIsAndroids()
        val request = """{"id":1,"method":"$method","params":$params}"""
        val binding = SessionBindingProvider { SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0)) }
        val raw = withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            handler.handleRawRequest(request.toByteArray(Charsets.UTF_8))
        }
        return JSONObject(String(raw, Charsets.UTF_8))
    }

    /** Android's JSONException is a checked exception; the other one is not. */
    private fun assertParserIsAndroids() {
        assertFalse(RuntimeException::class.java.isAssignableFrom(JSONException::class.java))
        assertEquals("null", JSONObject("""{"a":null}""").optString("a", ""))
    }

    private companion object {
        const val PEER = "aa01"
        const val PIN = "12345678"
        const val NEW_PIN = "87654321"
    }
}
