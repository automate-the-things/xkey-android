// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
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
import android.content.Intent
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.BiometricNotificationHelper
import com.automatethethings.xkey.backup.BackupStore
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.SyncCodec
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.enterprise.withNoEnterprisePolicy
import com.automatethethings.xkey.pin.PinManager
import com.automatethethings.xkey.piv.FakePivKeystore
import com.automatethethings.xkey.piv.PivCertificateKeyMismatchException
import com.automatethethings.xkey.piv.PivCertificateNotParseableException
import com.automatethethings.xkey.piv.PivKeyManager
import com.automatethethings.xkey.piv.PivSlot
import com.automatethethings.xkey.piv.PivSlotDao
import com.automatethethings.xkey.piv.PivTestCertificates
import com.automatethethings.xkey.piv.testPivKeyManager
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.ContactDao
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.sync.SyncEngine
import com.automatethethings.xkey.testing.GateScopeScanner
import com.automatethethings.xkey.testing.ReleaseMocks
import com.automatethethings.xkey.testing.unlockAppLockForTest
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.io.File
import java.security.KeyStore
import java.security.ProviderException
import java.security.cert.CertificateException
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A paired computer gets an error code and a sentence written in this
 * project. What a library, the database or the Keystore wrote into an
 * exception goes to the phone's log only.
 *
 * Each test lets a dependency throw an exception with a marker text and
 * drives the real handler: the answer has the fixed sentence and the code of
 * its method, and the marker is nowhere in it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class HandlerErrorTextTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var database: XKeyDatabase
    private lateinit var keystoreManager: KeystoreManager
    private lateinit var pairedDevices: PairedDeviceRepository
    private lateinit var keyDao: KeyDao
    private lateinit var contactDao: ContactDao
    private lateinit var keyguard: KeyguardManager
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var handler: RequestHandler

    /** The exceptions the handler passed to the log. */
    private val loggedCauses = mutableListOf<Throwable?>()

    /** Every text the handler wrote to the log. */
    private val loggedTexts = mutableListOf<String>()

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } answers { loggedTexts += secondArg<String>(); 0 }
        every { Log.e(any(), any<String>()) } answers { loggedTexts += secondArg<String>(); 0 }
        every { Log.w(any(), any<String>(), any()) } answers {
            loggedTexts += secondArg<String>()
            loggedCauses += thirdArg<Throwable?>()
            0
        }
        every { Log.e(any(), any<String>(), any()) } answers {
            loggedTexts += secondArg<String>()
            loggedCauses += thirdArg<Throwable?>()
            0
        }

        mockkStatic(Looper::class)
        every { Looper.getMainLooper() } returns mockk(relaxed = true)

        keyDao = mockk(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } returns null
        contactDao = mockk(relaxed = true)
        val policyDao = mockk<KeyPolicyDao>(relaxed = true)
        // No key has a pending deletion or a policy row.
        coEvery { policyDao.deletion(any()) } returns null
        coEvery { policyDao.policyRow(any()) } returns null
        database = mockk(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.contactDao() } returns contactDao
        every { database.keyPolicyDao() } returns policyDao
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        Dispatchers.setMain(UnconfinedTestDispatcher())

        context = mockk(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        keyguard = mockk(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns keyguard
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        pairedDevices = mockk(relaxed = true)
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.NotPaired
        every { pairedDevices.lookupDevice(PEER) } returns
            DeviceLookup.Paired(PairedDeviceData(PEER, "desk.example.com", 0L))
        every { pairedDevices.isDeviceKnown(PEER) } returns true

        keystoreManager = mockk(relaxed = true)
        // Every key here is a general key.
        every { keystoreManager.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystoreManager.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        // Main's shared ML-DSA store is per process: each test starts with none.
        PqcSoftwareKeyStore.clearSharedForTest()
        launcher = mockk(relaxed = true)
        handler = handler()
        // The app lock starts locked, and locked it refuses these requests.
        unlockAppLockForTest()
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
        Dispatchers.resetMain()
    }

    private fun handler(pinManager: PinManager? = null, pivKeyManager: PivKeyManager? = null) = RequestHandler(
        context = context,
        keystoreManager = keystoreManager,
        biometricLauncher = launcher,
        sessionAuthManager = null,
        pairedDeviceRepository = pairedDevices,
        pinManager = pinManager,
        pivKeyManager = pivKeyManager
    ).withNoEnterprisePolicy().also { it.setConnectedDevicePublicKeyHex(PEER) }

    // --- Sync ---------------------------------------------------------------

    @Test
    fun `a failed syncTrustStore answers a fixed sentence`() = runTest {
        mockkConstructor(SyncEngine::class)
        coEvery { anyConstructed<SyncEngine>().mergeCertificates(any()) } throws FAULT

        val answer = call(MethodNames.LOCAL_SYNC_TRUST_STORE, JSONObject().put("certificates", JSONArray()))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "syncTrustStore failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed syncOATH answers a fixed sentence`() = runTest {
        mockkConstructor(SyncEngine::class)
        coEvery { anyConstructed<SyncEngine>().mergeOath(any()) } throws FAULT

        val answer = call(MethodNames.LOCAL_SYNC_OATH, JSONObject().put("credentials", JSONArray()))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "syncOATH failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed syncPasswords answers a fixed sentence`() = runTest {
        mockkConstructor(SyncEngine::class)
        coEvery { anyConstructed<SyncEngine>().mergePasswords(any()) } throws FAULT

        val answer = call(MethodNames.LOCAL_SYNC_PASSWORDS, JSONObject().put("passwords", JSONArray()))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "syncPasswords failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed syncStatus answers a fixed sentence`() = runTest {
        mockkConstructor(SyncEngine::class)
        coEvery { anyConstructed<SyncEngine>().lastSyncRfc3339() } throws FAULT

        val answer = call(MethodNames.LOCAL_SYNC_STATUS, JSONObject())

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "syncStatus failed", answer)
        assertCauseLogged()
    }

    // --- Backup -------------------------------------------------------------

    @Test
    fun `a failed createBackup answers a fixed sentence`() = runTest {
        mockkConstructor(BackupStore::class)
        coEvery { anyConstructed<BackupStore>().store(any(), any()) } throws FAULT

        val answer = call(MethodNames.LOCAL_CREATE_BACKUP, JSONObject().put("backup_data", "AQID"))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "createBackup failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `createBackup still names a backup_data that is not base64`() = runTest {
        val answer = call(MethodNames.LOCAL_CREATE_BACKUP, JSONObject().put("backup_data", "not base64 !!"))

        assertFixedAnswer(ErrorCodes.INVALID_PARAMS, "Field 'backup_data' is not valid base64", answer)
    }

    @Test
    fun `a failed restoreBackup answers a fixed sentence`() = runTest {
        mockkConstructor(BackupStore::class)
        coEvery { anyConstructed<BackupStore>().load(any()) } throws FAULT

        val answer = call(MethodNames.LOCAL_RESTORE_BACKUP, JSONObject().put("backup_id", "x"))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "restoreBackup failed", answer)
        assertCauseLogged()
    }

    // --- Key sharing --------------------------------------------------------

    @Test
    fun `a failed sharePublicKey answers a fixed sentence`() = runTest {
        coEvery { contactDao.getByFingerprint(any()) } throws FAULT

        val answer = call(
            MethodNames.LOCAL_SHARE_PUBLIC_KEY,
            JSONObject().put("public_key_pem", SyncCodec.derToPem(byteArrayOf(0x30, 0x03, 0x01, 0x02, 0x03)))
        )

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "sharePublicKey failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed shareSymmetric answers a fixed sentence`() = runTest {
        emptySoftwareStore()
        every { anyConstructed<SoftwareKeyStore>().put(any()) } throws FAULT

        val answer = shareSymmetric(wrappedKey = Base64.getEncoder().encodeToString(ByteArray(16) { it.toByte() }))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "shareSymmetric failed", answer)
        assertCauseLogged()
    }

    /** Only the decoding of `wrapped_key` may answer with a [ProtocolException]'s own text. */
    @Test
    fun `a shareSymmetric whose key store throws a ProtocolException answers a fixed sentence`() = runTest {
        emptySoftwareStore()
        every { anyConstructed<SoftwareKeyStore>().put(any()) } throws ProtocolException(MARKER, FAULT)

        val answer = shareSymmetric(wrappedKey = Base64.getEncoder().encodeToString(ByteArray(16) { it.toByte() }))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "shareSymmetric failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `shareSymmetric names a wrapped_key that is not base64 and stores nothing`() = runTest {
        emptySoftwareStore()

        val answer = shareSymmetric(wrappedKey = "not base64 !!")

        assertFixedAnswer(ErrorCodes.INVALID_PARAMS, "Field 'wrapped_key' is not valid base64", answer)
        verify(exactly = 0) { anyConstructed<SoftwareKeyStore>().put(any()) }
    }

    @Test
    fun `a failed importSharedKey answers a fixed sentence`() = runTest {
        emptySoftwareStore()
        coEvery { keyDao.getByKeyId(any()) } throws FAULT

        val answer = call(MethodNames.LOCAL_IMPORT_SHARED_KEY, JSONObject().put("key_id", KEY_ID))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "importSharedKey failed", answer)
        assertCauseLogged()
    }

    private suspend fun shareSymmetric(wrappedKey: String): Response = call(
        MethodNames.LOCAL_SHARE_SYMMETRIC,
        JSONObject().put("key_id", KEY_ID).put("algorithm", "AES").put("wrapped_key", wrappedKey)
    )

    private fun emptySoftwareStore() {
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } returns false
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null
    }

    // --- Co-sign ------------------------------------------------------------

    @Test
    fun `a co-sign prompt that fails answers a fixed sentence`() = runTest {
        signingKeyExists()
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws FAULT

        val answer = cosign()

        assertFixedAnswer(ErrorCodes.BIOMETRIC_FAILED, "Co-sign not approved: not approved", answer)
        assertCauseLogged()
    }

    @Test
    fun `a co-sign that fails around its prompt answers a fixed sentence`() = runTest {
        signingKeyExists()
        every { keyguard.isKeyguardLocked } throws FAULT

        val answer = cosign()

        assertFixedAnswer(ErrorCodes.BIOMETRIC_FAILED, "Co-sign not approved", answer)
        assertCauseLogged()
    }

    @Test
    fun `a co-sign nobody answers still says so`() = runTest {
        signingKeyExists()
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } coAnswers {
            arg<(String, Intent) -> Unit>(4)("approval-1", mockk(relaxed = true))
            awaitCancellation()
        }

        val answer = cosign()

        assertFixedAnswer(
            ErrorCodes.BIOMETRIC_FAILED,
            "Co-sign not approved: no answer within 60 s",
            answer
        )
    }

    @Test
    fun `a co-signature that fails answers a fixed sentence`() = runTest {
        signingKeyExists()
        coEvery { keystoreManager.signApproved(any(), any(), any(), any()) } throws FAULT

        val answer = cosign()

        assertFixedAnswer(ErrorCodes.SIGNING_FAILED, "Co-sign failed", answer)
        assertCauseLogged()
    }

    private suspend fun cosign(): Response = call(
        MethodNames.COSIGN_REQUEST,
        JSONObject()
            .put("hash", "0123456789abcdef".repeat(4))
            .put("keyId", KEY_ID)
            .put("hashAlgorithm", "SHA-256")
            .put("from", "initiator")
    )

    private fun signingKeyExists() {
        mockkObject(BiometricNotificationHelper.Companion)
        every { BiometricNotificationHelper.intentData(any()) } returns mockk(relaxed = true)
        coEvery { keyDao.getByKeyId(KEY_ID) } returns storedKey("signing", "ES256")
        every { keystoreManager.publicKeyDERAt(any(), any()) } returns ByteArray(91) { 3 }
    }

    private fun storedKey(keyType: String, algorithm: String) = KeyEntity(
        keyId = KEY_ID,
        keyType = keyType,
        algorithm = algorithm,
        label = "",
        keySizeBits = 256,
        source = "local"
    )

    // --- PIN ----------------------------------------------------------------

    @Test
    fun `a failed pinVerify answers a fixed sentence`() = runTest {
        val pins = mockk<PinManager>()
        coEvery { pins.verifyUserPIN(any()) } throws FAULT
        handler = handler(pinManager = pins)

        val answer = call(MethodNames.LOCAL_PIN_VERIFY, JSONObject().put("pin", PIN))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "PIN verification error", answer)
        assertOnlyClassLogged()
    }

    @Test
    fun `a failed pinSet answers a fixed sentence`() = runTest {
        val pins = mockk<PinManager>()
        coEvery { pins.setUserPIN(any(), any()) } throws FAULT
        handler = handler(pinManager = pins)

        val answer = call(
            MethodNames.LOCAL_PIN_SET,
            JSONObject().put("pinType", "USER_PIN").put("soPin", OTHER_PIN).put("newPin", PIN)
        )

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "PIN set error", answer)
        assertOnlyClassLogged()
    }

    @Test
    fun `a failed pinChange answers a fixed sentence`() = runTest {
        val pins = mockk<PinManager>()
        coEvery { pins.changeUserPIN(any(), any()) } throws FAULT
        handler = handler(pinManager = pins)

        val answer = call(
            MethodNames.LOCAL_PIN_CHANGE,
            JSONObject().put("pinType", "USER_PIN").put("currentPin", OTHER_PIN).put("newPin", PIN)
        )

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "PIN change error", answer)
        assertOnlyClassLogged()
    }

    @Test
    fun `a failed pinResetLockout answers a fixed sentence`() = runTest {
        val pins = mockk<PinManager>()
        coEvery { pins.resetLockout(any()) } throws FAULT
        handler = handler(pinManager = pins)

        val answer = call(MethodNames.LOCAL_PIN_RESET_LOCKOUT, JSONObject().put("soPin", OTHER_PIN))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "Reset error", answer)
        assertOnlyClassLogged()
    }

    /** The log of a PIN request names the exception's class, and neither its text nor a PIN. */
    private fun assertOnlyClassLogged() {
        assertTrue("the exception was not logged: $loggedTexts", loggedTexts.any { "IllegalStateException" in it })
        assertTrue("an exception was passed to the log", loggedCauses.isEmpty())
        listOf(MARKER, PIN, OTHER_PIN).forEach { text ->
            assertFalse("the log holds $text", loggedTexts.any { text in it })
        }
    }

    // --- PIV ----------------------------------------------------------------

    @Test
    fun `a failed pivListSlots answers a fixed sentence`() = runTest {
        val piv = mockk<PivKeyManager>()
        coEvery { piv.listSlots() } throws FAULT
        handler = handler(pivKeyManager = piv)

        val answer = call(MethodNames.LOCAL_PIV_LIST_SLOTS, JSONObject())

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "List slots failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed pivGenerateKey answers a fixed sentence`() = runTest {
        val piv = mockk<PivKeyManager>()
        coEvery { piv.generateKey(any(), any()) } throws FAULT
        handler = handler(pivKeyManager = piv)

        val answer = call(
            MethodNames.LOCAL_PIV_GENERATE_KEY,
            JSONObject().put("slot", "9A").put("algorithm", "ES256")
        )

        assertFixedAnswer(ErrorCodes.KEY_GENERATION_FAILED, "PIV key generation failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed pivImportCert answers a fixed sentence`() = runTest {
        val piv = mockk<PivKeyManager>()
        coEvery { piv.importCertificate(any(), any()) } throws FAULT
        handler = handler(pivKeyManager = piv)

        val answer = importCertificate()

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "Certificate import failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed pivSign answers a fixed sentence`() = runTest {
        val piv = mockk<PivKeyManager>()
        coEvery { piv.sign(any(), any(), any()) } throws FAULT
        handler = handler(pivKeyManager = piv)

        val answer = call(MethodNames.LOCAL_PIV_SIGN, JSONObject().put("slot", "9A").put("data", "AQID"))

        assertFixedAnswer(ErrorCodes.PIV_SIGN_FAILED, "PIV signing failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `a failed pivGetCert answers a fixed sentence`() = runTest {
        val piv = mockk<PivKeyManager>()
        coEvery { piv.getCertificate(any()) } throws FAULT
        handler = handler(pivKeyManager = piv)

        val answer = call(MethodNames.LOCAL_PIV_GET_CERT, JSONObject().put("slot", "9A"))

        assertFixedAnswer(ErrorCodes.INTERNAL_ERROR, "Get certificate failed", answer)
        assertCauseLogged()
    }

    @Test
    fun `pivImportCert of bytes that are no certificate leaves out the parser's text`() = runTest {
        handler = handler(pivKeyManager = testPivKeyManager(slotWithKey()))

        val answer = importCertificate()

        assertFixedAnswer(ErrorCodes.INVALID_PARAMS, "Not an X.509 certificate", answer)
        assertTrue(
            "the exception was not logged: $loggedTexts",
            loggedCauses.any { it is PivCertificateNotParseableException }
        )
    }

    /**
     * [PivKeyManager] logs this refusal itself, so the handler does not log it
     * again. PivKeyManagerTest shows that log line, in `importCertificate
     * refused for its key logs one warning that names the slot`.
     */
    @Test
    fun `pivImportCert of another key's certificate says so and is not logged twice`() = runTest {
        val piv = mockk<PivKeyManager>()
        coEvery { piv.importCertificate(any(), any()) } throws
            PivCertificateKeyMismatchException(PivSlot.AUTHENTICATION)
        handler = handler(pivKeyManager = piv)

        val answer = importCertificate()

        assertFixedAnswer(
            ErrorCodes.INVALID_PARAMS,
            "Certificate public key does not match the key in PIV slot 9A (${PivSlot.AUTHENTICATION.label})",
            answer
        )
        assertFalse(
            "the refusal was logged by the handler too: $loggedTexts",
            loggedCauses.any { it is PivCertificateKeyMismatchException }
        )
    }

    @Test
    fun `pivGenerateKey of a curve the Keystore cannot create leaves out the Keystore's text`() = runTest {
        val piv = testPivKeyManager(
            slotWithKey(),
            generateKeyPair = { _, _ -> throw ProviderException(MARKER) },
            pqcStore = mockk(relaxed = true)
        )
        handler = handler(pivKeyManager = piv)

        val answer = call(
            MethodNames.LOCAL_PIV_GENERATE_KEY,
            JSONObject().put("slot", "9A").put("algorithm", "Ed25519")
        )

        assertFixedAnswer(
            ErrorCodes.FEATURE_UNAVAILABLE,
            "Ed25519 PIV keys need Android 13 secure hardware: the Keystore cannot create it",
            answer
        )
    }

    private suspend fun importCertificate(): Response = call(
        MethodNames.LOCAL_PIV_IMPORT_CERT,
        JSONObject().put("slot", "9A").put("certificate_der", NO_CERTIFICATE)
    )

    /** The rows of a PIV slot 9A whose key the Keystore holds. */
    private fun slotWithKey(): PivSlotDao {
        val slotKey = PivTestCertificates.ecKeyPair()
        FakePivKeystore(slotKey).install()
        return mockk(relaxed = true) {
            coEvery { getBySlotId("9A") } returns PivTestCertificates.slotRow(slotKey.public.encoded)
        }
    }

    // --- Sharing policy and device credential -------------------------------

    @Test
    fun `a failed prompt to share a key with all peers answers a fixed sentence`() = runTest {
        coEvery { keyDao.getByKeyId(KEY_ID) } returns storedKey("aes", "AES-256-GCM")
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } throws FAULT

        val answer = call(
            MethodNames.LOCAL_SET_KEY_POLICY,
            JSONObject().put("keyId", KEY_ID).put("shareable", true)
        )

        assertFixedAnswer(
            ErrorCodes.BIOMETRIC_FAILED,
            "Owner did not approve sharing the key with all peers",
            answer
        )
        assertCauseLogged()
    }

    @Test
    fun `storeDeviceCredential of bytes that are no certificate leaves out the parser's text`() = runTest {
        val answer = call(
            MethodNames.LOCAL_STORE_DEVICE_CREDENTIAL,
            JSONObject().put("certificate", NO_CERTIFICATE)
        )

        assertFixedAnswer(
            ErrorCodes.INVALID_PARAMS,
            "The issued credential is not a valid X.509 certificate",
            answer
        )
        assertTrue("the exception was not logged: $loggedTexts", loggedCauses.any { it is CertificateException })
    }

    @Test
    fun `storeDeviceCredential with a chain that is no certificate leaves out the parser's text`() = runTest {
        val issued = Base64.getEncoder()
            .encodeToString(PivTestCertificates.selfSigned(PivTestCertificates.ecKeyPair()))

        val answer = call(
            MethodNames.LOCAL_STORE_DEVICE_CREDENTIAL,
            JSONObject().put("certificate", issued).put("chain", JSONArray().put(NO_CERTIFICATE))
        )

        assertFixedAnswer(
            ErrorCodes.INVALID_PARAMS,
            "The issuer chain contains an invalid certificate",
            answer
        )
        assertTrue("the exception was not logged: $loggedTexts", loggedCauses.any { it is CertificateException })
    }

    // --- The source ---------------------------------------------------------

    /**
     * The behaviour tests above reach one failure per handler. This scan holds
     * for every general catch in them, also one added later.
     */
    @Test
    fun `no general catch of these handlers reads the text of its exception`() {
        val source = handlerSource()
        val offenders = FIXED_TEXT_HANDLERS.flatMap { name ->
            val blocks = generalCatches(functionSource(source, name))
            assertTrue("$name has no general catch; is the scan stale?", blocks.isNotEmpty())
            blocks.filter { (caught, block) -> readsTextOf(caught).containsMatchIn(block) }.map { name }
        }
        assertTrue(
            "these handlers read an exception's text in a general catch: $offenders. Answer a fixed " +
                "sentence, and pass the exception itself to Log.e (a PIN handler logs its class name only).",
            offenders.isEmpty()
        )
    }

    @Test
    fun `the scan finds a general catch in any spelling and says when braces do not balance`() {
        val function = """
            fun sample() {
                try { work() } catch (a: Exception) { log(a) }
                try { work() } catch (b: java.lang.Exception) { answer(b.message) }
                try { work() } catch (c: kotlin.Exception) { log(c) }
                try { work() } catch(d:Throwable){ if (x) { log(d) } }
                try { work() } catch  ( e  :  kotlin.Throwable )
                { log(e) }
                try { work() } catch (f: java.io.IOException) { log(f) }
            }
        """

        val found = generalCatches(function)

        assertEquals(
            listOf(
                "a" to "log(a)",
                "b" to "answer(b.message)",
                "c" to "log(c)",
                "d" to "if (x) { log(d) }",
                "e" to "log(e)"
            ),
            found.map { (caught, block) -> caught to block.trim() }
        )
        assertEquals(
            listOf("b"),
            found.filter { (caught, block) -> readsTextOf(caught).containsMatchIn(block) }.map { it.first }
        )

        val openCatch = assertThrows(AssertionError::class.java) {
            generalCatches("try { work() } catch (e: Exception) { if (x) { log(e) }")
        }
        assertTrue("unclear message: ${openCatch.message}", "do not balance" in openCatch.message.orEmpty())

        // The next member starts before this one is closed, or this one closes too much.
        listOf(
            "\n    private fun cut() {\n        work {\n    }\n\n    private fun next() {}\n",
            "\n    private fun cut() {\n    }\n    }\n\n    private fun next() {}\n"
        ).forEach { source ->
            val wrongCut = assertThrows(AssertionError::class.java) { functionSource(source, "cut") }
            assertTrue(
                "unclear message: ${wrongCut.message}",
                wrongCut.message.orEmpty().let { "cut" in it && "do not balance" in it }
            )
        }
    }

    /** The braces of the code count, not those of a text; the block is judged as written, strings included. */
    @Test
    fun `a brace in a string, a character or a comment does not end the block of a catch`() {
        val blocks = listOf(
            "log(\"done }\"); answer(e.message); log(\"{ next\")",
            "log(\"done }\"); answer(\"failed: \$e\"); log(\"{ next\")",
            "log(\"\"\"done }\"\"\"); answer(e.message); log(\"\"\"{ next\"\"\")",
            "log('}'); answer(e.message); log('{')",
            "/* } */ answer(e.message) /* { */",
            "log(\"only one }\"); answer(e.message)"
        )

        blocks.forEach { block ->
            val source = "\n    private fun sample() {\n        try { work() } catch (e: Exception) { $block }\n    }\n"

            val (caught, found) = generalCatches(functionSource(source, "sample")).single()

            assertEquals("the block", block, found.trim())
            assertTrue("not reported: $block", readsTextOf(caught).containsMatchIn(found))
        }
    }

    /** A line of a raw string can look like the next member of the class; only one in the code is. */
    @Test
    fun `a line of a raw string that looks like a member does not end the function`() {
        val function = " fun sample() {\n" +
            "        val text = \"\"\"\n" +
            "    private fun other() {}\n" +
            "    \"\"\"\n" +
            "        try { work(text) } catch (e: Exception) { answer(e.message) }\n" +
            "    }\n"
        val source = "\n    private$function\n    private fun next() {}\n"

        val piece = functionSource(source, "sample")

        assertEquals("the function as written", function, piece)
        val (caught, block) = generalCatches(piece).single()
        assertTrue("not reported: $block", readsTextOf(caught).containsMatchIn(block))
    }

    /** The comment of the next member is no code, so it still belongs to the piece. */
    @Test
    fun `a function ends at the next member, whatever that starts with`() {
        val function = " fun sample() {\n        work()\n    }\n"
        listOf(
            "@Synchronized\n    fun next() { try { work() } catch (e: Exception) { log(e) } }",
            "override fun next() {}",
            "var next = 1"
        ).forEach { next ->
            val piece = functionSource("\n    private$function\n    /** Next. */\n    $next\n", "sample")

            assertEquals("before: $next", "$function\n    /** Next. */", piece)
        }
    }

    /**
     * The co-sign answer contains the message of a [CosignNotApprovedException],
     * so that message has to be this project's own words. The exception of the
     * prompt is passed as the cause, for the log.
     */
    @Test
    fun `no co-sign refusal is built from the text of an exception`() {
        val throws = mainSources().flatMap { (path, text) -> cosignRefusals(text).map { path to it } }
        assertTrue("only ${throws.size} co-sign refusals found; is the scan stale?", throws.size >= 2)

        val offenders = throws.filter { (_, refusal) -> passesExceptionText(refusal) }
            .map { (path, refusal) -> "$path: ${refusal.arguments}" }
        assertTrue(
            "these co-sign refusals pass an exception's text to the peer: $offenders. Use a fixed " +
                "sentence, and pass the exception itself as the cause.",
            offenders.isEmpty()
        )
    }

    @Test
    fun `the co-sign scan finds the text of an exception in any form`() {
        fun offends(arguments: String): Boolean {
            val source = "try { ask() } catch (e: Exception) { throw CosignNotApprovedException($arguments) }"
            return passesExceptionText(cosignRefusals(source).single())
        }
        val withText = listOf(
            "e.message ?: \"not approved\", e",
            "e.localizedMessage.orEmpty()",
            "e.toString()",
            "e.stackTraceToString()",
            "\"not approved: \$e\"",
            "\"not approved: \${e}\", e",
            "\"not approved: \${e.cause}\", e",
            "\"not approved: \" + e"
        )
        val ownWords = listOf("\"not approved\", e", "\"no answer within \${timeoutMs / 1000} s\"")

        assertEquals("refusals with an exception's text", withText, withText.filter(::offends))
        assertEquals("refusals in own words", emptyList<String>(), ownWords.filter(::offends))
    }

    @Test
    fun `a parenthesis in a string, a character or a comment does not end the arguments of a co-sign refusal`() {
        val withText = listOf(
            "\"not approved :)\" + e.message",
            "\"\"\"not approved :)\"\"\" + e.message, e",
            "\"not approved :)\" + \" (\$e\"",
            "')' + e.message.orEmpty()",
            "/* :) */ e.message.orEmpty()"
        )

        val found = withText.map { arguments ->
            cosignRefusals("try { ask() } catch (e: Exception) { throw CosignNotApprovedException($arguments) }").single()
        }

        assertEquals("the arguments", withText, found.map { it.arguments })
        assertEquals("reported", withText, found.filter(::passesExceptionText).map { it.arguments })
    }

    @Test
    fun `the co-sign scan finds a refusal that is not thrown where it is built`() {
        val withText = listOf(
            "val refusal = CosignNotApprovedException(e.message.orEmpty()); throw refusal",
            "waiting.resumeWithException(CosignNotApprovedException(\"not approved: \$e\", e))",
            "return Result.failure(CosignNotApprovedException(\"not approved: \" + e))",
            "return Result.failure(com.automatethethings.xkey.protocol.CosignNotApprovedException(e.toString()))",
            "throw CosignNotApprovedException (e.message.orEmpty())"
        )
        val noRefusal = listOf(
            "class CosignNotApprovedException(message: String) : Exception(message)",
            "// throw CosignNotApprovedException(e.message)",
            "/** Answers CosignNotApprovedException(e.message). */",
            "log(\"throw CosignNotApprovedException(e.message)\")",
            "try { ask() } catch (e: CosignNotApprovedException) { log(e) }"
        )

        assertEquals(
            "refusals with an exception's text",
            withText,
            withText.filter { statement ->
                val refusals = cosignRefusals("try { ask() } catch (e: Exception) { $statement }")
                refusals.size == 1 && refusals.all(::passesExceptionText)
            }
        )
        assertEquals("no refusal is built", emptyList<String>(), noRefusal.filter { cosignRefusals(it).isNotEmpty() })
    }

    /**
     * One construction of a [CosignNotApprovedException], thrown there or not:
     * its arguments, and the names its file gives to caught exceptions. Only
     * what stands inside the parentheses is judged: a text put together before
     * the call and passed by name is not seen.
     */
    private class CosignRefusal(val arguments: String, val caughtNames: Set<String>)

    /** The refusals built in the code of [source], with their arguments as written. */
    private fun cosignRefusals(source: String): List<CosignRefusal> {
        if (COSIGN_EXCEPTION !in source) return emptyList()
        val code = GateScopeScanner.codeOf(source)
        val caughtNames = CAUGHT_NAME.findAll(source).map { it.groupValues[1] }.toSet()
        return COSIGN_REFUSAL.findAll(code).map { match ->
            val start = match.range.last + 1
            CosignRefusal(source.substring(start, closingIndex(code, start, '(', ')')), caughtNames)
        }.toList()
    }

    private fun passesExceptionText(refusal: CosignRefusal): Boolean =
        EXCEPTION_TEXT.containsMatchIn(refusal.arguments) || refusal.caughtNames.any { caught ->
            // The exception in a template, or appended to a text.
            Regex("""[$]$caught\b|[$]\{[^}]*\b$caught\b|\+\s*$caught\b""").containsMatchIn(refusal.arguments)
        }

    /** Each main Kotlin source as (path under the xkey package, text). */
    private fun mainSources(): List<Pair<String, String>> {
        val path = "src/main/kotlin/com/automatethethings/xkey"
        val root = listOf(File(path), File("app/$path")).firstOrNull { it.isDirectory }
            ?: error("$path not found from ${File(".").absolutePath}")
        return root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .map { it.relativeTo(root).invariantSeparatorsPath to it.readText() }
            .toList()
    }

    private fun handlerSource(): String {
        val path = "src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt"
        val file = listOf(File(path), File("app/$path")).firstOrNull { it.isFile }
            ?: error("$path not found from ${File(".").absolutePath}")
        return file.readText()
    }

    /**
     * The member function [name] as written, up to the next member of the class.
     * That member is looked for in the code only, so its comment is still part
     * of the piece, and a line of a string is never taken for a member.
     */
    private fun functionSource(source: String, name: String): String {
        val start = source.indexOf(" fun $name(")
        assertTrue("$name is gone; is the scan stale?", start >= 0)
        val end = NEXT_MEMBER.find(GateScopeScanner.codeOf(source), start)?.range?.first ?: source.length
        val piece = source.substring(start, end)
        val code = GateScopeScanner.codeOf(piece)
        assertEquals(
            "the braces of $name do not balance: the scan cut it at the wrong place",
            code.count { it == '{' },
            code.count { it == '}' }
        )
        return piece
    }

    /** Each `catch` of [Exception] or [Throwable] in the code of [function]: the caught name and the block as written. */
    private fun generalCatches(function: String): List<Pair<String, String>> {
        val code = GateScopeScanner.codeOf(function)
        return GENERAL_CATCH.findAll(code).map { match ->
            val start = match.range.last + 1
            match.groupValues[1] to function.substring(start, closingIndex(code, start, '{', '}'))
        }.toList()
    }

    /** Where the [close] is that ends what an [open] just before [start] began, in a [text] of code only. */
    private fun closingIndex(text: String, start: Int, open: Char, close: Char): Int {
        var depth = 1
        for (index in start until text.length) {
            when (text[index]) {
                open -> depth++
                close -> depth--
            }
            if (depth == 0) return index
        }
        throw AssertionError("the '$open' and '$close' do not balance after: ${text.substring(start).take(80)}")
    }

    /** `e.message`, `e.localizedMessage`, `e.toString()`, `$e` and the like, for a caught `e`. */
    private fun readsTextOf(caught: String) =
        Regex("""\b$caught\??\.(message|localizedMessage|cause|toString|stackTraceToString)\b|\$$caught\b|\$\{$caught}""")

    // --- Helpers ------------------------------------------------------------

    /** The handler's answer to [method], as one arriving on [PEER]'s served connection. */
    private suspend fun call(method: String, params: JSONObject): Response = Response.fromJson(
        com.automatethethings.xkey.remote.SharePermissionLedger.withReplyScope {
            withContext(RequestHandler.servedConnection(SessionBindingProvider { null }, PEER, "test:connection")) {
                handler.handleRawRequest(Request(id = 7, method = method, params = params).toJson())
            }
        }
    )

    private fun assertFixedAnswer(code: Int, sentence: String, answer: Response) {
        val whole = String(answer.toJson(), Charsets.UTF_8)
        assertFalse("the answer carries the text of an exception: $whole", whole.contains(MARKER))
        assertEquals(sentence, answer.error?.message)
        assertEquals(code, answer.error?.code)
    }

    /**
     * The exception itself is in the phone's log, perhaps as the cause of
     * another: a coroutine may rethrow a copy that names the first one.
     */
    private fun assertCauseLogged() = assertTrue(
        "the exception was not logged: $loggedTexts",
        loggedCauses.any { logged -> generateSequence(logged) { it.cause }.any { it === FAULT } }
    )

    private companion object {
        const val PEER = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"
        const val MARKER = "marker-7f3a in table x"
        val FAULT = IllegalStateException(MARKER)
        const val KEY_ID = "key-1"
        const val PIN = "482915"
        const val OTHER_PIN = "73920164"

        /** The base64 form of "not a certificate". */
        const val NO_CERTIFICATE = "bm90IGEgY2VydGlmaWNhdGU="

        val GENERAL_CATCH =
            Regex("""catch\s*\(\s*(\w+)\s*:\s*(?:java\.lang\.|kotlin\.)?(?:Exception|Throwable)\s*\)\s*\{""")
        val CAUGHT_NAME = Regex("""catch\s*\(\s*(\w+)\s*:""")
        const val COSIGN_EXCEPTION = "CosignNotApprovedException"

        /** The constructor call, thrown or not; the declaration of the class is none. */
        val COSIGN_REFUSAL = Regex("""(?<!\bclass\s{1,9})\b$COSIGN_EXCEPTION\s*\(""")
        val EXCEPTION_TEXT = Regex("""\.(?:message|localizedMessage)\b|\b(?:toString|stackTraceToString)\(\)""")

        /** The line that starts a member of the class, in code whose strings and comments are blank. */
        val NEXT_MEMBER = Regex("""\n    [A-Za-z@]""")

        /**
         * The handlers that answer a fixed sentence for an exception they do
         * not know. The scan covers only the functions named here: add a new
         * handler with a general catch to this list.
         */
        val FIXED_TEXT_HANDLERS = listOf(
            "handleSyncTrustStore",
            "auditedInboundSync",
            "handleSyncStatus",
            "handleCreateBackup",
            "handleRestoreBackup",
            "handleSharePublicKey",
            "handleShareSymmetric",
            "handleImportSharedKey",
            "handleCosignRequest",
            "handlePinVerify",
            "handlePinSet",
            "handlePinChange",
            "handlePinResetLockout",
            "handlePivListSlots",
            "handlePivGenerateKey",
            "handlePivImportCert",
            "handlePivSign",
            "handlePivGetCert",
            "handleLocalSetKeyPolicy",
            "handleLocalStoreDeviceCredential"
        )
    }
}
