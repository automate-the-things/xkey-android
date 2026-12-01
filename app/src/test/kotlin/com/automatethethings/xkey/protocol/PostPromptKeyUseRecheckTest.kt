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
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.BiometricRequiredException
import com.automatethethings.xkey.crypto.DecryptResult
import com.automatethethings.xkey.crypto.HmacResult
import com.automatethethings.xkey.crypto.KeystoreCapabilities
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.MlDsaParameterSet
import com.automatethethings.xkey.crypto.SoftwareKey
import com.automatethethings.xkey.crypto.SoftwareKeyOps
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.BiometricAuthMode
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.KeyPolicyEntity
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A decrypt, symmetric encrypt or decrypt, HMAC or key agreement whose key
 * needed a prompt releases its result only through the one check after the
 * prompt ([releasedAfterPrompt]).
 *
 * The key's window expired, so its first use asks for the owner; the prompt
 * waits for the owner holding nothing of the key. A sharing edit (the key's
 * policy narrowed to private) or the key's deletion can commit meanwhile;
 * the result made after the prompt is never answered to the peer then, and
 * its bytes are wiped. Each fake prompt below applies the edit, then returns.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PostPromptKeyUseRecheckTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher

    private val rows = mutableMapOf<String, KeyEntity>()
    private val policyRows = mutableMapOf<String, KeyPolicyEntity>()

    /** Whether this peer holds a grant for a Selected Peers key. */
    @Volatile private var granted = true

    /**
     * Whether the paired-device store reads this peer back as paired. Only
     * the co-sign gate reads it; the other paths keep the store's default
     * of no known device, as they ran before the co-sign cases.
     */
    @Volatile private var peerKnown = false

    /** Every secret the key use made, to check it is wiped on a refusal. */
    private val made = mutableListOf<ByteArray>()

    /** True once the prompt succeeded; the key refuses silent use until then. */
    private var authenticated = false
    private var prompts = 0

    /** The edit the open prompt commits before it returns. */
    private var whilePromptOpen: () -> Unit = {}

    /**
     * The edit that commits once a key's operation, run after its prompt, has
     * made its result (recorded in [made]) and before the handler releases it:
     * the result exists, so only the check after the prompt can refuse it.
     */
    private var afterOperation: () -> Unit = {}

    /**
     * The edit a software key's use commits after its user check, while the
     * key is in use: its usage record runs it, after the output is made and
     * before the response is.
     */
    private var whileKeyInUse: () -> Unit = {}
    private var editedWhileInUse = false

    /** The edit that commits while a key use's audit entry is written. */
    private var whileAuditWritten: () -> Unit = {}

    /** How many usage records the key uses wrote, and the audit entries written. */
    private var usageRecords = 0
    private val auditRows = mutableListOf<AuditLogEntity>()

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
        coEvery { keyDao.getByKeyId(any()) } answers { rows[firstArg()] }
        coEvery { keyDao.recordUsage(any(), any()) } answers {
            usageRecords++
            whileKeyInUse()
            editedWhileInUse = true
        }
        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } answers { policyRows[firstArg()] }
        val grants = mockk<KeySharingPolicyDao>(relaxed = true)
        coEvery { grants.isPeerGranted(any(), PEER) } answers { granted }
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns policies
        every { database.keySharingPolicyDao() } returns grants
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        mockkObject(KeystoreCapabilities)
        every { KeystoreCapabilities.supportsEcdh(any()) } returns true

        Dispatchers.setMain(UnconfinedTestDispatcher())

        val auditDao = mockk<AuditLogDao>(relaxed = true)
        coEvery { auditDao.insert(any()) } answers {
            auditRows += firstArg<AuditLogEntity>()
            whileAuditWritten()
            auditRows.size.toLong()
        }
        holder<AuditLogDao>("daoRef").set(auditDao)
        // Each entry is written in line, inside the logKeyUse that writes it:
        // Dispatchers.Unconfined would queue a launch made while a resumed
        // coroutine runs until that coroutine suspends, after its release.
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Executor { it.run() }.asCoroutineDispatcher()))

        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns mockk(relaxed = true)
        mockkConstructor(SoftwareKeyStore::class)
        every { anyConstructed<SoftwareKeyStore>().get(any()) } returns null
        // Two software keys, each read as a fresh decrypted copy per use, as
        // SoftwareKeyStore reads one; the real AES-GCM and HMAC run on them.
        every { anyConstructed<SoftwareKeyStore>().contains(any()) } answers { firstArg<String>() in SOFTWARE_IDS }
        every { anyConstructed<SoftwareKeyStore>().get(SW_AES_ID) } answers { softwareKey(SW_AES_ID, "AES") }
        every { anyConstructed<SoftwareKeyStore>().get(SW_HMAC_ID) } answers { softwareKey(SW_HMAC_ID, "HMAC-SHA256") }
        mockkObject(SoftwareKeyOps)
        every { SoftwareKeyOps.aesGcmEncrypt(any(), any(), any()) } answers { (callOriginal() as ByteArray).also { made += it } }
        every { SoftwareKeyOps.aesGcmDecrypt(any(), any(), any()) } answers { (callOriginal() as ByteArray).also { made += it } }
        every { SoftwareKeyOps.hmac(any(), any(), any()) } answers { (callOriginal() as ByteArray).also { made += it } }

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.NotPaired
        every { pairedDevices.lookupDevice(PEER) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { deviceName } returns "Desktop"
                every { requireAttestationForKeyUse } returns false
            }
        )
        // The paired-device store as the co-sign gate reads it.
        every { pairedDevices.isDeviceKnown(PEER) } answers { peerKnown }

        authenticated = false
        prompts = 0
        made.clear()
        whilePromptOpen = {}
        afterOperation = {}
        whileKeyInUse = {}
        editedWhileInUse = false
        whileAuditWritten = {}
        usageRecords = 0
        auditRows.clear()
        keystore = mockk(relaxed = true)
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.publicKeyDERAt(any(), any()) } returns SELECTED_DER
        every { keystore.isPerOperationKey(any()) } returns false
        // Each key's window expired: silent use refuses until a prompt succeeds.
        coEvery { keystore.rsaDecryptWithAlgorithm(RSA_ID, any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            DecryptResult(secret(0x77), "RSA/ECB/OAEPWithSHA-256AndMGF1Padding").also { afterOperation() }
        }
        coEvery { keystore.symmetricEncrypt(AES_ID, any(), any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            secret(0x55).also { afterOperation() }
        }
        coEvery { keystore.symmetricDecrypt(AES_ID, any(), any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            secret(0x66).also { afterOperation() }
        }
        coEvery { keystore.computeHMACWithAlgorithm(AES_ID, any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            HmacResult(secret(0x44), "HmacSHA256").also { afterOperation() }
        }
        coEvery { keystore.performECDH(EC_ID, any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            secret(0x22).also { afterOperation() }
        }
        // The passkey signs as a general key made through local.generateKey;
        // the general signing key is a key local.sign may use.
        every { keystore.soleKind(SIGN_ID) } returns UserKeyKind.GENERAL
        every { keystore.generalKeyExists(LOCAL_SIGN_ID) } returns true
        // A signature made after the prompt: a passkey's in the time-window
        // mode, or local.sign's with the approved key.
        coEvery { keystore.signApproved(any(), any(), any(), any(), any()) } answers {
            secret(0x33).also { afterOperation() }
        }
        // The general ML-DSA key local.sign may use, and its signature made after the prompt.
        every { keystore.generalKeyExists(ML_DSA_ID) } returns true
        coEvery { keystore.signApprovedMlDsa(any(), any(), any(), any(), any(), any(), any()) } answers {
            secret(0x3c).also { afterOperation() }
        }

        launcher = mockk(relaxed = true)
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            prompts++
            authenticated = true
            whilePromptOpen()
        }
        // The key-bound prompt: it makes its data (the handler's checks run
        // there), the owner answers, and the key signs under that prompt.
        coEvery {
            launcher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } coAnswers {
            prompts++
            authenticated = true
            secondArg<suspend () -> ByteArray>().invoke()
            whilePromptOpen()
            secret(0x11).also { afterOperation() }
        }

        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = launcher,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        )
    }

    @After
    fun tearDown() {
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
        Dispatchers.resetMain()
        releaseMocks()
    }

    // -----------------------------------------------------------------
    // Sharing unchanged while the prompt is open: the result is answered
    // -----------------------------------------------------------------

    @Test
    fun `decrypt answers when sharing is unchanged while its prompt is open`() = runTest { assertAnswered(Path.DECRYPT) }

    @Test
    fun `symmetricEncrypt answers when sharing is unchanged while its prompt is open`() = runTest { assertAnswered(Path.SYMMETRIC_ENCRYPT) }

    @Test
    fun `symmetricDecrypt answers when sharing is unchanged while its prompt is open`() = runTest { assertAnswered(Path.SYMMETRIC_DECRYPT) }

    @Test
    fun `hmac answers when sharing is unchanged while its prompt is open`() = runTest { assertAnswered(Path.HMAC) }

    @Test
    fun `ecdh answers when sharing is unchanged while its prompt is open`() = runTest { assertAnswered(Path.ECDH) }

    // -----------------------------------------------------------------
    // Sharing narrowed to private while the prompt is open
    // -----------------------------------------------------------------

    @Test
    fun `decrypt releases nothing when its key turns private while its prompt is open`() = runTest { assertNarrowedRefused(Path.DECRYPT) }

    @Test
    fun `symmetricEncrypt releases nothing when its key turns private while its prompt is open`() = runTest { assertNarrowedRefused(Path.SYMMETRIC_ENCRYPT) }

    @Test
    fun `symmetricDecrypt releases nothing when its key turns private while its prompt is open`() = runTest { assertNarrowedRefused(Path.SYMMETRIC_DECRYPT) }

    @Test
    fun `hmac releases nothing when its key turns private while its prompt is open`() = runTest { assertNarrowedRefused(Path.HMAC) }

    @Test
    fun `ecdh releases nothing when its key turns private while its prompt is open`() = runTest { assertNarrowedRefused(Path.ECDH) }

    // -----------------------------------------------------------------
    // This peer's grant withdrawn while the prompt is open
    // -----------------------------------------------------------------

    @Test
    fun `decrypt releases nothing when this peer's grant is withdrawn while its prompt is open`() = runTest { assertGrantWithdrawnRefused(Path.DECRYPT) }

    @Test
    fun `symmetricEncrypt releases nothing when this peer's grant is withdrawn while its prompt is open`() = runTest { assertGrantWithdrawnRefused(Path.SYMMETRIC_ENCRYPT) }

    @Test
    fun `symmetricDecrypt releases nothing when this peer's grant is withdrawn while its prompt is open`() = runTest { assertGrantWithdrawnRefused(Path.SYMMETRIC_DECRYPT) }

    @Test
    fun `hmac releases nothing when this peer's grant is withdrawn while its prompt is open`() = runTest { assertGrantWithdrawnRefused(Path.HMAC) }

    @Test
    fun `ecdh releases nothing when this peer's grant is withdrawn while its prompt is open`() = runTest { assertGrantWithdrawnRefused(Path.ECDH) }

    // -----------------------------------------------------------------
    // The key deleted while the prompt is open
    // -----------------------------------------------------------------

    @Test
    fun `decrypt releases nothing when its key is deleted while its prompt is open`() = runTest { assertDeletedRefused(Path.DECRYPT) }

    @Test
    fun `symmetricEncrypt releases nothing when its key is deleted while its prompt is open`() = runTest { assertDeletedRefused(Path.SYMMETRIC_ENCRYPT) }

    @Test
    fun `symmetricDecrypt releases nothing when its key is deleted while its prompt is open`() = runTest { assertDeletedRefused(Path.SYMMETRIC_DECRYPT) }

    @Test
    fun `hmac releases nothing when its key is deleted while its prompt is open`() = runTest { assertDeletedRefused(Path.HMAC) }

    @Test
    fun `ecdh releases nothing when its key is deleted while its prompt is open`() = runTest { assertDeletedRefused(Path.ECDH) }

    // -----------------------------------------------------------------
    // The edit commits after the operation made its result: only the check
    // after the prompt stands between that result and the peer
    // -----------------------------------------------------------------

    @Test
    fun `decrypt wipes its plaintext when its key turns private after the operation`() =
        runTest { assertNarrowedRefused(Path.DECRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `symmetricEncrypt wipes its ciphertext when its key turns private after the operation`() =
        runTest { assertNarrowedRefused(Path.SYMMETRIC_ENCRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `symmetricDecrypt wipes its plaintext when its key turns private after the operation`() =
        runTest { assertNarrowedRefused(Path.SYMMETRIC_DECRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `hmac wipes its mac when its key turns private after the operation`() =
        runTest { assertNarrowedRefused(Path.HMAC, Moment.AFTER_OPERATION) }

    @Test
    fun `ecdh wipes its shared secret when its key turns private after the operation`() =
        runTest { assertNarrowedRefused(Path.ECDH, Moment.AFTER_OPERATION) }

    @Test
    fun `decrypt wipes its plaintext when this peer's grant is withdrawn after the operation`() =
        runTest { assertGrantWithdrawnRefused(Path.DECRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `symmetricEncrypt wipes its ciphertext when this peer's grant is withdrawn after the operation`() =
        runTest { assertGrantWithdrawnRefused(Path.SYMMETRIC_ENCRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `symmetricDecrypt wipes its plaintext when this peer's grant is withdrawn after the operation`() =
        runTest { assertGrantWithdrawnRefused(Path.SYMMETRIC_DECRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `hmac wipes its mac when this peer's grant is withdrawn after the operation`() =
        runTest { assertGrantWithdrawnRefused(Path.HMAC, Moment.AFTER_OPERATION) }

    @Test
    fun `ecdh wipes its shared secret when this peer's grant is withdrawn after the operation`() =
        runTest { assertGrantWithdrawnRefused(Path.ECDH, Moment.AFTER_OPERATION) }

    @Test
    fun `decrypt wipes its plaintext when its key is deleted after the operation`() =
        runTest { assertDeletedRefused(Path.DECRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `symmetricEncrypt wipes its ciphertext when its key is deleted after the operation`() =
        runTest { assertDeletedRefused(Path.SYMMETRIC_ENCRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `symmetricDecrypt wipes its plaintext when its key is deleted after the operation`() =
        runTest { assertDeletedRefused(Path.SYMMETRIC_DECRYPT, Moment.AFTER_OPERATION) }

    @Test
    fun `hmac wipes its mac when its key is deleted after the operation`() =
        runTest { assertDeletedRefused(Path.HMAC, Moment.AFTER_OPERATION) }

    @Test
    fun `ecdh wipes its shared secret when its key is deleted after the operation`() =
        runTest { assertDeletedRefused(Path.ECDH, Moment.AFTER_OPERATION) }

    // -----------------------------------------------------------------
    // The edit commits while the use's usage record or audit entry is
    // written: that bookkeeping suspends after the result exists, so it
    // must run before the check after the prompt, never after it
    // -----------------------------------------------------------------

    @Test
    fun `decrypt wipes its plaintext when its key turns private during its usage record`() =
        runTest { assertNarrowedRefused(Path.DECRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `symmetricEncrypt wipes its ciphertext when its key turns private during its usage record`() =
        runTest { assertNarrowedRefused(Path.SYMMETRIC_ENCRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `symmetricDecrypt wipes its plaintext when its key turns private during its usage record`() =
        runTest { assertNarrowedRefused(Path.SYMMETRIC_DECRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `hmac wipes its mac when its key turns private during its usage record`() =
        runTest { assertNarrowedRefused(Path.HMAC, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `ecdh wipes its shared secret when its key turns private during its usage record`() =
        runTest { assertNarrowedRefused(Path.ECDH, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `decrypt wipes its plaintext when this peer's grant is withdrawn during its usage record`() =
        runTest { assertGrantWithdrawnRefused(Path.DECRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `symmetricEncrypt wipes its ciphertext when this peer's grant is withdrawn during its usage record`() =
        runTest { assertGrantWithdrawnRefused(Path.SYMMETRIC_ENCRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `symmetricDecrypt wipes its plaintext when this peer's grant is withdrawn during its usage record`() =
        runTest { assertGrantWithdrawnRefused(Path.SYMMETRIC_DECRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `hmac wipes its mac when this peer's grant is withdrawn during its usage record`() =
        runTest { assertGrantWithdrawnRefused(Path.HMAC, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `ecdh wipes its shared secret when this peer's grant is withdrawn during its usage record`() =
        runTest { assertGrantWithdrawnRefused(Path.ECDH, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `decrypt wipes its plaintext when its key is deleted during its usage record`() =
        runTest { assertDeletedRefused(Path.DECRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `symmetricEncrypt wipes its ciphertext when its key is deleted during its usage record`() =
        runTest { assertDeletedRefused(Path.SYMMETRIC_ENCRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `symmetricDecrypt wipes its plaintext when its key is deleted during its usage record`() =
        runTest { assertDeletedRefused(Path.SYMMETRIC_DECRYPT, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `hmac wipes its mac when its key is deleted during its usage record`() =
        runTest { assertDeletedRefused(Path.HMAC, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `ecdh wipes its shared secret when its key is deleted during its usage record`() =
        runTest { assertDeletedRefused(Path.ECDH, Moment.DURING_USAGE_RECORD) }

    @Test
    fun `decrypt wipes its plaintext when its key turns private during its audit entry`() =
        runTest { assertNarrowedRefused(Path.DECRYPT, Moment.DURING_AUDIT_WRITE) }

    @Test
    fun `symmetricEncrypt wipes its ciphertext when its key turns private during its audit entry`() =
        runTest { assertNarrowedRefused(Path.SYMMETRIC_ENCRYPT, Moment.DURING_AUDIT_WRITE) }

    @Test
    fun `symmetricDecrypt wipes its plaintext when its key turns private during its audit entry`() =
        runTest { assertNarrowedRefused(Path.SYMMETRIC_DECRYPT, Moment.DURING_AUDIT_WRITE) }

    @Test
    fun `hmac wipes its mac when its key turns private during its audit entry`() =
        runTest { assertNarrowedRefused(Path.HMAC, Moment.DURING_AUDIT_WRITE) }

    @Test
    fun `ecdh wipes its shared secret when its key turns private during its audit entry`() =
        runTest { assertNarrowedRefused(Path.ECDH, Moment.DURING_AUDIT_WRITE) }

    @Test
    fun `an answered decrypt is recorded and audited once`() =
        runTest { assertAnswered(Path.DECRYPT); assertBookkeptOnce(Path.DECRYPT) }

    @Test
    fun `an answered symmetricEncrypt is recorded and audited once`() =
        runTest { assertAnswered(Path.SYMMETRIC_ENCRYPT); assertBookkeptOnce(Path.SYMMETRIC_ENCRYPT) }

    @Test
    fun `an answered symmetricDecrypt is recorded and audited once`() =
        runTest { assertAnswered(Path.SYMMETRIC_DECRYPT); assertBookkeptOnce(Path.SYMMETRIC_DECRYPT) }

    @Test
    fun `an answered hmac is recorded and audited once`() =
        runTest { assertAnswered(Path.HMAC); assertBookkeptOnce(Path.HMAC) }

    @Test
    fun `an answered ecdh is recorded and audited once`() =
        runTest { assertAnswered(Path.ECDH); assertBookkeptOnce(Path.ECDH) }

    // -----------------------------------------------------------------
    // Signatures: the edit commits after the key signed under its prompt
    // -----------------------------------------------------------------

    @Test
    fun `passkey sign answers when sharing is unchanged after its key-bound prompt`() = runTest {
        assertAnswered(Path.SIGN)
        coVerify(exactly = 1) { launcher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any()) }
        coVerify(exactly = 0) { keystore.signApproved(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `passkey sign wipes its signature when the passkey turns private after it signed`() =
        runTest { assertNarrowedRefused(Path.SIGN, Moment.AFTER_OPERATION) }

    @Test
    fun `passkey sign wipes its signature when this peer's grant is withdrawn after it signed`() =
        runTest { assertGrantWithdrawnRefused(Path.SIGN, Moment.AFTER_OPERATION) }

    @Test
    fun `passkey sign wipes its signature when the passkey is deleted after it signed`() =
        runTest { assertDeletedRefused(Path.SIGN, Moment.AFTER_OPERATION) }

    @Test
    fun `time-window passkey sign answers when sharing is unchanged after its prompt`() = runTest {
        assertAnswered(Path.SIGN_TIME_WINDOW)
        coVerify(exactly = 0) { launcher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any()) }
        coVerify(exactly = 1) { keystore.signApproved(any(), any(), any(), any(), any()) }
    }

    @Test
    fun `time-window passkey sign wipes its signature when the passkey turns private after it signed`() =
        runTest { assertNarrowedRefused(Path.SIGN_TIME_WINDOW, Moment.AFTER_OPERATION) }

    @Test
    fun `time-window passkey sign wipes its signature when this peer's grant is withdrawn after it signed`() =
        runTest { assertGrantWithdrawnRefused(Path.SIGN_TIME_WINDOW, Moment.AFTER_OPERATION) }

    @Test
    fun `time-window passkey sign wipes its signature when the passkey is deleted after it signed`() =
        runTest { assertDeletedRefused(Path.SIGN_TIME_WINDOW, Moment.AFTER_OPERATION) }

    @Test
    fun `local sign answers when its key is unchanged after its prompt`() = runTest {
        rows[LOCAL_SIGN_ID] = signingRow(LOCAL_SIGN_ID)

        val response = call(Path.LOCAL_SIGN)

        assertFalse(response.toString(), response.has("error"))
        assertTrue(response.toString(), response.has("result"))
        assertEquals("one prompt", 1, prompts)
    }

    /**
     * local.sign's check after the prompt refuses a passkey (a passkey signs
     * only assertions); a key that is not one has no sharing to narrow, so
     * its edit after the signature is a passkey row written for the key.
     */
    @Test
    fun `local sign wipes its signature when a passkey row is written for its key after it signed`() = runTest {
        rows[LOCAL_SIGN_ID] = signingRow(LOCAL_SIGN_ID)
        afterOperation = { rows[LOCAL_SIGN_ID] = sharedKey(LOCAL_SIGN_ID, SharingPolicyType.ALL_PEERS) }

        assertReleasedNothing(Path.LOCAL_SIGN, call(Path.LOCAL_SIGN))
    }

    // -----------------------------------------------------------------
    // local.sign with an ML-DSA key: its own branch, its own signer, and
    // the same check after the prompt
    // -----------------------------------------------------------------

    @Test
    fun `ML-DSA local sign answers when its key is unchanged after its prompt`() = runTest {
        rows[ML_DSA_ID] = mlDsaRow(ML_DSA_ID)

        val response = call(Path.LOCAL_SIGN_ML_DSA)

        assertFalse(response.toString(), response.has("error"))
        assertTrue(response.toString(), response.has("result"))
        assertEquals("ML-DSA-65", response.getJSONObject("result").getString("algorithm"))
        assertEquals("one prompt", 1, prompts)
        assertMlDsaSignerRan()
    }

    /**
     * As for the general key's local.sign: its check after the prompt refuses
     * a passkey only, and an ML-DSA signing key has no sharing to narrow, so
     * the edit after the signature is a passkey row written for the key.
     */
    @Test
    fun `ML-DSA local sign wipes its signature when a passkey row is written for its key after it signed`() = runTest {
        rows[ML_DSA_ID] = mlDsaRow(ML_DSA_ID)
        afterOperation = { rows[ML_DSA_ID] = sharedKey(ML_DSA_ID, SharingPolicyType.ALL_PEERS) }

        assertReleasedNothing(Path.LOCAL_SIGN_ML_DSA, call(Path.LOCAL_SIGN_ML_DSA))
        assertMlDsaSignerRan()
    }

    // local.sign: the passkey row is written while the signature's usage
    // record or audit entry is written, after the key signed

    @Test
    fun `local sign wipes its signature when a passkey row is written during its usage record`() = runTest {
        rows[LOCAL_SIGN_ID] = signingRow(LOCAL_SIGN_ID)
        commitAt(Moment.DURING_USAGE_RECORD) { rows[LOCAL_SIGN_ID] = sharedKey(LOCAL_SIGN_ID, SharingPolicyType.ALL_PEERS) }

        assertRefused(Path.LOCAL_SIGN, Moment.DURING_USAGE_RECORD, call(Path.LOCAL_SIGN))
    }

    @Test
    fun `local sign wipes its signature when a passkey row is written during its audit entry`() = runTest {
        rows[LOCAL_SIGN_ID] = signingRow(LOCAL_SIGN_ID)
        commitAt(Moment.DURING_AUDIT_WRITE) { rows[LOCAL_SIGN_ID] = sharedKey(LOCAL_SIGN_ID, SharingPolicyType.ALL_PEERS) }

        assertRefused(Path.LOCAL_SIGN, Moment.DURING_AUDIT_WRITE, call(Path.LOCAL_SIGN))
    }

    @Test
    fun `ML-DSA local sign wipes its signature when a passkey row is written during its usage record`() = runTest {
        rows[ML_DSA_ID] = mlDsaRow(ML_DSA_ID)
        commitAt(Moment.DURING_USAGE_RECORD) { rows[ML_DSA_ID] = sharedKey(ML_DSA_ID, SharingPolicyType.ALL_PEERS) }

        assertRefused(Path.LOCAL_SIGN_ML_DSA, Moment.DURING_USAGE_RECORD, call(Path.LOCAL_SIGN_ML_DSA))
        assertMlDsaSignerRan()
    }

    @Test
    fun `ML-DSA local sign wipes its signature when a passkey row is written during its audit entry`() = runTest {
        rows[ML_DSA_ID] = mlDsaRow(ML_DSA_ID)
        commitAt(Moment.DURING_AUDIT_WRITE) { rows[ML_DSA_ID] = sharedKey(ML_DSA_ID, SharingPolicyType.ALL_PEERS) }

        assertRefused(Path.LOCAL_SIGN_ML_DSA, Moment.DURING_AUDIT_WRITE, call(Path.LOCAL_SIGN_ML_DSA))
        assertMlDsaSignerRan()
    }

    @Test
    fun `an answered local sign is recorded and audited once`() = runTest {
        rows[LOCAL_SIGN_ID] = signingRow(LOCAL_SIGN_ID)

        val response = call(Path.LOCAL_SIGN)

        assertFalse(response.toString(), response.has("error"))
        assertBookkeptOnce(Path.LOCAL_SIGN)
    }

    @Test
    fun `an answered ML-DSA local sign is recorded and audited once`() = runTest {
        rows[ML_DSA_ID] = mlDsaRow(ML_DSA_ID)

        val response = call(Path.LOCAL_SIGN_ML_DSA)

        assertFalse(response.toString(), response.has("error"))
        assertBookkeptOnce(Path.LOCAL_SIGN_ML_DSA)
    }

    // -----------------------------------------------------------------
    // cosign.request: the owner approves, the signing key signs, then the
    // check after the prompt rechecks the peer and the key
    // -----------------------------------------------------------------

    @Test
    fun `cosign answers when its peer and key are unchanged after it signed`() = runTest {
        rows[COSIGN_ID] = signingRow(COSIGN_ID)
        peerKnown = true

        val response = call(Path.COSIGN)

        assertFalse(response.toString(), response.has("error"))
        val signature = Base64.getDecoder().decode(response.getJSONObject("result").getString("signature"))
        assertTrue("the answered signature is the one the key made", signature.contentEquals(ByteArray(32) { 0x33 }))
        assertEquals("one prompt", 1, prompts)
        assertCosignSignerRan()
    }

    /** The co-sign gate in the check after the prompt: the peer must still be paired. */
    @Test
    fun `cosign wipes its signature when its peer is unpaired after it signed`() = runTest {
        rows[COSIGN_ID] = signingRow(COSIGN_ID)
        peerKnown = true
        afterOperation = { peerKnown = false }

        assertCosignReleasedNothing(call(Path.COSIGN), ErrorCodes.OPERATION_DENIED)
    }

    @Test
    fun `cosign wipes its signature when its key is deleted after it signed`() = runTest {
        rows[COSIGN_ID] = signingRow(COSIGN_ID)
        peerKnown = true
        afterOperation = { rows.remove(COSIGN_ID) }

        assertCosignReleasedNothing(call(Path.COSIGN), ErrorCodes.KEY_NOT_FOUND)
    }

    /** The key made again under the same id is a new row, not the key the owner approved. */
    @Test
    fun `cosign wipes its signature when its key is replaced after it signed`() = runTest {
        rows[COSIGN_ID] = signingRow(COSIGN_ID)
        peerKnown = true
        afterOperation = { rows[COSIGN_ID] = signingRow(COSIGN_ID).copy(id = 2L) }

        assertCosignReleasedNothing(call(Path.COSIGN), ErrorCodes.OPERATION_DENIED)
    }

    /** The refusal with [code], no result, and every byte of the signature the key made wiped. */
    private fun assertCosignReleasedNothing(response: JSONObject, code: Int) {
        assertEquals("one prompt", 1, prompts)
        assertEquals(
            "a co-signature was released after the prompt: $response",
            code,
            response.optJSONObject("error")?.getInt("code")
        )
        assertFalse(response.toString(), response.has("result"))
        assertCosignSignerRan()
        assertTrue("the co-sign key made its signature before the edit", made.isNotEmpty())
        for (bytes in made) {
            assertTrue("a refused co-signature is wiped", bytes.all { it == 0.toByte() })
        }
    }

    /** The approved key signed exactly the peer's hash, once. */
    private fun assertCosignSignerRan() {
        coVerify(exactly = 1) {
            keystore.signApproved(any(), SELECTED_DER, match { it.contentEquals(COSIGN_HASH) }, any(), any())
        }
    }

    /** The ML-DSA branch's signer ran once, under the key's own parameter set; the JCA signer did not. */
    private fun assertMlDsaSignerRan() {
        coVerify(exactly = 1) {
            keystore.signApprovedMlDsa(any(), SELECTED_DER, any(), MlDsaParameterSet.ML_DSA_65, any(), any(), any())
        }
        coVerify(exactly = 0) { keystore.signApproved(any(), any(), any(), any(), any()) }
    }

    /** A general ML-DSA-65 signing key that is not a passkey. */
    private fun mlDsaRow(keyId: String) = signingRow(keyId).copy(algorithm = "ML-DSA-65")

    // -----------------------------------------------------------------
    // A software key: the user check passes, then the edit commits while
    // the key is in use (from its usage record), before the response
    // -----------------------------------------------------------------

    @Test
    fun `software symmetricEncrypt answers when nothing changes after its user check`() =
        runTest { assertSoftwareAnswered(SoftwarePath.SYMMETRIC_ENCRYPT) }

    @Test
    fun `software symmetricDecrypt answers when nothing changes after its user check`() =
        runTest { assertSoftwareAnswered(SoftwarePath.SYMMETRIC_DECRYPT) }

    @Test
    fun `software hmac answers when nothing changes after its user check`() =
        runTest { assertSoftwareAnswered(SoftwarePath.HMAC) }

    @Test
    fun `software symmetricEncrypt releases nothing when its key turns private after its user check`() =
        runTest { assertSoftwareNarrowedRefused(SoftwarePath.SYMMETRIC_ENCRYPT) }

    @Test
    fun `software symmetricDecrypt releases nothing when its key turns private after its user check`() =
        runTest { assertSoftwareNarrowedRefused(SoftwarePath.SYMMETRIC_DECRYPT) }

    @Test
    fun `software hmac releases nothing when its key turns private after its user check`() =
        runTest { assertSoftwareNarrowedRefused(SoftwarePath.HMAC) }

    @Test
    fun `software symmetricEncrypt releases nothing when its key is deleted after its user check`() =
        runTest { assertSoftwareDeletedRefused(SoftwarePath.SYMMETRIC_ENCRYPT) }

    @Test
    fun `software symmetricDecrypt releases nothing when its key is deleted after its user check`() =
        runTest { assertSoftwareDeletedRefused(SoftwarePath.SYMMETRIC_DECRYPT) }

    @Test
    fun `software hmac releases nothing when its key is deleted after its user check`() =
        runTest { assertSoftwareDeletedRefused(SoftwarePath.HMAC) }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private enum class Path(val method: String, val keyId: String, val params: String, val timeWindow: Boolean = false) {
        DECRYPT(MethodNames.LOCAL_DECRYPT, RSA_ID, """{"keyId":"$RSA_ID","ciphertext":"$SEALED"}"""),
        SYMMETRIC_ENCRYPT(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, AES_ID, """{"keyId":"$AES_ID","plaintext":"$PAYLOAD"}"""),
        SYMMETRIC_DECRYPT(MethodNames.LOCAL_SYMMETRIC_DECRYPT, AES_ID, """{"keyId":"$AES_ID","ciphertext":"$SEALED"}"""),
        HMAC(MethodNames.LOCAL_HMAC, AES_ID, """{"keyId":"$AES_ID","data":"$PAYLOAD"}"""),
        ECDH(MethodNames.LOCAL_ECDH, EC_ID, """{"keyId":"$EC_ID","peerPublicKey":"$PEER_KEY"}"""),

        /** A passkey's signature through its key-bound prompt (the default per-operation mode). */
        SIGN(MethodNames.SIGN, SIGN_ID, """{"credentialId":"$SIGN_ID","dataHash":"$DIGEST"}"""),

        /** A passkey's signature after the time-window mode's prompt. */
        SIGN_TIME_WINDOW(MethodNames.SIGN, SIGN_ID, """{"credentialId":"$SIGN_ID","dataHash":"$DIGEST"}""", timeWindow = true),

        /** local.sign of a general key that is not a passkey, after its prompt. */
        LOCAL_SIGN(MethodNames.LOCAL_SIGN, LOCAL_SIGN_ID, """{"keyId":"$LOCAL_SIGN_ID","data":"$PAYLOAD","algorithm":"ES256"}"""),

        /** local.sign of a general ML-DSA key that is not a passkey, after its prompt. */
        LOCAL_SIGN_ML_DSA(MethodNames.LOCAL_SIGN, ML_DSA_ID, """{"keyId":"$ML_DSA_ID","data":"$PAYLOAD","algorithm":"ML-DSA-65"}"""),

        /** A signing key's co-signature of a peer's hash, after the owner's approval prompt. */
        COSIGN(MethodNames.COSIGN_REQUEST, COSIGN_ID, """{"keyId":"$COSIGN_ID","hash":"$COSIGN_HASH_HEX","hashAlgorithm":"SHA-256"}"""),
    }

    private suspend fun assertAnswered(path: Path) {
        rows[path.keyId] = sharedKey(path.keyId, SharingPolicyType.ALL_PEERS)

        val response = call(path)

        assertFalse(response.toString(), response.has("error"))
        assertTrue(response.toString(), response.has("result"))
        assertEquals("one prompt", 1, prompts)
    }

    /**
     * The narrowing as the policy store commits it: its policy row denies
     * every peer. The key row itself is unchanged, so the key is still the
     * one selected before the prompt.
     */
    private suspend fun assertNarrowedRefused(path: Path, moment: Moment = Moment.PROMPT_OPEN) {
        rows[path.keyId] = sharedKey(path.keyId, SharingPolicyType.ALL_PEERS)
        commitAt(moment) {
            policyRows[path.keyId] = KeyPolicyEntity(
                keyId = path.keyId,
                keyInstance = 1L,
                sharingPolicy = SharingPolicyType.ALL_PEERS,
                denial = SharingPolicyType.PRIVATE
            )
        }

        assertRefused(path, moment, call(path))
    }

    /** A Selected Peers key whose grant to this peer is withdrawn; the key row is unchanged. */
    private suspend fun assertGrantWithdrawnRefused(path: Path, moment: Moment = Moment.PROMPT_OPEN) {
        rows[path.keyId] = sharedKey(path.keyId, SharingPolicyType.SELECTED_PEERS)
        granted = true
        commitAt(moment) { granted = false }

        assertRefused(path, moment, call(path))
    }

    private suspend fun assertDeletedRefused(path: Path, moment: Moment = Moment.PROMPT_OPEN) {
        rows[path.keyId] = sharedKey(path.keyId, SharingPolicyType.ALL_PEERS)
        commitAt(moment) { rows.remove(path.keyId) }

        assertRefused(path, moment, call(path))
    }

    /**
     * When an edit commits: while the prompt is open, so the use after the
     * prompt is refused before its operation runs; after that operation
     * made its result, so the check after the prompt must refuse and wipe it;
     * or while the use's usage record or its audit entry is written, which
     * suspends after the result exists, so the check must come after that
     * bookkeeping and refuse and wipe it too.
     */
    private enum class Moment { PROMPT_OPEN, AFTER_OPERATION, DURING_USAGE_RECORD, DURING_AUDIT_WRITE }

    private fun commitAt(moment: Moment, edit: () -> Unit) {
        when (moment) {
            Moment.PROMPT_OPEN -> whilePromptOpen = edit
            Moment.AFTER_OPERATION -> afterOperation = edit
            Moment.DURING_USAGE_RECORD -> whileKeyInUse = edit
            Moment.DURING_AUDIT_WRITE -> whileAuditWritten = edit
        }
    }

    private fun assertRefused(path: Path, moment: Moment, response: JSONObject) {
        when (moment) {
            Moment.PROMPT_OPEN -> assertRefusedBeforeOperation(path, response)
            Moment.AFTER_OPERATION -> assertReleasedNothing(path, response)
            Moment.DURING_USAGE_RECORD -> {
                assertTrue("the edit committed while the ${path.name} use was recorded", editedWhileInUse)
                assertReleasedNothing(path, response)
            }
            Moment.DURING_AUDIT_WRITE -> {
                assertTrue("the edit committed while the ${path.name} use was audited", auditRows.any { it.keyId == path.keyId })
                assertReleasedNothing(path, response)
            }
        }
    }

    /** An answered use writes one usage record and one audit entry of its key. */
    private fun assertBookkeptOnce(path: Path) {
        assertEquals("one usage record of the ${path.name} use", 1, usageRecords)
        assertEquals("one audit entry of the ${path.name} use", 1, auditRows.count { it.keyId == path.keyId })
    }

    /** The refusal and no result: the edit committed before the operation, so it never ran. */
    private fun assertRefusedBeforeOperation(path: Path, response: JSONObject) {
        assertDenied(path, response)
        assertTrue("a ${path.name} operation ran after its key changed: ${made.size} outputs", made.isEmpty())
    }

    /** The refusal, no result, and every byte of the result the operation made wiped. */
    private fun assertReleasedNothing(path: Path, response: JSONObject) {
        assertDenied(path, response)
        assertTrue("the ${path.name} operation made its result before the edit", made.isNotEmpty())
        for (bytes in made) {
            assertTrue("a refused ${path.name} result is wiped", bytes.all { it == 0.toByte() })
        }
    }

    private fun assertDenied(path: Path, response: JSONObject) {
        assertEquals("one prompt", 1, prompts)
        assertEquals(
            "a ${path.name} result was released after the prompt: $response",
            ErrorCodes.OPERATION_DENIED,
            response.optJSONObject("error")?.getInt("code")
        )
        assertFalse(response.toString(), response.has("result"))
    }

    private fun secret(fill: Int): ByteArray = ByteArray(32) { fill.toByte() }.also { made += it }

    /** A software key's local use: the method and the key it names. */
    private enum class SoftwarePath(val method: String, val keyId: String) {
        SYMMETRIC_ENCRYPT(MethodNames.LOCAL_SYMMETRIC_ENCRYPT, SW_AES_ID),
        SYMMETRIC_DECRYPT(MethodNames.LOCAL_SYMMETRIC_DECRYPT, SW_AES_ID),
        HMAC(MethodNames.LOCAL_HMAC, SW_HMAC_ID),
    }

    private suspend fun call(path: SoftwarePath): JSONObject {
        val params = when (path) {
            SoftwarePath.SYMMETRIC_ENCRYPT -> """{"keyId":"${path.keyId}","plaintext":"$PAYLOAD"}"""
            SoftwarePath.SYMMETRIC_DECRYPT -> """{"keyId":"${path.keyId}","ciphertext":"${sealedUnderSoftwareKey()}"}"""
            SoftwarePath.HMAC -> """{"keyId":"${path.keyId}","data":"$PAYLOAD"}"""
        }
        return call(path.method, params)
    }

    private suspend fun assertSoftwareAnswered(path: SoftwarePath) {
        rows[path.keyId] = softwareRow(path.keyId)

        val response = call(path)

        assertFalse(response.toString(), response.has("error"))
        assertTrue(response.toString(), response.has("result"))
        assertEquals("one user check", 1, prompts)
        assertTrue("the software key ran", made.isNotEmpty())
        assertTrue("the use reached its usage record", editedWhileInUse)
    }

    /** The narrowing as the policy store commits it, after the user check passed. */
    private suspend fun assertSoftwareNarrowedRefused(path: SoftwarePath) {
        rows[path.keyId] = softwareRow(path.keyId)
        whileKeyInUse = {
            policyRows[path.keyId] = KeyPolicyEntity(
                keyId = path.keyId,
                keyInstance = 1L,
                sharingPolicy = SharingPolicyType.ALL_PEERS,
                denial = SharingPolicyType.PRIVATE
            )
        }

        assertSoftwareReleasedNothing(path, call(path), ErrorCodes.OPERATION_DENIED)
    }

    /** The key's row gone, after the user check passed: the key the user approved is no longer there. */
    private suspend fun assertSoftwareDeletedRefused(path: SoftwarePath) {
        rows[path.keyId] = softwareRow(path.keyId)
        whileKeyInUse = { rows.remove(path.keyId) }

        assertSoftwareReleasedNothing(path, call(path), ErrorCodes.KEY_NOT_FOUND)
    }

    /** The refusal, no result, and the output the software key made wiped. */
    private fun assertSoftwareReleasedNothing(path: SoftwarePath, response: JSONObject, code: Int) {
        assertEquals("one user check", 1, prompts)
        assertTrue("the edit committed while the key was in use", editedWhileInUse)
        assertEquals(
            "a software ${path.name} result was released after its user check: $response",
            code,
            response.optJSONObject("error")?.getInt("code")
        )
        assertFalse(response.toString(), response.has("result"))
        assertTrue("the software key ran", made.isNotEmpty())
        for (bytes in made) {
            assertTrue("a refused software ${path.name} output is wiped", bytes.all { it == 0.toByte() })
        }
    }

    /**
     * A software key's row: a key made through local.generateKey, so its
     * sharing policy decides which peer may use it, checked by the user on
     * every use (an auth window of 0).
     */
    private fun softwareRow(keyId: String) =
        sharedKey(keyId, SharingPolicyType.ALL_PEERS).copy(biometricRequired = true, authDurationSeconds = 0)

    private fun softwareKey(keyId: String, algorithm: String) = SoftwareKey(
        keyId = keyId,
        algorithm = algorithm,
        keyType = "symmetric",
        keySize = 256,
        exportable = true,
        shareable = true,
        material = SW_MATERIAL.copyOf()
    )

    /** "payload" sealed under the software AES key, iv(12) || ciphertext || tag. */
    private fun sealedUnderSoftwareKey(): String {
        val iv = ByteArray(12) { 9 }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(SW_MATERIAL, "AES"), GCMParameterSpec(128, iv))
        return Base64.getEncoder().encodeToString(iv + cipher.doFinal("payload".toByteArray()))
    }

    /**
     * A general key whose row is a passkey's (one made through
     * local.generateKey), so its sharing policy decides which peer may use it.
     */
    private fun sharedKey(keyId: String, policy: SharingPolicyType) = KeyEntity(
        id = 1L,
        keyId = keyId,
        keyType = KeyTypes.FIDO2,
        algorithm = "ES256",
        label = keyId,
        keySizeBits = 256,
        shareable = policy != SharingPolicyType.PRIVATE,
        sharingPolicy = policy,
        source = "local",
        rpId = RP_ID,
        rpName = "Example",
        userId = "dXNlcg",
        userName = "user@example.com"
    )

    /** A general signing key that is not a passkey: no relying party, no sharing policy of a passkey's. */
    private fun signingRow(keyId: String) =
        sharedKey(keyId, SharingPolicyType.PRIVATE).copy(keyType = KeyTypes.SIGNING, rpId = null)

    private suspend fun call(path: Path): JSONObject {
        if (path.timeWindow) handler.updateSettings(BiometricSettingsData(authMode = BiometricAuthMode.TIME_WINDOW))
        return call(path.method, path.params)
    }

    private suspend fun call(method: String, params: String): JSONObject =
        withContext(RequestHandler.servedConnection(binding, PEER, "served:$PEER")) {
            val request = """{"id":1,"method":"$method","params":$params}"""
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }

    private companion object {
        const val PEER = "aa01"
        const val RP_ID = "example.com"
        const val EC_ID = "ec-tw"
        const val AES_ID = "aes-tw"
        const val RSA_ID = "rsa-tw"
        const val SIGN_ID = "passkey-sign"
        const val LOCAL_SIGN_ID = "signing-key"
        const val ML_DSA_ID = "ml-dsa-key"
        const val COSIGN_ID = "cosign-key"
        val COSIGN_HASH = ByteArray(32) { (it + 1).toByte() }
        val COSIGN_HASH_HEX: String = COSIGN_HASH.joinToString("") { "%02x".format(it) }
        val DIGEST: String = Base64.getEncoder().encodeToString(ByteArray(32) { 0x5a })
        const val SW_AES_ID = "sw-aes"
        const val SW_HMAC_ID = "sw-hmac"
        val SOFTWARE_IDS = setOf(SW_AES_ID, SW_HMAC_ID)
        val SW_MATERIAL = ByteArray(32) { (it * 3 + 1).toByte() }
        val SELECTED_DER = ByteArray(91) { 0x41 }
        val PEER_KEY: String = Base64.getEncoder().encodeToString(ByteArray(91) { (it + 7).toByte() })
        val PAYLOAD: String = Base64.getEncoder().encodeToString("payload".toByteArray())
        val SEALED: String = Base64.getEncoder().encodeToString(ByteArray(64) { 0x33 })
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
