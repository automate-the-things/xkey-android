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

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.os.Looper
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.BiometricRequiredException
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.remote.SharePermissionLedger
import com.automatethethings.xkey.remote.SharePermissionRevokedException
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.dao.KeySharingPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.storage.entity.SharingPolicyType
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import java.util.Base64
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicReference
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A result released after its prompt is held, up to the reply's admission,
 * to the sharing it was checked against.
 *
 * The check after the prompt reads the store once. A sharing edit (the
 * policy narrowed to private, this peer's grant withdrawn) that commits after
 * that check and before the transport admits the reply is not seen by it;
 * the reply scope the served transport checks at admission is. Each case
 * below runs the request in a reply scope, as a served transport does, lets
 * the check pass, commits the edit as the app commits one (through the share
 * ledger's revoke), and then asks the scope as admission asks it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class PostPromptReplyAdmissionTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var handler: RequestHandler
    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher
    private val rows = mutableMapOf<String, KeyEntity>()

    @Volatile private var granted = true
    @Volatile private var authenticated = false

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
        Dispatchers.setMain(UnconfinedTestDispatcher())

        val keyDao = mockk<KeyDao>(relaxed = true)
        coEvery { keyDao.getByKeyId(any()) } answers { rows[firstArg()] }
        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } returns null
        val grants = mockk<KeySharingPolicyDao>(relaxed = true)
        coEvery { grants.isPeerGranted(any(), PEER) } answers { granted }
        val database = mockk<XKeyDatabase>(relaxed = true)
        every { database.keyDao() } returns keyDao
        every { database.keyPolicyDao() } returns policies
        every { database.keySharingPolicyDao() } returns grants
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        holder<AuditLogDao>("daoRef").set(mockk(relaxed = true))
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Executor { it.run() }.asCoroutineDispatcher()))

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        val pairedDevices = mockk<PairedDeviceRepository>(relaxed = true)
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { deviceName } returns "Desktop"
                every { requireAttestationForKeyUse } returns false
            }
        )

        keystore = mockk(relaxed = true)
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        every { keystore.publicKeyDERAt(any(), any()) } returns DER
        every { keystore.isPerOperationKey(any()) } returns false
        every { keystore.soleKind(SIGN_ID) } returns UserKeyKind.GENERAL
        // The general key's window expired: it encrypts only once the prompt succeeded.
        coEvery { keystore.symmetricEncrypt(AES_ID, any(), any()) } answers {
            if (!authenticated) throw BiometricRequiredException()
            ByteArray(32) { 0x55 }
        }

        launcher = mockk(relaxed = true)
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            authenticated = true
        }
        coEvery {
            launcher.requestCryptoSignatureOnTurn(any(), any(), any(), any(), any(), any(), any(), any())
        } coAnswers {
            secondArg<suspend () -> ByteArray>().invoke()
            ByteArray(64) { 0x11 }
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
    // A passkey's signature through its key-bound prompt (legacy sign)
    // -----------------------------------------------------------------

    @Test
    fun `passkey sign is admitted when nothing changed since its check`() = runTest {
        rows[SIGN_ID] = shared(SIGN_ID, SharingPolicyType.SELECTED_PEERS)
        assertAdmitted(SIGN) {}
    }

    @Test
    fun `passkey sign is refused at admission when the passkey turns private after its check`() = runTest {
        rows[SIGN_ID] = shared(SIGN_ID, SharingPolicyType.ALL_PEERS)
        assertRefusedAtAdmission(SIGN) {
            rows[SIGN_ID] = shared(SIGN_ID, SharingPolicyType.PRIVATE)
        }
    }

    @Test
    fun `passkey sign is refused at admission when this peer's grant is withdrawn after its check`() = runTest {
        rows[SIGN_ID] = shared(SIGN_ID, SharingPolicyType.SELECTED_PEERS)
        assertRefusedAtAdmission(SIGN) { granted = false }
    }

    // -----------------------------------------------------------------
    // A general key's operation after its prompt (local.symmetricEncrypt)
    // -----------------------------------------------------------------

    @Test
    fun `general key operation is admitted when nothing changed since its check`() = runTest {
        rows[AES_ID] = shared(AES_ID, SharingPolicyType.SELECTED_PEERS)
        assertAdmitted(SYMMETRIC_ENCRYPT) {}
    }

    @Test
    fun `general key operation is refused at admission when its key turns private after its check`() = runTest {
        rows[AES_ID] = shared(AES_ID, SharingPolicyType.ALL_PEERS)
        assertRefusedAtAdmission(SYMMETRIC_ENCRYPT) {
            rows[AES_ID] = shared(AES_ID, SharingPolicyType.PRIVATE)
        }
    }

    @Test
    fun `general key operation is refused at admission when this peer's grant is withdrawn after its check`() = runTest {
        rows[AES_ID] = shared(AES_ID, SharingPolicyType.SELECTED_PEERS)
        assertRefusedAtAdmission(SYMMETRIC_ENCRYPT) { granted = false }
    }

    @Test
    fun `general key operation is refused at admission when its key is deleted after its check`() = runTest {
        rows[AES_ID] = shared(AES_ID, SharingPolicyType.ALL_PEERS)
        assertRefusedAtAdmission(SYMMETRIC_ENCRYPT) { rows.remove(AES_ID) }
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private class Call(val method: String, val keyId: String, val params: String)

    /** Answers in a reply scope; [edit], committed as a revoke after, leaves admission open (it is not sharing). */
    private suspend fun assertAdmitted(call: Call, edit: () -> Unit) {
        SharePermissionLedger.withReplyScope { scope ->
            val response = call(call)
            assertAnswered(response)
            edit()
            assertNull("admission refused an unchanged reply", runCatching { scope.requireUnchanged() }.exceptionOrNull())
        }
    }

    /** Answers in a reply scope, then [edit] commits as the app commits a sharing edit: admission refuses. */
    private suspend fun assertRefusedAtAdmission(call: Call, edit: () -> Unit) {
        SharePermissionLedger.withReplyScope { scope ->
            val response = call(call)
            // The check after the prompt passed: the edit had not committed yet.
            assertAnswered(response)
            SharePermissionLedger.revoking(call.keyId) { edit() }
            val refused = runCatching { scope.requireUnchanged() }.exceptionOrNull()
            assertTrue(
                "a reply checked before a sharing edit was admitted after it: $refused",
                refused is SharePermissionRevokedException
            )
        }
    }

    private fun assertAnswered(response: JSONObject) {
        assertFalse(response.toString(), response.has("error"))
        assertTrue(response.toString(), response.has("result"))
    }

    private fun shared(keyId: String, policy: SharingPolicyType) = KeyEntity(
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

    private suspend fun call(call: Call): JSONObject =
        withContext(RequestHandler.servedConnection(binding, PEER, "served:$PEER")) {
            val request = """{"id":1,"method":"${call.method}","params":${call.params}}"""
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }

    private companion object {
        const val PEER = "aa01"
        const val RP_ID = "example.com"
        const val SIGN_ID = "passkey-sign"
        const val AES_ID = "aes-tw"
        val DER = ByteArray(91) { 0x41 }
        val DIGEST: String = Base64.getEncoder().encodeToString(ByteArray(32) { 0x5a })
        val PAYLOAD: String = Base64.getEncoder().encodeToString("payload".toByteArray())
        val SIGN = Call(MethodNames.SIGN, SIGN_ID, """{"credentialId":"$SIGN_ID","dataHash":"$DIGEST"}""")
        val SYMMETRIC_ENCRYPT = Call(
            MethodNames.LOCAL_SYMMETRIC_ENCRYPT, AES_ID, """{"keyId":"$AES_ID","plaintext":"$PAYLOAD"}"""
        )
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
