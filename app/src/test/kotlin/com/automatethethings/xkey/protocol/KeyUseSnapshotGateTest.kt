/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.crypto.FakeSharedPreferences
import com.automatethethings.xkey.crypto.KeystoreCapabilities
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.MlDsaParameterSet
import com.automatethethings.xkey.crypto.PqcBacking
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.PqcWrapKeyring
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyDeletionEntity
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.spyk
import io.mockk.verify
import java.security.KeyStore
import java.util.Base64
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A decrypt or key agreement that may retry after a prompt snapshots the
 * key's public key, to check after the prompt that the key is still the
 * one selected. The snapshot read the public key under the alias before the
 * material-use gate ran, and for a software ML-DSA key that read opens the
 * sealed record. A key whose delete was acknowledged after dispatch, with
 * its material still owed, was opened all the same. The snapshot is now
 * taken inside the gate, which refuses the deleted key first.
 *
 * The keystore here is a real [KeystoreManager] over a real software store,
 * so any read that opens the key's sealed record ahead of the gate (the
 * key-kind and generation lookups that ran before it, for one) shows as an
 * open on the store's wrap keyring. The store opens a record only with the
 * permit the gate issues, so a deleted key is never opened.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyUseSnapshotGateTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var keystore: KeystoreManager
    private lateinit var handler: RequestHandler
    private val keyring = CountingKeyring()
    @Volatile private var deleted = false

    private fun row() = KeyEntity(
        keyId = KEY,
        keyType = "signing",
        algorithm = "ML-DSA-65",
        label = "",
        keySizeBits = 0,
        source = "local",
        biometricRequired = false,
        authDurationSeconds = -1
    )

    @Before
    fun setUp() {
        PqcSoftwareKeyStore.clearSharedForTest()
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

        // No AndroidKeyStore entry: the key under test is the software store's.
        val androidKeyStore = mockk<KeyStore>(relaxed = true)
        every { androidKeyStore.containsAlias(any()) } returns false
        every { androidKeyStore.aliases() } answers { Collections.emptyEnumeration() }
        every { androidKeyStore.getCertificate(any()) } returns null
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns androidKeyStore

        mockkObject(AuditLogger)
        every { AuditLogger.logKeyCreated(any(), any(), any(), any(), any()) } returns Unit

        // local.ecdh runs only from API 31; the JVM reads SDK_INT as 0.
        mockkObject(KeystoreCapabilities)
        every { KeystoreCapabilities.supportsEcdh(any()) } returns true

        // The delete's tombstone stays: the key's material is still owed.
        val policies = mockk<KeyPolicyDao>(relaxed = true)
        coEvery { policies.deletion(any()) } answers {
            if (deleted) mockk<KeyDeletionEntity>(relaxed = true) else null
        }
        coEvery { policies.policyRow(any()) } returns null
        // The owner's delete is acknowledged once the request, past
        // dispatch, first looks up the key's row.
        val keys = mockk<KeyDao>(relaxed = true)
        coEvery { keys.getByKeyId(KEY) } answers {
            val now = if (deleted) null else row()
            deleted = true
            now
        }
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keys
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        val context = mockk<Context>(relaxed = true)
        every { context.filesDir } returns tmp.root
        every { context.applicationContext } returns context
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        keystore = spyk(KeystoreManager(context, sdkInt = 34, pqcStore = PqcSoftwareKeyStore(context, keyring)))
        every { keystore.ed25519Prefs() } returns FakeSharedPreferences()
        // The key's material: a software ML-DSA record the delete has not
        // removed yet.
        keystore.generateMlDsaKey(KEY, MlDsaParameterSet.ML_DSA_65, PqcBacking.SOFTWARE, authDurationSeconds = -1)
        keyring.opens.set(0)

        val pairedDevices = mockk<PairedDeviceRepository>()
        every { pairedDevices.lookupDevice(any()) } returns DeviceLookup.Paired(
            mockk<PairedDeviceData>(relaxed = true) {
                every { deviceName } returns "Desktop"
                every { requireAttestationForKeyUse } returns false
            }
        )
        handler = RequestHandler(
            context = context,
            keystoreManager = keystore,
            biometricLauncher = mockk<BiometricActivityLauncher>(relaxed = true),
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).also { it.setConnectedDevicePublicKeyHex(PEER) }
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    @Test(timeout = 60_000)
    fun `a decrypt of a key deleted after dispatch never opens its sealed record`() = runBlocking(Dispatchers.Default) {
        val answer = call(MethodNames.LOCAL_DECRYPT, """{"keyId":"$KEY","ciphertext":"${b64(ByteArray(256) { 5 })}"}""")

        assertTrue("the decrypt reached the key's lookups", deleted)
        assertTrue("local.decrypt of a deleted key was refused: $answer", answer.has("error"))
        assertEquals("opens of the deleted key's sealed record", 0, keyring.opens.get())
        verify(exactly = 0) { keystore.publicKeyDERAt(any(), any()) }
        coVerify(exactly = 0) { keystore.rsaDecryptWithAlgorithm(any(), any()) }
    }

    @Test(timeout = 60_000)
    fun `a key agreement of a key deleted after dispatch never opens its sealed record`() = runBlocking(Dispatchers.Default) {
        val answer = call(MethodNames.LOCAL_ECDH, """{"keyId":"$KEY","peerPublicKey":"${b64(ByteArray(91) { 7 })}"}""")

        assertTrue("the key agreement reached the key's lookups", deleted)
        assertTrue("local.ecdh of a deleted key was refused: $answer", answer.has("error"))
        assertEquals("opens of the deleted key's sealed record", 0, keyring.opens.get())
        verify(exactly = 0) { keystore.publicKeyDERAt(any(), any()) }
        coVerify(exactly = 0) { keystore.performECDH(any(), any()) }
    }

    @Test(timeout = 60_000)
    fun `a sign with a key deleted after dispatch never opens its sealed record`() = runBlocking(Dispatchers.Default) {
        val data = b64(ByteArray(32) { 9 })
        val answer = call(MethodNames.LOCAL_SIGN, """{"keyId":"$KEY","data":"$data","userVerificationRequired":false}""")

        assertTrue("the sign reached the key's lookups", deleted)
        assertTrue("local.sign of a deleted key was refused: $answer", answer.has("error"))
        assertEquals("opens of the deleted key's sealed record", 0, keyring.opens.get())
    }

    /**
     * The store's unsealing reads take a [com.automatethethings.xkey.crypto.KeyUsePermit],
     * and only the use gates may make one: the key-policy store's gate,
     * which refuses a deleted key first, and the PIV slot lock. A new
     * permit made anywhere else would open a record outside the gate.
     */
    @Test
    fun `only the key-use gates issue a use permit`() {
        val root = java.io.File("src/main/kotlin/com/automatethethings/xkey")
        val issuers = sortedSetOf<String>()
        root.walk().filter { it.extension == "kt" }.forEach { file ->
            val path = file.relativeTo(root).path
            Regex("""\bKeyUsePermit\(""").findAll(file.readText()).forEach { _ -> issuers += path }
        }
        assertEquals(sortedSetOf("piv/PivKeyManager.kt", "storage/KeyPolicyStore.kt"), issuers)
        val gate = java.io.File(root, "storage/KeyPolicyStore.kt").readText()
        assertEquals(1, Regex("""\bKeyUsePermit\(""").findAll(gate).count())
        val pivLocks = java.io.File(root, "piv/PivKeyManager.kt").readText()
        assertEquals(1, Regex("""\bKeyUsePermit\(""").findAll(pivLocks).count())
        assertTrue(Regex("""withLock \{ block\(KeyUsePermit\(""").containsMatchIn(pivLocks))
    }

    private suspend fun call(method: String, params: String): JSONObject {
        val request = """{"jsonrpc":"2.0","id":1,"method":"$method","params":$params}"""
        return withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** Seals by reversing the bytes; counts every open of a sealed record. */
    private class CountingKeyring : PqcWrapKeyring {
        val opens = AtomicInteger()

        override fun newId(): String = PqcWrapKeyring.randomId()

        override fun seal(id: String, plaintext: ByteArray): ByteArray = plaintext.reversedArray()

        override fun open(id: String, sealed: ByteArray): ByteArray {
            opens.incrementAndGet()
            return sealed.reversedArray()
        }

        override fun destroy(id: String) = Unit
    }

    private companion object {
        const val KEY = "key-use-snapshot-key"
        const val PEER = "aa01"
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }
    }
}
