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
package com.automatethethings.xkey.enterprise

import android.content.Context
import android.content.Intent
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.automatethethings.xkey.applock.AppLockState
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.ble.PairingConfirmationCallback
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.p256
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.payload
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.sign
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.spki
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.LockReason
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.AppLockSettingsRepository
import com.automatethethings.xkey.settings.AttestationBiometricPolicy
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.tcp.TcpHsmServer
import com.automatethethings.xkey.tcp.TcpHsmState
import com.automatethethings.xkey.transport.RawStreamPeer
import com.automatethethings.xkey.ui.PolicyImportActivity
import com.automatethethings.xkey.ui.awaitCondition
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app lock policy's `phone_allow_requests_while_locked` on a device, from
 * a policy import to a paired desktop's request.
 *
 * A paired desktop asks for `local.oathList`, a stored-secret read, over a
 * TCP loopback session while the app is locked. Under a serial-1 policy,
 * pinned by managed configuration, with the field false, the read is refused
 * as locked. After a user import of serial 2 with the field true, through
 * [PolicyImportActivity], the same read reaches its handler while locked and
 * is audited as allowed while locked.
 *
 * The path is the app's: the policy goes into the process's policy store,
 * the app lock settings in force follow it into
 * [AppLockState.requestsAllowedWhileLocked], and [RequestHandler]'s lock gate
 * reads that. The test starts from no policy by replacing the store, and the
 * application's own settings follower keeps the store it opened at start-up,
 * so the test follows the new store the same way the application does.
 *
 * The test touches the app's policy record and its Keystore keys, which it
 * deletes before and after, and one paired-device entry, removed after. The
 * audit entries it causes stay, as every audit entry does.
 */
@RunWith(AndroidJUnit4::class)
class AppLockPolicyImportRequestTest {

    private companion object {
        /** Loopback port unique to this suite. */
        const val TEST_PORT = 18631
    }

    private lateinit var context: Context
    private lateinit var pairedDevices: PairedDeviceRepository
    private lateinit var server: TcpHsmServer
    private val soKey = p256()
    private val registeredPeers = mutableSetOf<String>()
    private val follower = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        clearPolicyStore()
        AuditLogger.initialize(context)
        followSettingsInForce()
        pairedDevices = PairedDeviceRepository(context)
        val handler = headlessHandler(pairedDevices)
        server = TcpHsmServer(
            requestHandler = handler,
            messageRouter = BidirectionalMessageRouter(handler),
            pairingCallback = object : PairingConfirmationCallback {
                override suspend fun onPairingConfirmationRequired(
                    deviceName: String,
                    publicKeyFingerprint: String,
                ): Boolean = true
            },
            pairedDeviceRepository = pairedDevices,
        )
        server.start(context, TEST_PORT)
        runBlocking { withTimeout(5000) { server.state.first { it is TcpHsmState.Listening } } }
        AppLock.machine.unlocked()
    }

    @After
    fun tearDown() {
        AppLock.machine.unlocked()
        if (::server.isInitialized) server.stop()
        for (peer in registeredPeers) {
            runCatching { pairedDevices.removeDevice(peer) }
        }
        follower.cancel()
        clearPolicyStore()
        AppLockState.requestsAllowedWhileLocked = false
    }

    @Test
    fun aUserImportAllowingRequestsWhileLockedLetsALockedReadReachItsHandler() {
        val store = EnterprisePolicyStoreHolder.get(context)
        val pinned = runBlocking {
            store.applyPolicy(policy(1, allow = false), PolicySourceKind.MANAGED_CONFIGURATION, null, spki(soKey))
        }
        assertTrue("pinned: $pinned", pinned is ApplyResult.Applied)
        awaitCondition("serial 1 should refuse requests while locked") {
            appliedSerial(store) == 1L && !AppLockState.requestsAllowedWhileLocked
        }

        RawStreamPeer(TEST_PORT, ByteArray(32).also { SecureRandom().nextBytes(it) }).use { peer ->
            peer.handshake()
            registeredPeers.add(peer.publicKeyHex)
            assertTrue(peer.confirmPairing("Locked Read Desktop").optBoolean("confirmed"))

            lock()
            val refused = peer.callExpectingError(MethodNames.LOCAL_OATH_LIST, JSONObject())
            assertTrue("a locked read under serial 1 should be refused as locked: $refused", isLockedRefusal(refused))

            AppLock.machine.unlocked()
            importThroughActivity(policy(2, allow = true))
            awaitCondition("serial 2 should allow requests while locked") {
                appliedSerial(store) == 2L && AppLockState.requestsAllowedWhileLocked
            }

            val since = System.currentTimeMillis()
            lock()
            val reached = peer.callExpectingError(MethodNames.LOCAL_OATH_LIST, JSONObject())
            assertTrue("a locked read under serial 2 should reach its handler: $reached", !isLockedRefusal(reached))
            val audited = awaitAllowedWhileLockedAudit(since)
            assertEquals(MethodNames.LOCAL_OATH_LIST, JSONObject(audited.details!!).getString("method"))
        }
    }

    /** A policy file from the security officer key with [serial] and the request field [allow]. */
    private fun policy(serial: Long, allow: Boolean): ByteArray =
        sign(payload(serial, extra = "\"phone_allow_requests_while_locked\":$allow"), soKey)

    /** Shares [bytes] to the import screen and confirms the import. */
    private fun importThroughActivity(bytes: ByteArray) {
        val intent = Intent(context, PolicyImportActivity::class.java)
            .setAction(Intent.ACTION_SEND)
            .setType("application/json")
            .putExtra(Intent.EXTRA_TEXT, String(bytes, Charsets.UTF_8))
        ActivityScenario.launch<PolicyImportActivity>(intent).use { scenario ->
            awaitCondition("the import should ask for confirmation") {
                var asked = false
                scenario.onActivity { asked = it.confirmDialog != null }
                asked
            }
            scenario.onActivity { it.confirmDialog!!.getButton(AlertDialog.BUTTON_POSITIVE).performClick() }
            awaitCondition("the import should apply serial 2") {
                appliedSerial(EnterprisePolicyStoreHolder.get(context)) == 2L
            }
        }
    }

    /** Locks the app on the main thread, as the app's own lock action does. */
    private fun lock() {
        InstrumentationRegistry.getInstrumentation().runOnMainSync { AppLock.machine.lock(LockReason.ACTION) }
        assertTrue("the app should be locked", AppLockState.isLocked)
    }

    private fun isLockedRefusal(error: JSONObject?): Boolean =
        error != null &&
            error.optInt("code") == ErrorCodes.OPERATION_DENIED &&
            error.optString("message") == RequestHandler.APP_LOCKED_MESSAGE

    /** The allowed-while-locked audit entry written at or after [since]; fails after ~5 s. */
    private fun awaitAllowedWhileLockedAudit(since: Long): AuditLogEntity {
        val dao = XKeyDatabase.getInstance(context).auditLogDao()
        var found: AuditLogEntity? = null
        awaitCondition("the allowed read should be audited") {
            found = runBlocking {
                dao.getFiltered(AuditOperationType.APP_LOCKED_REQUEST_ALLOWED, null, true, since, null)
            }.firstOrNull()
            found != null
        }
        return checkNotNull(found)
    }

    /**
     * Follows the app lock settings in force into [AppLockState], as the
     * application does at start-up, over the store this test opened.
     */
    private fun followSettingsInForce() {
        val repository = AppLockSettingsRepository(context)
        follower.launch {
            repository.effectiveSettingsFlow.collect {
                AppLockState.requestsAllowedWhileLocked = it.requestsAllowedWhileLocked
            }
        }
    }

    /** A handler with no UI attached, so no biometric prompt is reachable. */
    private fun headlessHandler(repository: PairedDeviceRepository): RequestHandler =
        RequestHandler(
            context = context,
            keystoreManager = KeystoreManager(context),
            biometricLauncher = null,
            sessionAuthManager = SessionAuthManager(),
            pairedDeviceRepository = repository,
        ).apply {
            updateSettings(
                BiometricSettingsData(
                    uvPolicy = UserVerificationPolicy.DISABLED,
                    attestationBiometricPolicy = AttestationBiometricPolicy.NEVER,
                ),
            )
        }

    private fun appliedSerial(store: EnterprisePolicyStore): Long? =
        (store.effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial

    /** Deletes the app's policy record, its Keystore keys and the process's store. */
    private fun clearPolicyStore() {
        val record = File(context.filesDir, EnterprisePolicyStore.FILE_NAME)
        record.delete()
        File(record.path + ".tmp").delete()
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList()
            .filter { it.startsWith(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX) }
            .forEach { keyStore.deleteEntry(it) }
        EnterprisePolicyStoreHolder.resetForTest()
    }
}
