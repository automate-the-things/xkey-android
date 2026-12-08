package com.automatethethings.xkey.tcp

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.auth.SessionAuthManager
import com.automatethethings.xkey.ble.PairingConfirmationCallback
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.e2e.ProtocolTestClient
import com.automatethethings.xkey.enterprise.AndroidTestPolicySigner
import com.automatethethings.xkey.enterprise.DesktopPushPolicySource
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.PolicyAuditSink
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.RefusalReason
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.AttestationBiometricPolicy
import com.automatethethings.xkey.settings.BiometricSettingsData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.UserVerificationPolicy
import java.io.File
import java.security.KeyPair
import java.util.Base64
import java.util.Collections
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * `local.setPolicy` end to end: a desktop pairs over a real TCP socket (identity
 * exchange, Noise XX, `pairing.confirm`) and pushes a policy signed by a
 * throwaway key, and the phone's policy store applies it.
 *
 * The store is this test's own, over a file in the cache directory, so the
 * app's policy record is never written. The store's sealing key is the one
 * every store shares, so the test deletes only its own file and never that key.
 */
@RunWith(AndroidJUnit4::class)
class TcpSetPolicyTest {

    private companion object {
        /** Loopback port unique to this suite. */
        const val TEST_PORT = 18621
    }

    private lateinit var context: Context
    private lateinit var pairedDevices: PairedDeviceRepository
    private lateinit var server: TcpHsmServer
    private lateinit var storeDir: File
    private lateinit var store: EnterprisePolicyStore
    private lateinit var signer: KeyPair

    private val clients = mutableListOf<ProtocolTestClient>()

    /** Every apply and refusal the store reported, with the pushing peer. */
    private val audited: MutableList<String> = Collections.synchronizedList(mutableListOf())

    private val sink = object : PolicyAuditSink {
        override fun applied(
            serial: Long,
            orgId: String,
            source: PolicySourceKind,
            keyId: String,
            origin: String?,
        ) {
            audited += "applied $serial $source $origin"
        }

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
        ) {
            audited += "refused $reason $source $origin"
        }

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) {
            audited += "rotated $serial"
        }
    }

    @Before
    fun startServer() {
        context = ApplicationProvider.getApplicationContext()
        pairedDevices = PairedDeviceRepository(context)
        signer = AndroidTestPolicySigner.p256()
        storeDir = File(context.cacheDir, "tcp-set-policy-${System.nanoTime()}").apply { mkdirs() }
        store = EnterprisePolicyStore(File(storeDir, EnterprisePolicyStore.FILE_NAME), audit = sink)

        val handler = RequestHandler(
            context = context,
            keystoreManager = KeystoreManager(context),
            biometricLauncher = null,
            sessionAuthManager = SessionAuthManager(),
            pairedDeviceRepository = pairedDevices,
            desktopPushPolicySource = DesktopPushPolicySource(store)
        ).apply {
            // No UI is attached: disable biometric gating like a headless HSM.
            updateSettings(
                BiometricSettingsData(
                    uvPolicy = UserVerificationPolicy.DISABLED,
                    attestationBiometricPolicy = AttestationBiometricPolicy.NEVER
                )
            )
        }
        server = TcpHsmServer(
            requestHandler = handler,
            messageRouter = BidirectionalMessageRouter(handler),
            pairingCallback = object : PairingConfirmationCallback {
                override suspend fun onPairingConfirmationRequired(
                    deviceName: String,
                    publicKeyFingerprint: String
                ): Boolean = true
            },
            pairedDeviceRepository = pairedDevices
        )
        server.start(context, TEST_PORT)
        runBlocking { withTimeout(5000) { server.state.first { it is TcpHsmState.Listening } } }
    }

    @After
    fun tearDown() {
        for (client in clients) {
            client.close()
            runCatching { pairedDevices.removeDevice(client.publicKeyHex) }
        }
        if (::server.isInitialized) server.stop()
        // Only this test's file: the sealing key is shared with the app's store.
        if (::storeDir.isInitialized) storeDir.deleteRecursively()
    }

    /** A desktop connected over TCP; paired unless [pair] is false. */
    private fun desktop(pair: Boolean = true): ProtocolTestClient =
        ProtocolTestClient(TEST_PORT).also { client ->
            clients += client
            client.connect()
            if (pair) assertTrue(client.confirmPairing("TcpSetPolicyTest").optBoolean("confirmed"))
        }

    private fun params(serial: Long): JSONObject = JSONObject()
        .put("envelope", String(AndroidTestPolicySigner.sign(AndroidTestPolicySigner.payload(serial), signer), Charsets.UTF_8))
        .put("soKeySpki", Base64.getEncoder().encodeToString(AndroidTestPolicySigner.spki(signer)))

    private fun serialInForce(): Long? =
        (store.effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial

    @Test
    fun aFirstPushWithTheKeyApplies() {
        val client = desktop()

        val result = client.call(MethodNames.LOCAL_SET_POLICY, params(2))

        assertTrue(result.getBoolean("applied"))
        assertEquals(2L, result.getLong("policySerial"))
        assertFalse(result.getBoolean("keyRotated"))
        assertEquals(2L, serialInForce())
        assertEquals(listOf("applied 2 DESKTOP_PUSH ${client.publicKeyHex}"), audited.toList())
    }

    @Test
    fun theSamePushAgainIsUnchanged() {
        val client = desktop()
        val push = params(2)
        assertTrue(client.call(MethodNames.LOCAL_SET_POLICY, push).getBoolean("applied"))

        val result = client.call(MethodNames.LOCAL_SET_POLICY, push)

        assertFalse(result.getBoolean("applied"))
        assertTrue(result.getBoolean("unchanged"))
        assertEquals(2L, result.getLong("policySerial"))
        assertEquals(2L, serialInForce())
    }

    @Test
    fun aLowerSerialIsRefusedAndChangesNothing() {
        val client = desktop()
        assertTrue(client.call(MethodNames.LOCAL_SET_POLICY, params(2)).getBoolean("applied"))

        val error = client.callExpectingError(MethodNames.LOCAL_SET_POLICY, params(1))

        assertNotNull(error)
        assertEquals(ErrorCodes.OPERATION_DENIED, error!!.code)
        assertEquals("Policy refused: ${RefusalReason.LOW_SERIAL.name}", error.protocolMessage)
        assertEquals(2L, serialInForce())
    }

    @Test
    fun anUnpairedPeerIsRefused() {
        val client = desktop(pair = false)

        val error = client.callExpectingError(MethodNames.LOCAL_SET_POLICY, params(2))

        assertNotNull(error)
        assertEquals(ErrorCodes.PAIRING_REQUIRED, error!!.code)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertTrue(audited.isEmpty())
    }
}
