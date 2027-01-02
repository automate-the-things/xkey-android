package com.automatethethings.xkey.protocol

import android.app.Application
import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.DesktopPushPolicySource
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.PolicyAuditSink
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.enterprise.RefusalReason
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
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
 * `local.setPolicy`: a paired desktop pushes a signed policy, which applies
 * only when the policy store accepts it. A bad request, an unpaired caller or
 * a transport with no source never reaches the store.
 *
 * Requests go through the real [RequestHandler.handleRequest] on a served
 * connection, so the wire answers and error codes are the ones a desktop sees;
 * the store is the real one over a temporary file.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class SetPolicyHandlerTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private val otherKey = p256()
    private val peer = "ab".repeat(32)
    private val unpairedPeer = "cd".repeat(32)

    private lateinit var file: File
    private lateinit var store: EnterprisePolicyStore
    private lateinit var context: Context

    /** Every apply and refusal the store reported. */
    private val audited = mutableListOf<String>()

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
        ) = refused(reason, source, serial, origin, keyId = null)

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
            keyId: String?,
        ) {
            audited += "refused $reason $source $origin" + keyId?.let { " $it" }.orEmpty()
        }

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) {
            audited += "rotated $serial"
        }
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        file = File(temp.newFolder("policy"), EnterprisePolicyStore.FILE_NAME)
        store = EnterprisePolicyStore(file, clock, sink)

        val database = mockk<XKeyDatabase>(relaxed = true)
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns database

        context = mockk(relaxed = true)
        val keyguard = mockk<KeyguardManager>(relaxed = true)
        every { keyguard.isKeyguardLocked } returns false
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns keyguard
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)
    }

    @After
    fun tearDown() {
        releaseMocks()
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun handler(withSource: Boolean = true): RequestHandler = RequestHandler(
        context = context,
        keystoreManager = mockk<KeystoreManager>(relaxed = true),
        biometricLauncher = null,
        sessionAuthManager = null,
        pairedDeviceRepository = mockk<PairedDeviceRepository> {
            every { isDeviceKnown(any()) } answers { firstArg<String>() == peer }
        },
        desktopPushPolicySource = if (withSource) DesktopPushPolicySource(store) else null
    )

    private fun params(envelope: ByteArray, offered: ByteArray? = spki(soKey)): JSONObject =
        JSONObject().put("envelope", String(envelope, Charsets.UTF_8)).also { json ->
            offered?.let { json.put("soKeySpki", Base64.getEncoder().encodeToString(it)) }
        }

    /** Sends [params] on a connection served for [from], as BLE, TCP and USB do. */
    private fun send(
        params: JSONObject?,
        from: String = peer,
        handler: RequestHandler = handler(),
    ): Response = runBlocking {
        withContext(RequestHandler.servedConnection({ null }, from, "conn-450")) {
            handler.handleRequest(Request(id = 450L, method = MethodNames.LOCAL_SET_POLICY, params = params))
        }
    }

    private fun serialInForce(): Long? =
        (store.effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial

    private fun assertDenied(reason: RefusalReason, response: Response) {
        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertEquals("Policy refused: ${reason.name}", response.error?.message)
    }

    /** The store was never reached: nothing applied, refused or written. */
    private fun assertStoreUntouched() {
        assertTrue(audited.isEmpty())
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
    }

    @Test
    fun aFirstPushWithTheKeyApplies() {
        val response = send(params(sign(payload(3), soKey)))

        assertNull(response.error)
        val result = response.result!!
        assertTrue(result.getBoolean("applied"))
        assertEquals(3L, result.getLong("policySerial"))
        assertFalse(result.getBoolean("keyRotated"))
        assertEquals(3L, serialInForce())
        assertEquals(listOf("applied 3 DESKTOP_PUSH $peer"), audited)
    }

    @Test
    fun theSamePushAgainIsUnchanged() {
        val envelope = sign(payload(3), soKey)
        send(params(envelope))

        val result = send(params(envelope)).result!!

        assertFalse(result.getBoolean("applied"))
        assertTrue(result.getBoolean("unchanged"))
        assertEquals(3L, result.getLong("policySerial"))
        assertEquals(1, audited.size)
    }

    @Test
    fun eachRefusalIsDeniedAndChangesNothing() {
        send(params(sign(payload(5), soKey)))
        val before = file.readBytes()

        val cases = listOf(
            sign(payload(6), otherKey) to RefusalReason.WRONG_KEY,
            sign(payload(4), soKey) to RefusalReason.LOW_SERIAL,
            sign(payload(6, expires = "2026-05-01T00:00:00Z"), soKey) to RefusalReason.EXPIRED,
        )
        for ((envelope, reason) in cases) {
            assertDenied(reason, send(params(envelope)))
            assertEquals(reason.name, 5L, serialInForce())
            assertArrayEquals(reason.name, before, file.readBytes())
        }
    }

    @Test
    fun `a pushed envelope is denied as BAD_FORMAT`() {
        assertDenied(RefusalReason.BAD_FORMAT, send(params(PolicyTestSigner.envelope(payload(3), soKey))))
        assertStoreUntouched()
    }

    @Test
    fun aPushThatChangesToARetiredKeyIsDeniedAndAuditedWithTheKeyId() {
        send(params(sign(payload(3), soKey)))
        send(params(sign(payload(4, next = spki(otherKey)), soKey)))
        audited.clear()

        assertDenied(RefusalReason.RETIRED_KEY, send(params(sign(payload(5, next = spki(soKey)), otherKey))))

        assertEquals(4L, serialInForce())
        val retired = PolicySignature.keyId(spki(soKey))
        assertEquals(listOf("refused RETIRED_KEY DESKTOP_PUSH $peer $retired"), audited)
    }

    @Test
    fun aFirstPushWithoutTheKeyIsRefusedNoKey() {
        assertDenied(RefusalReason.NO_KEY, send(params(sign(payload(3), soKey), offered = null)))
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
    }

    @Test
    fun badParamsAreInvalidAndNeverReachTheStore() {
        val tooBig = JSONObject().put("envelope", "x".repeat(LocalSetPolicyParams.MAX_ENVELOPE_BYTES + 1))
        val badBase64 = params(sign(payload(3), soKey), offered = null).put("soKeySpki", "not base64!")
        val cases = listOf(
            null,
            JSONObject(),
            JSONObject().put("envelope", "   "),
            JSONObject().put("envelope", 7),
            tooBig,
            badBase64,
        )
        for (case in cases) {
            assertEquals(case.toString(), ErrorCodes.INVALID_PARAMS, send(case).error?.code)
        }
        assertStoreUntouched()
    }

    @Test
    fun noSourceIsFeatureUnavailable() {
        val response = send(params(sign(payload(3), soKey)), handler = handler(withSource = false))

        assertEquals(ErrorCodes.FEATURE_UNAVAILABLE, response.error?.code)
        assertStoreUntouched()
    }

    @Test
    fun anUnpairedPeerIsDeniedAndNeverReachesTheStore() {
        val response = send(params(sign(payload(3), soKey)), from = unpairedPeer)

        assertEquals(ErrorCodes.OPERATION_DENIED, response.error?.code)
        assertStoreUntouched()
    }
}
