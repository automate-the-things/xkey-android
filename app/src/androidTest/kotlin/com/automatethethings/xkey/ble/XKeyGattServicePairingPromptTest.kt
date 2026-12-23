/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ble

import android.Manifest
import android.bluetooth.BluetoothDevice
import android.content.Context
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.rule.GrantPermissionRule
import com.automatethethings.xkey.ble.GattServerProbe.Companion.toHex
import com.automatethethings.xkey.protocol.AnchorCheck
import com.automatethethings.xkey.protocol.AttestationHelper
import com.automatethethings.xkey.protocol.DesktopAttestationAnchors
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.Response
import com.automatethethings.xkey.protocol.RpcId
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.transport.StreamMessageFraming
import com.automatethethings.xkey.ui.MainActivity
import com.automatethethings.xkey.ui.PROMPT_TIMEOUT_MS
import com.automatethethings.xkey.ui.PromptActivityTracker
import com.automatethethings.xkey.ui.SettingsActivity
import com.automatethethings.xkey.ui.awaitCondition
import com.automatethethings.xkey.usb.UsbAccessoryServer
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Date
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The two [XKeyGattService] entry points that need something outside the
 * service to answer them: the user, and the laptop.
 *
 * `onPairingConfirmationRequired` is the app's whole consent gate. Everything
 * else about pairing is asserted at the protocol layer, but *this* is what
 * decides the boolean those layers act on, and it is pure Android: a dialog
 * shown on the main thread whose three exits — allow, deny, dismiss — each
 * resume a suspended coroutine. A prompt that resumed the wrong way, or twice,
 * or not at all, would either hang the pairing or approve a desktop the user
 * refused.
 *
 * `requestDeviceAttestation` is the mirror image: it asks the *laptop* a
 * question and has to survive any answer. Both of its refusals are asserted
 * here — no transport to ask over, and a laptop that answers with an error —
 * because the caller treats a `false` as "unattested" and a thrown exception as
 * a crash. So are its two answers: a quote that verifies is stored, a tampered
 * one is not.
 *
 * The service is stood up without `onCreate` — see [XKeyGattServiceProbe] — so
 * nothing here starts a foreground service or touches the radio.
 */
@RunWith(AndroidJUnit4::class)
class XKeyGattServicePairingPromptTest {

    /** `GattServerProbe.establishSession` reads `BluetoothDevice.getName()`. */
    @get:Rule
    val bluetoothPermission: GrantPermissionRule =
        GrantPermissionRule.grant(Manifest.permission.BLUETOOTH_CONNECT)

    private lateinit var context: Context
    private lateinit var probe: XKeyGattServiceProbe

    private var activity: ActivityScenario<MainActivity>? = null
    private var secondary: ActivityScenario<SettingsActivity>? = null
    private var gattProbe: GattServerProbe? = null
    private var laptop: UsbLaptop? = null

    /** Where the prompt is awaited from, so the main thread stays free. */
    private val callerScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        probe = XKeyGattServiceProbe(context)
    }

    @After
    fun tearDown() {
        callerScope.cancel()
        probe.releaseWakeLock()
        laptop?.close()
        laptop = null
        gattProbe?.close()
        gattProbe = null
        activity?.close()
        activity = null
        secondary?.close()
        secondary = null
    }

    // -----------------------------------------------------------------
    // The consent gate
    // -----------------------------------------------------------------

    /** Nothing may be approved while there is no one to ask. */
    @Test
    fun aPromptWithoutAnActivityIsRefused(): Unit = runBlocking {
        assertFalse(probe.service.onPairingConfirmationRequired("Headless Laptop", "abcd1234"))
    }

    /** Approving the prompt is what grants the desktop its pairing. */
    @Test
    fun approvingThePromptConfirmsTheDesktop(): Unit = runBlocking {
        bindActivity()

        val answer = callerScope.async {
            probe.service.onPairingConfirmationRequired("Approved Laptop", "abcd1234")
        }
        clickDialogButton(android.R.id.button1, answer)

        assertTrue("the user's approval must reach the caller", withTimeout(TIMEOUT_MS) { answer.await() })
    }

    /** And denying it must not. */
    @Test
    fun denyingThePromptRefusesTheDesktop(): Unit = runBlocking {
        bindActivity()

        val answer = callerScope.async {
            probe.service.onPairingConfirmationRequired("Denied Laptop", "abcd1234")
        }
        clickDialogButton(android.R.id.button2, answer)

        assertFalse("the user's refusal must reach the caller", withTimeout(TIMEOUT_MS) { answer.await() })
    }

    /** Unbinding the activity restores the headless refusal. */
    @Test
    fun clearingTheActivityRestoresTheDefaultRefusal(): Unit = runBlocking {
        bindActivity()
        probe.service.setActivity(null)

        assertFalse(probe.service.onPairingConfirmationRequired("Orphaned Laptop", "abcd1234"))
    }

    // -----------------------------------------------------------------
    // The prompt's host: whichever screen is in front (#320)
    // -----------------------------------------------------------------

    /**
     * Nothing registers the activity: the screen in front hosts the prompt
     * through the app-wide tracker, as on a phone where the service was bound
     * by another MainActivity instance.
     */
    @Test
    fun theScreenInFrontHostsThePromptWithoutRegistering(): Unit = runBlocking {
        assertSame(PromptActivityTracker, probe.service.promptHost)
        activity = ActivityScenario.launch(MainActivity::class.java)

        val answer = callerScope.async {
            probe.service.onPairingConfirmationRequired("Front Laptop", "abcd1234", "123456")
        }
        clickDialogButton(android.R.id.button1, answer)

        assertTrue("the user's approval must reach the caller", withTimeout(TIMEOUT_MS) { answer.await() })
    }

    /** A screen other than MainActivity in front hosts it too. */
    @Test
    fun aSecondaryScreenHostsThePrompt(): Unit = runBlocking {
        secondary = ActivityScenario.launch(SettingsActivity::class.java)

        val answer = callerScope.async {
            probe.service.onPairingConfirmationRequired("Settings Laptop", "abcd1234")
        }
        clickDialogButton(android.R.id.button2, answer)

        assertFalse("the user's refusal must reach the caller", withTimeout(TIMEOUT_MS) { answer.await() })
    }

    /** The screen gone from the front takes the prompt with it: refused. */
    @Test
    fun aClosedScreenLeavesThePromptRefused(): Unit = runBlocking {
        ActivityScenario.launch(MainActivity::class.java).close()

        assertFalse(probe.service.onPairingConfirmationRequired("Late Laptop", "abcd1234"))
    }

    // -----------------------------------------------------------------
    // Asking the laptop
    // -----------------------------------------------------------------

    /** The state the UI collects is published, whatever it is. */
    @Test
    fun theServiceStateIsPublishedAsAFlow() {
        assertEquals(ServiceState.Stopped, probe.service.serviceState.value)

        probe.serviceState = ServiceState.Advertising

        assertEquals(ServiceState.Advertising, probe.service.serviceState.value)
    }

    /**
     * Attestation is addressed to the *connected* desktop, so a request naming
     * anything else is refused before a byte goes out.
     */
    @Test
    fun attestingSomeOtherDeviceIsRefused(): Unit = runBlocking {
        assertFalse(probe.service.requestDeviceAttestation("00".repeat(32)))
    }

    /**
     * A desktop can be pairing-confirmed while every transport is down —
     * a dropped link leaves the handler's record of it behind. There is then
     * nothing to ask over, and that is a refusal rather than an exception.
     */
    @Test
    fun attestationWithoutAnActiveTransportIsRefused(): Unit = runBlocking {
        val gatt = gattProbe()
        val peerKeyHex = "11".repeat(32)
        gatt.requestHandler.setConnectedDevicePublicKeyHex(peerKeyHex)
        probe.requestHandler = gatt.requestHandler
        // No gattServer, no TCP and no USB: connectedDesktop() has nothing to
        // hand back.

        assertFalse(probe.service.requestDeviceAttestation(peerKeyHex))
    }

    /**
     * And a laptop that cannot attest itself answers with an error. The service
     * reports that as an unattested device rather than letting the exception
     * escape into the pairing flow that called it.
     */
    @Test
    fun anAttestationTheLaptopRefusesIsReportedAsAFailure(): Unit = runBlocking {
        val gatt = gattProbe()
        val device: BluetoothDevice = GattServerProbe.remoteDevice(context, DEVICE_ADDRESS)!!
        gatt.establishSession(device)
        val peerKeyHex = gatt.authenticatedPeerKeyHex!!
        gatt.requestHandler.setConnectedDevicePublicKeyHex(peerKeyHex)

        probe.requestHandler = gatt.requestHandler
        probe.gattServer = gatt.server
        probe.bleMessageRouter = gatt.messageRouter
        assertNotNull("the BLE transport must be the active one", probe.connectedDesktop())

        val attestation = callerScope.async { probe.service.requestDeviceAttestation(peerKeyHex) }

        val refusal = Response.error(
            RpcId.of(REMOTE_BASE_REQUEST_ID),
            ErrorCodes.INTERNAL_ERROR,
            "this laptop has no TPM"
        ).toJson()
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        while (!attestation.isCompleted && System.currentTimeMillis() < deadline) {
            gatt.messageRouter!!.processMessage(refusal)
            delay(POLL_MS)
        }

        assertFalse(
            "a laptop that refuses to attest is unattested, not an error",
            withTimeout(TIMEOUT_MS) { attestation.await() }
        )
    }

    /** A laptop whose quote verifies is reported verified, and the time of it is kept. */
    @Test
    fun anAnsweredAttestationThatVerifiesIsStored(): Unit = runBlocking {
        val laptop = connectUsbLaptop()
        val before = System.currentTimeMillis()

        val outcome = attest(laptop) { nonce ->
            val quote = quote(nonce)
            attestationResult(nonce, quote, sign(attestationKeys, quote))
        }

        assertTrue("$outcome", outcome is AttestationHelper.AttestationResult.Verified)
        val storedAt = laptop.record().lastAttestationTime
        assertNotNull("a verified attestation must be stored", storedAt)
        assertTrue("stored at $storedAt, asked at $before", storedAt!! >= before)
    }

    /** A quote changed after it was signed is a failure, and nothing is kept. */
    @Test
    fun anAnsweredAttestationWithATamperedQuoteIsRefused(): Unit = runBlocking {
        val laptop = connectUsbLaptop()

        val outcome = attest(laptop) { nonce ->
            val signed = quote(nonce)
            val tampered = signed.copyOf().also { it[it.size - 1] = (it.last().toInt() xor 1).toByte() }
            attestationResult(nonce, tampered, sign(attestationKeys, signed))
        }

        assertEquals(
            AttestationHelper.AttestationResult.Failure(
                "the quote signature does not verify under the attestation key"
            ),
            outcome
        )
        assertNull("a refused attestation must not be stored", laptop.record().lastAttestationTime)
    }

    // -----------------------------------------------------------------
    // A laptop that answers
    // -----------------------------------------------------------------

    /** The laptop end of a USB session with [server], and its pairing record on the phone. */
    private class UsbLaptop(
        val server: UsbAccessoryServer,
        val repository: PairedDeviceRepository,
        val end: ParcelFileDescriptor,
        val noise: NoiseInitiatorSession,
        val peerKeyHex: String
    ) {
        private val input = FileInputStream(end.fileDescriptor)
        private val output = FileOutputStream(end.fileDescriptor)

        fun handshake(identity: ByteArray) {
            StreamMessageFraming.writeMessage(output, identity)
            noise.processIdentityAck(StreamMessageFraming.readMessage(input))
            StreamMessageFraming.writeMessage(output, noise.createHandshakeMessage1())
            noise.processHandshakeMessage2(StreamMessageFraming.readMessage(input))
            StreamMessageFraming.writeMessage(output, noise.createHandshakeMessage3())
            noise.finalizeHandshake()
        }

        /** Answers the phone's next `remote.attestDevice` with [result] over the nonce it sent. */
        fun answerAttestation(result: (ByteArray) -> JSONObject) {
            var request: JSONObject
            do {
                val frame = noise.decrypt(StreamMessageFraming.readMessage(input))
                request = JSONObject(String(frame, Charsets.UTF_8))
            } while (request.optString("method") != MethodNames.REMOTE_ATTEST_DEVICE)
            val nonce = Base64.getDecoder().decode(request.getJSONObject("params").getString("nonce"))
            val response = JSONObject()
                .put("jsonrpc", "2.0")
                .put("id", request.get("id"))
                .put("result", result(nonce))
            StreamMessageFraming.writeMessage(output, noise.encrypt(response.toString().toByteArray(Charsets.UTF_8)))
        }

        fun record(): PairedDeviceData = repository.getDevice(peerKeyHex)!!

        fun close() {
            server.disconnect()
            end.close()
            repository.removeDevice(peerKeyHex)
        }
    }

    /**
     * A paired laptop with a confirmed session over a socket pair, as the
     * service's only transport. The laptop end holds its own Noise session, so
     * it can read the nonce the service sends, which the BLE probe cannot. The
     * phone trusts the laptop's chain: what is under test is the quote.
     */
    private suspend fun connectUsbLaptop(): UsbLaptop {
        val gatt = GattServerProbe(context).also { gattProbe = it }
        val repository = gatt.pairedDeviceRepository!!
        val router = BidirectionalMessageRouter(gatt.requestHandler)
        val server = UsbAccessoryServer(gatt.requestHandler, router, pairedDeviceRepository = repository)
        val (phoneEnd, laptopEnd) = ParcelFileDescriptor.createSocketPair()
        val noise = NoiseInitiatorSession(ByteArray(32).also { SecureRandom().nextBytes(it) })
        val identity = noise.createIdentityMessage()
        val peerKeyHex = identity.copyOfRange(1, identity.size).toHex()
        repository.addDevice(peerKeyHex, "USB laptop")
        val connected = UsbLaptop(server, repository, laptopEnd, noise, peerKeyHex).also { laptop = it }

        server.open(context, phoneEnd, "test accessory")
        withContext(Dispatchers.IO) { connected.handshake(identity) }
        GattServerProbe.awaitUntil("the paired laptop's session to be confirmed") {
            server.confirmedPeerKeyHex() == peerKeyHex &&
                gatt.requestHandler.getConnectedDevicePublicKeyHex() == peerKeyHex
        }

        probe.requestHandler = gatt.requestHandler
        probe.pairedDeviceRepository = repository
        probe.installUsbServer(server, router)
        probe.service.attestationAnchors = DesktopAttestationAnchors { AnchorCheck.Anchored }
        return connected
    }

    /** What the service makes of [laptop] answering with [result]. */
    private suspend fun attest(
        laptop: UsbLaptop,
        result: (ByteArray) -> JSONObject
    ): AttestationHelper.AttestationResult {
        // Not awaited: a service that never asks leaves it reading until the
        // session is closed, and the outcome then says why.
        callerScope.launch(Dispatchers.IO) { laptop.answerAttestation(result) }
        return withTimeout(TIMEOUT_MS) { probe.service.attestDesktop(laptop.peerKeyHex) }
    }

    private val attestationKeys: KeyPair by lazy {
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    }

    private val pcrs = sortedMapOf(0 to ByteArray(32) { 1 }, 1 to ByteArray(32) { 2 }, 7 to ByteArray(32) { 3 })

    /** The laptop's `remote.attestDevice` result: its bare signature and its key's certificate. */
    private fun attestationResult(nonce: ByteArray, quote: ByteArray, signature: ByteArray): JSONObject {
        val name = X500Name("CN=Test Attestation Key")
        val now = System.currentTimeMillis()
        val certificate = JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date(now - DAY_MS), Date(now + DAY_MS), name, attestationKeys.public
        ).build(JcaContentSignerBuilder("SHA256withECDSA").build(attestationKeys.private)).encoded
        return JSONObject()
            .put("format", "tpm2")
            .put("securityLevel", "hardware")
            .put("nonce", b64(nonce))
            .put("certificateChain", JSONArray(listOf(b64(certificate))))
            .put("platformPcrs", JSONObject(pcrs.entries.associate { (i, v) -> i.toString() to b64(v) }))
            .put("quoteData", b64(quote))
            .put("quoteSignature", b64(signature))
            .put("bootHashHex", "00".repeat(32))
            .put("bootStateVerified", true)
    }

    /** A TPMS_ATTEST quote over [nonce] covering [pcrs] in the SHA-256 bank. */
    private fun quote(nonce: ByteArray): ByteArray {
        val bitmap = ByteArray(3)
        pcrs.keys.forEach { bitmap[it / 8] = (bitmap[it / 8].toInt() or (1 shl (it % 8))).toByte() }
        val digest = MessageDigest.getInstance("SHA-256").run {
            pcrs.values.forEach { update(it) }
            digest()
        }
        val signer = byteArrayOf(0x00, 0x0B) + ByteArray(32) { 0x42 }
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply {
            writeInt(0xFF544347.toInt()) // TPM_GENERATED_VALUE
            writeShort(0x8018) // TPM_ST_ATTEST_QUOTE
            writeShort(signer.size)
            write(signer)
            writeShort(nonce.size)
            write(nonce)
            write(ByteArray(17)) // clockInfo
            write(ByteArray(8)) // firmwareVersion
            writeInt(1) // one PCR selection
            writeShort(0x000B) // SHA-256 bank
            writeByte(bitmap.size)
            write(bitmap)
            writeShort(digest.size)
            write(digest)
        }
        return out.toByteArray()
    }

    private fun sign(keys: KeyPair, data: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(keys.private)
        update(data)
        sign()
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private fun bindActivity() {
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        activity = scenario
        scenario.onActivity { probe.service.setActivity(it) }
    }

    private fun gattProbe(): GattServerProbe {
        val remote = GattServerProbe.remoteDevice(context, DEVICE_ADDRESS)
        assumeTrue("this device has no Bluetooth adapter", remote != null)
        return GattServerProbe(context).also { gattProbe = it }
    }

    /**
     * Clicks a dialog button once the prompt is actually on screen. The prompt
     * is raised from another coroutine, so it may not exist on the first look.
     */
    private fun clickDialogButton(buttonId: Int, pending: Deferred<*>) {
        awaitCondition("the pairing prompt never appeared", PROMPT_TIMEOUT_MS) {
            pending.isCompleted || runCatching {
                onView(withId(buttonId)).inRoot(isDialog()).perform(click())
            }.isSuccess
        }
    }

    private companion object {
        const val DEVICE_ADDRESS = "AA:BB:CC:DD:EE:FA"

        /** `RemoteKeyClient.BASE_REQUEST_ID`. */
        const val REMOTE_BASE_REQUEST_ID = 1_000_000L

        const val TIMEOUT_MS = PROMPT_TIMEOUT_MS
        const val POLL_MS = 100L
        const val DAY_MS = 24L * 60 * 60 * 1000
    }
}
