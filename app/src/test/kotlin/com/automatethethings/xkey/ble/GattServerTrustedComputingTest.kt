// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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

package com.automatethethings.xkey.ble

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.content.Context
import android.util.Base64
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.ca.EnrolledDeviceRepository
import com.automatethethings.xkey.ca.EnrollmentRefusal
import com.automatethethings.xkey.ca.IssuedCertificate
import com.automatethethings.xkey.crypto.SoftwareTpm
import com.automatethethings.xkey.enterprise.appliedPolicy
import com.automatethethings.xkey.enterprise.noEnterprisePolicy
import com.automatethethings.xkey.enterprise.policyOf
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.protocol.ErrorCodes
import com.automatethethings.xkey.protocol.MethodNames
import com.automatethethings.xkey.protocol.RemoteActivateCredentialParams
import com.automatethethings.xkey.protocol.RemoteActivateCredentialResult
import com.automatethethings.xkey.protocol.RemoteGetAttestationQuoteParams
import com.automatethethings.xkey.protocol.RequestHandler
import com.automatethethings.xkey.remote.BidirectionalMessageRouter
import com.automatethethings.xkey.settings.CertificateAuthoritySource
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.settings.TrustedComputingPolicy
import com.automatethethings.xkey.settings.TrustedComputingSettingsData
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.testing.ThreadWait
import com.automatethethings.xkey.testing.releaseMocks
import com.automatethethings.xkey.truststore.IDevIDVerificationResult
import com.automatethethings.xkey.truststore.IDevIDVerifier
import io.mockk.Called
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.runs
import io.mockk.verify
import java.lang.reflect.InvocationTargetException
import java.security.SecureRandom
import java.security.Security
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * Trusted computing in [GattServer]:
 *
 * - `handlePairingConfirmIfNeeded` with trustNewDevices off: a first-time
 *   `pairing.confirm` is answered `PAIRING_REJECTED` before the prompt,
 *   nothing is stored, one pairing-denied row is written, and the session is
 *   dropped.
 * - `performPostPairingEnrollment` with a requirement on and the ceremony
 *   unable to run (`refuseUnonboardable`): the certificate authority is not
 *   this phone, or this phone's authority is not configured. Either refuses
 *   the desktop with one refusal row and unpairs it.
 * - `performPostPairingEnrollment` with an xkms server selected and this
 *   phone's authority configured: the desktop is asked nothing and issued
 *   nothing. With this phone selected the same desktop is asked, and issued
 *   nothing when a server is configured while it answers. Its certificates are
 *   issued for the number of days in the settings. A desktop whose PCR bank
 *   the enterprise policy does not allow is asked for no quote and issued
 *   nothing.
 *
 * Drives the server's private message path by reflection, as
 * [GattServerIdEchoTest] does.
 */
class GattServerTrustedComputingTest {

    private companion object {
        const val ADDRESS = "AA:BB:CC:DD:EE:FF"
        const val NAME = "desktop"

        fun randomKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

        fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

        fun pairingConfirm(keyHex: String): ByteArray =
            ("""{"jsonrpc":"2.0","id":1,"method":"pairing.confirm",""" +
                """"params":{"deviceName":"$NAME","publicKeyHex":"$keyHex"}}""").toByteArray()
    }

    private lateinit var context: Context
    private lateinit var repo: PairedDeviceRepository
    private lateinit var requestHandler: RequestHandler
    private lateinit var callback: PairingConfirmationCallback
    private lateinit var tcSettings: TrustedComputingSettingsRepository
    private lateinit var gatt: BluetoothGattServer
    private lateinit var device: BluetoothDevice
    private lateinit var server: GattServer
    private var addedProvider = false

    @Before
    fun setUp() {
        addedProvider = Security.addProvider(BouncyCastleProvider()) != -1
        NoiseTestKeyStore.install()
        mockkStatic(Log::class)
        every { Log.v(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.d(any(), any<String>(), any()) } returns 0
        every { Log.i(any(), any<String>(), any()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0
        mockkObject(AuditLogger)
        every { AuditLogger.logDeviceUnpaired(any(), any()) } just runs
        every { AuditLogger.logPairingApproved(any(), any(), any()) } just runs
        every { AuditLogger.logPairingDenied(any(), any(), any()) } just runs
        every { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) } just runs

        context = mockk(relaxed = true)
        repo = PairedDeviceRepository(InMemorySharedPreferences())
        requestHandler = mockk(relaxed = true)
        callback = mockk()
        coEvery { callback.onPairingConfirmationRequired(any(), any(), any()) } returns true
        tcSettings = mockk()
        gatt = mockk(relaxed = true)
        every { gatt.notifyCharacteristicChanged(any(), any(), any()) } returns true
        every { gatt.notifyCharacteristicChanged(any(), any(), any(), any<ByteArray>()) } returns 0
        device = mockk(relaxed = true)
        every { device.address } returns ADDRESS
        every { device.name } returns NAME
        server = GattServer(
            context,
            requestHandler,
            messageRouter = BidirectionalMessageRouter(requestHandler),
            pairingCallback = callback,
            pairedDeviceRepository = repo,
            trustedComputingSettingsRepository = tcSettings
        )
        server.enterprisePolicy = { noEnterprisePolicy() }
        setField("gattServer", gatt)
        setField("responseCharacteristic", mockk<BluetoothGattCharacteristic>(relaxed = true))
    }

    @After
    fun tearDown() {
        server.destroy()
        awaitScopeFinished(server)
        releaseMocks()
        if (addedProvider) Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
    }

    // handlePairingConfirmIfNeeded

    @Test
    fun trustNewDevicesOffRejectsAFirstTimePairingConfirmAndDropsTheSession() = runBlocking<Unit> {
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            trustNewDevices = false
        )
        val desktop = connect()
        val keyHex = desktop.getLocalStaticPublicKey().hex()

        val answer = ask(desktop, pairingConfirm(keyHex))

        assertEquals(ErrorCodes.PAIRING_REJECTED, errorCode(answer))
        coVerify(exactly = 0) { callback.onPairingConfirmationRequired(any(), any(), any()) }
        assertFalse("nothing is stored", repo.isDeviceKnown(keyHex))
        verify(exactly = 1) {
            AuditLogger.logPairingDenied(keyHex, NAME, TrustedComputingPolicy.REASON_NEW_DEVICES_NOT_TRUSTED)
        }
        verify(exactly = 0) { AuditLogger.logPairingApproved(any(), any(), any()) }
        ThreadWait.until("the refused session is dropped") {
            getField<MutableStateFlow<ConnectionState>>("_connectionState").value == ConnectionState.Disconnected
        }
        assertEquals(null, getField<BluetoothDevice?>("connectedDevice"))
        assertFalse(server.isSessionEstablished())
    }

    @Test
    fun trustNewDevicesOnLeavesAFirstTimePairingConfirmToThePrompt() = runBlocking<Unit> {
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.NONE,
            trustNewDevices = true
        )
        val desktop = connect()
        val keyHex = desktop.getLocalStaticPublicKey().hex()

        val answer = ask(desktop, pairingConfirm(keyHex))

        assertTrue(answer, JSONObject(answer).getJSONObject("result").getBoolean("confirmed"))
        coVerify(exactly = 1) { callback.onPairingConfirmationRequired(NAME, keyHex.take(16), any()) }
        assertTrue(repo.isDeviceKnown(keyHex))
        verify(exactly = 0) { AuditLogger.logPairingDenied(any(), any(), any()) }
    }

    // performPostPairingEnrollment: refuseUnonboardable

    @Test
    fun withARequirementAnotherAuthorityRefusesAndUnpairsTheDesktop() = runBlocking<Unit> {
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.XKMS,
            requireTrustedIDevID = true
        )

        assertUnonboardableRefused(TrustedComputingPolicy.SETTING_REQUIRE_TRUSTED_IDEVID, "XKMS")
    }

    @Test
    fun withARequirementAnUnconfiguredAuthorityRefusesAndUnpairsTheDesktop() = runBlocking<Unit> {
        // This phone is the authority, but the server was given no CA and no
        // enrolled-device store.
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            requireFullAttestation = true
        )

        assertUnonboardableRefused(TrustedComputingPolicy.SETTING_REQUIRE_FULL_ATTESTATION, "not configured")
    }

    @Test
    fun withoutARequirementAnUnconfiguredAuthorityLeavesTheDesktopPaired() = runBlocking<Unit> {
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE
        )
        val keyHex = randomKey().hex()
        repo.addDevice(keyHex, NAME)

        call("performPostPairingEnrollment", keyHex, NAME, NoiseSession())

        assertTrue(repo.isDeviceKnown(keyHex))
        verify(exactly = 0) { AuditLogger.logDeviceEnrollmentRefused(any(), any(), any(), any()) }
    }

    // performPostPairingEnrollment: whose certificate authority is selected

    @Test
    fun withAServerSelectedTheDesktopIsAskedNothingAndIssuedNothing() = runBlocking<Unit> {
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.XKMS
        )
        val (ca, enrolled) = configureOwnAuthority()
        val desktop = connect()
        val keyHex = confirmPairing(desktop)
        val fragments = captureFragments()

        call("performPostPairingEnrollment", keyHex, NAME, getField<NoiseSession>("noiseSession"))

        assertEquals("nothing is sent to the desktop", 0, fragments.size)
        coVerify(exactly = 0) { ca.issueForPublicKey(any(), any(), any(), any()) }
        verify { listOf(ca, enrolled) wasNot Called }
        val stored = repo.getDevice(keyHex)
        assertNotNull("the desktop stays paired", stored)
        assertNull("no certificate is stored for it", stored?.idevidCertificateDER)
        assertNull(stored?.idevidTrustLevel)
    }

    /** The counterpart: only the selected authority differs, and the desktop is asked. */
    @Test
    fun withThisPhoneSelectedTheDesktopIsAskedForItsEnrollmentPackage() = runBlocking<Unit> {
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE
        )
        configureOwnAuthority()
        val desktop = connect()
        val keyHex = confirmPairing(desktop)
        val fragments = captureFragments()

        val enrollment = launch(Dispatchers.Default) {
            call("performPostPairingEnrollment", keyHex, NAME, getField<NoiseSession>("noiseSession"))
        }
        try {
            ThreadWait.until("a request reaches the desktop") { reassemble(fragments).isNotEmpty() }
            val request = String(desktop.decrypt(reassemble(fragments).single()), Charsets.UTF_8)
            assertEquals(MethodNames.REMOTE_GET_TCG_CSR_IDEVID, JSONObject(request).getString("method"))
        } finally {
            enrollment.cancelAndJoin()
        }
    }

    /** The settings are read again during the ceremony: the server is configured while the desktop answers. */
    @Test
    fun withAServerConfiguredDuringTheCeremonyTheDesktopIsIssuedNothing() = runBlocking<Unit> {
        val ownAuthority = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE
        )
        val settings = AtomicReference(ownAuthority)
        coEvery { tcSettings.getSettings() } answers { settings.get() }
        trustEveryEndorsement()
        val (ca, enrolled) = configureOwnAuthority()
        val desktop = connect()
        val keyHex = confirmPairing(desktop)
        val fragments = captureFragments()

        val enrollment = async(Dispatchers.Default) {
            runCatching {
                call("performPostPairingEnrollment", keyHex, NAME, getField<NoiseSession>("noiseSession"))
            }
        }
        val asked = answerUpToTheQuote(desktop, { reassemble(fragments) }) {
            settings.set(
                ownAuthority.copy(
                    caSource = CertificateAuthoritySource.XKMS,
                    xkmsEndpoint = "https://xkms.example.com"
                )
            )
        }

        val failure = enrollment.await().exceptionOrNull()
        assertTrue("$failure", failure is XkmsServerConfiguredException)
        assertEquals("nothing follows the quote request", asked, reassemble(fragments).size)
        coVerify(exactly = 0) { ca.issueForPublicKey(any(), any(), any(), any()) }
        verify(exactly = 0) { enrolled.enroll(any()) }
        assertNull("no certificate is stored for it", repo.getDevice(keyHex)?.idevidCertificateDER)
    }

    /**
     * Whether this phone may issue and for how many days come from one reading:
     * the server configured right after it does not mix its settings into the
     * certificates, and the desktop is sent none of them.
     */
    @Test
    fun aServerConfiguredRightAfterTheDecidingReadingChangesNoCertificateAndNothingIsSent() = runBlocking<Unit> {
        val atStart = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            tpmCertificateDays = 90
        )
        val withServer = atStart.copy(
            caSource = CertificateAuthoritySource.XKMS,
            xkmsEndpoint = "https://xkms.example.com",
            tpmCertificateDays = 30
        )
        val settings = AtomicReference(atStart)
        val quoted = AtomicBoolean(false)
        coEvery { tcSettings.getSettings() } answers {
            if (quoted.get()) settings.getAndSet(withServer) else settings.get()
        }
        trustEveryEndorsement()
        val (ca, enrolled) = configureOwnAuthority()
        val days = CopyOnWriteArrayList<Int>()
        coEvery { ca.issueForPublicKey(any(), any(), any(), any()) } answers {
            days += thirdArg<CertificateProfile>().validityDays
            IssuedCertificate(
                certificate = byteArrayOf(1),
                chain = listOf(byteArrayOf(2)),
                serialNumber = "01",
                subjectDN = "CN=$NAME",
                notAfter = Long.MAX_VALUE,
                fingerprint = "fp"
            )
        }
        val desktop = connect()
        val keyHex = confirmPairing(desktop)
        val fragments = captureFragments()

        val enrollment = async(Dispatchers.Default) {
            runCatching {
                call("performPostPairingEnrollment", keyHex, NAME, getField<NoiseSession>("noiseSession"))
            }
        }
        val asked = answerUpToTheQuote(desktop, { reassemble(fragments) }) { quoted.set(true) }

        val failure = enrollment.await().exceptionOrNull()
        assertTrue("$failure", failure is XkmsServerConfiguredException)
        assertEquals("both are issued as the one reading said", listOf(90, 90), days.toList())
        assertEquals("nothing follows the quote request", asked, reassemble(fragments).size)
        verify(exactly = 0) { enrolled.enroll(any()) }
        assertNull("no certificate is stored for it", repo.getDevice(keyHex)?.idevidCertificateDER)
    }

    /** The number of days is the one set when the certificates are issued, here changed while the desktop answers. */
    @Test
    fun theCertificatesAreIssuedForTheNumberOfDaysInTheSettings() = runBlocking<Unit> {
        val atStart = TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE,
            tpmCertificateDays = 90
        )
        val settings = AtomicReference(atStart)
        coEvery { tcSettings.getSettings() } answers { settings.get() }
        trustEveryEndorsement()
        val (ca, _) = configureOwnAuthority()
        val profiles = CopyOnWriteArrayList<CertificateProfile>()
        coEvery { ca.issueForPublicKey(any(), any(), any(), any()) } answers {
            profiles += thirdArg<CertificateProfile>()
            IssuedCertificate(
                certificate = byteArrayOf(1),
                chain = listOf(byteArrayOf(2)),
                serialNumber = "01",
                subjectDN = "CN=$NAME",
                notAfter = Long.MAX_VALUE,
                fingerprint = "fp"
            )
        }
        val desktop = connect()
        val keyHex = confirmPairing(desktop)
        val fragments = captureFragments()

        val enrollment = launch(Dispatchers.Default) {
            call("performPostPairingEnrollment", keyHex, NAME, getField<NoiseSession>("noiseSession"))
        }
        try {
            val asked = answerUpToTheQuote(desktop, { reassemble(fragments) }) {
                settings.set(atStart.copy(tpmCertificateDays = 30))
            }
            ThreadWait.until("the certificates are sent to the desktop") { reassemble(fragments).size > asked }
        } finally {
            enrollment.cancelAndJoin()
        }

        assertEquals(listOf("TcgIAK", "TcgIDevID"), profiles.map { it.javaClass.simpleName })
        assertEquals(listOf(30, 30), profiles.map { it.validityDays })
    }

    @Test
    fun aDesktopWhosePcrBankThePolicyDoesNotAllowIsAskedForNoActivationOrQuoteAndIssuedNothing()= runBlocking<Unit> {
        coEvery { tcSettings.getSettings() } returns TrustedComputingSettingsData(
            enabled = true,
            caSource = CertificateAuthoritySource.THIS_DEVICE
        )
        server.enterprisePolicy = { policyOf(appliedPolicy(PhonePolicy(allowedPcrBanks = setOf("sha384")))) }
        trustEveryEndorsement()
        val (ca, enrolled) = configureOwnAuthority()
        val desktop = connect()
        val keyHex = confirmPairing(desktop)
        val fragments = captureFragments()

        val enrollment = async(Dispatchers.Default) {
            runCatching {
                call("performPostPairingEnrollment", keyHex, NAME, getField<NoiseSession>("noiseSession"))
            }
        }
        val asked = answerUpToTheQuote(
            desktop, { reassemble(fragments) }, last = MethodNames.REMOTE_GET_TCG_CSR_IDEVID
        )

        val refused = EnrollmentRefusal.QuoteInvalid("quote bank sha256 is not allowed by the policy (allowed: sha384)")
        val failure = enrollment.await().exceptionOrNull()
        assertEquals("$failure", refused, (failure as? EnrollmentRefusedException)?.refusal)
        assertEquals("neither the activation nor a quote is asked for", asked, reassemble(fragments).size)
        verify(exactly = 1) { enrolled.recordRefusal(match { it.deviceId == keyHex && it.refusal == refused }) }
        verify(exactly = 0) { enrolled.enroll(any()) }
        coVerify(exactly = 0) { ca.issueForPublicKey(any(), any(), any(), any()) }
        assertNull("no certificate is stored for it", repo.getDevice(keyHex)?.idevidCertificateDER)
    }

    /** Lets the ceremony take the endorsement certificate of any TPM as a vendor's. */
    private fun trustEveryEndorsement() {
        mockkStatic(Base64::class)
        every { Base64.encodeToString(any(), any()) } answers {
            java.util.Base64.getEncoder().encodeToString(firstArg())
        }
        every { Base64.decode(any<String>(), any()) } answers {
            java.util.Base64.getDecoder().decode(firstArg<String>())
        }
        val verifier = mockk<IDevIDVerifier>()
        coEvery { verifier.verify(any()) } returns
            IDevIDVerificationResult.Trusted("external-ca", "CN=Software TPM EK", Long.MAX_VALUE, "ek")
        setField("idevidVerifier", verifier)
    }

    /**
     * Answers the ceremony's requests to [desktop], the encrypted [messages]
     * sent so far, as one with a TPM does, up to the quote or to the request
     * [last]; [atQuote] runs before the quote is answered. Returns the number
     * of requests.
     */
    private suspend fun answerUpToTheQuote(
        desktop: NoiseInitiatorSession,
        messages: () -> List<ByteArray>,
        last: String = MethodNames.REMOTE_GET_ATTESTATION_QUOTE,
        atQuote: () -> Unit = {}
    ): Int {
        val tpm = SoftwareTpm()
        var asked = 0
        do {
            ThreadWait.until("request ${asked + 1} reaches the desktop") { messages().size > asked }
            val request = JSONObject(String(desktop.decrypt(messages()[asked]), Charsets.UTF_8))
            val method = request.getString("method")
            asked++
            if (method == MethodNames.REMOTE_GET_ATTESTATION_QUOTE) atQuote()
            val reply = JSONObject()
                .put("jsonrpc", "2.0")
                .put("id", request.get("id"))
                .put("result", tpmAnswer(tpm, method, request.getJSONObject("params")))
            call("handleApplicationMessage", device, desktop.encrypt(reply.toString().toByteArray()))
        } while (method != last)
        return asked
    }

    /** What a desktop with [tpm] answers the ceremony's request [method] with. */
    private fun tpmAnswer(tpm: SoftwareTpm, method: String, params: JSONObject): JSONObject = when (method) {
        MethodNames.REMOTE_GET_TCG_CSR_IDEVID -> tpm.enrollmentPackage().toJson()
        MethodNames.REMOTE_ACTIVATE_CREDENTIAL -> RemoteActivateCredentialParams.fromJson(params).let {
            RemoteActivateCredentialResult(tpm.activateCredential(it.credentialBlob, it.encryptedSecret)).toJson()
        }
        MethodNames.REMOTE_GET_ATTESTATION_QUOTE -> RemoteGetAttestationQuoteParams.fromJson(params).let {
            tpm.quote(it.nonce, requireNotNull(it.pcrBank), it.pcrIndices).toJson()
        }
        else -> error("unexpected request $method")
    }

    /** Gives the server this phone's own certificate authority and enrolled-device store. */
    private fun configureOwnAuthority(): Pair<AndroidCA, EnrolledDeviceRepository> {
        val ca = mockk<AndroidCA>(relaxed = true)
        val enrolled = mockk<EnrolledDeviceRepository>(relaxed = true)
        setField("androidCA", ca)
        setField("enrolledDeviceRepository", enrolled)
        return ca to enrolled
    }

    /** Leaves the connected [desktop] paired and confirmed on its session; returns its key. */
    private suspend fun confirmPairing(desktop: NoiseInitiatorSession): String {
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        repo.addDevice(keyHex, NAME)
        setField("pairingConfirmed", true)
        return keyHex
    }

    /**
     * A paired desktop's post-pairing enrollment is refused with one refusal
     * row naming [setting] and a detail containing [why], and the desktop is
     * no longer paired.
     */
    private suspend fun assertUnonboardableRefused(setting: String, why: String) {
        val keyHex = randomKey().hex()
        repo.addDevice(keyHex, NAME)

        try {
            call("performPostPairingEnrollment", keyHex, NAME, NoiseSession())
            fail("a desktop the ceremony cannot run for must be refused")
        } catch (e: EnrollmentRefusedException) {
            assertTrue("${e.message}", e.message!!.contains(why))
        }

        assertFalse("the refused desktop is unpaired", repo.isDeviceKnown(keyHex))
        verify(exactly = 1) {
            AuditLogger.logDeviceEnrollmentRefused(
                deviceId = keyHex,
                deviceName = NAME,
                refusalCase = any(),
                detail = match { it.startsWith(setting) && it.contains(why) }
            )
        }
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /** Handshakes a new, unpaired desktop. */
    private suspend fun connect(): NoiseInitiatorSession {
        val desktop = NoiseInitiatorSession(randomKey())
        val keyHex = desktop.getLocalStaticPublicKey().hex()
        val session = NoiseSession().also { it.loadStaticKey(context) }
        val msg2 = session.processHandshakeMessage(desktop.createHandshakeMessage1())
            ?: throw AssertionError("the responder produced no msg2")
        desktop.processHandshakeMessage2(msg2)
        setField("connectedDevice", device)
        setField("noiseSession", session)
        setField("remotePublicKeyHex", keyHex)
        setField("authenticatedPeerKeyHex", null)
        setField("identityExchangeComplete", true)
        setField("pairingConfirmed", false)
        getField<ConcurrentHashMap<String, Int>>("deviceMtu")[ADDRESS] = 247
        getField<ConcurrentHashMap<String, Boolean>>("notificationEnabled")[ADDRESS] = true
        getField<ConcurrentHashMap<String, CompletableDeferred<Unit>>>("notificationReady")[ADDRESS] =
            CompletableDeferred(Unit)
        getField<MutableStateFlow<ConnectionState>>("_connectionState").value = ConnectionState.Connecting
        call("handleHandshakeMessage", device, desktop.createHandshakeMessage3())
        desktop.finalizeHandshake()
        assertTrue("the handshake completed", server.isSessionEstablished())
        return desktop
    }

    /** Sends [request] on the desktop's session and returns the one decrypted answer. */
    private suspend fun ask(desktop: NoiseInitiatorSession, request: ByteArray): String {
        val fragments = captureFragments()

        call("handleApplicationMessage", device, desktop.encrypt(request))

        return String(desktop.decrypt(reassemble(fragments).single()), Charsets.UTF_8)
    }

    /** Collects every fragment the server sends from here on. */
    private fun captureFragments(): List<ByteArray> {
        val fragments = CopyOnWriteArrayList<ByteArray>()
        val characteristic = mockk<BluetoothGattCharacteristic>(relaxed = true)
        every { characteristic.setValue(any<ByteArray>()) } answers {
            fragments.add(firstArg<ByteArray>().copyOf())
            true
        }
        setField("responseCharacteristic", characteristic)
        return fragments
    }

    /** The complete encrypted frames in [fragments]. */
    private fun reassemble(fragments: List<ByteArray>): List<ByteArray> {
        val reassembler = FragmentReassembler()
        return fragments.mapNotNull { reassembler.addFragment(it) }
    }

    private fun errorCode(answer: String): Int =
        JSONObject(answer).optJSONObject("error")?.getInt("code")
            ?: throw AssertionError("expected an error, got $answer")

    /** Calls the private suspend member [name] of the server, as its GATT callbacks do. */
    private suspend fun call(name: String, vararg args: Any?): Any? =
        suspendCoroutineUninterceptedOrReturn { continuation ->
            val method = GattServer::class.java.declaredMethods
                .single { it.name == name && it.parameterCount == args.size + 1 }
                .apply { isAccessible = true }
            try {
                method.invoke(server, *args, continuation)
            } catch (e: InvocationTargetException) {
                throw e.targetException
            }
        }

    private fun setField(name: String, value: Any?) {
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.set(server, value)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <T> getField(name: String): T =
        GattServer::class.java.getDeclaredField(name).apply { isAccessible = true }.get(server) as T
}
