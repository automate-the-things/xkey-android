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
import com.automatethethings.xkey.auth.BiometricActivityLauncher
import com.automatethethings.xkey.auth.PromptOwnership
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.settings.DeviceLookup
import com.automatethethings.xkey.settings.PairedDeviceData
import com.automatethethings.xkey.settings.PairedDeviceRepository
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The local.getPublicKey and local.sign contract a desktop JWS signer (a DPoP
 * proof signer) relies on for a phone ES256 key: the public key is a P-256
 * SubjectPublicKeyInfo, the phone hashes the whole signing input itself, and
 * the signature comes back as ASN.1 DER, which the desktop converts to the
 * raw r || s form JWS uses.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LocalSignJwsContractTest {

    private lateinit var context: Context
    private lateinit var keystore: KeystoreManager
    private lateinit var launcher: BiometricActivityLauncher
    private lateinit var handler: RequestHandler
    private lateinit var keys: KeyDao
    private lateinit var policies: KeyPolicyDao
    private lateinit var pair: KeyPair
    private val signedData = mutableListOf<ByteArray>()
    private val signedAlgorithms = mutableListOf<String>()
    private val madeSignatures = mutableListOf<ByteArray>()

    private fun row() = KeyEntity(
        keyId = KEY,
        keyType = "signing",
        algorithm = "ES256",
        label = "",
        keySizeBits = 256,
        source = "local",
        authDurationSeconds = 0
    )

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

        policies = mockk(relaxed = true)
        coEvery { policies.deletion(any()) } returns null
        coEvery { policies.policyRow(any()) } returns null
        keys = mockk(relaxed = true)
        coEvery { keys.getByKeyId(KEY) } returns row()
        mockkObject(XKeyDatabase.Companion)
        every { XKeyDatabase.getInstance(any()) } returns mockk(relaxed = true) {
            every { keyPolicyDao() } returns policies
            every { keyDao() } returns keys
        }
        Dispatchers.setMain(UnconfinedTestDispatcher())

        context = mockk(relaxed = true)
        every { context.getSystemService(Context.KEYGUARD_SERVICE) } returns
            mockk<KeyguardManager>(relaxed = true)
        every { context.getSystemService(NotificationManager::class.java) } returns
            mockk<NotificationManager>(relaxed = true)

        pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
        val der = pair.public.encoded

        val alias = KeystoreManager.generalKeyAlias(KEY)
        keystore = mockk(relaxed = true)
        every { keystore.soleKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.exportKind(any()) } returns UserKeyKind.GENERAL
        every { keystore.rowKeyKind(any(), any(), any(), any()) } returns UserKeyKind.GENERAL
        // The fixture key answers only for this general key's alias and kind:
        // a handler that asked for another kind (or alias) gets no key, so the
        // contract cannot pass on a key the desktop could not verify with.
        every { keystore.publicKeyDERAt(any(), any()) } returns null
        every { keystore.publicKeyDERAt(alias, any()) } returns der
        every { keystore.getPublicKeyDER(any(), any(), any()) } returns null
        every { keystore.getPublicKeyDER(KEY, UserKeyKind.GENERAL, any()) } returns der
        every { keystore.generalKeyExists(KEY) } returns true
        every { keystore.hasSoftwareEd25519Key(any()) } returns false
        every { keystore.pqcSoftwareKeyRequiresUserAuth(KEY, any()) } returns false
        every { keystore.isPerOperationKey(alias) } returns false
        // A JVM Signature stands in for the Keystore: it signs the bytes and
        // the JCA algorithm it is given, and records both.
        coEvery { keystore.signApproved(alias, any(), any(), any(), any()) } coAnswers {
            val data = arg<ByteArray>(2)
            val jcaAlgorithm = arg<String>(3)
            signedData += data.copyOf()
            signedAlgorithms += jcaAlgorithm
            Signature.getInstance(jcaAlgorithm).run {
                initSign(pair.private)
                update(data)
                sign()
            }.also { madeSignatures += it.copyOf() }
        }

        // The user approves the request's prompt.
        launcher = mockk(relaxed = true)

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
            biometricLauncher = launcher,
            sessionAuthManager = null,
            pairedDeviceRepository = pairedDevices,
            pinManager = mockk(relaxed = true)
        ).also { it.setConnectedDevicePublicKeyHex(PEER) }
    }

    @After
    fun tearDown() {
        PromptOwnership.process.forgetSettled()
        Dispatchers.resetMain()
        releaseMocks()
    }

    @Test(timeout = 60_000)
    fun `getPublicKey der is a P-256 SubjectPublicKeyInfo`() {
        val result = call(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$KEY"}""").getJSONObject("result")

        assertEquals("ES256", result.getString("algorithm"))
        val key = publicKeyOf(result)
        assertEquals(p256().order, key.params.order)
        assertEquals(p256().curve, key.params.curve)
        assertEquals(p256().generator, key.params.generator)
        // The desktop builds the proof's jwk from it.
        assertEquals(32, coordinate(key.w.affineX).size)
        assertEquals(32, coordinate(key.w.affineY).size)
        // The export reads the general key, never another kind's key.
        verify { keystore.getPublicKeyDER(KEY, UserKeyKind.GENERAL, any()) }
        verify(exactly = 0) {
            keystore.getPublicKeyDER(any(), match { it != UserKeyKind.GENERAL }, any())
        }
    }

    @Test(timeout = 60_000)
    fun `sign ES256 passes the undigested signing input`() {
        val answer = sign()

        assertTrue("signed: $answer", answer.has("result"))
        assertEquals(1, signedData.size)
        assertArrayEquals(SIGNING_INPUT.toByteArray(Charsets.US_ASCII), signedData.single())
        assertEquals("SHA256withECDSA", signedAlgorithms.single())
    }

    @Test(timeout = 60_000)
    fun `sign ES256 relays the DER signature unchanged`() {
        val signature = Base64.getDecoder().decode(sign().getJSONObject("result").getString("signature"))

        assertArrayEquals(madeSignatures.single(), signature)
        // An ASN.1 SEQUENCE of two INTEGERs, never a raw 64-byte r || s.
        val (r, s) = derIntegers(signature)
        assertTrue(r.signum() > 0 && s.signum() > 0)
        val publicKey = publicKeyOf(call(MethodNames.LOCAL_GET_PUBLIC_KEY, """{"keyId":"$KEY"}""").getJSONObject("result"))
        val verifier = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(publicKey)
            update(SIGNING_INPUT.toByteArray(Charsets.US_ASCII))
        }
        assertTrue(verifier.verify(signature))
    }

    @Test(timeout = 60_000)
    fun `the DER signature converts to raw r and s that verify as a JWS`() {
        val der = Base64.getDecoder().decode(sign().getJSONObject("result").getString("signature"))

        val raw = derToRaw(der)
        assertEquals(64, raw.size)
        assertArrayEquals(der, rawToDer(raw))
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format").apply {
            initVerify(pair.public)
            update(SIGNING_INPUT.toByteArray(Charsets.US_ASCII))
        }
        assertTrue(verifier.verify(raw))
        // The compact JWS the desktop assembles from it.
        val jws = SIGNING_INPUT + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        assertEquals(3, jws.split('.').size)
    }

    @Test(timeout = 60_000)
    fun `the answer names ES256 and userVerified`() {
        val result = sign().getJSONObject("result")

        assertEquals("ES256", result.getString("algorithm"))
        assertTrue("userVerified present: $result", result.has("userVerified"))
        assertTrue(result.get("userVerified") is Boolean)
    }

    private fun sign(): JSONObject {
        val data = Base64.getEncoder().encodeToString(SIGNING_INPUT.toByteArray(Charsets.US_ASCII))
        return call(
            MethodNames.LOCAL_SIGN,
            """{"keyId":"$KEY","algorithm":"ES256","data":"$data","userVerificationRequired":true}"""
        )
    }

    private fun call(method: String, params: String): JSONObject = runBlocking(Dispatchers.Default) {
        val request = """{"jsonrpc":"2.0","id":1,"method":"$method","params":$params}"""
        withContext(RequestHandler.servedConnection(binding, PEER, "test:connection")) {
            JSONObject(String(handler.handleRawRequest(request.toByteArray(Charsets.UTF_8)), Charsets.UTF_8))
        }
    }

    private fun publicKeyOf(result: JSONObject): ECPublicKey {
        val der = Base64.getDecoder().decode(result.getString("publicKey"))
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
    }

    private fun p256(): ECParameterSpec = AlgorithmParameters.getInstance("EC")
        .apply { init(ECGenParameterSpec("secp256r1")) }
        .getParameterSpec(ECParameterSpec::class.java)

    private companion object {
        const val KEY = "dpop-sign-key"
        const val PEER = "aa01"
        val binding = SessionBindingProvider {
            SessionBinding(ByteArray(32) { 3 }, ByteArray(32) { 4 }, ByteArray(0))
        }

        private fun b64url(json: String) =
            Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray(Charsets.UTF_8))

        /** A DPoP-shaped JWS signing input: base64url(header) "." base64url(payload). */
        val SIGNING_INPUT = b64url("""{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"x","y":"y"}}""") +
            "." + b64url("""{"jti":"e1j3V_bKic8-LAEB","htm":"POST","htu":"https://auth.example.com/oauth2/refresh","iat":1700000000}""")

        /** The 32-byte big-endian form of a P-256 value: sign byte dropped, left-padded. */
        fun coordinate(value: BigInteger): ByteArray {
            val bytes = value.toByteArray().let { if (it.size > 32 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
            require(bytes.size <= 32) { "not a P-256 value" }
            return ByteArray(32 - bytes.size) + bytes
        }

        /** The r and s of a DER ECDSA signature: SEQUENCE { INTEGER r, INTEGER s }. */
        fun derIntegers(der: ByteArray): Pair<BigInteger, BigInteger> {
            require(der[0] == 0x30.toByte()) { "not a DER SEQUENCE" }
            var i = 1
            val seqLen = if (der[i].toInt() and 0x80 != 0) {
                val n = der[i].toInt() and 0x7f
                var l = 0
                repeat(n) { l = (l shl 8) or (der[i + 1 + it].toInt() and 0xff) }
                i += 1 + n
                l
            } else {
                der[i++].toInt()
            }
            require(i + seqLen == der.size) { "SEQUENCE length mismatch" }
            fun integer(): BigInteger {
                require(der[i] == 0x02.toByte()) { "not an INTEGER" }
                val len = der[i + 1].toInt()
                val value = BigInteger(der.copyOfRange(i + 2, i + 2 + len))
                i += 2 + len
                return value
            }
            val r = integer()
            val s = integer()
            require(i == der.size) { "trailing bytes after s" }
            return r to s
        }

        fun derToRaw(der: ByteArray): ByteArray {
            val (r, s) = derIntegers(der)
            return coordinate(r) + coordinate(s)
        }

        fun rawToDer(raw: ByteArray): ByteArray {
            require(raw.size == 64)
            fun integer(half: ByteArray): ByteArray {
                val value = BigInteger(1, half).toByteArray()
                return byteArrayOf(0x02, value.size.toByte()) + value
            }
            val body = integer(raw.copyOfRange(0, 32)) + integer(raw.copyOfRange(32, 64))
            return ByteArrayOutputStream().apply {
                write(0x30)
                write(body.size)
                write(body)
            }.toByteArray()
        }
    }
}
