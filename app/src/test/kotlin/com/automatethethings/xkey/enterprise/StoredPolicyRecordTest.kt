// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.app.Application
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.enterprise.PolicyTestSigner.tampered
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.policy.SealTimeout
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyPair
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A policy that is in the store as an envelope record stays in force.
 *
 * The files in `enterprise-policy/stored-record` were made once by a
 * throwaway test: it made a P-256 key in memory, signed `envelope-policy.json`
 * with [PolicyTestSigner.sign], applied it with [EnterprisePolicyStore] and
 * wrote the plain record the store had sealed to `record.bin`.
 * `so-key.spki.hex` is the SPKI of the public key; the private key was never
 * written anywhere, so no other file can be signed with it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class StoredPolicyRecordTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val replacedPins = mutableListOf<String>()
    private lateinit var file: File

    /** Keeps the key id of each stored pin that a managed pin replaced. */
    private val sink = object : PolicyAuditSink {
        override fun applied(serial: Long, orgId: String, source: PolicySourceKind, keyId: String, origin: String?) = Unit

        override fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?, origin: String?) = Unit

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) = Unit

        override fun pinReplaced(fromKeyId: String, toKeyId: String, serial: Long, source: PolicySourceKind) {
            replacedPins += fromKeyId
        }
    }

    /** What `envelope-policy.json` sets. */
    private val committedPolicy = PolicyPayload(
        policyVersion = 1,
        policySerial = 42,
        orgId = "example.org",
        notBefore = Instant.parse("2026-01-01T00:00:00Z"),
        expires = Instant.parse("2027-01-01T00:00:00Z"),
        organizationName = "Example Org",
        nextSoKeySpki = null,
        phone = PhonePolicy(
            phoneAllowTcpTransport = false,
            phoneAllowedKeyAlgorithms = listOf("ES256", "Ed25519"),
            phoneRequireStrongbox = true,
            attestationMode = "strict",
            phoneAuthTimeWindowMax = Duration.ofSeconds(30),
            minPinLength = 8,
            phoneAllowKeyExport = false,
            phoneSealTimeout = SealTimeout.After(Duration.ofMinutes(90)),
            locks = mapOf("lock_phone_transport_policy" to true),
        ),
    )

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        file = File(temp.newFolder("policy"), EnterprisePolicyStore.FILE_NAME)
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    @Test
    fun `the committed record is what the store writes for the committed file`() {
        val result = store().applyNow(resource("envelope-policy.json"), offeredKey = committedSpki())

        assertEquals(ApplyResult.Applied(committedPolicy, rotated = false), result)
        assertArrayEquals(resource("record.bin"), openSealed(1))
    }

    @Test
    fun `a record written by the envelope code loads with its pin, serial and values`() {
        placeRecord(serial = 42, plain = resource("record.bin"))
        val onDisk = file.readBytes()

        val store = store()

        assertEquals(EffectivePolicy.Applied(committedPolicy), store.effectivePolicy.value)
        assertArrayEquals("loading a record writes nothing", onDisk, file.readBytes())

        // The stored serial counts: the same serial from a newly pinned key is refused.
        val newKey = p256()
        assertEquals(
            ApplyResult.Refused(RefusalReason.LOW_SERIAL),
            store.applyNow(sign(payload(42), newKey), managedPin = pinOf(newKey), offeredKey = spki(newKey))
        )
        // The stored pin counts: without a managed pin another key is refused,
        // and a managed pin replaces exactly the committed key.
        assertEquals(
            ApplyResult.Refused(RefusalReason.WRONG_KEY),
            store.applyNow(sign(payload(43), newKey), offeredKey = spki(newKey))
        )
        val moved = store.applyNow(sign(payload(43), newKey), managedPin = pinOf(newKey), offeredKey = spki(newKey))
        assertTrue("$moved", moved is ApplyResult.Applied)
        assertEquals(listOf(PolicySignature.keyId(committedSpki())), replacedPins)
    }

    @Test
    fun `after an envelope record an equal or lower serial is refused and a higher one replaces it`() {
        val soKey = p256()
        placeRecord(serial = 7, plain = record(7, spki(soKey), sign(payload(7), soKey)))
        val store = store()
        assertEquals(7L, store.serialInForce())

        // Another file with the stored serial, not the stored bytes again.
        val sameSerial = sign(payload(7, extra = "\"phone_allow_ble\":false"), soKey)
        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), store.applyNow(sameSerial))
        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), store.applyNow(sign(payload(6), soKey)))
        assertEquals(7L, store.serialInForce())

        val higher = store.applyNow(sign(payload(8), soKey))
        assertTrue("$higher", higher is ApplyResult.Applied)
        assertEquals(8L, store.serialInForce())
        assertEquals(8L, store().serialInForce())
    }

    @Test
    fun `a sealed record whose envelope has a malformed sig loads`() {
        val soKey = p256()
        placeRecord(serial = 7, plain = record(7, spki(soKey), malformedSig(sign(payload(7), soKey))))

        val store = store()

        assertEquals(7L, store.serialInForce())
    }

    @Test
    fun `the same envelope delivered to an empty store is refused`() {
        val soKey = p256()
        val store = store()

        val result = store.applyNow(malformedSig(sign(payload(7), soKey)), offeredKey = spki(soKey))

        assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), result)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse("nothing is stored", file.exists())
    }

    /** [envelope] with a `sig` that is not base64url and everything else as it was. */
    private fun malformedSig(envelope: ByteArray): ByteArray {
        val text = String(envelope, Charsets.UTF_8)
        val at = text.lastIndexOf("\"sig\":\"")
        assertTrue("the envelope has a sig", at > 0)
        return (text.substring(0, at) + "\"sig\":\"not base64url!\"}").toByteArray(Charsets.UTF_8)
    }

    /**
     * An earlier version read `-0` as 0, so it accepted such a file and stored
     * its bytes as they came. The member is one the phone does not know: it is
     * allowed in a policy, and no field the phone reads accepts 0.
     */
    @Test
    fun `a record whose envelope holds a negative zero loads and a higher serial replaces it`() {
        val soKey = p256()
        placeRecord(serial = 7, plain = record(7, spki(soKey), withNegativeZero(7, soKey)))
        val onDisk = file.readBytes()

        val store = store()

        assertEquals(7L, store.serialInForce())
        assertArrayEquals("loading a record writes nothing", onDisk, file.readBytes())

        val higher = store.applyNow(sign(payload(8), soKey))
        assertTrue("$higher", higher is ApplyResult.Applied)
        assertEquals(8L, store.serialInForce())
        assertEquals(8L, store().serialInForce())
    }

    @Test
    fun `a delivered policy with a negative zero is refused, also over a record that holds one`() {
        val soKey = p256()
        val first = store()
        assertEquals(
            ApplyResult.Refused(RefusalReason.BAD_FORMAT),
            first.applyNow(withNegativeZero(7, soKey), offeredKey = spki(soKey))
        )
        assertEquals(EffectivePolicy.None, first.effectivePolicy.value)

        placeRecord(serial = 7, plain = record(7, spki(soKey), withNegativeZero(7, soKey)))
        val store = store()
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), store.applyNow(withNegativeZero(8, soKey)))
        assertEquals(7L, store.serialInForce())

        // The same policy with the zero written as 0 is accepted: only its spelling was refused.
        val plainZero = store.applyNow(sign(payload(8, extra = "\"$UNKNOWN_MEMBER\":0"), soKey))
        assertTrue("$plainZero", plainZero is ApplyResult.Applied)
    }

    /** A policy file with a `-0`, signed over the canonical form, in which it is 0. */
    private fun withNegativeZero(serial: Long, soKey: KeyPair): ByteArray = tampered(
        payload = payload(serial, extra = "\"$UNKNOWN_MEMBER\":-0"),
        signedPayload = payload(serial, extra = "\"$UNKNOWN_MEMBER\":0"),
        signer = soKey,
    )

    private fun store() = EnterprisePolicyStore(file, clock, sink)

    private fun EnterprisePolicyStore.applyNow(
        bytes: ByteArray,
        managedPin: ByteArray? = null,
        offeredKey: ByteArray? = null,
    ): ApplyResult = runBlocking { applyPolicy(bytes, PolicySourceKind.USER_IMPORT, managedPin, offeredKey) }

    private fun EnterprisePolicyStore.serialInForce(): Long? =
        (effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial

    private fun resource(name: String): ByteArray =
        javaClass.classLoader!!.getResourceAsStream("enterprise-policy/stored-record/$name")!!.use { it.readBytes() }

    private fun committedSpki(): ByteArray =
        String(resource("so-key.spki.hex"), Charsets.US_ASCII).trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** Puts [plain] in place as the store's first record: a new key in the Keystore and the file sealed under it. */
    private fun placeRecord(serial: Long, plain: ByteArray) {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        FakeAndroidKeyStore.keys[alias(1)] = key
        val header = ByteBuffer.allocate(HEADER_BYTES).putLong(1).putLong(serial).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(MAGIC + header)
        file.writeBytes(header + cipher.iv + cipher.doFinal(plain))
    }

    /** The plain record in the store's file, opened with the test Keystore's key of [generation]. */
    private fun openSealed(generation: Long): ByteArray {
        val sealed = file.readBytes()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = FakeAndroidKeyStore.keys.getValue(alias(generation)) as SecretKey
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, HEADER_BYTES, IV_BYTES))
        cipher.updateAAD(MAGIC + sealed.copyOf(HEADER_BYTES))
        val start = HEADER_BYTES + IV_BYTES
        return cipher.doFinal(sealed, start, sealed.size - start)
    }

    /** `XEP1 | serial | pin length | pin | envelope length | envelope`, built here and not by the store. */
    private fun record(serial: Long, pin: ByteArray, envelope: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            data.write(MAGIC)
            data.writeLong(serial)
            data.writeInt(pin.size)
            data.write(pin)
            data.writeInt(envelope.size)
            data.write(envelope)
        }
        return out.toByteArray()
    }

    private fun alias(generation: Long) = KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX + generation

    private companion object {
        val MAGIC = "XEP1".toByteArray(Charsets.US_ASCII)
        const val HEADER_BYTES = 16
        const val IV_BYTES = 12

        /** A payload member the phone does not read. */
        const val UNKNOWN_MEMBER = "desktop_example_limit"
    }
}
