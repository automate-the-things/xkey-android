package com.automatethethings.xkey.enterprise

import android.app.Application
import android.os.Bundle
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.PolicySignatureClass
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.security.MessageDigest
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class ManagedConfigPolicySourceTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val context: Application = ApplicationProvider.getApplicationContext()
    private val prefs = ManagedConfigPolicySource.prefs(context)
    private val audit = RecordingPolicyAudit()
    private val store = RecordingStoreImport()
    private val source = ManagedConfigPolicySource(PolicyIntake(store.call, audit), prefs)
    private val soKey = p256()
    private val policy = String(sign(payload(3), soKey), Charsets.UTF_8)
    private val pinHex = pinOf(soKey).joinToString("") { "%02x".format(it) }
    private val keyB64 = Base64.getEncoder().encodeToString(spki(soKey))

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun bundle(
        policy: String? = null,
        pin: String? = null,
        key: String? = null,
        signatureClass: String? = null,
    ) = Bundle().apply {
        signatureClass?.let { putString(ManagedConfigPolicySource.KEY_SIGNATURE_CLASS, it) }
        policy?.let { putString(ManagedConfigPolicySource.KEY_POLICY, it) }
        pin?.let { putString(ManagedConfigPolicySource.KEY_PIN, it) }
        key?.let { putString(ManagedConfigPolicySource.KEY_KEY, it) }
    }

    private fun sync(bundle: Bundle, on: ManagedConfigPolicySource = source): ApplyResult? =
        runBlocking { on.syncRestrictions(bundle) }

    @Test
    fun `an empty bundle delivers nothing`() {
        assertEquals(ManagedConfigResult.None, ManagedConfigPolicySource.deliveryFrom(Bundle()))
        assertEquals(ManagedConfigResult.None, ManagedConfigPolicySource.deliveryFrom(bundle(policy = "  ")))
        assertNull(sync(Bundle()))
        assertEquals(0, store.calls.size)
        assertEquals(emptyList<Any>(), audit.refusals)
    }

    @Test
    fun `so_policy alone delivers it with no pin and no key`() {
        sync(bundle(policy))
        val call = store.calls.single()
        assertArrayEquals(policy.toByteArray(Charsets.UTF_8), call.bytes)
        assertEquals(PolicySourceKind.MANAGED_CONFIGURATION, call.kind)
        assertNull(call.pin)
        assertNull(call.key)
    }

    @Test
    fun `a valid pin and key go with the policy`() {
        sync(bundle(policy, pin = pinHex.uppercase(), key = keyB64))
        val call = store.calls.single()
        assertArrayEquals(pinOf(soKey), call.pin)
        assertArrayEquals(spki(soKey), call.key)
    }

    @Test
    fun `a blank pin or key counts as not set`() {
        sync(bundle(policy, pin = "", key = " "))
        assertNull(store.calls.single().pin)
        assertNull(store.calls.single().key)
    }

    @Test
    fun `a malformed pin delivers nothing and records one refusal`() {
        val result = sync(bundle(policy, pin = pinHex.dropLast(1), key = keyB64))
        assertEquals(ApplyResult.Refused(RefusalReason.PIN_MISMATCH), result)
        assertEquals(0, store.calls.size)
        assertEquals(
            listOf(Triple(RefusalReason.PIN_MISMATCH, PolicySourceKind.MANAGED_CONFIGURATION, null)),
            audit.refusals,
        )
        assertNull("the same malformed values are not refused again", sync(bundle(policy, pin = pinHex.dropLast(1), key = keyB64)))
        assertEquals(1, audit.refusals.size)
    }

    @Test
    fun `a malformed key delivers nothing and records one refusal`() {
        val result = sync(bundle(policy, pin = pinHex, key = "not base64!"))
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), result)
        assertEquals(0, store.calls.size)
        assertEquals(
            listOf(Triple(RefusalReason.BAD_FORMAT, PolicySourceKind.MANAGED_CONFIGURATION, null)),
            audit.refusals,
        )
    }

    @Test
    fun `the same bundle twice delivers once, even from a new source`() {
        sync(bundle(policy, key = keyB64))
        assertNull(sync(bundle(policy, key = keyB64)))
        val restarted = ManagedConfigPolicySource(PolicyIntake(store.call, audit), ManagedConfigPolicySource.prefs(context))
        assertNull(sync(bundle(policy, key = keyB64), restarted))
        assertEquals(1, store.calls.size)
    }

    @Test
    fun `a changed policy or a changed key delivers again`() {
        sync(bundle(policy, key = keyB64))
        val newer = String(sign(payload(4), soKey), Charsets.UTF_8)
        sync(bundle(newer, key = keyB64))
        sync(bundle(newer, key = Base64.getEncoder().encodeToString(spki(p256()))))
        sync(bundle(newer))
        assertEquals(4, store.calls.size)
    }

    /** The digest of the three values as versions before `so_signature_class` wrote it. */
    private fun threeValueDigest(vararg values: String?): String {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            for (value in values) {
                out.writeByte(if (value == null) 0 else 1)
                if (value == null) continue
                out.writeInt(value.toByteArray(Charsets.UTF_8).size)
                out.write(value.toByteArray(Charsets.UTF_8))
            }
        }
        return MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray()).joinToString("") { "%02x".format(it) }
    }

    @Test
    fun `values an older version handled are not handled again without a signature class`() {
        for ((pin, key) in listOf(null to null, pinHex to keyB64, null to keyB64)) {
            prefs.edit().putString(ManagedConfigPolicySource.PREF_LAST_HANDLED, threeValueDigest(policy, pin, key)).commit()
            assertNull(sync(bundle(policy, pin, key)))
            assertNull("a blank class is not set", sync(bundle(policy, pin, key, signatureClass = " ")))
        }
        assertEquals(0, store.calls.size)

        sync(bundle(policy, key = keyB64, signatureClass = "hybrid"))
        assertEquals(1, store.calls.size)
    }

    @Test
    fun `a changed signature class delivers again`() {
        for (value in listOf(null, "hybrid", "classical", null)) {
            assertNotNull(value, sync(bundle(policy, key = keyB64, signatureClass = value)))
            assertNull(value, sync(bundle(policy, key = keyB64, signatureClass = value)))
        }
        val number = bundle(policy, key = keyB64).apply { putInt(ManagedConfigPolicySource.KEY_SIGNATURE_CLASS, 1) }
        assertNotNull(sync(number))
        assertEquals(5, store.calls.size)
    }

    @Test
    fun `the signature class is hybrid, not set or refused`() {
        fun read(bundle: Bundle) = ManagedConfigPolicySource.requiredSignatureClass(bundle)
        assertNull(read(Bundle()))
        assertNull(read(bundle(signatureClass = "")))
        assertNull(read(bundle(signatureClass = " ")))
        assertEquals(PolicySignatureClass.HYBRID, read(bundle(signatureClass = "hybrid")))
        for (value in listOf("classical", "Hybrid", "hybrid ", "none")) {
            assertThrows(value, PolicyFormatException::class.java) { read(bundle(signatureClass = value)) }
        }
        val number = Bundle().apply { putInt(ManagedConfigPolicySource.KEY_SIGNATURE_CLASS, 1) }
        assertThrows(PolicyFormatException::class.java) { read(number) }
    }

    @Test
    fun `with the real store a managed class refuses an ES256 policy until it is removed`() {
        val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
        val realAudit = RecordingPolicyAudit()
        var current = Bundle()
        val real = EnterprisePolicyStore(File(temp.newFolder("e"), EnterprisePolicyStore.FILE_NAME), clock, realAudit) {
            ManagedConfigPolicySource.requiredSignatureClass(current)
        }
        val applying = ManagedConfigPolicySource(PolicyIntake.of(real, realAudit), prefs)
        fun deliver(bundle: Bundle): ApplyResult? {
            current = bundle
            return sync(bundle, applying)
        }

        val hybrid = bundle(policy, pin = pinHex, key = keyB64, signatureClass = "hybrid")
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_ALG), deliver(hybrid))
        assertNull("the same values are not handled again", deliver(hybrid))
        val unknown = bundle(policy, pin = pinHex, key = keyB64, signatureClass = "classical")
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), deliver(unknown))
        assertEquals(EffectivePolicy.None, real.effectivePolicy.value)
        val applied = deliver(bundle(policy, pin = pinHex, key = keyB64))
        assertTrue("applied: $applied", applied is ApplyResult.Applied)

        val composite = PolicyTestSigner.composite()
        val moved = bundle(
            String(sign(payload(4), composite), Charsets.UTF_8),
            pin = pinOf(composite).joinToString("") { "%02x".format(it) },
            key = Base64.getEncoder().encodeToString(spki(composite)),
            signatureClass = "hybrid",
        )
        val replaced = deliver(moved)
        assertTrue("applied: $replaced", replaced is ApplyResult.Applied)
    }

    @Test
    fun `a store fault is retried at the next sync`() {
        for (fault in listOf(RefusalReason.STORE_WRITE_FAILED, RefusalReason.STORE_UNREADABLE)) {
            store.result = ApplyResult.Refused(fault)
            assertEquals(ApplyResult.Refused(fault), sync(bundle(policy)))
        }
        store.result = ApplyResult.Refused(RefusalReason.LOW_SERIAL)
        sync(bundle(policy))
        assertNull(sync(bundle(policy)))
        assertEquals(3, store.calls.size)
    }

    @Test
    fun `an envelope in so_policy is refused once and not handed over again`() {
        val envelope = String(PolicyTestSigner.envelope(payload(3), soKey), Charsets.UTF_8)

        val result = sync(bundle(envelope, pin = pinHex, key = keyB64))

        assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), result)
        assertNull("the same envelope again", sync(bundle(envelope, pin = pinHex, key = keyB64)))
        assertEquals(0, store.calls.size)
        assertEquals(
            listOf(Triple(RefusalReason.BAD_FORMAT, PolicySourceKind.MANAGED_CONFIGURATION, null)),
            audit.refusals,
        )
    }

    @Test
    fun `a signed file after it needs a serial above the stored one`() {
        val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
        val realAudit = RecordingPolicyAudit()
        val real = EnterprisePolicyStore(File(temp.newFolder("c"), EnterprisePolicyStore.FILE_NAME), clock, realAudit)
        val applying = ManagedConfigPolicySource(PolicyIntake.of(real, realAudit), prefs)
        fun deliver(bytes: ByteArray) = sync(bundle(String(bytes, Charsets.UTF_8), key = keyB64), applying)
        fun serial() = (real.effectivePolicy.value as EffectivePolicy.Applied).policy.policySerial
        val first = deliver(sign(payload(3), soKey))
        assertTrue("applied: $first", first is ApplyResult.Applied)

        assertEquals(
            ApplyResult.Refused(RefusalReason.BAD_FORMAT),
            deliver(PolicyTestSigner.envelope(payload(9), soKey)),
        )
        assertEquals("the refused envelope's serial does not count", 3L, serial())

        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), deliver(sign(payload(3), soKey)))
        val next = deliver(sign(payload(4), soKey))
        assertTrue("applied: $next", next is ApplyResult.Applied)
        assertEquals(4L, serial())
    }

    @Test
    fun `a policy of another organization is refused once unless the pin brings a new key`() {
        val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
        val realAudit = RecordingPolicyAudit()
        val real = EnterprisePolicyStore(File(temp.newFolder("d"), EnterprisePolicyStore.FILE_NAME), clock, realAudit)
        val applying = ManagedConfigPolicySource(PolicyIntake.of(real, realAudit), prefs)
        fun inForce() = (real.effectivePolicy.value as EffectivePolicy.Applied).policy
        val first = sync(bundle(policy, pin = pinHex, key = keyB64), applying)
        assertTrue("applied: $first", first is ApplyResult.Applied)

        val other = bundle(
            String(sign(payload(4, orgId = "example.net"), soKey), Charsets.UTF_8), pin = pinHex, key = keyB64
        )
        assertEquals(ApplyResult.Refused(RefusalReason.WRONG_ORG), sync(other, applying))
        assertNull("the same policy is not handed over again", sync(other, applying))
        assertEquals(3L, inForce().policySerial)
        assertEquals("example.org", inForce().orgId)
        assertEquals(
            listOf(Triple(RefusalReason.WRONG_ORG, PolicySourceKind.MANAGED_CONFIGURATION, 4L)),
            realAudit.refusals,
        )

        val newKey = p256()
        val moved = bundle(
            String(sign(payload(4, orgId = "example.net"), newKey), Charsets.UTF_8),
            pin = pinOf(newKey).joinToString("") { "%02x".format(it) },
            key = Base64.getEncoder().encodeToString(spki(newKey)),
        )
        val replaced = sync(moved, applying)
        assertTrue("applied: $replaced", replaced is ApplyResult.Applied)
        assertEquals("example.net", inForce().orgId)
        assertEquals(1, realAudit.refusals.size)
    }

    @Test
    fun `a removed so_policy delivers nothing and clears nothing`() {
        sync(bundle(policy))
        val handled = prefs.getString(ManagedConfigPolicySource.PREF_LAST_HANDLED, null)
        assertTrue(handled != null)
        assertNull(sync(Bundle()))
        assertNull(sync(bundle(pin = pinHex, key = keyB64)))
        assertEquals(1, store.calls.size)
        assertEquals(handled, prefs.getString(ManagedConfigPolicySource.PREF_LAST_HANDLED, null))
    }

    @Test
    fun `with the real store a managed policy, key and pin apply, and a first import without a key is refused`() {
        val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
        val realAudit = RecordingPolicyAudit()
        val real = EnterprisePolicyStore(File(temp.newFolder("a"), EnterprisePolicyStore.FILE_NAME), clock, realAudit)
        val applying = ManagedConfigPolicySource(PolicyIntake.of(real, realAudit), prefs)
        val result = sync(bundle(policy, pin = pinHex, key = keyB64), applying)
        assertTrue("applied: $result", result is ApplyResult.Applied)
        assertEquals(3L, (real.effectivePolicy.value as EffectivePolicy.Applied).policy.policySerial)

        // The store's sealing keys are app-wide: a key with no record reads as a
        // removed policy, so a fresh store needs a fresh Keystore, as on a new phone.
        FakeAndroidKeyStore.clear()
        val fresh = EnterprisePolicyStore(File(temp.newFolder("b"), EnterprisePolicyStore.FILE_NAME), clock, realAudit)
        val noKey = ManagedConfigPolicySource(
            PolicyIntake.of(fresh, realAudit),
            context.getSharedPreferences("managed-config-no-key", 0),
        )
        assertEquals(ApplyResult.Refused(RefusalReason.NO_KEY), sync(bundle(policy, pin = pinHex), noKey))
        assertEquals(EffectivePolicy.None, fresh.effectivePolicy.value)
    }
}
