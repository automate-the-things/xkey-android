package com.automatethethings.xkey.enterprise

import android.app.Application
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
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

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PolicyPreviewTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private val otherKey = p256()
    private val serial3 = sign(payload(3), soKey)
    private val serial4 = sign(payload(4), soKey)
    private val serial2 = sign(payload(2), soKey)
    private lateinit var file: File
    private lateinit var storeAudit: CountingSink
    private lateinit var store: EnterprisePolicyStore

    /** Counts every audit call, accepted ones included. */
    private class CountingSink : PolicyAuditSink {
        val events = mutableListOf<String>()

        override fun applied(serial: Long, orgId: String, source: PolicySourceKind, keyId: String, origin: String?) {
            events += "applied $serial"
        }

        override fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?, origin: String?) {
            events += "refused $reason $source"
        }

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) {
            events += "rotated $serial"
        }
    }

    /** Offers a fixed key; tests only. */
    private class FixedAnchor(private val key: ByteArray) : TrustAnchorSource {
        override suspend fun anchorFor(kind: PolicySourceKind): ByteArray = key
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        file = File(temp.newFolder("policy"), EnterprisePolicyStore.FILE_NAME)
        storeAudit = CountingSink()
        store = EnterprisePolicyStore(file, clock, storeAudit)
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun applyFirst() = runBlocking {
        val result = store.applyPolicy(serial3, PolicySourceKind.MANAGED_CONFIGURATION, null, NO_MANAGED_KEY, spki(soKey))
        assertTrue("applied: $result", result is ApplyResult.Applied)
        storeAudit.events.clear()
    }

    private fun appliedSerial(): Long = (store.effectivePolicy.value as EffectivePolicy.Applied).policy.policySerial

    @Test
    fun `a fresh store with no key refuses NO_KEY`() {
        assertEquals(PolicyPreview.Refused(RefusalReason.NO_KEY), runBlocking { store.previewPolicy(serial3, NO_MANAGED_KEY, null) }.withoutSerial())
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `a fresh store with the signer's key accepts as a first pin and writes nothing`() {
        val preview = runBlocking { store.previewPolicy(serial3, NO_MANAGED_KEY, spki(soKey)) }
        preview as PolicyPreview.Accepted
        assertTrue(preview.firstPin)
        assertEquals(PolicySignature.keyId(spki(soKey)), preview.keyId)
        assertEquals(3L, preview.policy.policySerial)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `after an apply a higher serial previews without a first pin and ignores an offered key`() {
        applyFirst()
        val preview = runBlocking { store.previewPolicy(serial4, NO_MANAGED_KEY, spki(otherKey)) }
        preview as PolicyPreview.Accepted
        assertFalse(preview.firstPin)
        assertEquals(PolicySignature.keyId(spki(soKey)), preview.keyId)
        assertEquals(3L, appliedSerial())
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `a lower or equal serial previews LOW_SERIAL and the store is unchanged`() {
        applyFirst()
        val sealed = file.readBytes()
        assertEquals(RefusalReason.LOW_SERIAL, (runBlocking { store.previewPolicy(serial2, NO_MANAGED_KEY, null) } as PolicyPreview.Refused).reason)
        assertEquals(RefusalReason.LOW_SERIAL, (runBlocking { store.previewPolicy(serial3, NO_MANAGED_KEY, null) } as PolicyPreview.Refused).reason)
        assertEquals(3L, appliedSerial())
        assertArrayEquals(sealed, file.readBytes())
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `the intake audits a refused preview once with its kind`() {
        val audit = RecordingPolicyAudit()
        val preview = runBlocking { PolicyIntake.of(store, NO_MANAGED_KEY, audit).previewPolicy(PolicySourceKind.USER_IMPORT, serial3) }
        assertEquals(RefusalReason.NO_KEY, (preview as PolicyPreview.Refused).reason)
        assertEquals(listOf(RefusalReason.NO_KEY to PolicySourceKind.USER_IMPORT), audit.refusals.map { it.first to it.second })
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `the intake refuses a malformed file once without reaching the store`() {
        val audit = RecordingPolicyAudit()
        var calls = 0
        val intake = PolicyIntake(RecordingStoreImport().call, audit, { _, _ -> calls++; PolicyPreview.Refused(RefusalReason.NO_KEY) })
        val preview = runBlocking { intake.previewPolicy(PolicySourceKind.USER_IMPORT, "not json".toByteArray()) }
        assertEquals(PolicyPreview.Refused(RefusalReason.BAD_FORMAT), preview)
        assertEquals(0, calls)
        assertEquals(listOf(Triple(RefusalReason.BAD_FORMAT, PolicySourceKind.USER_IMPORT, null)), audit.refusals)
    }

    @Test
    fun `an accepted preview is never audited`() {
        val audit = CountingSink()
        val intake = PolicyIntake.of(store, NO_MANAGED_KEY, audit, FixedAnchor(spki(soKey)))
        val preview = runBlocking { intake.previewPolicy(PolicySourceKind.USER_IMPORT, serial3) }
        assertTrue("accepted: $preview", preview is PolicyPreview.Accepted)
        assertEquals(emptyList<String>(), audit.events)
        assertEquals(emptyList<String>(), storeAudit.events)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
    }

    @Test
    fun `the preview of a first policy refuses what the apply refuses for the same managed name`() {
        fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
        val names = mapOf(
            "another key" to (ManagedKeyName { managedKeyValues(pin = hex(pinOf(otherKey))) } to RefusalReason.PIN_MISMATCH),
            "a malformed pin" to (ManagedKeyName { managedKeyValues(pin = "00") } to RefusalReason.PIN_MISMATCH),
            "a malformed key" to (ManagedKeyName { managedKeyValues(key = "?") } to RefusalReason.BAD_FORMAT),
            "no answer" to (ManagedKeyName { error("no answer") } to RefusalReason.STORE_UNREADABLE),
            "the signer's key" to (ManagedKeyName { managedKeyValues(pin = hex(pinOf(soKey))) } to null),
        )
        for ((what, case) in names) {
            val (name, reason) = case
            val intake = PolicyIntake.of(store, name, CountingSink(), FixedAnchor(spki(soKey)))

            val preview = runBlocking { intake.previewPolicy(PolicySourceKind.USER_IMPORT, serial3) }
            val applied = runBlocking {
                store.applyPolicy(serial3, PolicySourceKind.USER_IMPORT, null, name, spki(soKey))
            }

            assertEquals("preview, $what", reason, (preview as? PolicyPreview.Refused)?.reason)
            assertEquals("apply, $what", reason, (applied as? ApplyResult.Refused)?.reason)
            assertEquals("stored, $what", reason == null, file.exists())
        }
    }

    private fun PolicyPreview.withoutSerial(): PolicyPreview =
        if (this is PolicyPreview.Refused) copy(serial = null) else this
}
