package com.automatethethings.xkey.enterprise

import android.app.Application
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.policy.PolicySignatureClass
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
        val result = store.applyPolicy(serial3, PolicySourceKind.MANAGED_CONFIGURATION, null, spki(soKey))
        assertTrue("applied: $result", result is ApplyResult.Applied)
        storeAudit.events.clear()
    }

    private fun appliedSerial(): Long = (store.effectivePolicy.value as EffectivePolicy.Applied).policy.policySerial

    @Test
    fun `a fresh store with no key refuses NO_KEY`() {
        assertEquals(PolicyPreview.Refused(RefusalReason.NO_KEY), runBlocking { store.previewPolicy(serial3, null) }.withoutSerial())
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `a fresh store with the signer's key accepts as a first pin and writes nothing`() {
        val preview = runBlocking { store.previewPolicy(serial3, spki(soKey)) }
        preview as PolicyPreview.Accepted
        assertTrue(preview.firstPin)
        assertEquals(PolicySignature.keyId(spki(soKey)), preview.keyId)
        assertEquals(PolicySignatureClass.CLASSICAL, preview.signatureClass)
        assertEquals(3L, preview.policy.policySerial)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `the preview and the applied policy of a composite file are hybrid`() {
        val composite = PolicyTestSigner.composite()
        val envelope = sign(payload(3), composite)

        val preview = runBlocking { store.previewPolicy(envelope, spki(composite)) }
        assertTrue("accepted: $preview", preview is PolicyPreview.Accepted)
        preview as PolicyPreview.Accepted
        assertEquals(PolicySignatureClass.HYBRID, preview.signatureClass)
        assertEquals(PolicySignature.keyId(spki(composite)), preview.keyId)

        val applied = runBlocking { store.applyPolicy(envelope, PolicySourceKind.USER_IMPORT, null, spki(composite)) }
        assertTrue("applied: $applied", applied is ApplyResult.Applied)
        assertEquals(PolicySignatureClass.HYBRID, (store.effectivePolicy.value as EffectivePolicy.Applied).signatureClass)
    }

    @Test
    fun `after an apply a higher serial previews without a first pin and ignores an offered key`() {
        applyFirst()
        val preview = runBlocking { store.previewPolicy(serial4, spki(otherKey)) }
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
        assertEquals(RefusalReason.LOW_SERIAL, (runBlocking { store.previewPolicy(serial2, null) } as PolicyPreview.Refused).reason)
        assertEquals(RefusalReason.LOW_SERIAL, (runBlocking { store.previewPolicy(serial3, null) } as PolicyPreview.Refused).reason)
        assertEquals(3L, appliedSerial())
        assertArrayEquals(sealed, file.readBytes())
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `a policy of another organization previews WRONG_ORG as the import answers`() {
        applyFirst()
        val sealed = file.readBytes()
        for (serial in listOf(2L, 4L)) {
            val other = sign(payload(serial, orgId = "example.net"), soKey)

            assertEquals(
                PolicyPreview.Refused(RefusalReason.WRONG_ORG, serial),
                runBlocking { store.previewPolicy(other, spki(soKey)) },
            )
            assertEquals(emptyList<String>(), storeAudit.events)

            val applied = runBlocking { store.applyPolicy(other, PolicySourceKind.USER_IMPORT, null, spki(soKey)) }
            assertEquals(ApplyResult.Refused(RefusalReason.WRONG_ORG), applied)
            storeAudit.events.clear()
        }
        assertEquals(3L, appliedSerial())
        assertArrayEquals(sealed, file.readBytes())
    }

    /** What a preview by a store on the same file, with this managed requirement, answers. */
    private fun previewWith(
        bytes: ByteArray,
        offeredKey: ByteArray? = null,
        managed: () -> PolicySignatureClass?,
    ): PolicyPreview =
        runBlocking { EnterprisePolicyStore(file, clock, storeAudit, managed).previewPolicy(bytes, offeredKey) }

    @Test
    fun `the preview holds a file to the class the managed configuration requires`() {
        val composite = PolicyTestSigner.composite()
        val hybrid = { PolicySignatureClass.HYBRID }

        assertEquals(PolicyPreview.Refused(RefusalReason.BAD_ALG), previewWith(serial3, spki(soKey), hybrid))
        val first = previewWith(sign(payload(3), composite), spki(composite), hybrid)
        assertTrue("accepted: $first", (first as PolicyPreview.Accepted).firstPin)
        assertTrue(previewWith(serial3, spki(soKey)) { null } is PolicyPreview.Accepted)

        applyFirst()
        assertEquals(PolicyPreview.Refused(RefusalReason.BAD_ALG), previewWith(serial4, managed = hybrid))
        assertTrue(previewWith(serial4) { null } is PolicyPreview.Accepted)
        // The policy in force is refused for its serial, as before.
        assertEquals(PolicyPreview.Refused(RefusalReason.LOW_SERIAL, 3), previewWith(serial3, managed = hybrid))
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `the preview holds a file to the class the policy in force requires`() {
        val composite = PolicyTestSigner.composite()
        val requires = "\"policy_signature_class\":\"hybrid\""
        val offered = spki(soKey)
        runBlocking { store.applyPolicy(sign(payload(1, extra = requires), soKey), PolicySourceKind.USER_IMPORT, null, offered) }
        assertEquals(PolicyPreview.Refused(RefusalReason.BAD_ALG), previewWith(serial2) { null })

        val rotating = sign(payload(2, next = spki(composite), extra = requires), composite)
        runBlocking {
            store.applyPolicy(
                rotating, PolicySourceKind.MANAGED_CONFIGURATION, PolicyTestSigner.pinOf(composite), spki(composite)
            )
        }
        val next = previewWith(sign(payload(3), composite)) { null }
        assertTrue("accepted: $next", next is PolicyPreview.Accepted)
    }

    @Test
    fun `the preview refuses every file while the managed requirement is unknown or unreadable`() {
        val unknown = previewWith(serial3, spki(soKey)) { throw PolicyFormatException("unknown class") }
        assertEquals(PolicyPreview.Refused(RefusalReason.BAD_FORMAT), unknown)
        val unreadable = previewWith(serial3, spki(soKey)) { throw SecurityException("no access") }
        assertEquals(PolicyPreview.Refused(RefusalReason.STORE_UNREADABLE), unreadable)
        assertEquals(emptyList<String>(), storeAudit.events)
    }

    @Test
    fun `the intake audits a refused preview once with its kind`() {
        val audit = RecordingPolicyAudit()
        val preview = runBlocking { PolicyIntake.of(store, audit).previewPolicy(PolicySourceKind.USER_IMPORT, serial3) }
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
        val intake = PolicyIntake.of(store, audit, FixedAnchor(spki(soKey)))
        val preview = runBlocking { intake.previewPolicy(PolicySourceKind.USER_IMPORT, serial3) }
        assertTrue("accepted: $preview", preview is PolicyPreview.Accepted)
        assertEquals(emptyList<String>(), audit.events)
        assertEquals(emptyList<String>(), storeAudit.events)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
    }

    private fun PolicyPreview.withoutSerial(): PolicyPreview =
        if (this is PolicyPreview.Refused) copy(serial = null) else this
}
