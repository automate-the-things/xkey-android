package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.CanonicalJson
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.PolicyPayload
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** Every refusal a policy audit sink was told of, in order. */
internal class RecordingPolicyAudit : PolicyAuditSink {
    val refusals = mutableListOf<Triple<RefusalReason, PolicySourceKind, Long?>>()

    /** The origin of each refusal, in the order of [refusals]. */
    val origins = mutableListOf<String?>()

    /** The retired key id of each refusal, in the order of [refusals]; null where the reason has none. */
    val keyIds = mutableListOf<String?>()

    override fun applied(serial: Long, orgId: String, source: PolicySourceKind, keyId: String, origin: String?) = Unit

    override fun refused(reason: RefusalReason, source: PolicySourceKind, serial: Long?, origin: String?) =
        refused(reason, source, serial, origin, keyId = null)

    override fun refused(
        reason: RefusalReason,
        source: PolicySourceKind,
        serial: Long?,
        origin: String?,
        keyId: String?,
    ) {
        refusals += Triple(reason, source, serial)
        origins += origin
        keyIds += keyId
    }

    override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) = Unit
}

/** A store import call that records each call and answers [result]. */
internal class RecordingStoreImport(var result: ApplyResult = ApplyResult.Unchanged) {
    class Call(
        val bytes: ByteArray,
        val kind: PolicySourceKind,
        val pin: ByteArray?,
        val key: ByteArray?,
        val origin: String? = null,
    )

    val calls = mutableListOf<Call>()

    val call: suspend (ByteArray, PolicySourceKind, ByteArray?, ByteArray?, String?) -> ApplyResult =
        { bytes, kind, pin, key, origin ->
            calls += Call(bytes, kind, pin, key, origin)
            result
        }
}

class PolicyIntakeTest {
    private val audit = RecordingPolicyAudit()
    private val store = RecordingStoreImport()
    private val intake = PolicyIntake(store.call, audit)
    private val soKey = p256()
    private val policyFile = sign(payload(3), soKey)

    private fun submit(bytes: ByteArray, kind: PolicySourceKind = PolicySourceKind.USER_IMPORT): ApplyResult =
        runBlocking { intake.submitPolicy(kind, PolicyDelivery(bytes)) }

    private fun assertRefusedBeforeStore(bytes: ByteArray, kind: PolicySourceKind = PolicySourceKind.USER_IMPORT) {
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), submit(bytes, kind))
        assertEquals(0, store.calls.size)
        assertEquals(listOf(Triple(RefusalReason.BAD_FORMAT, kind, null)), audit.refusals)
    }

    @Test
    fun `the intake limit is the store's limit`() {
        assertEquals(65536, PolicyIntake.MAX_ENVELOPE_BYTES)
    }

    @Test
    fun `a file over the limit is refused and the store is never called`() {
        // Four characters for each three bytes, so the sizes run past the limit.
        val spaces = (PolicyIntake.MAX_ENVELOPE_BYTES - policyFile.size) * 3 / 4
        val (fits, over) = (-3..3).map { sign(payload(3) + " ".repeat(spaces + it), soKey) }
            .partition { it.size <= PolicyIntake.MAX_ENVELOPE_BYTES }
        assertTrue(PolicyIntake.isPolicyFile(fits.last()))
        assertTrue("only just over", over.first().size <= PolicyIntake.MAX_ENVELOPE_BYTES + 2)
        assertRefusedBeforeStore(over.first(), PolicySourceKind.MANAGED_CONFIGURATION)
    }

    @Test
    fun `an envelope is refused BAD_FORMAT from every carrier, audited once, without the store`() {
        var previews = 0
        val envelope = PolicyTestSigner.envelope(payload(3), soKey)
        for (kind in PolicySourceKind.entries) {
            val audit = RecordingPolicyAudit()
            val intake = PolicyIntake(store.call, audit, { _, _ ->
                previews++
                PolicyPreview.Refused(RefusalReason.NO_KEY)
            })
            val refused = listOf(Triple(RefusalReason.BAD_FORMAT, kind, null))

            val result = runBlocking { intake.submitPolicy(kind, PolicyDelivery(envelope, pinOf(soKey), spki(soKey))) }

            assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), result)
            assertEquals(refused, audit.refusals)

            audit.refusals.clear()
            val preview = runBlocking { intake.previewPolicy(kind, envelope) }

            assertEquals(PolicyPreview.Refused(RefusalReason.BAD_FORMAT), preview)
            assertEquals(refused, audit.refusals)
        }
        assertEquals(0, store.calls.size)
        assertEquals(0, previews)
    }

    @Test
    fun `a policy file's line break reaches the store and other white space is refused here`() {
        val withLineBreak = policyFile + "\n".toByteArray()

        submit(withLineBreak)

        assertArrayEquals(withLineBreak, store.calls.single().bytes)
        store.calls.clear()
        assertRefusedBeforeStore(" ".toByteArray() + policyFile)
    }

    @Test
    fun `bytes that are not UTF-8 are refused`() {
        val bytes = policyFile.copyOf().also { it[it.size / 2] = 0xC3.toByte(); it[it.size / 2 + 1] = 0x28 }
        assertRefusedBeforeStore(bytes)
    }

    @Test
    fun `text that is not JSON is refused`() {
        assertRefusedBeforeStore("not a policy".toByteArray(Charsets.UTF_8), PolicySourceKind.DESKTOP_PUSH)
    }

    @Test
    fun `a JSON value that is not an object is refused`() {
        assertRefusedBeforeStore("[1,2]".toByteArray(Charsets.UTF_8))
    }

    @Test
    fun `a JSON object missing sig is refused`() {
        val text = """{"payload":${payload(3)},"alg":"ES256","kid":"00"}"""
        assertRefusedBeforeStore(text.toByteArray(Charsets.UTF_8))
    }

    @Test
    fun `a file missing its signature segment is refused`() {
        assertRefusedBeforeStore(String(policyFile, Charsets.US_ASCII).substringBeforeLast('.').toByteArray())
    }

    @Test
    fun `a well-formed policy file reaches the store byte for byte with its kind, pin and key`() {
        val pin = pinOf(soKey)
        val key = spki(soKey)
        val result = runBlocking {
            intake.submitPolicy(PolicySourceKind.MANAGED_CONFIGURATION, PolicyDelivery(policyFile, pin, key))
        }
        assertSame(ApplyResult.Unchanged, result)
        val call = store.calls.single()
        assertArrayEquals(policyFile, call.bytes)
        assertEquals(PolicySourceKind.MANAGED_CONFIGURATION, call.kind)
        assertArrayEquals(pin, call.pin)
        assertArrayEquals(key, call.key)
        assertEquals(emptyList<Any>(), audit.refusals)
    }

    @Test
    fun `a delivery with no pin and no key reaches the store with neither`() {
        submit(policyFile)
        assertNull(store.calls.single().pin)
        assertNull(store.calls.single().key)
    }

    @Test
    fun `the store's results come back unchanged`() {
        val policy = PolicyPayload.from(CanonicalJson.parse(payload(3).toByteArray(Charsets.UTF_8)) as JsonObject)
        val results = listOf(
            ApplyResult.Refused(RefusalReason.LOW_SERIAL),
            ApplyResult.Applied(policy, rotated = false),
            ApplyResult.Unchanged,
        )
        for (expected in results) {
            store.result = expected
            assertSame(expected, submit(policyFile))
        }
        assertEquals(3, store.calls.size)
        assertEquals(emptyList<Any>(), audit.refusals)
    }

    @Test
    fun `refuseMalformed audits once and refuses with its reason`() {
        val result = intake.refuseMalformed(PolicySourceKind.MANAGED_CONFIGURATION, RefusalReason.PIN_MISMATCH)
        assertEquals(ApplyResult.Refused(RefusalReason.PIN_MISMATCH), result)
        assertEquals(
            listOf(Triple(RefusalReason.PIN_MISMATCH, PolicySourceKind.MANAGED_CONFIGURATION, null)),
            audit.refusals,
        )
        assertEquals(0, store.calls.size)
    }
}
