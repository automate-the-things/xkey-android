package com.automatethethings.xkey.enterprise

import android.app.Application
import android.content.Context
import android.content.RestrictionsManager
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.enterprise.PolicyTestSigner.tampered
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.security.KeyPair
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
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * A pushed policy goes unchanged to the policy store, which alone decides
 * whether it applies, and every outcome is audited with the pushing desktop.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DesktopPushPolicySourceTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private val otherKey = p256()
    private val peer = "0a".repeat(32)
    private lateinit var sink: RecordingSink

    /** Every apply and refusal the store reported, with its carrier and origin. */
    private class RecordingSink : PolicyAuditSink {
        val events = mutableListOf<String>()

        override fun applied(
            serial: Long,
            orgId: String,
            source: PolicySourceKind,
            keyId: String,
            origin: String?,
        ) {
            events += "applied serial=$serial source=$source origin=$origin"
        }

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
        ) {
            events += "refused reason=$reason source=$source origin=$origin"
        }

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) {
            events += "rotated serial=$serial"
        }
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        sink = RecordingSink()
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun newFile(name: String) = File(temp.newFolder(name), EnterprisePolicyStore.FILE_NAME)

    private fun store(file: File) = EnterprisePolicyStore(file, clock, sink)

    private fun DesktopPushPolicySource.push(bytes: ByteArray, offeredKey: ByteArray? = spki(soKey)): PushResult =
        runBlocking { applyPushedPolicy(bytes, peer, offeredKey) }

    private fun EnterprisePolicyStore.serialInForce(): Long? =
        (effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial

    @Test
    fun appliesAGoodEnvelope() {
        val store = store(newFile("p"))
        val source = DesktopPushPolicySource(store, NO_MANAGED_KEY)

        val result = source.push(sign(payload(3), soKey))

        assertEquals(PushResult.Applied(3L, rotated = false), result)
        assertEquals(3L, store.serialInForce())
        assertEquals(PolicySourceKind.DESKTOP_PUSH, source.kind)
    }

    @Test
    fun firstPushWithoutKeyIsRefusedNoKey() {
        val store = store(newFile("p"))

        val result = DesktopPushPolicySource(store, NO_MANAGED_KEY).push(sign(payload(3), soKey), offeredKey = null)

        assertEquals(PushResult.Refused(RefusalReason.NO_KEY), result)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
    }

    @Test
    fun refusesEachBadEnvelopeAndChangesNothing() {
        val file = newFile("p")
        val store = store(file)
        val source = DesktopPushPolicySource(store, NO_MANAGED_KEY)
        assertTrue(source.push(sign(payload(5), soKey)) is PushResult.Applied)
        val before = file.readBytes()
        val effective = store.effectivePolicy.value

        val cases = listOf(
            sign(payload(6), otherKey) to RefusalReason.WRONG_KEY,
            tampered(payload(7), payload(6), soKey) to RefusalReason.BAD_SIGNATURE,
            sign(payload(5), soKey) to RefusalReason.LOW_SERIAL,
            sign(payload(4), soKey) to RefusalReason.LOW_SERIAL,
            sign(payload(6, expires = "2026-05-01T00:00:00Z"), soKey) to RefusalReason.EXPIRED,
            sign(payload(6, notBefore = "2026-07-01T00:00:00Z"), soKey) to RefusalReason.NOT_YET_VALID,
            "{\"payload\":".toByteArray(Charsets.UTF_8) to RefusalReason.BAD_FORMAT,
        )
        for ((bytes, reason) in cases) {
            assertEquals(reason.name, PushResult.Refused(reason), source.push(bytes))
            assertEquals(reason.name, effective, store.effectivePolicy.value)
            assertArrayEquals(reason.name, before, file.readBytes())
        }
    }

    @Test
    fun laterPushIgnoresOfferedKey() {
        val store = store(newFile("p"))
        val source = DesktopPushPolicySource(store, NO_MANAGED_KEY)
        source.push(sign(payload(3), soKey))

        val result = source.push(sign(payload(4), otherKey), offeredKey = spki(otherKey))

        assertEquals(PushResult.Refused(RefusalReason.WRONG_KEY), result)
        assertEquals(3L, store.serialInForce())
    }

    @Test
    fun sameBytesSameAnswerAsDirectApply() {
        val good = sign(payload(3), soKey)
        val bad = sign(payload(3), otherKey)
        val cases = listOf(good to spki(soKey), bad to spki(soKey), good to null)
        for ((i, case) in cases.withIndex()) {
            val (bytes, offered) = case
            // Every store finds its sealing keys by one alias prefix: a key
            // left by the previous store would make the next one unreadable.
            FakeAndroidKeyStore.clear()
            val pushed = DesktopPushPolicySource(store(newFile("push$i")), NO_MANAGED_KEY).push(bytes, offered)
            FakeAndroidKeyStore.clear()
            val direct = runBlocking {
                store(newFile("direct$i"))
                    .applyPolicy(bytes, PolicySourceKind.USER_IMPORT, null, NO_MANAGED_KEY, offered)
            }
            val expected = when (direct) {
                is ApplyResult.Applied -> PushResult.Applied(direct.policy.policySerial, direct.rotated)
                is ApplyResult.Refused -> PushResult.Refused(direct.reason)
                ApplyResult.Unchanged -> error("a fresh store cannot answer unchanged")
            }
            assertEquals(expected, pushed)
        }
    }

    @Test
    fun samePolicyTwiceIsUnchanged() {
        val store = store(newFile("p"))
        val source = DesktopPushPolicySource(store, NO_MANAGED_KEY)
        val bytes = sign(payload(3), soKey)
        source.push(bytes)

        assertEquals(PushResult.Unchanged(3L), source.push(bytes))
        assertEquals(1, sink.events.count { it.startsWith("applied") })
    }

    @Test
    fun pushGoesThroughTheIntakeWithThePeer() {
        val imports = RecordingStoreImport()
        val audit = RecordingPolicyAudit()
        val source = DesktopPushPolicySource(store(newFile("p")), PolicyIntake(imports.call, audit))
        val bytes = sign(payload(3), soKey)

        assertEquals(PushResult.Unchanged(null), source.push(bytes))

        assertEquals(1, imports.calls.size)
        val call = imports.calls.single()
        assertArrayEquals(bytes, call.bytes)
        assertEquals(PolicySourceKind.DESKTOP_PUSH, call.kind)
        assertEquals(null, call.pin)
        assertArrayEquals(spki(soKey), call.key)
        assertEquals(peer, call.origin)
    }

    @Test
    fun malformedPushIsRefusedAtTheIntake() {
        val imports = RecordingStoreImport()
        val audit = RecordingPolicyAudit()
        val source = DesktopPushPolicySource(store(newFile("p")), PolicyIntake(imports.call, audit))

        val result = source.push("{\"payload\":".toByteArray(Charsets.UTF_8))

        assertEquals(PushResult.Refused(RefusalReason.BAD_FORMAT), result)
        assertTrue(imports.calls.isEmpty())
        assertEquals(listOf(Triple(RefusalReason.BAD_FORMAT, PolicySourceKind.DESKTOP_PUSH, null)), audit.refusals)
        assertEquals(listOf<String?>(peer), audit.origins)
    }

    /** The managed configuration's values that name [key] by `so_key_pin`, with no policy. */
    private fun naming(key: KeyPair) = managedKeyValues(pin = PolicySignature.keyId(spki(key)))

    @Test
    fun `a desktop that brings another key than the managed one is refused`() {
        val file = newFile("p")
        val store = store(file)
        val source = DesktopPushPolicySource(store, ManagedKeyName { naming(soKey) })

        val result = source.push(sign(payload(3), otherKey), offeredKey = spki(otherKey))

        assertEquals(PushResult.Refused(RefusalReason.PIN_MISMATCH), result)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
        assertEquals(listOf("refused reason=PIN_MISMATCH source=DESKTOP_PUSH origin=$peer"), sink.events)
    }

    @Test
    fun `a desktop that brings the managed key pins it`() {
        val store = store(newFile("p"))
        val source = DesktopPushPolicySource(store, ManagedKeyName { naming(soKey) })

        assertEquals(PushResult.Applied(3L, rotated = false), source.push(sign(payload(3), soKey)))

        assertEquals(3L, store.serialInForce())
        assertEquals("pinned", PushResult.Applied(4L, rotated = false), source.push(sign(payload(4), soKey), null))
        val other = source.push(sign(payload(5), otherKey), offeredKey = spki(otherKey))
        assertEquals(PushResult.Refused(RefusalReason.WRONG_KEY), other)
    }

    @Test
    fun `a managed name set after the start of the app counts`() {
        val app: Application = ApplicationProvider.getApplicationContext()
        val store = store(newFile("p"))
        val source = DesktopPushPolicySource(store, ManagedKeyName(app))
        val restrictions = app.getSystemService(Context.RESTRICTIONS_SERVICE) as RestrictionsManager
        shadowOf(restrictions).setApplicationRestrictions(naming(soKey))

        val other = source.push(sign(payload(3), otherKey), offeredKey = spki(otherKey))

        assertEquals(PushResult.Refused(RefusalReason.PIN_MISMATCH), other)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertEquals(PushResult.Applied(3L, rotated = false), source.push(sign(payload(3), soKey)))
    }

    @Test
    fun `a push to a phone with a pinned key is decided by the pinned key`() {
        val store = store(newFile("p"))
        DesktopPushPolicySource(store, NO_MANAGED_KEY).push(sign(payload(3), soKey))
        val names = listOf(ManagedKeyName { naming(otherKey) }, ManagedKeyName { managedKeyValues(pin = "none") })

        for ((i, name) in names.withIndex()) {
            val source = DesktopPushPolicySource(store, name)
            val other = source.push(sign(payload(9), otherKey), offeredKey = spki(otherKey))
            assertEquals(PushResult.Refused(RefusalReason.WRONG_KEY), other)
            assertEquals(PushResult.Applied(4L + i, rotated = false), source.push(sign(payload(4L + i), soKey)))
        }
    }

    @Test
    fun auditsApplyAndRefusalWithThePeer() {
        val source = DesktopPushPolicySource(store(newFile("p")), NO_MANAGED_KEY)
        source.push(sign(payload(3), soKey))
        source.push(sign(payload(2), soKey))

        assertEquals(
            listOf(
                "applied serial=3 source=DESKTOP_PUSH origin=$peer",
                "refused reason=LOW_SERIAL source=DESKTOP_PUSH origin=$peer",
            ),
            sink.events,
        )
    }
}
