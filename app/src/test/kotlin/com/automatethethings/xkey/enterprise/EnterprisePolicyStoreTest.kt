package com.automatethethings.xkey.enterprise

import android.app.Application
import android.content.Context
import android.content.RestrictionsManager
import android.os.Bundle
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.PolicyFormatException
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.policy.PolicySignatureClass
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.lang.reflect.Modifier
import java.nio.ByteBuffer
import java.security.Key
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.ProviderException
import java.security.Security
import java.security.cert.Certificate
import java.util.Date
import java.util.Enumeration
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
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

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class EnterprisePolicyStoreTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private val nextKey = p256()
    private val otherKey = p256()
    private lateinit var file: File
    private lateinit var sink: RecordingSink

    /** Every audit call the store made, in order. */
    private class RecordingSink : PolicyAuditSink {
        val events = mutableListOf<String>()

        override fun applied(
            serial: Long,
            orgId: String,
            source: PolicySourceKind,
            keyId: String,
            origin: String?,
        ) {
            events += "applied serial=$serial org=$orgId source=$source key=$keyId"
        }

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
        ) {
            events += "refused reason=$reason source=$source serial=$serial"
        }

        override fun keyRotated(fromKeyId: String, toKeyId: String, serial: Long) {
            events += "rotated from=$fromKeyId to=$toKeyId serial=$serial"
        }

        override fun pinReplaced(fromKeyId: String, toKeyId: String, serial: Long, source: PolicySourceKind) {
            events += "pin replaced from=$fromKeyId to=$toKeyId serial=$serial source=$source"
        }
    }

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        file = File(temp.newFolder("policy"), EnterprisePolicyStore.FILE_NAME)
        sink = RecordingSink()
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    private fun store(managedClass: () -> PolicySignatureClass? = { null }) =
        EnterprisePolicyStore(file, clock, sink, managedClass)

    private fun EnterprisePolicyStore.applyNow(
        bytes: ByteArray,
        source: PolicySourceKind = PolicySourceKind.USER_IMPORT,
        managedPin: ByteArray? = null,
        offeredKey: ByteArray? = spki(soKey),
    ): ApplyResult = runBlocking { applyPolicy(bytes, source, managedPin, offeredKey) }

    private fun EnterprisePolicyStore.serialInForce(): Long? =
        (effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial

    private fun EnterprisePolicyStore.classInForce(): PolicySignatureClass? =
        (effectivePolicy.value as? EffectivePolicy.Applied)?.signatureClass

    private fun keyId(key: java.security.KeyPair) = PolicySignature.keyId(spki(key))

    private fun alias(generation: Long) = KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX + generation

    private fun storeKeys(): Set<String> =
        FakeAndroidKeyStore.keys.keys.filter { it.startsWith(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX) }.toSet()

    private val tmp: File get() = File(file.parentFile, file.name + ".tmp")

    private val REQUIRES_HYBRID = "\"policy_signature_class\":\"hybrid\""

    /** The magic that starts every record and its seal's associated data. */
    private val MAGIC = "XEP1".toByteArray(Charsets.US_ASCII)

    @Test
    fun `an empty store has no policy`() {
        assertEquals(EffectivePolicy.None, store().effectivePolicy.value)
        assertFalse(file.exists())
    }

    @Test
    fun `an applied policy persists across a new store instance`() {
        val result = store().applyNow(sign(payload(3), soKey))

        assertTrue(result is ApplyResult.Applied)
        assertFalse((result as ApplyResult.Applied).rotated)
        val reopened = store()
        assertEquals(3L, reopened.serialInForce())
        assertEquals("example.org", (reopened.effectivePolicy.value as EffectivePolicy.Applied).policy.orgId)
    }

    @Test
    fun `the record on disk is sealed`() {
        store().applyNow(sign(payload(3), soKey))

        val onDisk = String(file.readBytes(), Charsets.ISO_8859_1)
        assertFalse(onDisk.contains("example.org"))
        assertFalse(onDisk.contains("XEP1"))
        assertTrue(FakeAndroidKeyStore.keys.containsKey(alias(1)))
    }

    @Test
    fun `an apply logs the serial, org, source and signing key`() {
        store().applyNow(sign(payload(3), soKey), source = PolicySourceKind.MANAGED_CONFIGURATION)

        assertEquals(
            listOf("applied serial=3 org=example.org source=MANAGED_CONFIGURATION key=${keyId(soKey)}"),
            sink.events
        )
    }

    @Test
    fun `a refused policy leaves the stored one and the file unchanged`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        val before = file.readBytes()
        sink.events.clear()

        val result = store.applyNow(sign(payload(4), otherKey), source = PolicySourceKind.DESKTOP_PUSH)

        assertEquals(ApplyResult.Refused(RefusalReason.WRONG_KEY), result)
        assertEquals(3L, store.serialInForce())
        assertArrayEquals(before, file.readBytes())
        assertEquals(3L, store().serialInForce())
        assertEquals(listOf("refused reason=WRONG_KEY source=DESKTOP_PUSH serial=null"), sink.events)
    }

    @Test
    fun `a policy with an unknown phone field is refused and the stored one kept`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        val before = file.readBytes()

        val result = store.applyNow(sign(payload(4, extra = "\"phone_future_restriction\":true"), soKey))

        assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), result)
        assertEquals(3L, store.serialInForce())
        assertArrayEquals(before, file.readBytes())
        assertEquals(3L, store().serialInForce())
        // A non-phone field the phone does not know is still ignored.
        val next = store.applyNow(sign(payload(4, extra = "\"desktop_future\":1"), soKey))
        assertEquals(ApplyResult.Applied::class, next::class)
        assertEquals(4L, store.serialInForce())
    }

    @Test
    fun `a refused first import writes nothing`() {
        val store = store()

        val result = store.applyNow(sign(payload(1), soKey), offeredKey = null)

        assertEquals(ApplyResult.Refused(RefusalReason.NO_KEY), result)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
        assertEquals(listOf("refused reason=NO_KEY source=USER_IMPORT serial=null"), sink.events)
    }

    @Test
    fun `a managed pin that does not match the offered key refuses the first import`() {
        val result = store().applyNow(sign(payload(1), soKey), managedPin = pinOf(otherKey))

        assertEquals(ApplyResult.Refused(RefusalReason.PIN_MISMATCH), result)
        assertFalse(file.exists())
    }

    @Test
    fun `a managed pin different from the stored pin wins`() {
        store().applyNow(sign(payload(1), soKey))

        val reopened = store()
        val managed = reopened.applyNow(
            sign(payload(2), otherKey),
            source = PolicySourceKind.MANAGED_CONFIGURATION,
            managedPin = pinOf(otherKey),
            offeredKey = spki(otherKey),
        )

        assertEquals(ApplyResult.Applied::class, managed::class)
        assertEquals(2L, reopened.serialInForce())
        assertEquals(
            ApplyResult.Refused(RefusalReason.WRONG_KEY),
            store().applyNow(sign(payload(3), soKey))
        )
        assertEquals(ApplyResult.Applied::class, store().applyNow(sign(payload(3), otherKey), offeredKey = null)::class)
    }

    @Test
    fun `a managed pin replacing the stored pin writes one pin replaced entry`() {
        store().applyNow(sign(payload(1), soKey))
        sink.events.clear()

        store().applyNow(
            sign(payload(2), otherKey),
            source = PolicySourceKind.MANAGED_CONFIGURATION,
            managedPin = pinOf(otherKey),
            offeredKey = spki(otherKey),
        )

        assertEquals(
            listOf(
                "applied serial=2 org=example.org source=MANAGED_CONFIGURATION key=${keyId(otherKey)}",
                "pin replaced from=${keyId(soKey)} to=${keyId(otherKey)} serial=2 source=MANAGED_CONFIGURATION",
            ),
            sink.events
        )
    }

    @Test
    fun `a managed pin matching the stored pin writes no pin replaced entry`() {
        store().applyNow(sign(payload(1), soKey))
        sink.events.clear()

        store().applyNow(
            sign(payload(2), soKey),
            source = PolicySourceKind.MANAGED_CONFIGURATION,
            managedPin = pinOf(soKey),
            offeredKey = spki(otherKey),
        )

        assertEquals(
            listOf("applied serial=2 org=example.org source=MANAGED_CONFIGURATION key=${keyId(soKey)}"),
            sink.events
        )
    }

    @Test
    fun `a first import under a managed pin writes no pin replaced entry`() {
        store().applyNow(
            sign(payload(1), soKey),
            source = PolicySourceKind.MANAGED_CONFIGURATION,
            managedPin = pinOf(soKey),
        )

        assertEquals(
            listOf("applied serial=1 org=example.org source=MANAGED_CONFIGURATION key=${keyId(soKey)}"),
            sink.events
        )
    }

    @Test
    fun `a managed pin replacement that also rotates writes both entries`() {
        store().applyNow(sign(payload(1), soKey))
        sink.events.clear()

        store().applyNow(
            sign(payload(2, next = spki(nextKey)), otherKey),
            source = PolicySourceKind.MANAGED_CONFIGURATION,
            managedPin = pinOf(otherKey),
            offeredKey = spki(otherKey),
        )

        assertEquals(
            listOf(
                "applied serial=2 org=example.org source=MANAGED_CONFIGURATION key=${keyId(otherKey)}",
                "pin replaced from=${keyId(soKey)} to=${keyId(otherKey)} serial=2 source=MANAGED_CONFIGURATION",
                "rotated from=${keyId(otherKey)} to=${keyId(nextKey)} serial=2",
            ),
            sink.events
        )
    }

    @Test
    fun `a key rotation is logged and the next key's policy then applies`() {
        val store = store()
        store.applyNow(sign(payload(1), soKey))
        sink.events.clear()

        val rotation = store.applyNow(sign(payload(2, next = spki(nextKey)), soKey))

        assertTrue((rotation as ApplyResult.Applied).rotated)
        assertEquals(
            listOf(
                "applied serial=2 org=example.org source=USER_IMPORT key=${keyId(soKey)}",
                "rotated from=${keyId(soKey)} to=${keyId(nextKey)} serial=2",
            ),
            sink.events
        )

        val reopened = store()
        assertEquals(
            ApplyResult.Refused(RefusalReason.WRONG_KEY),
            reopened.applyNow(sign(payload(3), soKey))
        )
        val next = reopened.applyNow(sign(payload(3), nextKey), offeredKey = null)
        assertEquals(ApplyResult.Applied::class, next::class)
        assertEquals(3L, reopened.serialInForce())
    }

    /** [bytes] is refused `WRONG_ORG` with one audit entry, and the policy of [serial] stays. */
    private fun assertWrongOrg(
        store: EnterprisePolicyStore,
        bytes: ByteArray,
        refusedSerial: Long,
        serial: Long,
        managedPin: ByteArray? = null,
    ) {
        val before = file.readBytes()
        val inForce = store.effectivePolicy.value
        sink.events.clear()

        assertEquals(ApplyResult.Refused(RefusalReason.WRONG_ORG), store.applyNow(bytes, managedPin = managedPin))

        assertEquals(listOf("refused reason=WRONG_ORG source=USER_IMPORT serial=$refusedSerial"), sink.events)
        assertEquals(inForce, store.effectivePolicy.value)
        assertEquals(serial, store.serialInForce())
        assertArrayEquals(before, file.readBytes())
    }

    @Test
    fun `a policy of another organization is refused and the stored one kept`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))

        assertWrongOrg(store, sign(payload(4, orgId = "example.net"), soKey), refusedSerial = 4, serial = 3)
        assertWrongOrg(store, sign(payload(4, orgId = "Example.org"), soKey), refusedSerial = 4, serial = 3)
        // A managed pin that names the stored key replaces nothing, so it lifts nothing.
        assertWrongOrg(
            store,
            sign(payload(4, orgId = "example.net"), soKey),
            refusedSerial = 4,
            serial = 3,
            managedPin = pinOf(soKey),
        )

        // The pin and the serial are as before: the next serial under the same key applies.
        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(4), soKey), offeredKey = null)::class)
        assertEquals(4L, store.serialInForce())
    }

    @Test
    fun `the organization is still checked after the store is opened again`() {
        store().applyNow(sign(payload(3), soKey))

        assertWrongOrg(store(), sign(payload(4, orgId = "example.net"), soKey), refusedSerial = 4, serial = 3)
        assertWrongOrg(store(), sign(payload(2, orgId = "example.net"), soKey), refusedSerial = 2, serial = 3)
    }

    @Test
    fun `a key rotation keeps the organization`() {
        val store = store()
        store.applyNow(sign(payload(1), soKey))
        val movesBoth = sign(payload(2, next = spki(nextKey), orgId = "example.net"), soKey)
        assertWrongOrg(store, movesBoth, refusedSerial = 2, serial = 1)

        val rotation = store.applyNow(sign(payload(2, next = spki(nextKey)), soKey))

        assertTrue((rotation as ApplyResult.Applied).rotated)
        assertWrongOrg(store, sign(payload(3, orgId = "example.net"), nextKey), refusedSerial = 3, serial = 2)
        assertWrongOrg(store(), sign(payload(3, orgId = "example.net"), nextKey), refusedSerial = 3, serial = 2)
        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(3), nextKey))::class)
    }

    @Test
    fun `a managed key replacement takes the new policy's organization`() {
        val store = store()
        store.applyNow(sign(payload(1), soKey))

        val managed = store.applyNow(
            sign(payload(2, orgId = "example.net"), otherKey),
            source = PolicySourceKind.MANAGED_CONFIGURATION,
            managedPin = pinOf(otherKey),
            offeredKey = spki(otherKey),
        )

        assertEquals(ApplyResult.Applied::class, managed::class)
        assertWrongOrg(store, sign(payload(3), otherKey), refusedSerial = 3, serial = 2)
        assertWrongOrg(store(), sign(payload(3), otherKey), refusedSerial = 3, serial = 2, managedPin = pinOf(otherKey))
        val next = store.applyNow(sign(payload(3, orgId = "example.net"), otherKey), offeredKey = null)
        assertEquals(ApplyResult.Applied::class, next::class)
    }

    @Test
    fun `a lower serial after a restart is refused`() {
        store().applyNow(sign(payload(5), soKey))

        val reopened = store()
        sink.events.clear()
        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), reopened.applyNow(sign(payload(4), soKey)))
        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), reopened.applyNow(sign(payload(5), soKey)))
        assertEquals(5L, reopened.serialInForce())
        assertEquals("refused reason=LOW_SERIAL source=USER_IMPORT serial=4", sink.events.first())
    }

    @Test
    fun `a second store on the same file checks the serial on disk`() {
        val first = store()
        first.applyNow(sign(payload(3), soKey))
        val second = store()
        assertEquals(3L, second.serialInForce())
        first.applyNow(sign(payload(5), soKey))
        sink.events.clear()

        val stale = second.applyNow(sign(payload(4), soKey))

        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), stale)
        assertEquals(listOf("refused reason=LOW_SERIAL source=USER_IMPORT serial=4"), sink.events)
        assertEquals(5L, second.serialInForce())
        assertEquals(5L, store().serialInForce())
        // A path naming the same file through another route shares the lock and the record.
        val sameFile = EnterprisePolicyStore(File(file.parentFile, "../policy/" + file.name), clock, sink)
        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), sameFile.applyNow(sign(payload(4), soKey)))
        assertEquals(ApplyResult.Applied::class, second.applyNow(sign(payload(6), soKey))::class)
        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), first.applyNow(sign(payload(6), soKey)))
        assertEquals(6L, first.serialInForce())
        assertEquals(6L, store().serialInForce())
    }

    @Test
    fun `stores on one file applying at once leave the highest serial`() {
        val stores = List(4) { store() }
        runBlocking {
            stores.mapIndexed { i, store ->
                launch(Dispatchers.Default) {
                    for (serial in (1L + i)..20L step stores.size.toLong()) {
                        store.applyPolicy(sign(payload(serial), soKey), PolicySourceKind.USER_IMPORT, null, spki(soKey))
                    }
                }
            }.joinAll()
        }

        assertEquals(20L, store().serialInForce())
        for (store in stores) {
            assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), store.applyNow(sign(payload(19), soKey)))
            assertEquals(20L, store.serialInForce())
        }
    }

    @Test
    fun `an identical re-delivery is unchanged with no write and no audit entry`() {
        val bytes = sign(payload(3), soKey)
        store().applyNow(bytes)
        val before = file.readBytes()
        sink.events.clear()

        val reopened = store()
        assertEquals(ApplyResult.Unchanged, reopened.applyNow(bytes, source = PolicySourceKind.MANAGED_CONFIGURATION))
        assertEquals(ApplyResult.Unchanged, reopened.applyNow(bytes))

        assertArrayEquals(before, file.readBytes())
        assertTrue(sink.events.isEmpty())
        assertEquals(3L, reopened.serialInForce())
    }

    @Test
    fun `the same file with and without its line break is unchanged`() {
        val bytes = sign(payload(3), soKey)
        val forms = listOf(bytes, bytes + "\n".toByteArray(), bytes + "\r\n".toByteArray())
        for (first in forms) {
            FakeAndroidKeyStore.clear()
            file.delete()
            store().applyNow(first)
            val before = file.readBytes()
            sink.events.clear()

            val reopened = store()
            for (again in forms) {
                assertEquals(ApplyResult.Unchanged, reopened.applyNow(again))
                assertEquals(
                    PolicyPreview.Refused(RefusalReason.LOW_SERIAL, 3),
                    runBlocking { reopened.previewPolicy(again, null) },
                )
            }

            assertArrayEquals(before, file.readBytes())
            assertTrue(sink.events.isEmpty())
            assertEquals(3L, reopened.serialInForce())
        }
    }

    @Test
    fun `an expired policy in force stays in force`() {
        store().applyNow(sign(payload(3, expires = "2026-07-01T00:00:00Z"), soKey))

        val later = EnterprisePolicyStore(file, Clock.fixed(Instant.parse("2026-08-01T00:00:00Z"), ZoneOffset.UTC), sink)

        assertEquals(3L, later.serialInForce())
    }

    @Test
    fun `a deleted key makes the store unreadable and apply refuses`() {
        store().applyNow(sign(payload(3), soKey))
        val before = file.readBytes()
        FakeAndroidKeyStore.keys.remove(alias(1))
        sink.events.clear()

        val reopened = store()

        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        assertEquals(
            ApplyResult.Refused(RefusalReason.STORE_UNREADABLE),
            reopened.applyNow(sign(payload(4), soKey))
        )
        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        assertArrayEquals(before, file.readBytes())
        assertFalse(FakeAndroidKeyStore.keys.containsKey(alias(1)))
        assertEquals(listOf("refused reason=STORE_UNREADABLE source=USER_IMPORT serial=null"), sink.events)
    }

    @Test
    fun `a deleted record with its sealing key present makes the store unreadable`() {
        store().applyNow(sign(payload(3), soKey))
        assertTrue(file.delete())
        sink.events.clear()

        val reopened = store()

        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        assertEquals(
            ApplyResult.Refused(RefusalReason.STORE_UNREADABLE),
            reopened.applyNow(sign(payload(4), soKey))
        )
        assertEquals(
            ApplyResult.Refused(RefusalReason.STORE_UNREADABLE),
            reopened.applyNow(
                sign(payload(5), soKey),
                source = PolicySourceKind.MANAGED_CONFIGURATION,
                managedPin = pinOf(soKey),
            )
        )
        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        assertFalse(file.exists())
        assertEquals(
            listOf(
                "refused reason=STORE_UNREADABLE source=USER_IMPORT serial=null",
                "refused reason=STORE_UNREADABLE source=MANAGED_CONFIGURATION serial=null",
            ),
            sink.events
        )
    }

    @Test
    fun `no record and no sealing key is a fresh store with no policy`() {
        store().applyNow(sign(payload(3), soKey))
        assertTrue(file.delete())
        FakeAndroidKeyStore.keys.clear()

        assertEquals(EffectivePolicy.None, store().effectivePolicy.value)
    }

    @Test
    fun `each write seals under a new key and deletes the previous one`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        assertEquals(setOf(alias(1)), storeKeys())

        store.applyNow(sign(payload(4), soKey))

        assertEquals(setOf(alias(2)), storeKeys())
        assertEquals(4L, store().serialInForce())
        assertTrue(KeystoreAeadCipher.isInternalAlias(alias(2)))
    }

    @Test
    fun `an older sealed copy written back after a later apply is refused`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        val older = file.readBytes()
        store.applyNow(sign(payload(4), soKey))
        file.writeBytes(older)
        sink.events.clear()

        val reopened = store()

        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        assertEquals(
            ApplyResult.Refused(RefusalReason.STORE_UNREADABLE),
            reopened.applyNow(sign(payload(5), soKey))
        )
        assertArrayEquals(older, file.readBytes())
        assertEquals(listOf("refused reason=STORE_UNREADABLE source=USER_IMPORT serial=null"), sink.events)
    }

    @Test
    fun `a write stopped after its rename opens the newest record and deletes the older key`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        val olderKey = FakeAndroidKeyStore.keys.getValue(alias(1))
        val older = file.readBytes()
        store.applyNow(sign(payload(4), soKey))
        val newer = file.readBytes()
        FakeAndroidKeyStore.keys[alias(1)] = olderKey

        file.writeBytes(older)
        assertEquals(EffectivePolicy.Unreadable, store().effectivePolicy.value)

        file.writeBytes(newer)
        FakeAndroidKeyStore.keys[alias(1)] = olderKey
        assertEquals(4L, store().serialInForce())
        assertEquals(setOf(alias(2)), storeKeys())
    }

    @Test
    fun `a write stopped before its rename is completed from the temporary file`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        val olderKey = FakeAndroidKeyStore.keys.getValue(alias(1))
        val older = file.readBytes()
        store.applyNow(sign(payload(4), soKey))
        assertTrue(file.renameTo(tmp))
        file.writeBytes(older)
        FakeAndroidKeyStore.keys[alias(1)] = olderKey

        val reopened = store()

        assertEquals(4L, reopened.serialInForce())
        assertFalse(tmp.exists())
        assertEquals(setOf(alias(2)), storeKeys())
        assertEquals(ApplyResult.Applied::class, reopened.applyNow(sign(payload(5), soKey))::class)
        assertEquals(setOf(alias(3)), storeKeys())
    }

    @Test
    fun `an older temporary file does not open under the newest key`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        val older = file.readBytes()
        store.applyNow(sign(payload(4), soKey))
        assertTrue(file.delete())
        tmp.writeBytes(older)

        assertEquals(EffectivePolicy.Unreadable, store().effectivePolicy.value)
    }

    @Test
    fun `a damaged record makes the store unreadable`() {
        store().applyNow(sign(payload(3), soKey))
        val bytes = file.readBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        file.writeBytes(bytes)

        assertEquals(EffectivePolicy.Unreadable, store().effectivePolicy.value)

        file.writeBytes(ByteArray(3))
        assertEquals(EffectivePolicy.Unreadable, store().effectivePolicy.value)
    }

    @Test
    fun `a Keystore that throws makes the store unreadable, not a crash`() {
        store().applyNow(sign(payload(3), soKey))
        val before = file.readBytes()

        for (failOnLoad in listOf(true, false)) {
            withKeystore(ThrowingKeystoreProvider(failOnLoad)) {
                val broken = store()
                assertEquals(EffectivePolicy.Unreadable, broken.effectivePolicy.value)
                assertEquals(
                    ApplyResult.Refused(RefusalReason.STORE_UNREADABLE),
                    broken.applyNow(sign(payload(4), soKey))
                )
            }
        }

        assertArrayEquals(before, file.readBytes())
        assertEquals(3L, store().serialInForce())
    }

    @Test
    fun `a failed write refuses the policy and keeps the record`() {
        val store = store()
        store.applyNow(sign(payload(3), soKey))
        val before = file.readBytes()
        // A directory where the temporary file goes: the new record cannot be written.
        assertTrue(tmp.mkdir())
        sink.events.clear()

        val result = store.applyNow(sign(payload(4), soKey))

        assertEquals(ApplyResult.Refused(RefusalReason.STORE_WRITE_FAILED), result)
        assertEquals(listOf("refused reason=STORE_WRITE_FAILED source=USER_IMPORT serial=4"), sink.events)
        assertArrayEquals(before, file.readBytes())
        assertFalse(tmp.exists())
        assertEquals(setOf(alias(1)), storeKeys())
        assertEquals(3L, store.serialInForce())
        assertEquals(3L, store().serialInForce())
        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(4), soKey))::class)
    }

    @Test
    fun `a record that opens but has a bad layout makes the store unreadable`() {
        val envelope = sign(payload(3), soKey)
        store().applyNow(envelope)
        val key = FakeAndroidKeyStore.keys.getValue(alias(1)) as SecretKey
        val pin = spki(soKey)

        // Sealed the way the store seals, a well-formed record opens.
        file.writeBytes(sealed(key, 1, 3, record(3, pin, envelope)))
        assertEquals(3L, store().serialInForce())

        val badLayouts = mapOf(
            "trailing byte" to record(3, pin, envelope, tail = byteArrayOf(0)),
            "truncated" to record(3, pin, envelope).let { it.copyOf(it.size - 1) },
            "empty pin" to record(3, ByteArray(0), envelope),
            "pin past the end" to record(3, pin, envelope).also { ByteBuffer.wrap(it).putInt(12, 1 shl 20) },
            "not an envelope" to record(3, pin, "{}".toByteArray()),
            "alg of no known class" to record(3, pin, sign(payload(3), soKey, alg = "ES384")),
            "alg not a string" to record(3, pin, sign(payload(3), soKey, algJson = "7")),
            "serial not the policy's" to record(4, pin, envelope),
            "no magic" to record(3, pin, envelope).also { it[0] = 'Y'.code.toByte() },
        )
        for ((case, plain) in badLayouts) {
            val serial = ByteBuffer.wrap(plain, 4, 8).long
            file.writeBytes(sealed(key, 1, serial, plain))
            val broken = store()
            assertEquals(case, EffectivePolicy.Unreadable, broken.effectivePolicy.value)
            assertEquals(
                case,
                ApplyResult.Refused(RefusalReason.STORE_UNREADABLE),
                broken.applyNow(sign(payload(5), soKey))
            )
        }
    }

    @Test
    fun `the class of the stored file's signature is kept through a rotation and a restart`() {
        val store = store()
        assertTrue(store.applyNow(sign(payload(1), soKey)) is ApplyResult.Applied)
        assertEquals(PolicySignatureClass.CLASSICAL, store.classInForce())
        assertEquals(PolicySignatureClass.CLASSICAL, store().classInForce())

        val rotation = store.applyNow(sign(payload(2, next = spki(nextKey)), soKey))
        assertTrue((rotation as ApplyResult.Applied).rotated)
        assertEquals(PolicySignatureClass.CLASSICAL, store.classInForce())
        assertEquals(PolicySignatureClass.CLASSICAL, store().classInForce())
    }

    @Test
    fun `the class of the stored signature comes from the file and not from the pin`() {
        val signed = sign(payload(3), soKey)
        store().applyNow(signed)
        val key = FakeAndroidKeyStore.keys.getValue(alias(1)) as SecretKey
        // The pin is the next key after a rotation. A P-384 key has no class,
        // so a class read from the pin would not be classical here.
        val pin = spki(PolicyTestSigner.keyPair("secp384r1"))
        file.writeBytes(sealed(key, 1, 3, record(3, pin, signed)))

        assertEquals(PolicySignatureClass.CLASSICAL, store().classInForce())
    }

    @Test
    fun `a rotation from a P-256 key to a composite key is applied and survives a restart`() {
        val composite = PolicyTestSigner.composite()
        val store = store()
        store.applyNow(sign(payload(1), soKey))

        val rotation = store.applyNow(sign(payload(2, next = spki(composite)), soKey))
        assertTrue("$rotation", (rotation as ApplyResult.Applied).rotated)
        // The P-256 key signed the policy in force; the pin is the composite key.
        assertEquals(PolicySignatureClass.CLASSICAL, store.classInForce())

        val reopened = store()
        assertEquals(2L, reopened.serialInForce())
        assertEquals(PolicySignatureClass.CLASSICAL, reopened.classInForce())
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_ALG), reopened.applyNow(sign(payload(3), soKey)))
        val next = reopened.applyNow(sign(payload(3), composite))
        assertTrue("$next", next is ApplyResult.Applied)
        assertEquals(PolicySignatureClass.HYBRID, reopened.classInForce())

        val last = store()
        assertEquals(3L, last.serialInForce())
        assertEquals(PolicySignatureClass.HYBRID, last.classInForce())
    }

    @Test
    fun `a policy in force that requires hybrid refuses an ES256 file and takes a composite one`() {
        val composite = PolicyTestSigner.composite()
        store().applyNow(sign(payload(1, extra = REQUIRES_HYBRID), soKey))
        val before = file.readBytes()
        sink.events.clear()

        // The requirement is read from the stored file, so it holds after a restart.
        val store = store()
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_ALG), store.applyNow(sign(payload(2), soKey)))
        assertEquals(1L, store.serialInForce())
        assertArrayEquals(before, file.readBytes())
        assertEquals(listOf("refused reason=BAD_ALG source=USER_IMPORT serial=null"), sink.events)

        val moved = store.applyNow(
            sign(payload(2), composite), managedPin = pinOf(composite), offeredKey = spki(composite)
        )
        assertTrue("$moved", moved is ApplyResult.Applied)
        assertEquals(PolicySignatureClass.HYBRID, store.classInForce())
    }

    @Test
    fun `a file's own requirement does not count for itself and a later file can drop it`() {
        val composite = PolicyTestSigner.composite()
        val store = store()

        val first = store.applyNow(sign(payload(1, next = spki(composite), extra = REQUIRES_HYBRID), soKey))
        assertTrue("$first", (first as ApplyResult.Applied).rotated)
        val second = store.applyNow(sign(payload(2, next = spki(nextKey)), composite))
        assertTrue("$second", (second as ApplyResult.Applied).rotated)
        // The policy in force names no class any more, and the pin is a P-256 key again.
        val third = store.applyNow(sign(payload(3), nextKey))
        assertTrue("$third", third is ApplyResult.Applied)
    }

    @Test
    fun `the managed configuration alone requires hybrid, on a first import too`() {
        val composite = PolicyTestSigner.composite()
        val store = store { PolicySignatureClass.HYBRID }

        assertEquals(ApplyResult.Refused(RefusalReason.BAD_ALG), store.applyNow(sign(payload(1), soKey)))
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
        val first = store.applyNow(sign(payload(1), composite), offeredKey = spki(composite))
        assertTrue("$first", first is ApplyResult.Applied)
        val next = store.applyNow(sign(payload(2), composite), offeredKey = null)
        assertTrue("$next", next is ApplyResult.Applied)
    }

    @Test
    fun `the managed requirement is read for each file and not once`() {
        var managed: PolicySignatureClass? = null
        val store = store { managed }
        assertTrue(store.applyNow(sign(payload(1), soKey)) is ApplyResult.Applied)

        managed = PolicySignatureClass.HYBRID
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_ALG), store.applyNow(sign(payload(2), soKey)))
        managed = null
        assertTrue(store.applyNow(sign(payload(2), soKey)) is ApplyResult.Applied)
    }

    @Test
    fun `the file in force stays unchanged when its own class is no longer accepted`() {
        val signed = sign(payload(1, extra = REQUIRES_HYBRID), soKey)
        store().applyNow(signed)
        val before = file.readBytes()
        sink.events.clear()

        val requirements = listOf<() -> PolicySignatureClass?>(
            { null }, { PolicySignatureClass.HYBRID }, { throw PolicyFormatException("x") }, { throw SecurityException() }
        )
        for (managed in requirements) assertEquals(ApplyResult.Unchanged, store(managed).applyNow(signed))
        assertArrayEquals(before, file.readBytes())
        assertEquals(emptyList<String>(), sink.events)
    }

    @Test
    fun `a managed requirement that is unknown or cannot be read refuses every file`() {
        val composite = PolicyTestSigner.composite()
        store().applyNow(sign(payload(1, next = spki(composite), extra = REQUIRES_HYBRID), soKey))
        val before = file.readBytes()
        val unknown = store { throw PolicyFormatException("unknown class") }
        val unreadable = store { throw SecurityException("no access") }

        // Also when the policy in force already requires the class of the file.
        for (bytes in listOf(sign(payload(2), composite), sign(payload(2), soKey))) {
            assertEquals(ApplyResult.Refused(RefusalReason.BAD_FORMAT), unknown.applyNow(bytes))
            assertEquals(ApplyResult.Refused(RefusalReason.STORE_UNREADABLE), unreadable.applyNow(bytes))
        }
        assertArrayEquals(before, file.readBytes())

        // Nothing is remembered: the same file passes once the value can be read.
        val later = store().applyNow(sign(payload(2), composite))
        assertTrue("$later", later is ApplyResult.Applied)
    }

    @Test
    fun `a file, a scanned code and a desktop push are held to the managed requirement they do not carry`() {
        val composite = PolicyTestSigner.composite()
        store().applyNow(sign(payload(1), soKey))
        val audit = RecordingPolicyAudit()
        val store = store { PolicySignatureClass.HYBRID }
        val intake = PolicyIntake.of(store, audit)
        val push = DesktopPushPolicySource(store, intake)
        val es256 = sign(payload(2), soKey)

        // A file and a scanned code are one route: a preview, then an import by the user.
        val preview = runBlocking { intake.previewPolicy(PolicySourceKind.USER_IMPORT, es256) }
        assertEquals(PolicyPreview.Refused(RefusalReason.BAD_ALG), preview)
        val imported = runBlocking { intake.submitPolicy(PolicySourceKind.USER_IMPORT, PolicyDelivery(es256, null, null)) }
        assertEquals(ApplyResult.Refused(RefusalReason.BAD_ALG), imported)
        val pushed = runBlocking { push.applyPushedPolicy(es256, "00", spki(soKey)) }
        assertEquals(PushResult.Refused(RefusalReason.BAD_ALG), pushed)
        assertEquals(1L, store.serialInForce())

        // With a composite key pinned the same routes pass.
        store().applyNow(sign(payload(2, next = spki(composite)), soKey))
        val byUser = runBlocking {
            intake.submitPolicy(PolicySourceKind.USER_IMPORT, PolicyDelivery(sign(payload(3), composite), null, null))
        }
        assertTrue("$byUser", byUser is ApplyResult.Applied)
        val byDesktop = runBlocking { push.applyPushedPolicy(sign(payload(4), composite), "00", null) }
        assertEquals(PushResult.Applied(4, rotated = false), byDesktop)
    }

    @Test
    fun `the app's store reads the requirement from the real managed configuration`() {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val manager = shadowOf(context.getSystemService(Context.RESTRICTIONS_SERVICE) as RestrictionsManager)
        fun managed(value: String?) = manager.setApplicationRestrictions(
            Bundle().apply { value?.let { putString(ManagedConfigPolicySource.KEY_SIGNATURE_CLASS, it) } }
        )
        fun preview() = runBlocking {
            EnterprisePolicyStoreHolder.get(context).previewPolicy(sign(payload(1), soKey), spki(soKey))
        }
        EnterprisePolicyStoreHolder.resetForTest()
        try {
            managed(null)
            assertTrue(preview() is PolicyPreview.Accepted)
            managed("hybrid")
            assertEquals(PolicyPreview.Refused(RefusalReason.BAD_ALG), preview())
            managed("classical")
            assertEquals(PolicyPreview.Refused(RefusalReason.BAD_FORMAT), preview())
            managed(" ")
            assertTrue(preview() is PolicyPreview.Accepted)
        } finally {
            EnterprisePolicyStoreHolder.resetForTest()
        }
    }

    @Test
    fun `a record holds a pin of up to 4096 bytes`() {
        val signed = sign(payload(3), soKey)
        store().applyNow(signed)
        val key = FakeAndroidKeyStore.keys.getValue(alias(1)) as SecretKey

        for (size in listOf(1024, 1025, 4096)) {
            file.writeBytes(sealed(key, 1, 3, record(3, ByteArray(size) { 1 }, signed)))
            assertEquals("$size bytes", 3L, store().serialInForce())
        }
        file.writeBytes(sealed(key, 1, 3, record(3, ByteArray(4097) { 1 }, signed)))
        assertEquals(EffectivePolicy.Unreadable, store().effectivePolicy.value)
    }

    @Test
    fun `an apply writes the record in the same form, with no class in it`() {
        val signed = sign(payload(3), soKey)
        store().applyNow(signed)
        val key = FakeAndroidKeyStore.keys.getValue(alias(1)) as SecretKey

        assertArrayEquals(record(3, spki(soKey), signed), opened(key, file.readBytes()))
    }

    @Test
    fun `a record that holds an envelope makes the store unreadable`() {
        val signed = sign(payload(3), soKey)
        store().applyNow(signed)
        val key = FakeAndroidKeyStore.keys.getValue(alias(1)) as SecretKey
        val envelope = PolicyTestSigner.envelope(payload(3), soKey)
        file.writeBytes(sealed(key, 1, 3, record(3, spki(soKey), envelope)))
        val before = file.readBytes()
        sink.events.clear()

        val reopened = store()

        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        for (next in listOf(signed, sign(payload(4), soKey))) {
            assertEquals(ApplyResult.Refused(RefusalReason.STORE_UNREADABLE), reopened.applyNow(next))
        }
        assertEquals(EffectivePolicy.Unreadable, reopened.effectivePolicy.value)
        assertArrayEquals(before, file.readBytes())
        assertEquals(List(2) { "refused reason=STORE_UNREADABLE source=USER_IMPORT serial=null" }, sink.events)
    }

    @Test
    fun `a stored file whose signature does not verify still loads`() {
        store().applyNow(sign(payload(3), soKey))
        val key = FakeAndroidKeyStore.keys.getValue(alias(1)) as SecretKey
        // The seal protects the record; the signature was checked when the policy came in.
        val unverified = PolicyTestSigner.tampered(payload(5), signedPayload = payload(3), signer = soKey)

        file.writeBytes(sealed(key, 1, 5, record(5, spki(soKey), unverified)))

        assertEquals(5L, store().serialInForce())
    }

    /** `MAGIC | serial | pin length | pin | envelope length | envelope | tail`, as the store encodes a record. */
    private fun record(serial: Long, pin: ByteArray, envelope: ByteArray, tail: ByteArray = ByteArray(0)): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            data.write(MAGIC)
            data.writeLong(serial)
            data.writeInt(pin.size)
            data.write(pin)
            data.writeInt(envelope.size)
            data.write(envelope)
            data.write(tail)
        }
        return out.toByteArray()
    }

    /** The plaintext record in [sealed], a file the store wrote under [key]. */
    private fun opened(key: SecretKey, sealed: ByteArray): ByteArray {
        val headerBytes = 2 * Long.SIZE_BYTES
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, headerBytes, 12))
        cipher.updateAAD(MAGIC + sealed.copyOf(headerBytes))
        return cipher.doFinal(sealed, headerBytes + 12, sealed.size - headerBytes - 12)
    }

    /** [plain] sealed under [key] as the store seals a record of [generation] and [serial]. */
    private fun sealed(key: SecretKey, generation: Long, serial: Long, plain: ByteArray): ByteArray {
        val header = ByteBuffer.allocate(2 * Long.SIZE_BYTES).putLong(generation).putLong(serial).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(MAGIC + header)
        return header + cipher.iv + cipher.doFinal(plain)
    }

    /** Runs [block] with [provider] as the AndroidKeyStore, then puts the fake one back. */
    private fun withKeystore(provider: Provider, block: () -> Unit) {
        Security.removeProvider(provider.name)
        Security.addProvider(provider)
        try {
            block()
        } finally {
            Security.removeProvider(provider.name)
            FakeAndroidKeyStore.install()
        }
    }

    /** An AndroidKeyStore whose every call, or only its load when [failOnLoad], throws a [ProviderException]. */
    private class ThrowingKeystoreProvider(failOnLoad: Boolean) : Provider("AndroidKeyStore", 1.0, "throws") {
        init {
            val provider = this
            putService(
                object : Service(provider, "KeyStore", "AndroidKeyStore", ThrowingStore::class.java.name, null, null) {
                    override fun newInstance(constructorParameter: Any?): Any = ThrowingStore(failOnLoad)
                }
            )
        }
    }

    private class ThrowingStore(private val failOnLoad: Boolean) : KeyStoreSpi() {
        private fun fail(): Nothing = throw ProviderException("Keystore failed")

        override fun engineLoad(stream: InputStream?, password: CharArray?) {
            if (failOnLoad) fail()
        }

        override fun engineGetKey(alias: String?, password: CharArray?): Key = fail()
        override fun engineGetCertificateChain(alias: String?): Array<Certificate> = fail()
        override fun engineGetCertificate(alias: String?): Certificate = fail()
        override fun engineGetCreationDate(alias: String?): Date = fail()
        override fun engineSetKeyEntry(alias: String?, key: Key?, password: CharArray?, chain: Array<out Certificate>?) {
            fail()
        }

        override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<out Certificate>?) {
            fail()
        }

        override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) {
            fail()
        }

        override fun engineDeleteEntry(alias: String?) {
            fail()
        }

        override fun engineAliases(): Enumeration<String> = fail()
        override fun engineContainsAlias(alias: String?): Boolean = fail()
        override fun engineSize(): Int = fail()
        override fun engineIsKeyEntry(alias: String?): Boolean = fail()
        override fun engineIsCertificateEntry(alias: String?): Boolean = fail()
        override fun engineGetCertificateAlias(cert: Certificate?): String = fail()
        override fun engineStore(stream: OutputStream?, password: CharArray?) {
            fail()
        }
    }

    @Test
    fun `a sealed app still loads and applies a policy`() {
        store().applyNow(sign(payload(3), soKey))
        AppSealKeyring.install(AppSealKeyring(File(temp.root, "keyring"), bootCount = { 1 }))

        val sealed = store()

        assertEquals(3L, sealed.serialInForce())
        assertEquals(ApplyResult.Applied::class, sealed.applyNow(sign(payload(4), soKey))::class)
        assertEquals(4L, store().serialInForce())
    }

    @Test
    fun `the store has no way to clear a policy`() {
        val forbidden = listOf("clear", "reset", "delete", "remove", "wipe")
        val exposed = EnterprisePolicyStore::class.java.declaredMethods
            .filterNot { Modifier.isPrivate(it.modifiers) }
            .map { it.name.lowercase() }
            .filter { name -> forbidden.any { name.contains(it) } }

        assertTrue("store exposes $exposed", exposed.isEmpty())
    }
}
