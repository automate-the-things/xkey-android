package com.automatethethings.xkey.enterprise

import android.app.Application
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.policy.PolicySignature
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.lang.reflect.Modifier
import java.nio.ByteBuffer
import java.nio.file.Path
import java.security.Key
import java.security.KeyPair
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.ProviderException
import java.security.Security
import java.security.cert.Certificate
import java.util.Base64
import java.util.Date
import java.util.Enumeration
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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
import org.robolectric.annotation.Config

/**
 * The store in a plain JVM test, where a call of an Android class throws: the
 * many such tests whose code asks for the policy in force get a store that
 * reads its record, so nothing it uses by default may need Android.
 */
class EnterprisePolicyStorePlainJvmTest {

    @get:Rule
    val temp = TemporaryFolder()

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
    }

    @After
    fun tearDown() = FakeAndroidKeyStore.clear()

    @Test
    fun `a store with its default clock reads that there is no policy`() {
        val store = EnterprisePolicyStore(File(temp.root, EnterprisePolicyStore.FILE_NAME))

        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
    }
}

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
        ) = refused(reason, source, serial, origin, keyId = null)

        override fun refused(
            reason: RefusalReason,
            source: PolicySourceKind,
            serial: Long?,
            origin: String?,
            keyId: String?,
        ) {
            events += "refused reason=$reason source=$source serial=$serial" + keyId?.let { " key=$it" }.orEmpty()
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

    private fun store() = EnterprisePolicyStore(file, clock, sink)

    private fun EnterprisePolicyStore.applyNow(
        bytes: ByteArray,
        source: PolicySourceKind = PolicySourceKind.USER_IMPORT,
        managedPin: ByteArray? = null,
        offeredKey: ByteArray? = spki(soKey),
        managedName: ManagedKeyName = NO_MANAGED_KEY,
    ): ApplyResult = runBlocking { applyPolicy(bytes, source, managedPin, managedName, offeredKey) }

    private fun EnterprisePolicyStore.serialInForce(): Long? =
        (effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial

    private fun keyId(key: KeyPair) = PolicySignature.keyId(spki(key))

    private fun alias(generation: Long) = KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX + generation

    private fun storeKeys(): Set<String> =
        FakeAndroidKeyStore.keys.keys.filter { it.startsWith(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX) }.toSet()

    private val tmp: File get() = File(file.parentFile, file.name + ".tmp")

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
    fun `a first key that the managed configuration does not name is refused and nothing is stored`() {
        val named = managedName(soKey)
        val store = store()

        val refused = store.applyNow(sign(payload(1), otherKey), offeredKey = spki(otherKey), managedName = named)

        assertEquals(ApplyResult.Refused(RefusalReason.PIN_MISMATCH), refused)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
        assertEquals(listOf("refused reason=PIN_MISMATCH source=USER_IMPORT serial=null"), sink.events)
        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(1), soKey), managedName = named)::class)
    }

    @Test
    fun `a first policy without its key stays refused NO_KEY where the key is named`() {
        val whole = ManagedKeyName { managedKeyValues(key = Base64.getEncoder().encodeToString(spki(soKey))) }

        val result = store().applyNow(sign(payload(1), soKey), offeredKey = null, managedName = whole)

        assertEquals(ApplyResult.Refused(RefusalReason.NO_KEY), result)
        assertFalse(file.exists())
    }

    @Test
    fun `with a pinned key the name is not read and changes nothing`() {
        store().applyNow(sign(payload(1), soKey))
        var reads = 0
        val other = ManagedKeyName { managedKeyValues(pin = keyId(otherKey)).also { reads++ } }

        val own = store().applyNow(sign(payload(2), soKey), offeredKey = null, managedName = other)
        val named = store().applyNow(sign(payload(3), otherKey), offeredKey = spki(otherKey), managedName = other)

        assertEquals(ApplyResult.Applied::class, own::class)
        assertEquals(ApplyResult.Refused(RefusalReason.WRONG_KEY), named)
        assertEquals(2L, store().serialInForce())
        assertEquals(0, reads)
    }

    @Test
    fun `a managed delivery replaces the pin where the configuration names its key`() {
        store().applyNow(sign(payload(1), soKey))

        val managed = store().applyNow(
            sign(payload(2), otherKey),
            source = PolicySourceKind.MANAGED_CONFIGURATION,
            managedPin = pinOf(otherKey),
            offeredKey = spki(otherKey),
            managedName = managedName(otherKey),
        )

        assertEquals(ApplyResult.Applied::class, managed::class)
        assertEquals(2L, store().serialInForce())
    }

    /** A managed configuration that names [key] by `so_key_pin`. */
    private fun managedName(key: KeyPair) = ManagedKeyName { managedKeyValues(pin = keyId(key)) }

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
                        store.applyPolicy(sign(payload(serial), soKey), PolicySourceKind.USER_IMPORT, null, NO_MANAGED_KEY, spki(soKey))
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
    fun `stores with different prefixes keep to their own keys`() {
        val otherPrefix = "xkey_other_policy_store."
        val otherFile = File(temp.newFolder("other"), EnterprisePolicyStore.FILE_NAME)
        fun otherStore() = EnterprisePolicyStore(otherFile, clock, sink, otherPrefix)
        fun otherKeys() = FakeAndroidKeyStore.keys.keys.filter { it.startsWith(otherPrefix) }.toSet()

        store().applyNow(sign(payload(3), soKey))
        assertEquals(EffectivePolicy.None, otherStore().effectivePolicy.value)

        otherStore().applyNow(sign(payload(7), soKey))
        otherStore().applyNow(sign(payload(8), soKey))
        assertEquals(setOf(alias(1)), storeKeys())
        assertEquals(setOf(otherPrefix + 2), otherKeys())
        assertEquals(3L, store().serialInForce())

        store().applyNow(sign(payload(4), soKey))
        assertEquals(setOf(alias(2)), storeKeys())
        assertEquals(setOf(otherPrefix + 2), otherKeys())
        assertEquals(8L, otherStore().serialInForce())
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
    fun `an unreadable record is read again five seconds after the last read, whatever the phone's time`() {
        store().applyNow(sign(payload(3), soKey))
        var phoneTime = Instant.parse("2026-06-01T00:00:00Z")
        val phoneClock = object : Clock() {
            override fun getZone() = ZoneOffset.UTC
            override fun withZone(zone: ZoneId?) = this
            override fun instant() = phoneTime
        }
        var millis = 1_000L
        var opened = 0
        withKeystore(ThrowingKeystoreProvider(failOnLoad = true) { opened++ }) {
            val store = EnterprisePolicyStore(
                file, phoneClock, sink, KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX, monotonicMillis = { millis }
            )
            assertEquals("the first read", 1, opened)

            for (time in listOf("2030-01-01T00:00:00Z", "2020-01-01T00:00:00Z")) {
                phoneTime = Instant.parse(time)
                repeat(3) { store.readAgainIfUnreadable() }
            }
            millis += 4_999
            store.readAgainIfUnreadable()
            assertEquals("inside the five seconds", 1, opened)

            millis += 1
            repeat(3) { store.readAgainIfUnreadable() }
            assertEquals("after the five seconds", 2, opened)

            millis += 4_999
            store.readAgainIfUnreadable()
            assertEquals("the second read starts five seconds more", 2, opened)
            assertEquals(EffectivePolicy.Unreadable, store.effectivePolicy.value)
        }
    }

    @Test
    fun `an apply reads an unreadable record itself inside the five seconds`() {
        val delivered = sign(payload(3), soKey)
        store().applyNow(delivered)
        for (failOnLoad in listOf(true, false)) {
            lateinit var store: EnterprisePolicyStore
            withKeystore(ThrowingKeystoreProvider(failOnLoad)) { store = store() }
            store.readAgainIfUnreadable()
            assertEquals(EffectivePolicy.Unreadable, store.effectivePolicy.value)

            // The policy in force, delivered again: only a store that read the record knows it.
            assertEquals(ApplyResult.Unchanged, store.applyNow(delivered))
            assertEquals(3L, store.serialInForce())
        }
    }

    @Test
    fun `a store made during another store's apply does not wait and reads the record at its next use`() {
        store().applyNow(sign(payload(3), soKey))
        val applying = CountDownLatch(1)
        val finish = CountDownLatch(1)
        // The store asks for this path only to move the finished temporary file into place.
        val slowFile = object : File(file.path) {
            override fun toPath(): Path {
                applying.countDown()
                finish.await()
                return super.toPath()
            }
        }
        val first = EnterprisePolicyStore(slowFile, clock, sink)
        val threads = Executors.newFixedThreadPool(2)
        try {
            val apply = threads.submit<ApplyResult> { first.applyNow(sign(payload(4), soKey)) }
            assertTrue(applying.await(30, TimeUnit.SECONDS))
            val before = file.readBytes()
            val waiting = tmp.readBytes()

            // Its clock stands still, so no read it makes later can be due to time that passed.
            val second = threads.submit<EnterprisePolicyStore> {
                EnterprisePolicyStore(
                    file, clock, sink, KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX, monotonicMillis = { 0L }
                )
            }.get(30, TimeUnit.SECONDS)
            assertFalse("made while the apply still runs", apply.isDone)
            assertEquals(EffectivePolicy.Unreadable, second.effectivePolicy.value)
            assertArrayEquals(before, file.readBytes())
            assertArrayEquals(waiting, tmp.readBytes())
            assertEquals(setOf(alias(1), alias(2)), storeKeys())

            finish.countDown()
            assertTrue(apply.get(30, TimeUnit.SECONDS) is ApplyResult.Applied)
            assertEquals(4L, first.serialInForce())
            assertEquals(setOf(alias(2)), storeKeys())
            assertEquals(EffectivePolicy.Unreadable, second.effectivePolicy.value)

            second.readAgainIfUnreadable()
            assertEquals(4L, second.serialInForce())
        } finally {
            finish.countDown()
            threads.shutdown()
        }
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

    /** A managed configuration that names [key] and brings it, with the policy [bytes]. */
    private fun EnterprisePolicyStore.applyManaged(bytes: ByteArray, key: KeyPair): ApplyResult =
        applyNow(bytes, PolicySourceKind.MANAGED_CONFIGURATION, managedPin = pinOf(key), offeredKey = spki(key))

    /** A store whose policy of serial 2, signed by [soKey], moved the pin to [nextKey]. */
    private fun rotatedStore(): EnterprisePolicyStore = store().also {
        it.applyNow(sign(payload(1), soKey))
        it.applyNow(rotation, offeredKey = null)
        sink.events.clear()
    }

    private val rotation = sign(payload(2, next = spki(nextKey)), soKey)

    /** The retired key ids at the end of the record on disk, in their order. */
    private fun retiredOnDisk(): List<String> {
        val key = FakeAndroidKeyStore.keys.getValue(storeKeys().single()) as SecretKey
        val onDisk = file.readBytes()
        val headerBytes = 2 * Long.SIZE_BYTES
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, onDisk, headerBytes, 12))
        cipher.updateAAD(MAGIC + onDisk.copyOf(headerBytes))
        val plain = ByteBuffer.wrap(cipher.doFinal(onDisk, headerBytes + 12, onDisk.size - headerBytes - 12))
        plain.position(MAGIC.size + Long.SIZE_BYTES)
        repeat(2) {
            val size = plain.int
            plain.position(plain.position() + size)
        }
        assertEquals("whole ids", 0, plain.remaining() % 32)
        return List(plain.remaining() / 32) {
            ByteArray(32).also { id -> plain.get(id) }.joinToString("") { "%02x".format(it) }
        }
    }

    /** Puts [plain], a record of [serial], in the place of the record on disk. */
    private fun writeRecord(serial: Long, plain: ByteArray) {
        if (!file.exists()) store().applyNow(sign(payload(1), soKey))
        val alias = storeKeys().single()
        val generation = alias.removePrefix(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX).toLong()
        file.writeBytes(sealed(FakeAndroidKeyStore.keys.getValue(alias) as SecretKey, generation, serial, plain))
        sink.events.clear()
    }

    @Test
    fun `a managed key the phone has rotated away from is refused as retired`() {
        val store = rotatedStore()
        // Once with the policy that moved the pin in force, once with a later one.
        for (inForce in 2L..3L) {
            if (inForce == 3L) store.applyNow(sign(payload(3), nextKey))
            val before = file.readBytes()

            val result = store.applyManaged(sign(payload(9), soKey), soKey)

            assertEquals(ApplyResult.Refused(RefusalReason.RETIRED_KEY), result)
            assertEquals(inForce, store.serialInForce())
            assertArrayEquals(before, file.readBytes())
            assertEquals(inForce, store().serialInForce())
        }
        // The pin has not moved either.
        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(4), nextKey))::class)
    }

    @Test
    fun `the refused return to a retired key writes one audit entry with the key id`() {
        rotatedStore().applyManaged(sign(payload(3), soKey), soKey)

        assertEquals(
            listOf("refused reason=RETIRED_KEY source=MANAGED_CONFIGURATION serial=null key=${keyId(soKey)}"),
            sink.events
        )
    }

    @Test
    fun `a key replaced by the managed configuration is retired too`() {
        val store = store()
        store.applyNow(sign(payload(1), soKey))
        assertEquals(emptyList<String>(), retiredOnDisk())

        assertEquals(ApplyResult.Applied::class, store.applyManaged(sign(payload(2), otherKey), otherKey)::class)

        assertEquals(listOf(keyId(soKey)), retiredOnDisk())
        assertEquals(
            ApplyResult.Refused(RefusalReason.RETIRED_KEY),
            store.applyManaged(sign(payload(3), soKey), soKey)
        )
        assertEquals(2L, store().serialInForce())
    }

    @Test
    fun `a managed configuration that names a new key replaces the key after a rotation`() {
        val store = rotatedStore()

        assertEquals(ApplyResult.Applied::class, store.applyManaged(sign(payload(3), otherKey), otherKey)::class)

        assertEquals(
            listOf(
                "applied serial=3 org=example.org source=MANAGED_CONFIGURATION key=${keyId(otherKey)}",
                "pin replaced from=${keyId(nextKey)} to=${keyId(otherKey)} serial=3 source=MANAGED_CONFIGURATION",
            ),
            sink.events
        )
        assertEquals(listOf(keyId(soKey), keyId(nextKey)), retiredOnDisk())
        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(4), otherKey))::class)
    }

    @Test
    fun `a rotation that names a retired key is refused`() {
        val store = rotatedStore()
        val before = file.readBytes()

        val result = store.applyNow(sign(payload(3, next = spki(soKey)), nextKey))

        assertEquals(ApplyResult.Refused(RefusalReason.RETIRED_KEY), result)
        assertEquals(
            listOf("refused reason=RETIRED_KEY source=USER_IMPORT serial=3 key=${keyId(soKey)}"),
            sink.events
        )
        assertEquals(2L, store.serialInForce())
        assertArrayEquals(before, file.readBytes())
        // A new key undoes the rotation.
        assertEquals(
            ApplyResult.Applied::class,
            store.applyNow(sign(payload(3, next = spki(otherKey)), nextKey))::class
        )
    }

    @Test
    fun `the list of retired keys survives a restart and every later policy`() {
        rotatedStore()
        for (serial in 3L..5L) {
            assertEquals(ApplyResult.Applied::class, store().applyNow(sign(payload(serial), nextKey))::class)
            assertEquals(listOf(keyId(soKey)), retiredOnDisk())
        }
        store().applyNow(sign(payload(6, next = spki(otherKey)), nextKey))
        store().applyNow(sign(payload(7), otherKey))

        assertEquals(listOf(keyId(soKey), keyId(nextKey)), retiredOnDisk())
        for (left in listOf(soKey, nextKey)) {
            assertEquals(
                ApplyResult.Refused(RefusalReason.RETIRED_KEY),
                store().applyManaged(sign(payload(8), left), left)
            )
        }
        assertEquals(7L, store().serialInForce())
    }

    @Test
    fun `a record without retired keys is read`() {
        writeRecord(3, record(3, spki(soKey), sign(payload(3), soKey)))

        val store = store()

        assertEquals(3L, store.serialInForce())
        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(4), soKey))::class)
        assertEquals(emptyList<String>(), retiredOnDisk())
    }

    @Test
    fun `a record from before the list refuses the key its rotation left`() {
        writeRecord(2, record(2, spki(nextKey), rotation))
        val before = file.readBytes()
        val store = store()
        assertEquals(2L, store.serialInForce())

        val back = store.applyManaged(sign(payload(3), soKey), soKey)

        assertEquals(ApplyResult.Refused(RefusalReason.RETIRED_KEY), back)
        assertEquals(
            listOf("refused reason=RETIRED_KEY source=MANAGED_CONFIGURATION serial=null key=${keyId(soKey)}"),
            sink.events
        )
        assertArrayEquals(before, file.readBytes())
        assertEquals(emptyList<String>(), retiredOnDisk())

        assertEquals(ApplyResult.Applied::class, store.applyNow(sign(payload(3), nextKey))::class)
        assertEquals(listOf(keyId(soKey)), retiredOnDisk())
    }

    @Test
    fun `a managed replacement whose policy names the replaced key is refused`() {
        val store = rotatedStore()
        val before = file.readBytes()

        val result = store.applyManaged(sign(payload(3, next = spki(nextKey)), otherKey), otherKey)

        assertEquals(ApplyResult.Refused(RefusalReason.RETIRED_KEY), result)
        assertEquals(
            listOf("refused reason=RETIRED_KEY source=MANAGED_CONFIGURATION serial=3 key=${keyId(nextKey)}"),
            sink.events
        )
        assertEquals(2L, store.serialInForce())
        assertArrayEquals(before, file.readBytes())
        assertEquals(listOf(keyId(soKey)), retiredOnDisk())
        // The pinned key still signs: it was not retired by the refused delivery.
        assertEquals(ApplyResult.Applied::class, store().applyNow(sign(payload(3), nextKey))::class)
    }

    @Test
    fun `a managed replacement and a rotation in one delivery retire both keys`() {
        val store = store()
        store.applyNow(sign(payload(1), soKey))

        val result = store.applyManaged(sign(payload(2, next = spki(nextKey)), otherKey), otherKey)

        assertTrue((result as ApplyResult.Applied).rotated)
        assertEquals("one write", setOf(alias(2)), storeKeys())
        assertEquals(listOf(keyId(soKey), keyId(otherKey)), retiredOnDisk())
        for (left in listOf(soKey, otherKey)) {
            assertEquals(
                ApplyResult.Refused(RefusalReason.RETIRED_KEY),
                store().applyManaged(sign(payload(3), left), left)
            )
        }
        assertEquals(ApplyResult.Applied::class, store().applyNow(sign(payload(3), nextKey))::class)
    }

    @Test
    fun `a record with a cut, repeated or pinned key id is unreadable`() {
        val envelope = sign(payload(3), soKey)
        val one = pinOf(nextKey)
        val two = pinOf(otherKey)
        fun put(tail: ByteArray) = writeRecord(3, record(3, spki(soKey), envelope, tail))

        put(one + two)
        assertEquals("two whole ids", 3L, store().serialInForce())

        val badTails = mapOf(
            "a cut id" to one.copyOf(31),
            "a cut second id" to one + two.copyOf(5),
            "a byte too many" to one + two + byteArrayOf(0),
            "an id twice" to one + one,
            "an id twice, apart" to one + two + one,
            "the pinned key's id" to pinOf(soKey),
            "the pinned key's id after another" to one + pinOf(soKey),
        )
        for ((case, tail) in badTails) {
            put(tail)
            val before = file.readBytes()
            val broken = store()
            assertEquals(case, EffectivePolicy.Unreadable, broken.effectivePolicy.value)
            assertEquals(
                case,
                ApplyResult.Refused(RefusalReason.STORE_UNREADABLE),
                broken.applyNow(sign(payload(4), soKey))
            )
            assertArrayEquals(case, before, file.readBytes())
        }
    }

    @Test
    fun `the bytes in force are unchanged although their signer is retired`() {
        rotatedStore()
        val before = file.readBytes()

        assertEquals(ApplyResult.Unchanged, store().applyManaged(rotation, soKey))

        assertEquals(emptyList<String>(), sink.events)
        assertArrayEquals(before, file.readBytes())
    }

    @Test
    fun `a preview refuses a retired key as an apply does`() {
        val store = rotatedStore()
        val bytes = sign(payload(3, next = spki(soKey)), nextKey)

        assertEquals(
            PolicyPreview.Refused(RefusalReason.RETIRED_KEY, serial = 3, keyId = keyId(soKey)),
            runBlocking { store.previewPolicy(bytes, NO_MANAGED_KEY, null) }
        )
        assertEquals(emptyList<String>(), sink.events)
        assertEquals(ApplyResult.Refused(RefusalReason.RETIRED_KEY), store.applyNow(bytes))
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

    /**
     * An AndroidKeyStore whose every call, or only its load when [failOnLoad], throws a [ProviderException].
     * [onOpen] runs each time it is opened, on the thread that opens it.
     */
    internal class ThrowingKeystoreProvider(
        failOnLoad: Boolean,
        onOpen: () -> Unit = {},
    ) : Provider("AndroidKeyStore", 1.0, "throws") {
        init {
            val provider = this
            putService(
                object : Service(provider, "KeyStore", "AndroidKeyStore", ThrowingStore::class.java.name, null, null) {
                    override fun newInstance(constructorParameter: Any?): Any {
                        onOpen()
                        return ThrowingStore(failOnLoad)
                    }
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
