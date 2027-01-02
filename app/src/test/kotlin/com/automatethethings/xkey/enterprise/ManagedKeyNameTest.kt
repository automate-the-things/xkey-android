package com.automatethethings.xkey.enterprise

import android.app.Application
import android.content.Context
import android.content.RestrictionsManager
import android.os.Bundle
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.pinOf
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import kotlin.coroutines.cancellation.CancellationException

/** A managed configuration that names no key, for the tests that are not about the name. */
internal val NO_MANAGED_KEY = ManagedKeyName { Bundle() }

/** A managed configuration with these values for the key, and no policy. */
internal fun managedKeyValues(pin: String? = null, key: String? = null) = Bundle().apply {
    pin?.let { putString(ManagedConfigPolicySource.KEY_PIN, it) }
    key?.let { putString(ManagedConfigPolicySource.KEY_KEY, it) }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class ManagedKeyNameTest {
    @get:Rule
    val temp = TemporaryFolder()

    private val soKey = p256()
    private val otherKey = p256()
    private val pinHex = pinOf(soKey).joinToString("") { "%02x".format(it) }
    private val keyB64 = Base64.getEncoder().encodeToString(spki(soKey))
    private val named = NamedKey.Key(pinOf(soKey))

    private fun nameOf(pin: String? = null, key: String? = null): NamedKey =
        runBlocking { ManagedKeyName { managedKeyValues(pin, key) }.read() }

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

    /**
     * A first policy signed by the key it brings is refused with [reason] for
     * [name], from every carrier and with no key too, and nothing is stored.
     */
    private fun assertRefusesAFirstPolicy(reason: RefusalReason, name: ManagedKeyName) {
        val file = File(temp.newFolder(), EnterprisePolicyStore.FILE_NAME)
        val audit = RecordingPolicyAudit()
        val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
        val store = EnterprisePolicyStore(file, clock, audit)
        for (kind in PolicySourceKind.entries) {
            for (offered in listOf(spki(soKey), null)) {
                val result = runBlocking { store.applyPolicy(sign(payload(1), soKey), kind, null, name, offered) }
                assertEquals("$kind, key offered: ${offered != null}", ApplyResult.Refused(reason), result)
            }
        }
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
        assertFalse(file.exists())
        assertEquals(PolicySourceKind.entries.flatMap { listOf(reason to it, reason to it) }, audit.refusals.map { it.first to it.second })
    }

    @Test
    fun `two values that differ refuse a first policy`() {
        val values = managedKeyValues(pinHex, Base64.getEncoder().encodeToString(spki(otherKey)))
        assertRefusesAFirstPolicy(RefusalReason.PIN_MISMATCH, ManagedKeyName { values })
    }

    @Test
    fun `a malformed pin refuses a first policy`() {
        assertRefusesAFirstPolicy(RefusalReason.PIN_MISMATCH, ManagedKeyName { managedKeyValues(pin = pinHex.drop(1)) })
    }

    @Test
    fun `a malformed key refuses a first policy`() {
        assertRefusesAFirstPolicy(RefusalReason.BAD_FORMAT, ManagedKeyName { managedKeyValues(key = "not base64!") })
    }

    @Test
    fun `a read that throws refuses a first policy`() {
        assertRefusesAFirstPolicy(RefusalReason.STORE_UNREADABLE, ManagedKeyName { error("no answer") })
    }

    @Test
    fun `so_key_pin names the key`() {
        assertEquals(named, nameOf(pin = pinHex))
        assertEquals(named, nameOf(pin = " ${pinHex.uppercase()}\n"))
        assertEquals("with the key it names", named, nameOf(pin = pinHex, key = keyB64))
    }

    @Test
    fun `so_key alone names the key by its SHA-256`() {
        assertEquals(named, nameOf(key = keyB64))
        assertEquals("a blank pin is not set", named, nameOf(pin = " ", key = keyB64))
    }

    @Test
    fun `two values that name different keys name no usable key`() {
        val otherB64 = Base64.getEncoder().encodeToString(spki(otherKey))
        assertEquals(NamedKey.Unusable(RefusalReason.PIN_MISMATCH), nameOf(pin = pinHex, key = otherB64))
    }

    @Test
    fun `a malformed pin names no usable key`() {
        for (pin in listOf(pinHex.dropLast(1), pinHex + "00", "g" + pinHex.drop(1), "none")) {
            assertEquals(pin, NamedKey.Unusable(RefusalReason.PIN_MISMATCH), nameOf(pin = pin))
            assertEquals(pin, NamedKey.Unusable(RefusalReason.PIN_MISMATCH), nameOf(pin = pin, key = keyB64))
        }
    }

    @Test
    fun `a malformed key names no usable key`() {
        for (key in listOf("not base64!", keyB64.dropLast(3), "A".repeat(4096))) {
            assertEquals(key, NamedKey.Unusable(RefusalReason.BAD_FORMAT), nameOf(key = key))
            assertEquals(key, NamedKey.Unusable(RefusalReason.BAD_FORMAT), nameOf(pin = pinHex, key = key))
        }
    }

    @Test
    fun `absent and blank values name nothing`() {
        assertEquals(NamedKey.None, nameOf())
        assertEquals(NamedKey.None, nameOf(pin = "", key = " \n"))
    }

    @Test
    fun `the name is the same with and without so_policy`() {
        val withPolicy = managedKeyValues(pin = pinHex).apply { putString(ManagedConfigPolicySource.KEY_POLICY, "{}") }
        assertEquals(named, ManagedKeyName.nameIn(withPolicy))
        assertEquals(named, ManagedKeyName.nameIn(managedKeyValues(pin = pinHex)))
    }

    @Test
    fun `a managed configuration that cannot be read is not one that names nothing`() {
        val name = runBlocking { ManagedKeyName { throw IllegalStateException("no answer") }.read() }
        assertEquals(NamedKey.Unusable(RefusalReason.STORE_UNREADABLE), name)
    }

    @Test
    fun `a cancelled read stays cancelled`() {
        assertThrows(CancellationException::class.java) {
            runBlocking { ManagedKeyName { throw CancellationException("stopped") }.read() }
        }
    }

    @Test
    fun `the app's own managed configuration is read at each call and off the main thread`() {
        val context: Application = ApplicationProvider.getApplicationContext()
        val restrictions = shadowOf(context.getSystemService(Context.RESTRICTIONS_SERVICE) as RestrictionsManager)
        val name = ManagedKeyName(context)
        assertEquals(NamedKey.None, runBlocking { name.read() })
        restrictions.setApplicationRestrictions(managedKeyValues(pin = pinHex))
        assertEquals(named, runBlocking { name.read() })

        var onMain = true
        runBlocking {
            ManagedKeyName {
                onMain = Looper.myLooper() == Looper.getMainLooper()
                Bundle()
            }.read()
        }
        assertFalse(onMain)
    }
}
