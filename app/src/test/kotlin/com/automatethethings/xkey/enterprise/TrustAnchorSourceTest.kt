package com.automatethethings.xkey.enterprise

import android.app.Application
import com.automatethethings.xkey.crypto.AppSealKeyring
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
class TrustAnchorSourceTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
    private val soKey = p256()
    private lateinit var store: EnterprisePolicyStore
    private lateinit var intake: PolicyIntake

    @Before
    fun setUp() {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        AppSealKeyring.uninstallForTest()
        val audit = RecordingPolicyAudit()
        store = EnterprisePolicyStore(File(temp.newFolder("policy"), EnterprisePolicyStore.FILE_NAME), clock, audit)
        intake = PolicyIntake.of(store, NO_MANAGED_KEY, audit)
    }

    @After
    fun tearDown() {
        AppSealKeyring.uninstallForTest()
        FakeAndroidKeyStore.clear()
    }

    @Test
    fun `the intake's key source is the stored pin, which offers no key`() {
        assertEquals(StoredPinTrustAnchor, intake.trustAnchor)
        for (kind in PolicySourceKind.entries) assertNull(runBlocking { StoredPinTrustAnchor.anchorFor(kind) })
    }

    @Test
    fun `with no stored pin a user import previews NO_KEY`() {
        val preview = runBlocking { intake.previewPolicy(PolicySourceKind.USER_IMPORT, sign(payload(3), soKey)) }
        assertEquals(RefusalReason.NO_KEY, (preview as PolicyPreview.Refused).reason)
        assertEquals(EffectivePolicy.None, store.effectivePolicy.value)
    }

    @Test
    fun `with a stored pin a higher serial previews accepted without a first pin`() {
        val first = runBlocking {
            store.applyPolicy(sign(payload(3), soKey), PolicySourceKind.MANAGED_CONFIGURATION, null, NO_MANAGED_KEY, spki(soKey))
        }
        assertTrue("applied: $first", first is ApplyResult.Applied)
        val preview = runBlocking { intake.previewPolicy(PolicySourceKind.USER_IMPORT, sign(payload(4), soKey)) }
        preview as PolicyPreview.Accepted
        assertFalse(preview.firstPin)
        assertEquals(4L, preview.policy.policySerial)
    }

    @Test
    fun `the stored pin is the only key source in the app`() {
        val root = listOf(File("src/main/kotlin"), File("app/src/main/kotlin")).first { it.isDirectory }
        val named = Regex("""(?:class|object)\s+(\w+)[^{=]*:\s*[^{=]*\bTrustAnchorSource\b""")
        val anonymous = Regex("""object\s*:\s*TrustAnchorSource\b""")
        val implementers = mutableListOf<String>()
        root.walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { source ->
            val text = source.readText()
            named.findAll(text).forEach { implementers += it.groupValues[1] }
            anonymous.findAll(text).forEach { implementers += "anonymous in ${source.name}" }
        }
        assertEquals(listOf("StoredPinTrustAnchor"), implementers)
    }
}
