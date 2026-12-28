package com.automatethethings.xkey.ui

import android.app.Application
import android.content.res.Resources
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyStore
import com.automatethethings.xkey.enterprise.PolicySourceKind
import com.automatethethings.xkey.enterprise.PolicyTestSigner.composite
import com.automatethethings.xkey.enterprise.PolicyTestSigner.p256
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.enterprise.PolicyTestSigner.sign
import com.automatethethings.xkey.enterprise.PolicyTestSigner.spki
import com.automatethethings.xkey.enterprise.RecordingPolicyAudit
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.PolicySignatureClass
import com.automatethethings.xkey.policy.StrictJson
import java.io.File
import java.security.KeyPair
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class EnterprisePolicySectionTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val res: Resources = ApplicationProvider.getApplicationContext<Application>().resources

    private fun applied(json: String, signatureClass: PolicySignatureClass = PolicySignatureClass.CLASSICAL) =
        EffectivePolicy.Applied(
            PolicyPayload.from(StrictJson.parse(json.toByteArray(Charsets.UTF_8)) as JsonObject),
            signatureClass,
        )

    @Test
    fun `no policy says so`() {
        assertEquals("No organization policy", enterprisePolicyStatus(EffectivePolicy.None, res))
    }

    @Test
    fun `an applied policy shows its organization name, id, serial and signature class`() {
        val policy = applied(payload(7, extra = "\"organization_name\":\"Example Org\""))
        assertEquals("Example Org (example.org)\nSerial 7\nSignature: classical", enterprisePolicyStatus(policy, res))
    }

    @Test
    fun `an applied policy without a name shows its id`() {
        assertEquals("example.org (example.org)\nSerial 3\nSignature: classical", enterprisePolicyStatus(applied(payload(3)), res))
    }

    @Test
    fun `each signature class has its own text and the card shows it`() {
        assertEquals("Signature: classical", policySignatureText(PolicySignatureClass.CLASSICAL, res))
        assertEquals("Signature: hybrid", policySignatureText(PolicySignatureClass.HYBRID, res))
        assertEquals(
            "example.org (example.org)\nSerial 3\nSignature: hybrid",
            enterprisePolicyStatus(applied(payload(3), PolicySignatureClass.HYBRID), res),
        )
    }

    /** The card's text for a policy signed by [key] that the store applied, as Settings collects it. */
    private fun cardOfApplied(key: KeyPair): String {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        try {
            val clock = Clock.fixed(Instant.parse("2026-06-01T00:00:00Z"), ZoneOffset.UTC)
            val store = EnterprisePolicyStore(File(temp.root, EnterprisePolicyStore.FILE_NAME), clock, RecordingPolicyAudit())
            runBlocking {
                store.applyPolicy(sign(payload(3), key), PolicySourceKind.MANAGED_CONFIGURATION, null, spki(key))
            }
            return enterprisePolicyStatus(store.effectivePolicy.value, res)
        } finally {
            FakeAndroidKeyStore.clear()
        }
    }

    @Test
    fun `an applied ES256 file is shown as classical`() =
        assertEquals("example.org (example.org)\nSerial 3\nSignature: classical", cardOfApplied(p256()))

    @Test
    fun `an applied composite file is shown as hybrid`() =
        assertEquals("example.org (example.org)\nSerial 3\nSignature: hybrid", cardOfApplied(composite()))

    @Test
    fun `an unreadable store is shown as in force, not absent`() {
        assertEquals(
            "The stored organization policy cannot be read. It is treated as in force, not as absent.",
            enterprisePolicyStatus(EffectivePolicy.Unreadable, res),
        )
    }
}
