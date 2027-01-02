// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.ui

import android.app.Application
import android.content.res.Resources
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyTestSigner.payload
import com.automatethethings.xkey.policy.CanonicalJson
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.PolicyPayload
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class EnterprisePolicySectionTest {

    private val res: Resources = ApplicationProvider.getApplicationContext<Application>().resources

    private fun applied(json: String) =
        EffectivePolicy.Applied(PolicyPayload.from(CanonicalJson.parse(json.toByteArray(Charsets.UTF_8)) as JsonObject))

    @Test
    fun `no policy says so`() {
        assertEquals("No organization policy", enterprisePolicyStatus(EffectivePolicy.None, res))
    }

    @Test
    fun `an applied policy shows its organization name, id and serial`() {
        val policy = applied(payload(7, extra = "\"organization_name\":\"Example Org\""))
        assertEquals("Example Org (example.org)\nSerial 7", enterprisePolicyStatus(policy, res))
    }

    @Test
    fun `an applied policy without a name shows its id`() {
        assertEquals("example.org (example.org)\nSerial 3", enterprisePolicyStatus(applied(payload(3)), res))
    }

    @Test
    fun `an unreadable store is shown as in force, not absent`() {
        assertEquals(
            "The stored organization policy cannot be read. It is treated as in force, not as absent.",
            enterprisePolicyStatus(EffectivePolicy.Unreadable, res),
        )
    }

    @Test
    fun `the derivation in force is shown`() {
        val argon2id = "PINs and vault passphrases: Argon2id"
        assertEquals("no policy", argon2id, policyDerivationStatus(EffectivePolicy.None, res))
        assertEquals("no field", argon2id, policyDerivationStatus(applied(payload(3)), res))
        assertEquals("false", argon2id, policyDerivationStatus(approvedAlgorithms(false), res))
        assertNull("a policy that cannot be read", policyDerivationStatus(EffectivePolicy.Unreadable, res))
    }

    @Test
    fun `PBKDF2 is shown as approved and its code as not validated`() {
        assertEquals(
            "PINs and vault passphrases: PBKDF2, required by your organization. Approved algorithm; " +
                "the code that computes it is not a validated module",
            policyDerivationStatus(approvedAlgorithms(true), res),
        )
    }

    private fun approvedAlgorithms(required: Boolean) =
        applied(payload(3, extra = "\"phone_require_approved_algorithms\":$required"))
}
