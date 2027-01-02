// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.policy.CanonicalJson
import com.automatethethings.xkey.policy.JsonObject
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.policy.SealTimeout
import com.automatethethings.xkey.settings.AppLockPolicy
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import java.io.File
import java.time.Duration
import java.time.Instant
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class AppLockPolicySourceTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val policyFile = File(context.filesDir, EnterprisePolicyStore.FILE_NAME)

    @After
    fun tearDown() {
        policyFile.delete()
        FakeAndroidKeyStore.clear()
    }

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 2,
            policySerial = 1,
            orgId = "example-org",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = null,
            nextSoKeySpki = null,
            phone = phone,
        )
    )

    private val unavailable: (Context) -> EnterprisePolicyStore = { throw java.security.KeyStoreException("no provider") }

    @Test
    fun noPolicyGivesNull() {
        assertNull(AppLockPolicySource.of(EffectivePolicy.None))
    }

    @Test
    fun appliedGivesTheFourFields() {
        val policy = AppLockPolicySource.of(
            applied(
                PhonePolicy(
                    phoneMaxIdleTimeout = Duration.ofMinutes(5),
                    phoneSealTimeout = SealTimeout.After(Duration.ofMinutes(90)),
                    phoneLockOnScreenOff = true,
                    phoneAllowRequestsWhileLocked = true,
                )
            )
        )
        assertEquals(
            AppLockPolicy(
                maxIdleTimeout = Duration.ofMinutes(5),
                sealTimeout = SealTimeout.After(Duration.ofMinutes(90)),
                lockOnScreenOff = true,
                allowRequestsWhileLocked = true,
            ),
            policy,
        )
    }

    @Test
    fun goldenFixtureGivesTheFourFields() {
        val bytes = javaClass.classLoader!!.getResourceAsStream("enterprise-policy/golden-policy.json")!!
            .use { it.readBytes() }
        val payload = PolicyPayload.from(CanonicalJson.parse(bytes) as JsonObject)

        assertEquals(
            AppLockPolicy(
                maxIdleTimeout = Duration.ofMinutes(5),
                sealTimeout = SealTimeout.After(Duration.ofMinutes(90)),
                lockOnScreenOff = true,
                allowRequestsWhileLocked = false,
            ),
            AppLockPolicySource.of(EffectivePolicy.Applied(payload)),
        )
    }

    @Test
    fun appliedWithoutTheFieldsGivesAllNulls() {
        assertEquals(AppLockPolicy(), AppLockPolicySource.of(applied(PhonePolicy())))
    }

    @Test
    fun appliedFieldsThatDoNotMapGiveStrictest() {
        val policy = AppLockPolicySource.of(applied(PhonePolicy(phoneMaxIdleTimeout = Duration.ofMinutes(61))))
        assertEquals(AppLockPolicySource.STRICTEST, policy)
    }

    @Test
    fun unreadableGivesStrictest() {
        assertEquals(AppLockPolicySource.STRICTEST, AppLockPolicySource.of(EffectivePolicy.Unreadable))
    }

    @Test
    fun strictestPassesTheAppLockPolicyChecks() {
        val strictest = AppLockPolicySource.STRICTEST
        assertEquals(strictest, strictest.copy())
        assertEquals(1, strictest.maxIdleTimeoutMinutes)
        assertEquals(SealTimeout.OnReboot, strictest.sealTimeout)
        assertEquals(true, strictest.lockOnScreenOff)
        assertEquals(false, strictest.allowRequestsWhileLocked)
        assertEquals(true, strictest.sealsOnReboot)
    }

    @Test
    fun storeUnavailableWithoutPolicyFileGivesNull() = runBlocking {
        policyFile.delete()
        assertNull(AppLockPolicySource.policies(context, unavailable).first())
    }

    @Test
    fun storeUnavailableWithPolicyFileGivesStrictest() = runBlocking {
        policyFile.writeBytes(byteArrayOf(1, 2, 3, 4))
        assertEquals(AppLockPolicySource.STRICTEST, AppLockPolicySource.policies(context, unavailable).first())
    }

    @Test
    fun emptyStoreGivesNull() = runBlocking {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        policyFile.delete()
        assertNull(AppLockPolicySource.policies(context) { EnterprisePolicyStore(it) }.first())
    }

    @Test
    fun junkPolicyFileGivesStrictest() = runBlocking {
        FakeAndroidKeyStore.install()
        FakeAndroidKeyStore.clear()
        policyFile.writeBytes(byteArrayOf(1, 2, 3, 4))
        assertEquals(
            AppLockPolicySource.STRICTEST,
            AppLockPolicySource.policies(context) { EnterprisePolicyStore(it) }.first(),
        )
    }
}
