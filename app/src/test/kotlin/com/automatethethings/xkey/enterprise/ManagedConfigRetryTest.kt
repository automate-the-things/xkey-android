// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import android.app.Application
import android.os.Bundle
import androidx.test.core.app.ApplicationProvider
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
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Which refused managed policies are handed to the store again, and which are remembered. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class ManagedConfigRetryTest {

    @get:Rule
    val temp = TemporaryFolder()

    private val context: Application = ApplicationProvider.getApplicationContext()
    private val prefs = ManagedConfigPolicySource.prefs(context)
    private val audit = RecordingPolicyAudit()
    private val soKey = p256()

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

    /** Policy [serial], valid from 2026-01-01 to 2027-01-01, with the key a first import needs. */
    private fun bundle(serial: Long = 3) = Bundle().apply {
        putString(ManagedConfigPolicySource.KEY_POLICY, String(sign(payload(serial), soKey), Charsets.UTF_8))
        putString(ManagedConfigPolicySource.KEY_KEY, Base64.getEncoder().encodeToString(spki(soKey)))
    }

    /** A sync by a new store and a new source on the same files, as after a process start at [now]. */
    private fun syncAt(now: String, bundle: Bundle): ApplyResult? {
        val file = File(temp.root, EnterprisePolicyStore.FILE_NAME)
        val store = EnterprisePolicyStore(file, Clock.fixed(Instant.parse(now), ZoneOffset.UTC), audit)
        val source = ManagedConfigPolicySource(PolicyIntake.of(store, audit), ManagedConfigPolicySource.prefs(context))
        return runBlocking { source.syncRestrictions(bundle) }
    }

    private fun refusals() = audit.refusals.map { it.first }

    @Test
    fun `a policy refused before its start time applies at a sync after it`() {
        val bundle = bundle()
        val refused = ApplyResult.Refused(RefusalReason.NOT_YET_VALID)
        assertEquals(refused, syncAt("2025-12-30T00:00:00Z", bundle))
        assertEquals(refused, syncAt("2025-12-31T00:00:00Z", bundle))
        assertEquals("one entry for each attempt", List(2) { RefusalReason.NOT_YET_VALID }, refusals())

        val result = syncAt("2026-01-01T00:00:00Z", bundle)
        assertTrue("applied: $result", result is ApplyResult.Applied)
        assertNull("an applied policy is remembered", syncAt("2026-01-02T00:00:00Z", bundle))
        assertEquals(2, audit.refusals.size)
    }

    @Test
    fun `a policy refused as expired under a wrong clock applies once the clock is corrected`() {
        val bundle = bundle()
        assertEquals(ApplyResult.Refused(RefusalReason.EXPIRED), syncAt("2030-01-01T00:00:00Z", bundle))
        val result = syncAt("2026-06-01T00:00:00Z", bundle)
        assertTrue("applied: $result", result is ApplyResult.Applied)
        assertEquals(listOf(RefusalReason.EXPIRED), refusals())
    }

    @Test
    fun `a replaced policy is refused and audited once, even outside its time window`() {
        assertTrue(syncAt("2026-06-01T00:00:00Z", bundle(serial = 4)) is ApplyResult.Applied)
        val older = bundle(serial = 3)
        assertEquals(ApplyResult.Refused(RefusalReason.LOW_SERIAL), syncAt("2030-01-01T00:00:00Z", older))
        assertNull(syncAt("2030-01-02T00:00:00Z", older))
        assertEquals(listOf(RefusalReason.LOW_SERIAL), refusals())
    }

    @Test
    fun `only a refusal for the time or a store fault hands the same policy over again`() {
        val bundle = bundle()
        val handedAgain = RefusalReason.entries.filter { reason ->
            prefs.edit().clear().commit()
            val store = RecordingStoreImport(ApplyResult.Refused(reason))
            repeat(2) {
                val source = ManagedConfigPolicySource(PolicyIntake(store.call, audit), prefs)
                runBlocking { source.syncRestrictions(bundle) }
            }
            assertTrue("$reason was handed over at least once", store.calls.isNotEmpty())
            store.calls.size == 2
        }
        assertEquals(
            setOf(
                RefusalReason.NOT_YET_VALID,
                RefusalReason.EXPIRED,
                RefusalReason.STORE_UNREADABLE,
                RefusalReason.STORE_WRITE_FAILED,
            ),
            handedAgain.toSet(),
        )
        assertTrue("a retired key does not come back", RefusalReason.RETIRED_KEY !in handedAgain)
    }

    @Test
    fun `a digest stored under the old name does not stop a policy and is removed`() {
        val bundle = bundle()
        val store = RecordingStoreImport()
        val source = ManagedConfigPolicySource(PolicyIntake(store.call, audit), prefs)
        runBlocking { source.syncRestrictions(bundle) }
        val digest = prefs.getString(ManagedConfigPolicySource.PREF_LAST_HANDLED, null)
        assertTrue("a handled policy leaves its digest", digest != null)

        // As an older version left it: it stored the digest of a policy refused for its time window.
        prefs.edit().clear().putString("last_handled_sha256", digest).commit()
        runBlocking { source.syncRestrictions(bundle) }
        assertEquals("handed over once more", 2, store.calls.size)
        assertEquals(mapOf(ManagedConfigPolicySource.PREF_LAST_HANDLED to digest), prefs.all)

        assertNull(runBlocking { source.syncRestrictions(bundle) })
        assertEquals(2, store.calls.size)
    }
}
