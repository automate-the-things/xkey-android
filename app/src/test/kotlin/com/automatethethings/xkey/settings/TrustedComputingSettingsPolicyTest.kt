// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.settings

import android.app.Application
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.intPreferencesKey
import com.automatethethings.xkey.audit.AuditLogDao
import com.automatethethings.xkey.audit.AuditLogEntity
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.audit.AuditOperationType
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.policy.PolicyPayload
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.time.Duration
import java.time.Instant
import java.util.concurrent.atomic.AtomicReference

/**
 * The enterprise policy's `attestation_mode`,
 * `pairing_allow_unattestable_devices` and `phone_tpm_certificate_validity` over the trusted computing settings:
 * they overlay what the repository reports, a policy that cannot be read
 * gives the strictest values, and a single-field write the policy forbids is
 * refused with one `POLICY_DENIED` entry and nothing stored. The stored user
 * values are never rewritten, so lifting the policy brings them back.
 *
 * The repository runs on a real file-backed DataStore with the policy driven
 * through a [MutableStateFlow]; [AuditLogger] gets a mock DAO and an
 * unconfined scope, as in the USB settings policy test.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class TrustedComputingSettingsPolicyTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private val inserted = mutableListOf<AuditLogEntity>()
    private val job = Job()
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)
    private lateinit var dataStore: DataStore<Preferences>
    private lateinit var repository: TrustedComputingSettingsRepository

    @Suppress("UNCHECKED_CAST")
    private fun <T> holder(name: String): AtomicReference<T?> =
        AuditLogger::class.java.getDeclaredField(name)
            .apply { isAccessible = true }
            .get(AuditLogger) as AtomicReference<T?>

    @Before
    fun setUp() {
        val dao = mockk<AuditLogDao>(relaxed = true)
        coEvery { dao.insert(any()) } answers {
            inserted += firstArg<AuditLogEntity>()
            inserted.size.toLong()
        }
        holder<AuditLogDao>("daoRef").set(dao)
        holder<CoroutineScope>("scopeRef").set(CoroutineScope(Dispatchers.Unconfined))
        val file = tmp.newFile("trusted_computing_settings.preferences_pb").apply { delete() }
        dataStore = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
        repository = TrustedComputingSettingsRepository(dataStore, policy)
    }

    @After
    fun tearDown() {
        runBlocking { job.cancelAndJoin() }
        holder<AuditLogDao>("daoRef").set(null)
        holder<CoroutineScope>("scopeRef").set(null)
    }

    // --- Fixtures -----------------------------------------------------------

    private fun applied(phone: PhonePolicy) = EffectivePolicy.Applied(
        PolicyPayload(
            policyVersion = 1,
            policySerial = 1,
            orgId = "org.example",
            notBefore = Instant.parse("2026-01-01T00:00:00Z"),
            expires = Instant.parse("2027-01-01T00:00:00Z"),
            organizationName = "Example Org",
            nextSoKeySpki = null,
            phone = phone,
        )
    )

    private fun mode(value: String) = applied(PhonePolicy(attestationMode = value))

    /** The user's own choices: nothing required and new devices trusted. */
    private val lenient = TrustedComputingSettingsData(
        enabled = true,
        requireTrustedIDevID = false,
        requireFullAttestation = false,
        trustNewDevices = true
    )

    private fun userChooses(settings: TrustedComputingSettingsData) = runBlocking {
        repository.updateSettings(settings)
        inserted.clear()
    }

    private fun stored(name: String): Boolean? = runBlocking {
        dataStore.data.first()[booleanPreferencesKey(name)]
    }

    private fun assertDenied(entry: AuditLogEntity, operation: String, field: String) {
        assertEquals(AuditOperationType.POLICY_DENIED, entry.operationType)
        assertFalse(entry.success)
        val details = JSONObject(entry.details!!)
        assertEquals(operation, details.getString("operation"))
        assertTrue(details.getString("reason"), details.getString("reason").contains(field))
    }

    /** [write] is refused naming [field], logs one denial as [operation], and stores nothing. */
    private fun assertRefused(field: String, operation: String, write: suspend () -> Unit) = runBlocking {
        val before = dataStore.data.first()
        inserted.clear()
        try {
            write()
            fail("expected PolicyLockedException")
        } catch (e: PolicyLockedException) {
            assertEquals(field, e.policyField)
        }
        assertEquals(1, inserted.size)
        assertDenied(inserted[0], operation, field)
        assertEquals(before, dataStore.data.first())
    }

    /** [write] is stored and audited as a setting change. */
    private fun assertAllowed(write: suspend () -> Unit) = runBlocking {
        inserted.clear()
        write()
        assertEquals(1, inserted.size)
        assertEquals(AuditOperationType.SETTINGS_CHANGED, inserted[0].operationType)
    }

    private fun assertForced(settings: TrustedComputingSettingsData) {
        assertTrue(settings.requireTrustedIDevID)
        assertTrue(settings.requireFullAttestation)
    }

    private fun assertUserValues(settings: TrustedComputingSettingsData) {
        assertFalse(settings.requireTrustedIDevID)
        assertFalse(settings.requireFullAttestation)
        assertTrue(settings.trustNewDevices)
    }

    // --- Overlay: no policy and unset fields ------------------------------------

    @Test
    fun `no policy leaves the user's values`() = runBlocking {
        userChooses(lenient)

        assertEquals(lenient, repository.getSettings())
    }

    @Test
    fun `a policy with none of the fields leaves the user's values`() = runBlocking {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(phoneAllowBle = false))

        assertEquals(lenient, repository.getSettings())
    }

    // --- attestation_mode ---------------------------------------------------------

    @Test
    fun `tpm2 and strict force both attestation requirements`() = runBlocking {
        userChooses(lenient)

        for (value in listOf("tpm2", "strict")) {
            policy.value = mode(value)
            assertForced(repository.getSettings())
            assertForced(repository.settingsFlow.first())
            assertTrue(repository.getSettings().trustNewDevices)
        }
        assertEquals(false, stored("require_trusted_idevid"))
        assertEquals(false, stored("require_full_attestation"))

        policy.value = EffectivePolicy.None
        assertEquals(lenient, repository.getSettings())
    }

    @Test
    fun `auto, software and empty modes leave the user's values`() = runBlocking {
        userChooses(lenient)

        for (value in listOf("auto", "software", "")) {
            policy.value = mode(value)
            assertEquals(value, lenient, repository.getSettings())
        }
    }

    @Test
    fun `an unknown mode fails closed to both requirements`() = runBlocking {
        userChooses(lenient)

        for (value in listOf("hardware", "TPM2", "Auto")) {
            policy.value = mode(value)
            assertForced(repository.getSettings())
        }
    }

    @Test
    fun `a forcing mode refuses turning either requirement off`() {
        userChooses(lenient.copy(requireTrustedIDevID = true, requireFullAttestation = true))
        policy.value = mode("tpm2")

        assertRefused("attestation_mode", "requireTrustedIDevID") {
            repository.updateRequireTrustedIDevID(false)
        }
        assertRefused("attestation_mode", "requireFullAttestation") {
            repository.updateRequireFullAttestation(false)
        }
        assertEquals(true, stored("require_trusted_idevid"))
        assertEquals(true, stored("require_full_attestation"))
    }

    @Test
    fun `a forcing mode still stores turning a requirement on`() {
        userChooses(lenient)
        policy.value = mode("strict")

        assertAllowed { repository.updateRequireTrustedIDevID(true) }
        assertAllowed { repository.updateRequireFullAttestation(true) }
        assertEquals(true, stored("require_trusted_idevid"))
        assertEquals(true, stored("require_full_attestation"))
    }

    @Test
    fun `a user-choice mode stores turning a requirement off`() {
        userChooses(lenient.copy(requireTrustedIDevID = true, requireFullAttestation = true))
        policy.value = mode("software")

        assertAllowed { repository.updateRequireTrustedIDevID(false) }
        assertAllowed { repository.updateRequireFullAttestation(false) }
        assertEquals(false, stored("require_trusted_idevid"))
        assertEquals(false, stored("require_full_attestation"))
    }

    // --- pairing_allow_unattestable_devices -------------------------------------

    @Test
    fun `unattestable devices disallowed stops trusting new devices`() = runBlocking {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(pairingAllowUnattestableDevices = false))

        assertFalse(repository.getSettings().trustNewDevices)
        assertEquals(true, stored("trust_new_devices"))

        policy.value = EffectivePolicy.None
        assertTrue(repository.getSettings().trustNewDevices)
    }

    @Test
    fun `unattestable devices allowed leaves the user's choice`() = runBlocking {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(pairingAllowUnattestableDevices = true))

        assertTrue(repository.getSettings().trustNewDevices)
    }

    @Test
    fun `unattestable devices disallowed refuses trusting new devices`() {
        userChooses(lenient.copy(trustNewDevices = false))
        policy.value = applied(PhonePolicy(pairingAllowUnattestableDevices = false))

        assertRefused("pairing_allow_unattestable_devices", "trustNewDevices") {
            repository.updateTrustNewDevices(true)
        }
        assertEquals(false, stored("trust_new_devices"))
    }

    @Test
    fun `unattestable devices disallowed still stores not trusting new devices`() {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(pairingAllowUnattestableDevices = false))

        assertAllowed { repository.updateTrustNewDevices(false) }
        assertEquals(false, stored("trust_new_devices"))
    }

    // --- phone_tpm_certificate_validity -------------------------------------------

    private fun days(number: Int) =
        applied(PhonePolicy(phoneTpmCertificateValidity = Duration.ofDays(number.toLong())))

    private fun storedDays(): Int? = runBlocking {
        dataStore.data.first()[intPreferencesKey("tpm_certificate_days")]
    }

    @Test
    fun `the policy's number of days replaces a longer and a shorter one of the user`() = runBlocking {
        for (users in listOf(365, 30)) {
            userChooses(lenient.copy(tpmCertificateDays = users))
            policy.value = days(90)

            assertEquals(lenient.copy(tpmCertificateDays = 90), repository.getSettings())
            assertEquals(users, storedDays())
        }
    }

    @Test
    fun `the user's number of days returns when the policy goes`() = runBlocking {
        userChooses(lenient.copy(tpmCertificateDays = 30))
        policy.value = days(90)
        assertEquals(90, repository.getSettings().tpmCertificateDays)

        policy.value = applied(PhonePolicy(phoneAllowBle = false))
        assertEquals(30, repository.getSettings().tpmCertificateDays)
        policy.value = EffectivePolicy.Unreadable
        assertEquals(30, repository.getSettings().tpmCertificateDays)
        policy.value = EffectivePolicy.None
        assertEquals(30, repository.getSettings().tpmCertificateDays)
    }

    @Test
    fun `a write is refused while the policy sets the number of days`() {
        userChooses(lenient.copy(tpmCertificateDays = 30))
        policy.value = days(90)

        for (asked in listOf(10, 30, 90, 365)) {
            assertRefused("phone_tpm_certificate_validity", "tpmCertificateDays") {
                repository.updateTpmCertificateDays(asked)
            }
        }
        assertEquals(30, storedDays())

        policy.value = EffectivePolicy.Unreadable
        assertRefused("phone_tpm_certificate_validity", "tpmCertificateDays") {
            repository.updateTpmCertificateDays(10)
        }

        policy.value = applied(PhonePolicy(phoneAllowBle = false))
        assertAllowed { repository.updateTpmCertificateDays(10) }
        assertEquals(10, storedDays())
    }

    @Test
    fun `a policy that cannot be read keeps the number of days at one year or less`() = runBlocking {
        for ((users, inForce) in listOf(30 to 30, 365 to 365, 3650 to 365)) {
            userChooses(lenient.copy(tpmCertificateDays = users))
            policy.value = EffectivePolicy.Unreadable

            assertEquals(inForce, repository.getSettings().tpmCertificateDays)
            assertEquals(users, storedDays())
        }
    }

    // --- Unreadable ---------------------------------------------------------------

    @Test
    fun `an unreadable policy gives the strictest values`() = runBlocking {
        userChooses(lenient)
        policy.value = EffectivePolicy.Unreadable

        val settings = repository.getSettings()
        assertForced(settings)
        assertFalse(settings.trustNewDevices)
        assertEquals(true, stored("trust_new_devices"))

        policy.value = EffectivePolicy.None
        assertUserValues(repository.getSettings())
    }

    @Test
    fun `an unreadable policy refuses each less strict write`() {
        userChooses(lenient.copy(requireTrustedIDevID = true, requireFullAttestation = true, trustNewDevices = false))
        policy.value = EffectivePolicy.Unreadable

        assertRefused("attestation_mode", "requireTrustedIDevID") {
            repository.updateRequireTrustedIDevID(false)
        }
        assertRefused("attestation_mode", "requireFullAttestation") {
            repository.updateRequireFullAttestation(false)
        }
        assertRefused("pairing_allow_unattestable_devices", "trustNewDevices") {
            repository.updateTrustNewDevices(true)
        }
        val reason = JSONObject(inserted[0].details!!).getString("reason")
        assertTrue(reason, reason.contains("unreadable"))
    }

    @Test
    fun `an unreadable policy still stores a stricter write`() {
        userChooses(lenient)
        policy.value = EffectivePolicy.Unreadable

        assertAllowed { repository.updateRequireTrustedIDevID(true) }
        assertAllowed { repository.updateTrustNewDevices(false) }
        assertEquals(true, stored("require_trusted_idevid"))
        assertEquals(false, stored("trust_new_devices"))
    }

    // --- Bulk writes ----------------------------------------------------------------

    @Test
    fun `bulk writes are stored and still overlaid`() = runBlocking {
        policy.value = applied(PhonePolicy(attestationMode = "tpm2", pairingAllowUnattestableDevices = false))

        repository.updateSettings(lenient)
        assertEquals(false, stored("require_trusted_idevid"))
        assertEquals(true, stored("trust_new_devices"))
        assertForced(repository.getSettings())
        assertFalse(repository.getSettings().trustNewDevices)

        repository.resetToDefaults()
        repository.clearSettings()
        assertForced(repository.getSettings())
        assertTrue(inserted.none { it.operationType == AuditOperationType.POLICY_DENIED })
    }
}
