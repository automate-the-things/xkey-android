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
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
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
import org.junit.Assert.assertNull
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
 * The enterprise policy's user verification fields over the biometric
 * settings: `fido2_always_uv`, `phone_auth_time_window_max` and
 * `phone_attestation_biometric_policy` overlay what the repository reports,
 * a policy that cannot be read gives the strictest values, and a
 * single-field write the policy forbids is refused with one `POLICY_DENIED`
 * entry and nothing stored. The stored user values are never rewritten, so
 * lifting the policy brings them back.
 *
 * The repository runs on a real file-backed DataStore with the policy driven
 * through a [MutableStateFlow]; [AuditLogger] gets a mock DAO and an
 * unconfined scope, as in the USB settings policy test.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class BiometricSettingsPolicyTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private val inserted = mutableListOf<AuditLogEntity>()
    private val job = Job()
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)
    private lateinit var dataStore: DataStore<Preferences>
    private lateinit var repository: BiometricSettingsRepository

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
        val file = tmp.newFile("biometric_settings.preferences_pb").apply { delete() }
        dataStore = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
        repository = BiometricSettingsRepository(dataStore, policy)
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

    /** The user's own choices, stored while no policy is in force. */
    private fun userChooses(settings: BiometricSettingsData) = runBlocking {
        repository.updateSettings(settings)
        inserted.clear()
    }

    private val lenient = BiometricSettingsData(
        uvPolicy = UserVerificationPolicy.DISABLED,
        authMode = BiometricAuthMode.TIME_WINDOW,
        timeWindowSeconds = AuthTimeWindow.MINUTES_10.seconds,
        attestationBiometricPolicy = AttestationBiometricPolicy.NEVER
    )

    private fun window(authMode: BiometricAuthMode, seconds: Int) = BiometricSettingsData(
        uvPolicy = UserVerificationPolicy.REQUIRED,
        authMode = authMode,
        timeWindowSeconds = seconds
    )

    /** "Per session" with a length of [seconds], or until the desktop disconnects. */
    private fun session(seconds: Int?) =
        window(BiometricAuthMode.PER_SESSION, 120).copy(sessionLengthSeconds = seconds)

    private fun cap(max: Duration) = applied(PhonePolicy(phoneAuthTimeWindowMax = max))

    private fun storedString(name: String): String? = runBlocking {
        dataStore.data.first()[stringPreferencesKey(name)]
    }

    private fun storedInt(name: String): Int? = runBlocking {
        dataStore.data.first()[intPreferencesKey(name)]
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

    // --- fido2_always_uv --------------------------------------------------------

    @Test
    fun `fido2_always_uv true forces verification and keeps the stored choice`() = runBlocking {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(fido2AlwaysUv = true))

        assertEquals(UserVerificationPolicy.REQUIRED, repository.getSettings().uvPolicy)
        assertEquals(UserVerificationPolicy.REQUIRED, repository.settingsFlow.first().uvPolicy)
        assertEquals("DISABLED", storedString("uv_policy"))

        policy.value = EffectivePolicy.None
        assertEquals(UserVerificationPolicy.DISABLED, repository.getSettings().uvPolicy)
    }

    @Test
    fun `fido2_always_uv false leaves the user's choice`() = runBlocking {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(fido2AlwaysUv = false))

        assertEquals(UserVerificationPolicy.DISABLED, repository.getSettings().uvPolicy)
        assertAllowed { repository.updateUserVerificationPolicy(UserVerificationPolicy.REQUIRED) }
        assertAllowed { repository.updateUserVerificationPolicy(UserVerificationPolicy.DISABLED) }
    }

    @Test
    fun `fido2_always_uv true refuses turning verification off`() {
        userChooses(BiometricSettingsData.DEFAULT)
        policy.value = applied(PhonePolicy(fido2AlwaysUv = true))

        assertRefused("fido2_always_uv", "userVerificationPolicy") {
            repository.updateUserVerificationPolicy(UserVerificationPolicy.DISABLED)
        }
        assertRefused("fido2_always_uv", "userVerificationPolicy") {
            repository.setBiometricEnabled(false)
        }
        assertEquals("REQUIRED", storedString("uv_policy"))
    }

    @Test
    fun `fido2_always_uv true still stores turning verification on`() {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(fido2AlwaysUv = true))

        assertAllowed { repository.updateUserVerificationPolicy(UserVerificationPolicy.REQUIRED) }
        assertEquals("REQUIRED", storedString("uv_policy"))
    }

    // --- phone_auth_time_window_max ---------------------------------------------

    @Test
    fun `the cap cuts a longer time window and keeps the stored one`() = runBlocking {
        userChooses(window(BiometricAuthMode.TIME_WINDOW, 600))
        policy.value = cap(Duration.ofMinutes(2))

        assertEquals(window(BiometricAuthMode.TIME_WINDOW, 120), repository.getSettings())
        assertEquals(600, storedInt("time_window_seconds"))

        policy.value = EffectivePolicy.None
        assertEquals(600, repository.getSettings().timeWindowSeconds)
    }

    @Test
    fun `the cap leaves a shorter time window`() = runBlocking {
        userChooses(window(BiometricAuthMode.TIME_WINDOW, 60))
        policy.value = cap(Duration.ofMinutes(5))

        assertEquals(window(BiometricAuthMode.TIME_WINDOW, 60), repository.getSettings())
    }

    @Test
    fun `a cap under five minutes is the length of a session`() = runBlocking {
        for ((seconds, chosen) in listOf(90 to null, 90 to 300, 30 to 3600, 299 to 28_800)) {
            policy.value = EffectivePolicy.None
            userChooses(session(chosen))
            policy.value = cap(Duration.ofSeconds(seconds.toLong()))

            val inForce = repository.getSettings()
            assertEquals("$seconds s", BiometricAuthMode.PER_SESSION, inForce.authMode)
            assertEquals("$seconds s", seconds, inForce.effectiveSessionLengthSeconds)
            assertEquals("the window is not touched", 120, inForce.timeWindowSeconds)
            assertEquals("PER_SESSION", storedString("auth_mode"))
            assertEquals("the stored choice is kept", chosen, storedInt("session_length_seconds"))
        }
    }

    @Test
    fun `a cap at or over the session length leaves a session`() = runBlocking {
        userChooses(window(BiometricAuthMode.PER_SESSION, 600))
        policy.value = cap(Duration.ofMinutes(5))

        assertEquals(session(300).copy(timeWindowSeconds = 600), repository.getSettings())
    }

    @Test
    fun `under a cap a session lasts the shorter of its length and the cap`() = runBlocking {
        // Chosen length to the length in force; null is "until the desktop disconnects".
        val cases = listOf(null to 7200, 28_800 to 7200, 7200 to 7200, 3600 to 3600, 300 to 300)
        for ((chosen, inForce) in cases) {
            policy.value = EffectivePolicy.None
            userChooses(session(chosen))
            policy.value = cap(Duration.ofHours(2))

            assertEquals("chosen $chosen", session(inForce), repository.getSettings())
            assertEquals("chosen $chosen", inForce, repository.getSettings().effectiveSessionLengthSeconds)
            assertEquals("the stored choice is kept", chosen, storedInt("session_length_seconds"))
        }

        policy.value = EffectivePolicy.None
        userChooses(session(null))
        assertNull(repository.getSettings().effectiveSessionLengthSeconds)
    }

    @Test
    fun `a cap over the longest length offered is still the length of a session without one`() = runBlocking {
        userChooses(session(null))
        policy.value = cap(Duration.ofHours(24))

        assertEquals(86_400, repository.getSettings().effectiveSessionLengthSeconds)
    }

    @Test
    fun `a cap leaves the session length while verification is not required`() = runBlocking {
        val unverified = session(null).copy(uvPolicy = UserVerificationPolicy.DISABLED)
        userChooses(unverified)
        policy.value = cap(Duration.ofHours(1))

        assertEquals(unverified, repository.getSettings())
    }

    @Test
    fun `the cap refuses a longer session length or none and stores one up to it`() {
        userChooses(session(900))
        policy.value = cap(Duration.ofHours(1))

        assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") {
            repository.updateSessionLength(SessionLength.HOURS_4)
        }
        assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") {
            repository.updateSessionLength(null)
        }
        assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") {
            repository.updateSessionLength(3601)
        }
        assertEquals(900, storedInt("session_length_seconds"))

        assertAllowed { repository.updateSessionLength(SessionLength.HOURS_1) }
        assertEquals(3600, storedInt("session_length_seconds"))
        assertAllowed { repository.updateSessionLength(SessionLength.MINUTES_5) }
        assertEquals(300, storedInt("session_length_seconds"))
    }

    @Test
    fun `an unreadable policy refuses a session length longer than the stored one`() {
        userChooses(session(3600))
        policy.value = EffectivePolicy.Unreadable

        assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") {
            repository.updateSessionLength(SessionLength.HOURS_4)
        }
        assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") {
            repository.updateSessionLength(null)
        }
        assertAllowed { repository.updateSessionLength(SessionLength.MINUTES_15) }
        assertEquals(900, storedInt("session_length_seconds"))
    }

    @Test
    fun `an unreadable policy with no stored length accepts any length`() {
        userChooses(session(null))
        policy.value = EffectivePolicy.Unreadable

        assertAllowed { repository.updateSessionLength(SessionLength.HOURS_8) }
        assertEquals(28_800, storedInt("session_length_seconds"))
    }

    @Test
    fun `a cap under the shortest window makes every use verify`() = runBlocking {
        policy.value = cap(Duration.ofSeconds(10))

        userChooses(window(BiometricAuthMode.TIME_WINDOW, 300))
        assertEquals(BiometricAuthMode.PER_OPERATION, repository.getSettings().authMode)

        userChooses(window(BiometricAuthMode.PER_SESSION, 300))
        assertEquals(BiometricAuthMode.PER_OPERATION, repository.getSettings().authMode)
        assertEquals("PER_SESSION", storedString("auth_mode"))
    }

    @Test
    fun `the cap leaves per-operation and unverified settings`() = runBlocking {
        policy.value = cap(Duration.ofSeconds(10))

        userChooses(window(BiometricAuthMode.PER_OPERATION, 600))
        assertEquals(window(BiometricAuthMode.PER_OPERATION, 600), repository.getSettings())

        userChooses(lenient)
        assertEquals(lenient, repository.getSettings())
    }

    @Test
    fun `the cap refuses a longer window and stores a shorter one`() {
        userChooses(window(BiometricAuthMode.TIME_WINDOW, 60))
        policy.value = cap(Duration.ofMinutes(2))

        assertRefused("phone_auth_time_window_max", "timeWindowSeconds") {
            repository.updateTimeWindow(AuthTimeWindow.MINUTES_5)
        }
        assertEquals(60, storedInt("time_window_seconds"))

        assertAllowed { repository.updateTimeWindow(AuthTimeWindow.MINUTES_2) }
        assertEquals(120, storedInt("time_window_seconds"))
        assertAllowed { repository.updateTimeWindow(AuthTimeWindow.SECONDS_30) }
        assertEquals(30, storedInt("time_window_seconds"))
    }

    @Test
    fun `the cap does not refuse an auth mode change`() = runBlocking {
        userChooses(window(BiometricAuthMode.PER_OPERATION, 120))
        policy.value = cap(Duration.ofSeconds(10))

        assertAllowed { repository.updateAuthMode(BiometricAuthMode.PER_SESSION) }
        assertEquals("PER_SESSION", storedString("auth_mode"))
        assertEquals(BiometricAuthMode.PER_OPERATION, repository.getSettings().authMode)
    }

    // --- phone_attestation_biometric_policy -------------------------------------

    @Test
    fun `the attestation field sets the attestation policy in any case`() = runBlocking {
        userChooses(lenient)

        policy.value = applied(PhonePolicy(phoneAttestationBiometricPolicy = "always"))
        assertEquals(AttestationBiometricPolicy.ALWAYS, repository.getSettings().attestationBiometricPolicy)

        policy.value = applied(PhonePolicy(phoneAttestationBiometricPolicy = "Paired_Devices_Skip"))
        assertEquals(AttestationBiometricPolicy.PAIRED_DEVICES_SKIP, repository.getSettings().attestationBiometricPolicy)

        userChooses(BiometricSettingsData.DEFAULT)
        policy.value = applied(PhonePolicy(phoneAttestationBiometricPolicy = "NEVER"))
        assertEquals(AttestationBiometricPolicy.NEVER, repository.getSettings().attestationBiometricPolicy)
        assertEquals("ALWAYS", storedString("attestation_biometric_policy"))
    }

    @Test
    fun `strong and unknown attestation values fail closed to always`() = runBlocking {
        userChooses(lenient)

        policy.value = applied(PhonePolicy(phoneAttestationBiometricPolicy = "strong"))
        assertEquals(AttestationBiometricPolicy.ALWAYS, repository.getSettings().attestationBiometricPolicy)

        policy.value = applied(PhonePolicy(phoneAttestationBiometricPolicy = "sometimes"))
        assertEquals(AttestationBiometricPolicy.ALWAYS, repository.getSettings().attestationBiometricPolicy)
        assertEquals("NEVER", storedString("attestation_biometric_policy"))

        policy.value = EffectivePolicy.None
        assertEquals(AttestationBiometricPolicy.NEVER, repository.getSettings().attestationBiometricPolicy)
    }

    @Test
    fun `the attestation field refuses any other value and stores its own`() {
        userChooses(lenient)
        policy.value = applied(PhonePolicy(phoneAttestationBiometricPolicy = "strong"))

        assertRefused("phone_attestation_biometric_policy", "attestationBiometricPolicy") {
            repository.updateAttestationBiometricPolicy(AttestationBiometricPolicy.PAIRED_DEVICES_SKIP)
        }
        assertEquals("NEVER", storedString("attestation_biometric_policy"))

        assertAllowed { repository.updateAttestationBiometricPolicy(AttestationBiometricPolicy.ALWAYS) }
        assertEquals("ALWAYS", storedString("attestation_biometric_policy"))
    }

    // --- Unreadable ---------------------------------------------------------------

    @Test
    fun `an unreadable policy gives the strictest values`() = runBlocking {
        userChooses(lenient)
        policy.value = EffectivePolicy.Unreadable

        val settings = repository.getSettings()
        assertEquals(UserVerificationPolicy.REQUIRED, settings.uvPolicy)
        assertEquals(BiometricAuthMode.PER_OPERATION, settings.authMode)
        assertEquals(AttestationBiometricPolicy.ALWAYS, settings.attestationBiometricPolicy)
        assertEquals("DISABLED", storedString("uv_policy"))

        policy.value = EffectivePolicy.None
        assertEquals(lenient, repository.getSettings())
    }

    @Test
    fun `an unreadable policy refuses each less strict write`() {
        userChooses(window(BiometricAuthMode.TIME_WINDOW, 120))
        policy.value = EffectivePolicy.Unreadable

        assertRefused("fido2_always_uv", "userVerificationPolicy") {
            repository.updateUserVerificationPolicy(UserVerificationPolicy.DISABLED)
        }
        assertRefused("phone_attestation_biometric_policy", "attestationBiometricPolicy") {
            repository.updateAttestationBiometricPolicy(AttestationBiometricPolicy.NEVER)
        }
        assertRefused("phone_auth_time_window_max", "timeWindowSeconds") {
            repository.updateTimeWindow(AuthTimeWindow.MINUTES_5)
        }
        val reason = JSONObject(inserted[0].details!!).getString("reason")
        assertTrue(reason, reason.contains("unreadable"))

        assertAllowed { repository.updateTimeWindow(AuthTimeWindow.MINUTES_1) }
        assertEquals(60, storedInt("time_window_seconds"))
    }

    // --- Bulk writes ----------------------------------------------------------------

    @Test
    fun `bulk writes are stored and still overlaid`() = runBlocking {
        policy.value = applied(
            PhonePolicy(fido2AlwaysUv = true, phoneAttestationBiometricPolicy = "always")
        )

        repository.updateSettings(lenient)
        assertEquals("DISABLED", storedString("uv_policy"))
        assertEquals(UserVerificationPolicy.REQUIRED, repository.getSettings().uvPolicy)
        assertEquals(AttestationBiometricPolicy.ALWAYS, repository.getSettings().attestationBiometricPolicy)

        repository.resetToDefaults()
        repository.clearSettings()
        assertEquals(UserVerificationPolicy.REQUIRED, repository.getSettings().uvPolicy)
        assertTrue(inserted.none { it.operationType == AuditOperationType.POLICY_DENIED })
    }

    /** Every field differs from [session], so a stored one shows. */
    private fun others(sessionLength: Int?) =
        lenient.copy(strictUserVerification = false, sessionLengthSeconds = sessionLength)

    @Test
    fun `a bulk write with a session length over the cap changes no field`() {
        userChooses(session(900))
        policy.value = cap(Duration.ofHours(1))

        for (refused in listOf(null, 3601, 28_800)) {
            assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") {
                repository.updateSettings(others(refused))
            }
        }
    }

    @Test
    fun `a bulk write with a session length up to the cap is stored`() = runBlocking {
        userChooses(session(900))
        policy.value = cap(Duration.ofHours(1))

        repository.updateSettings(others(3600))

        policy.value = EffectivePolicy.None
        assertEquals(others(3600), repository.getSettings())
    }

    @Test
    fun `a bulk write that keeps a session length over the cap is stored`() = runBlocking {
        for (kept in listOf(null, 28_800)) {
            for (inForce in listOf(cap(Duration.ofSeconds(90)), cap(Duration.ofHours(1)), EffectivePolicy.Unreadable)) {
                policy.value = EffectivePolicy.None
                userChooses(session(kept))
                policy.value = inForce

                repository.updateSettings(others(kept))

                policy.value = EffectivePolicy.None
                assertEquals("$kept", others(kept), repository.getSettings())
                assertTrue(inserted.none { it.operationType == AuditOperationType.POLICY_DENIED })
            }
        }
    }

    @Test
    fun `an unreadable policy refuses a bulk write with a longer session length`() = runBlocking {
        userChooses(session(900))
        policy.value = EffectivePolicy.Unreadable

        for (refused in listOf(null, 901)) {
            assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") {
                repository.updateSettings(others(refused))
            }
        }

        repository.updateSettings(others(300))
        policy.value = EffectivePolicy.None
        assertEquals(others(300), repository.getSettings())
    }

    @Test
    fun `an unreadable policy compares a session length with the one stored when it writes`() = runBlocking {
        userChooses(session(3600))
        policy.value = EffectivePolicy.Unreadable
        // Another write stores a shorter length just before each edit starts.
        val late = overtakenBy { dataStore.edit { it[intPreferencesKey("session_length_seconds")] = 300 } }

        try {
            late.updateSessionLength(SessionLength.MINUTES_30)
            fail("expected PolicyLockedException")
        } catch (e: PolicyLockedException) {
            assertEquals("phone_auth_time_window_max", e.policyField)
        }

        assertEquals(300, storedInt("session_length_seconds"))
        assertEquals(1, inserted.size)
        assertDenied(inserted[0], "sessionLengthSeconds", "phone_auth_time_window_max")
    }

    // --- A policy that arrives while a write is queued ----------------------------

    /** A repository on the same store whose every write waits until [event] has happened. */
    private fun overtakenBy(event: suspend () -> Unit) = BiometricSettingsRepository(
        object : DataStore<Preferences> {
            override val data = dataStore.data

            override suspend fun updateData(transform: suspend (Preferences) -> Preferences): Preferences {
                event()
                return dataStore.updateData(transform)
            }
        },
        policy
    )

    /**
     * [write] was asked for with no policy in force, and [arriving] took
     * effect before its edit ran: it is refused as one asked for later is.
     */
    private fun assertRefusedWhenQueued(
        arriving: EffectivePolicy,
        field: String,
        operation: String,
        write: suspend (BiometricSettingsRepository) -> Unit
    ) {
        policy.value = EffectivePolicy.None
        userChooses(session(900))
        val queued = overtakenBy { policy.value = arriving }
        assertRefused(field, operation) { write(queued) }
    }

    @Test
    fun `a limit that arrives while a bulk write is queued refuses it`() {
        for (arriving in listOf(cap(Duration.ofHours(1)), EffectivePolicy.Unreadable)) {
            assertRefusedWhenQueued(arriving, "phone_auth_time_window_max", "sessionLengthSeconds") {
                it.updateSettings(others(28_800))
            }
        }
    }

    @Test
    fun `a limit that arrives while a session length is queued refuses it`() {
        for (arriving in listOf(cap(Duration.ofHours(1)), EffectivePolicy.Unreadable)) {
            assertRefusedWhenQueued(arriving, "phone_auth_time_window_max", "sessionLengthSeconds") {
                it.updateSessionLength(null)
            }
        }
    }

    @Test
    fun `a limit that arrives while a time window is queued refuses it`() {
        for (arriving in listOf(cap(Duration.ofMinutes(2)), EffectivePolicy.Unreadable)) {
            assertRefusedWhenQueued(arriving, "phone_auth_time_window_max", "timeWindowSeconds") {
                it.updateTimeWindow(AuthTimeWindow.MINUTES_10)
            }
        }
    }

    @Test
    fun `a policy that arrives while turning verification off is queued refuses it`() {
        for (arriving in listOf(applied(PhonePolicy(fido2AlwaysUv = true)), EffectivePolicy.Unreadable)) {
            assertRefusedWhenQueued(arriving, "fido2_always_uv", "userVerificationPolicy") {
                it.updateUserVerificationPolicy(UserVerificationPolicy.DISABLED)
            }
        }
    }

    @Test
    fun `a policy that arrives while an attestation policy is queued refuses it`() {
        val always = applied(PhonePolicy(phoneAttestationBiometricPolicy = "always"))
        for (arriving in listOf(always, EffectivePolicy.Unreadable)) {
            assertRefusedWhenQueued(arriving, "phone_attestation_biometric_policy", "attestationBiometricPolicy") {
                it.updateAttestationBiometricPolicy(AttestationBiometricPolicy.NEVER)
            }
        }
    }

    @Test
    fun `an unreadable policy compares a time window with the one stored when it writes`() {
        userChooses(window(BiometricAuthMode.TIME_WINDOW, 600))
        policy.value = EffectivePolicy.Unreadable
        val late = overtakenBy { dataStore.edit { it[intPreferencesKey("time_window_seconds")] = 60 } }

        try {
            runBlocking { late.updateTimeWindow(AuthTimeWindow.MINUTES_5) }
            fail("expected PolicyLockedException")
        } catch (e: PolicyLockedException) {
            assertEquals("phone_auth_time_window_max", e.policyField)
        }

        assertEquals(60, storedInt("time_window_seconds"))
        assertEquals(1, inserted.size)
        assertDenied(inserted[0], "timeWindowSeconds", "phone_auth_time_window_max")
    }

    // --- Clearing -------------------------------------------------------------------

    @Test
    fun `clearing keeps every field when a limit refuses losing the session length`() {
        for (inForce in listOf(cap(Duration.ofHours(1)), EffectivePolicy.Unreadable)) {
            policy.value = EffectivePolicy.None
            userChooses(others(300))
            policy.value = inForce

            assertRefused("phone_auth_time_window_max", "sessionLengthSeconds") { repository.clearSettings() }
        }
    }

    @Test
    fun `a limit that arrives while clearing is queued refuses it`() {
        assertRefusedWhenQueued(cap(Duration.ofHours(1)), "phone_auth_time_window_max", "sessionLengthSeconds") {
            it.clearSettings()
        }
    }

    @Test
    fun `clearing without a limit removes every field and audits what changed`() = runBlocking {
        val changed = listOf(
            "userVerificationPolicy", "authMode", "timeWindowSeconds",
            "attestationBiometricPolicy", "strictUserVerification", "sessionLengthSeconds"
        )
        userChooses(others(300))

        repository.clearSettings()

        assertTrue(dataStore.data.first().asMap().isEmpty())
        assertTrue(inserted.all { it.operationType == AuditOperationType.SETTINGS_CHANGED })
        assertEquals(changed, inserted.map { JSONObject(it.details!!).getString("setting") })
    }

    @Test
    fun `clearing without a stored session length is allowed under a limit`() = runBlocking {
        userChooses(others(null))
        policy.value = cap(Duration.ofHours(1))

        repository.clearSettings()

        assertTrue(dataStore.data.first().asMap().isEmpty())
        assertTrue(inserted.none { it.operationType == AuditOperationType.POLICY_DENIED })
    }
}
