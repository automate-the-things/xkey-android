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
package com.automatethethings.xkey.usb

import android.app.Application
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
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
import java.time.Instant
import java.util.concurrent.atomic.AtomicReference

/**
 * The enterprise policy's transport fields over the native USB and TCP
 * pairing switches: a field set to false, or a policy that cannot be read,
 * makes the switch read off and refuses turning it on (one `POLICY_DENIED`
 * entry, nothing stored); true, unset or no policy leaves the user's value.
 * The stored user value is never rewritten, so lifting the policy brings it
 * back.
 *
 * The repository runs on a real file-backed DataStore with the policy driven
 * through a [MutableStateFlow]; [AuditLogger] gets a mock DAO and an
 * unconfined scope, as in [UsbHsmSettingsAuditTest].
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class UsbHsmSettingsPolicyTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()

    @get:Rule
    val tmp = TemporaryFolder()

    private val inserted = mutableListOf<AuditLogEntity>()
    private val job = Job()
    private val policy = MutableStateFlow<EffectivePolicy>(EffectivePolicy.None)
    private lateinit var dataStore: DataStore<Preferences>
    private lateinit var repository: UsbHsmSettingsRepository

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
        val file = tmp.newFile("usb_hsm_settings.preferences_pb").apply { delete() }
        dataStore = PreferenceDataStoreFactory.create(scope = CoroutineScope(Dispatchers.IO + job)) { file }
        repository = UsbHsmSettingsRepository(dataStore, policy)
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

    /** Both switches turned on by the user while no policy is in force. */
    private fun userTurnsBothOn() = runBlocking {
        repository.setNativeUsbEnabled(true)
        repository.setTcpHsmEnabled(true)
        inserted.clear()
    }

    /** What the DataStore holds, under the policy overlay. */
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

    private fun assertRefused(field: String, write: suspend () -> Unit) = runBlocking {
        try {
            write()
            fail("expected PolicyLockedException")
        } catch (e: PolicyLockedException) {
            assertEquals(field, e.policyField)
        }
    }

    // --- Overlay --------------------------------------------------------------

    @Test
    fun `no policy leaves the user's switches`() = runBlocking {
        userTurnsBothOn()

        assertEquals(UsbHsmSettingsData(nativeUsbEnabled = true, tcpHsmEnabled = true), repository.getSettings())
        assertTrue(repository.bleAllowed.first())
    }

    @Test
    fun `native USB false forces native USB off only`() = runBlocking {
        userTurnsBothOn()
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = false))

        assertEquals(UsbHsmSettingsData(nativeUsbEnabled = false, tcpHsmEnabled = true), repository.getSettings())
        assertEquals(true, stored("native_usb_enabled"))
    }

    @Test
    fun `TCP transport false forces TCP pairing off only`() = runBlocking {
        userTurnsBothOn()
        policy.value = applied(PhonePolicy(phoneAllowTcpTransport = false))

        assertEquals(UsbHsmSettingsData(nativeUsbEnabled = true, tcpHsmEnabled = false), repository.getSettings())
        assertEquals(true, stored("tcp_hsm_enabled"))
    }

    @Test
    fun `fields true or unset leave the user's switches`() = runBlocking {
        userTurnsBothOn()
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = true, phoneAllowBle = true))

        assertEquals(UsbHsmSettingsData(nativeUsbEnabled = true, tcpHsmEnabled = true), repository.getSettings())
        assertTrue(repository.bleAllowed.first())

        repository.setNativeUsbEnabled(false)
        repository.setTcpHsmEnabled(false)
        assertEquals(UsbHsmSettingsData(), repository.getSettings())
    }

    @Test
    fun `a policy true never turns on a switch the user left off`() = runBlocking {
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = true, phoneAllowTcpTransport = true))

        assertEquals(UsbHsmSettingsData(), repository.getSettings())
    }

    @Test
    fun `an unreadable policy forces every transport off`() = runBlocking {
        userTurnsBothOn()
        policy.value = EffectivePolicy.Unreadable

        assertEquals(UsbHsmSettingsData(), repository.getSettings())
        assertFalse(repository.bleAllowed.first())
        assertEquals(true, stored("native_usb_enabled"))
        assertEquals(true, stored("tcp_hsm_enabled"))
    }

    @Test
    fun `BLE false is reported and leaves the USB switches`() = runBlocking {
        userTurnsBothOn()
        policy.value = applied(PhonePolicy(phoneAllowBle = false))

        assertFalse(repository.bleAllowed.first())
        assertEquals(UsbHsmSettingsData(nativeUsbEnabled = true, tcpHsmEnabled = true), repository.getSettings())
    }

    @Test
    fun `lifting the policy brings the user's choice back`() = runBlocking {
        userTurnsBothOn()
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = false, phoneAllowTcpTransport = false))
        assertEquals(UsbHsmSettingsData(), repository.getSettings())

        policy.value = applied(PhonePolicy())

        assertEquals(UsbHsmSettingsData(nativeUsbEnabled = true, tcpHsmEnabled = true), repository.getSettings())
        assertEquals(emptyList<AuditLogEntity>(), inserted)
    }

    // --- Refused writes -------------------------------------------------------

    @Test
    fun `enabling native USB against the policy is refused and audited`() {
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = false))

        assertRefused("phone_allow_native_usb") { repository.setNativeUsbEnabled(true) }

        assertEquals(1, inserted.size)
        assertDenied(inserted[0], "nativeUsb", "phone_allow_native_usb")
        assertEquals(null, stored("native_usb_enabled"))
    }

    @Test
    fun `enabling TCP pairing against the policy is refused and audited`() {
        policy.value = applied(PhonePolicy(phoneAllowTcpTransport = false))

        assertRefused("phone_allow_tcp_transport") { repository.setTcpHsmEnabled(true) }

        assertEquals(1, inserted.size)
        assertDenied(inserted[0], "tcpPairing", "phone_allow_tcp_transport")
        assertEquals(null, stored("tcp_hsm_enabled"))
    }

    @Test
    fun `an unreadable policy refuses enabling either transport`() {
        policy.value = EffectivePolicy.Unreadable

        assertRefused("phone_allow_native_usb") { repository.setNativeUsbEnabled(true) }
        assertRefused("phone_allow_tcp_transport") { repository.setTcpHsmEnabled(true) }

        assertEquals(2, inserted.size)
        assertDenied(inserted[0], "nativeUsb", "phone_allow_native_usb")
        assertDenied(inserted[1], "tcpPairing", "phone_allow_tcp_transport")
        assertEquals(null, stored("native_usb_enabled"))
        assertEquals(null, stored("tcp_hsm_enabled"))
    }

    @Test
    fun `a refused write leaves the stored user value untouched`() {
        userTurnsBothOn()
        runBlocking { repository.setNativeUsbEnabled(false) }
        inserted.clear()
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = false))

        assertRefused("phone_allow_native_usb") { repository.setNativeUsbEnabled(true) }

        assertEquals(false, stored("native_usb_enabled"))
        assertEquals(true, stored("tcp_hsm_enabled"))
        assertEquals(1, inserted.size)
        assertEquals(AuditOperationType.POLICY_DENIED, inserted[0].operationType)
    }

    @Test
    fun `turning a locked transport off is still allowed`() = runBlocking {
        userTurnsBothOn()
        policy.value = applied(PhonePolicy(phoneAllowNativeUsb = false, phoneAllowTcpTransport = false))

        repository.setNativeUsbEnabled(false)
        repository.setTcpHsmEnabled(false)

        assertEquals(false, stored("native_usb_enabled"))
        assertEquals(false, stored("tcp_hsm_enabled"))
        assertEquals(2, inserted.size)
        assertTrue(inserted.all { it.operationType == AuditOperationType.SETTINGS_CHANGED })

        policy.value = EffectivePolicy.None
        assertEquals(UsbHsmSettingsData(), repository.getSettings())
    }
}
