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
package com.automatethethings.xkey.ca

import android.content.SharedPreferences
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.concurrent.thread

/**
 * The service and the screens each hold their own [EnrolledDeviceRepository]
 * over the same prefs. A write through one must not undo a write through
 * another, and a device is the same device in any case of its hex key.
 */
class EnrolledDeviceRepositoryRefusalTest {

    private companion object {
        val DESK_X = "c0ffee00".repeat(8)
        val DESK_Y = "beefcafe".repeat(8)

        /** The prefs keys of the two lists. */
        const val DEVICES = "enrolled_devices"
        const val REFUSALS = "enrollment_refusals"
    }

    /**
     * A second view of the same prefs, as another repository instance in the
     * process holds. [afterNextRead] runs once, right after a read, while the
     * reader still means to write the list back. [unreadableKey] throws as an
     * encrypted store does when its key no longer decrypts the value.
     */
    private class HookedPrefs(private val backing: SharedPreferences) : SharedPreferences by backing {
        @Volatile var afterNextRead: (() -> Unit)? = null
        var unreadableKey: String? = null

        /** Every apply and commit made through this view. */
        var writes = 0

        override fun getString(key: String, defValue: String?): String? {
            if (key == unreadableKey) throw SecurityException("Could not decrypt value")
            val value = backing.getString(key, defValue)
            afterNextRead?.let {
                afterNextRead = null
                it()
            }
            return value
        }

        override fun edit(): SharedPreferences.Editor = CountingEditor(backing.edit())

        private inner class CountingEditor(
            private val editor: SharedPreferences.Editor
        ) : SharedPreferences.Editor by editor {
            override fun putString(key: String, value: String?) = also { editor.putString(key, value) }
            override fun remove(key: String) = also { editor.remove(key) }
            override fun apply() {
                writes++
                editor.apply()
            }
            override fun commit(): Boolean {
                writes++
                return editor.commit()
            }
        }
    }

    private val prefs = InMemorySharedPreferences()
    private val hooked = HookedPrefs(prefs)
    private val screen = EnrolledDeviceRepository(hooked)
    private val service = EnrolledDeviceRepository(prefs)

    private fun refusal(deviceId: String, detail: String = "no EK certificate", refusedAt: Long = 1L) =
        EnrollmentRefusalRecord(
            deviceId = deviceId,
            deviceName = "desk",
            refusal = EnrollmentRefusal.ActivationUnsupported(detail),
            refusedAt = refusedAt
        )

    private fun device(deviceId: String) = EnrolledDevice(
        deviceId = deviceId,
        publicKeyHex = deviceId,
        enrolledAt = 1L,
        trustLevel = "full-attestation"
    )

    /** Runs [paused] on the screen's instance, and [other] on another thread after its first read. */
    private fun interleave(paused: () -> Unit, other: () -> Unit) {
        var started: Thread? = null
        hooked.afterNextRead = {
            val t = thread { other() }
            started = t
            // Either it runs to the end (no shared lock) or it waits on the lock.
            while (t.state != Thread.State.BLOCKED && t.state != Thread.State.TERMINATED) {
                Thread.yield()
            }
        }
        paused()
        requireNotNull(started) { "the paused call read nothing" }.join()
    }

    @Test
    fun `a refusal recorded while another instance clears one survives`() {
        service.recordRefusal(refusal(DESK_X))

        interleave(paused = { screen.clearRefusal(DESK_X) }, other = { service.recordRefusal(refusal(DESK_Y)) })

        assertNull(service.lastRefusal(DESK_X))
        assertNotNull("the other desktop's refusal survives", service.lastRefusal(DESK_Y))
    }

    @Test
    fun `an enrollment made while another instance updates a device survives`() {
        service.enroll(device(DESK_X))

        interleave(paused = { screen.updateLastVerified(DESK_X) }, other = { service.enroll(device(DESK_Y)) })

        assertNotNull("the update is stored", service.getDevice(DESK_X)?.lastVerifiedAt)
        assertTrue("the enrollment survives", service.isEnrolled(DESK_Y))
    }

    @Test
    fun `an update made while another instance enrolls a device survives`() {
        service.enroll(device(DESK_X))

        interleave(
            paused = { screen.enroll(device(DESK_Y)) },
            other = { service.updateSSHUserCertificate(DESK_X, "ssh-cert") }
        )

        assertEquals("ssh-cert", service.getDevice(DESK_X)?.sshUserCertificate)
        assertTrue(service.isEnrolled(DESK_Y))
    }

    @Test
    fun `dismissing an older refusal keeps a newer one of the same desktop`() {
        service.recordRefusal(refusal(DESK_X, detail = "older", refusedAt = 1L))
        val shown = requireNotNull(screen.lastRefusal(DESK_X))
        val newer = refusal(DESK_X, detail = "newer", refusedAt = 2L)
        service.recordRefusal(newer)

        screen.clearRefusal(shown)
        assertEquals(newer, service.lastRefusal(DESK_X))

        screen.clearRefusal(newer)
        assertNull(service.lastRefusal(DESK_X))
    }

    @Test
    fun `a device is found, replaced and removed in any case of its key`() {
        service.enroll(device(DESK_X))
        val upper = DESK_X.uppercase()

        assertTrue(service.isEnrolled(upper))
        assertNotNull(service.getDevice(upper))
        assertNotNull(service.getDeviceByPublicKey(upper))
        service.updateLastVerified(upper)
        assertNotNull(service.getDevice(DESK_X)?.lastVerifiedAt)

        service.enroll(device(upper))
        assertEquals("a re-enrollment replaces the record", 1, service.getDeviceCount())

        service.recordRefusal(refusal(DESK_X))
        service.recordRefusal(refusal(upper))
        assertEquals("one refusal per desktop", 1, service.getAllRefusals().size)

        service.removeDevice(DESK_X)
        assertEquals(0, service.getDeviceCount())
        assertNull(service.lastRefusal(upper))
    }

    /** The removal of [pairing]'s record of [DESK_X] writes nothing and leaves the record as it is. */
    private fun assertNotRemoved(pairing: Long?) {
        val before = prefs.getString(DEVICES, null)
        hooked.writes = 0

        assertFalse(screen.removeRecordOfPairing(DESK_X, pairing))

        assertEquals("no write", 0, hooked.writes)
        assertEquals("the stored devices", before, prefs.getString(DEVICES, null))
    }

    @Test
    fun `the record of one pairing is removed by that pairing's number only`() {
        assertNotRemoved(pairing = 3L)
        service.enroll(device(DESK_Y).copy(enrolledInPairing = 3L))
        assertNotRemoved(pairing = 3L)
        service.enroll(device(DESK_X).copy(enrolledInPairing = 3L))
        assertNotRemoved(pairing = 2L)
        assertNotRemoved(pairing = null)

        assertTrue("in any case of the key", screen.removeRecordOfPairing(DESK_X.uppercase(), 3L))

        assertEquals("one write removes", 1, hooked.writes)
        assertEquals("the other desktop stays", listOf(DESK_Y), service.getAllDevices().map { it.deviceId })
    }

    @Test
    fun `no pairing number removes only a record without one`() {
        service.enroll(device(DESK_X))
        assertNotRemoved(pairing = 3L)

        assertTrue(screen.removeRecordOfPairing(DESK_X, null))

        assertEquals(0, service.getDeviceCount())
    }

    @Test
    fun `the removal of one pairing's record keeps a stored refusal`() {
        service.enroll(device(DESK_X).copy(enrolledInPairing = 3L))
        val newer = refusal(DESK_X)
        service.recordRefusal(newer)
        val changes = EnrolledDeviceRepository.refusalChanges.value

        assertNotRemoved(pairing = 4L)
        assertTrue(screen.removeRecordOfPairing(DESK_X, 3L))

        assertEquals(0, service.getDeviceCount())
        assertEquals(newer, service.lastRefusal(DESK_X))
        assertEquals("no change is announced", changes, EnrolledDeviceRepository.refusalChanges.value)
    }

    @Test
    fun `an enrollment waits for the removal of an earlier pairing's record and survives it`() {
        service.enroll(device(DESK_X).copy(enrolledInPairing = 3L))

        interleave(
            paused = { assertTrue(screen.removeRecordOfPairing(DESK_X, 3L)) },
            other = { service.enroll(device(DESK_X).copy(enrolledInPairing = 4L)) }
        )

        assertEquals(4L, service.getDevice(DESK_X)?.enrolledInPairing)
    }

    @Test
    fun `the change flow moves when a refusal is recorded or cleared and only then`() {
        fun moves(change: () -> Unit): Boolean {
            val before = EnrolledDeviceRepository.refusalChanges.value
            change()
            return EnrolledDeviceRepository.refusalChanges.value != before
        }

        assertTrue("record", moves { service.recordRefusal(refusal(DESK_X)) })
        assertTrue("clear", moves { screen.clearRefusal(DESK_X) })
        val before = EnrolledDeviceRepository.refusalChanges.value
        screen.clearRefusal(DESK_X)
        assertEquals("nothing to clear", before, EnrolledDeviceRepository.refusalChanges.value)

        service.recordRefusal(refusal(DESK_X))
        service.recordRefusal(refusal(DESK_Y))
        assertTrue("an enrollment clears the refusal", moves { service.enroll(device(DESK_X)) })
        assertNotEquals(emptyList<EnrollmentRefusalRecord>(), service.getAllRefusals())
        assertTrue("clear everything", moves { service.clear() })
    }

    /** Runs [write] while the stored refusals cannot be read; it throws and leaves both lists as they are. */
    private fun assertThrowsAndWritesNothing(write: () -> Unit) {
        val devices = prefs.getString(DEVICES, null)
        val refusals = prefs.getString(REFUSALS, null)
        val changes = EnrolledDeviceRepository.refusalChanges.value
        hooked.unreadableKey = REFUSALS

        assertThrows(SecurityException::class.java) { write() }

        assertEquals("the stored devices", devices, prefs.getString(DEVICES, null))
        assertEquals("the stored refusals", refusals, prefs.getString(REFUSALS, null))
        assertEquals("no write", 0, hooked.writes)
        assertEquals("no change is announced", changes, EnrolledDeviceRepository.refusalChanges.value)
    }

    @Test
    fun `an enrollment that cannot read the refusals enrolls nothing`() {
        service.enroll(device(DESK_X))
        service.recordRefusal(refusal(DESK_Y))
        assertThrowsAndWritesNothing { screen.enroll(device(DESK_Y)) }
    }

    @Test
    fun `a removal that cannot read the refusals removes nothing`() {
        service.enroll(device(DESK_X))
        service.recordRefusal(refusal(DESK_X))
        assertThrowsAndWritesNothing { screen.removeDevice(DESK_X) }
    }

    @Test
    fun `a refusal is not recorded over refusals that cannot be read`() {
        service.recordRefusal(refusal(DESK_X))
        assertThrowsAndWritesNothing { screen.recordRefusal(refusal(DESK_Y)) }
    }

    @Test
    fun `a dismissal does not write over refusals that cannot be read`() {
        service.recordRefusal(refusal(DESK_X))
        assertThrowsAndWritesNothing { screen.clearRefusal(refusal(DESK_X)) }
        assertThrowsAndWritesNothing { screen.clearRefusal(DESK_X) }
    }

    @Test
    fun `an enrollment and a removal store both lists in one write`() {
        service.recordRefusal(refusal(DESK_X))
        screen.enroll(device(DESK_X))
        assertEquals("one write enrolls", 1, hooked.writes)
        assertTrue(service.isEnrolled(DESK_X))
        assertNull(service.lastRefusal(DESK_X))

        service.recordRefusal(refusal(DESK_X))
        hooked.writes = 0
        screen.removeDevice(DESK_X)
        assertEquals("one write removes", 1, hooked.writes)
        assertEquals(0, service.getDeviceCount())
        assertNull(service.lastRefusal(DESK_X))
    }

    @Test
    fun `the read for a screen tells an unreadable store from an empty one`() {
        assertEquals(RefusalsRead.Readable(emptyList()), screen.readRefusals())

        service.recordRefusal(refusal(DESK_X))
        assertEquals(RefusalsRead.Readable(listOf(refusal(DESK_X))), screen.readRefusals())

        hooked.unreadableKey = REFUSALS
        val read = screen.readRefusals()
        assertTrue("$read", read is RefusalsRead.Unreadable && read.cause is SecurityException)
        assertThrows(SecurityException::class.java) { screen.getAllRefusals() }
        assertThrows(SecurityException::class.java) { screen.lastRefusal(DESK_X) }
    }

    /** Puts [entries] into the prefs as an earlier version stored them, one per spelling of a key. */
    private fun putRaw(key: String, vararg entries: JSONObject) {
        prefs.edit().putString(key, JSONArray(entries.toList()).toString()).apply()
    }

    @Test
    fun `of two stored refusals of one desktop only the last counts, and a dismissal leaves none`() {
        val upper = DESK_X.uppercase()
        // The clock may have been set back between the two.
        for (olderRefusedAt in listOf(1L, 9L)) {
            val older = refusal(DESK_X, detail = "older", refusedAt = olderRefusedAt)
            val newer = refusal(upper, detail = "newer", refusedAt = 5L)
            putRaw(REFUSALS, older.toJson(), refusal(DESK_Y).toJson(), newer.toJson())

            assertEquals(newer, service.lastRefusal(DESK_X))
            assertEquals(listOf(refusal(DESK_Y), newer), service.getAllRefusals())

            screen.clearRefusal(newer)
            assertNull("the older one does not come back", service.lastRefusal(DESK_X))
            assertEquals(listOf(refusal(DESK_Y)), service.getAllRefusals())
        }
    }

    @Test
    fun `of two stored records of one device only the last counts and is updated`() {
        val upper = DESK_X.uppercase()
        val older = device(DESK_X).copy(enrolledAt = 9L, sshUserCertificate = "older")
        val newer = device(upper).copy(enrolledAt = 5L, sshUserCertificate = "newer")
        putRaw(DEVICES, older.toJson(), newer.toJson())

        assertEquals("newer", service.getDevice(DESK_X)?.sshUserCertificate)
        assertEquals("newer", service.getDeviceByPublicKey(DESK_X)?.sshUserCertificate)
        assertEquals(1, service.getDeviceCount())

        service.updateLastVerified(DESK_X)
        val updated = service.getAllDevices().single()
        assertEquals("newer", updated.sshUserCertificate)
        assertNotNull("the newer record is the one updated", updated.lastVerifiedAt)
    }

    /** Runs [body] for each form of damage of the list under [key]. */
    private fun forEachDamage(key: String, whole: JSONObject, body: (what: String) -> Unit) {
        val withoutId = JSONObject(whole.toString()).apply { remove("deviceId") }
        listOf("not json", JSONArray(listOf(whole, withoutId)).toString()).forEach {
            prefs.edit().putString(key, it).apply()
            hooked.writes = 0
            body("$key: $it")
            assertEquals("$key: the damaged list stays", it, prefs.getString(key, null))
            assertEquals("$key: no write", 0, hooked.writes)
        }
    }

    @Test
    fun `a damaged list of enrolled devices throws, it is not an empty one`() =
        forEachDamage(DEVICES, device(DESK_X).toJson()) { what ->
            listOf<() -> Unit>(
                { screen.getDeviceByPublicKey(DESK_X) },
                { screen.getAllDevices() },
                { screen.isEnrolled(DESK_X) },
                { screen.enroll(device(DESK_Y)) },
                { screen.removeDevice(DESK_X) },
                { screen.updateLastVerified(DESK_X) }
            ).forEachIndexed { i, call -> assertThrows("$what: call $i", JSONException::class.java) { call() } }
        }

    @Test
    fun `a damaged list of refusals throws, it is not an empty one`() =
        forEachDamage(REFUSALS, refusal(DESK_X).toJson()) { what ->
            val read = screen.readRefusals()
            assertTrue("$what: $read", read is RefusalsRead.Unreadable && read.cause is JSONException)
            listOf<() -> Unit>(
                { screen.getAllRefusals() },
                { screen.lastRefusal(DESK_X) },
                { screen.recordRefusal(refusal(DESK_Y)) },
                { screen.clearRefusal(DESK_X) },
                { screen.enroll(device(DESK_Y)) }
            ).forEachIndexed { i, call -> assertThrows("$what: call $i", JSONException::class.java) { call() } }
        }

    @Test
    fun `clearing the store resets damaged lists`() {
        prefs.edit().putString(DEVICES, "not json").putString(REFUSALS, "not json").apply()

        service.clear()

        assertEquals(emptyList<EnrolledDevice>(), service.getAllDevices())
        assertEquals(emptyList<EnrollmentRefusalRecord>(), service.getAllRefusals())
    }
}
