/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.ca

import android.content.SharedPreferences
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
    }

    /**
     * A second view of the same prefs, as another repository instance in the
     * process holds. [afterNextRead] runs once, right after a read, while the
     * reader still means to write the list back.
     */
    private class HookedPrefs(private val backing: SharedPreferences) : SharedPreferences by backing {
        @Volatile var afterNextRead: (() -> Unit)? = null

        override fun getString(key: String, defValue: String?): String? {
            val value = backing.getString(key, defValue)
            afterNextRead?.let {
                afterNextRead = null
                it()
            }
            return value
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
}
