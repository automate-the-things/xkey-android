// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.settings

import com.automatethethings.xkey.testing.ReleaseMocks
import org.junit.Rule
import android.content.SharedPreferences
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.json.JSONException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A paired-device store whose encrypted prefs cannot be read (the keystore
 * is unavailable) is never taken for a store with no record: the one device
 * read, lookupDevice, says Unreadable, getDevice throws rather than answer
 * null, and an update refuses it, so the failed read is never written back
 * over every pairing. Only the display list reads it as empty. A list that is
 * readable but cannot be decoded is such a store too.
 */
class PairedDeviceStoreReadTest {
    @get:Rule
    val releaseMocks = ReleaseMocks()


    private val unreadable = mockk<SharedPreferences>(relaxed = true).also {
        every { it.getString(any(), any()) } throws SecurityException("keystore unavailable")
    }

    @Test
    fun anUnreadableStoreIsNeverReadAsNoRecord() {
        val repo = PairedDeviceRepository(unreadable)

        assertTrue(repo.lookupDevice(PEER) is DeviceLookup.Unreadable)
        assertThrows(SecurityException::class.java) { repo.getDevice(PEER) }
        assertFalse("an unreadable store confirms no peer", repo.isDeviceKnown(PEER))
        assertEquals(emptyList<PairedDeviceData>(), repo.getAllDevices())
    }

    @Test
    fun aReadableStoreWithoutThePeerIsNotPaired() {
        val empty = mockk<SharedPreferences>(relaxed = true).also {
            every { it.getString(any(), any()) } returns null
        }

        assertEquals(DeviceLookup.NotPaired, PairedDeviceRepository(empty).lookupDevice(PEER))
    }

    @Test
    fun anUpdateToAnUnreadableStoreWritesNothing() {
        val repo = PairedDeviceRepository(unreadable)

        assertThrows(SecurityException::class.java) { repo.addDevice(PEER, "desktop") }
        assertThrows(SecurityException::class.java) { repo.removeDevice(PEER) }
        verify(exactly = 0) { unreadable.edit() }
    }

    /** Runs [body] for each form of damage, on a store that held [PEER] and [OTHER] before it. */
    private fun forEachDamagedList(body: (what: String, repo: PairedDeviceRepository, stored: () -> String?) -> Unit) {
        val whole = """{"publicKeyHex":"$PEER","deviceName":"desktop","pairedAt":1}"""
        mapOf(
            "not JSON" to "not json",
            "an entry without a required field" to """[$whole,{"publicKeyHex":"$OTHER"}]"""
        ).forEach { (what, damaged) ->
            val prefs = InMemorySharedPreferences()
            val repo = PairedDeviceRepository(prefs)
            repo.addDevice(PEER, "desktop")
            repo.addDevice(OTHER, "laptop")
            prefs.edit().putString(DEVICES, damaged).apply()
            body(what, repo) { prefs.getString(DEVICES, null) }
        }
    }

    @Test
    fun `a damaged list is unreadable, not a missing desktop`() = forEachDamagedList { what, repo, _ ->
        assertTrue(what, repo.lookupDevice(PEER) is DeviceLookup.Unreadable)
        assertThrows(what, JSONException::class.java) { repo.getDevice(PEER) }
        assertFalse(what, repo.isDeviceKnown(PEER))
        assertEquals("$what: the display list", emptyList<PairedDeviceData>(), repo.getAllDevices())
    }

    @Test
    fun `an update to a damaged list writes nothing`() = forEachDamagedList { what, repo, stored ->
        val damaged = stored()
        val pending = repo.pendingRevocations()
        listOf<() -> Unit>(
            { repo.addDevice(PEER, "desktop") },
            { repo.removeDevice(PEER) },
            { repo.recordConnection(PEER) },
            { repo.updateDeviceSettings(PEER, true, true, 5) },
            { repo.updateDeviceAttestation(PEER, 1L) }
        ).forEachIndexed { i, update ->
            assertThrows("$what: update $i", JSONException::class.java) { update() }
            assertEquals("$what: update $i", damaged, stored())
        }
        assertEquals("$what: no grant is revoked", pending, repo.pendingRevocations())
    }

    /** The desktops are read from their pairings when the list itself cannot say who they are. */
    @Test
    fun `clearing a damaged store resets it and revokes the grants of its desktops`() =
        forEachDamagedList { what, repo, stored ->
            repo.clear()

            assertNull(what, stored())
            assertEquals(what, DeviceLookup.NotPaired, repo.lookupDevice(PEER))
            assertEquals(what, setOf(PEER, OTHER), repo.pendingRevocations())
            repo.addDevice(PEER, "desktop")
            assertTrue("$what: it can be paired again", repo.isDeviceKnown(PEER))
        }

    private companion object {
        const val PEER = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11"
        const val OTHER = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22"

        /** The prefs key of the list. */
        const val DEVICES = "paired_devices"
    }
}
