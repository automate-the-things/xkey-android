// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.os.Looper
import android.widget.Spinner
import com.automatethethings.xkey.credential.CredentialProviderSettingsRepository
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.settings.BiometricSettingsRepository
import com.automatethethings.xkey.settings.BootstrapSettingsRepository
import com.automatethethings.xkey.settings.MediaSigningSettingsRepository
import com.automatethethings.xkey.settings.PinSettingsRepository
import com.automatethethings.xkey.settings.TrustedComputingSettingsRepository
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkConstructor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import java.util.concurrent.CopyOnWriteArrayList

/**
 * The keys Settings offers for media signing: MediaSigningService signs with
 * the general alias of a key only, so a passkey registered on the phone, which
 * lies under the credential alias, is not offered.
 */
@RunWith(RobolectricTestRunner::class)
class MediaSigningKeyListTest : LoadFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val signing = row("signing-1", "signing")
    private val passkey = row("passkey-1", "fido2")
    private val generalFido2 = row("general-1", "fido2")
    private val rows = listOf(signing, passkey, generalFido2)

    private fun row(keyId: String, keyType: String) = KeyEntity(
        keyId = keyId, keyType = keyType, algorithm = "ES256", label = keyId, keySizeBits = 256, source = "local"
    )

    private fun aliasOf(keyId: String) =
        if (keyId == passkey.keyId) KeystoreManager.credentialAlias(keyId) else KeystoreManager.generalKeyAlias(keyId)

    private fun offered(alias: (KeyEntity) -> String) =
        keysUnderGeneralAlias(mediaSigningKeys(rows), alias).map { it.keyId }

    @Test
    fun `a passkey registered on the phone is not offered`() {
        assertFalse(passkey.keyId in offered { aliasOf(it.keyId) })
    }

    @Test
    fun `a signing key is offered`() {
        assertTrue(signing.keyId in offered { aliasOf(it.keyId) })
    }

    @Test
    fun `a fido2 key under the general alias is offered`() {
        assertTrue(generalFido2.keyId in offered { aliasOf(it.keyId) })
    }

    @Test
    fun `a key whose lookup fails is offered and the others are still looked up`() {
        val offered = offered { key ->
            if (key.keyId == signing.keyId) throw IllegalStateException(SECRET)
            aliasOf(key.keyId)
        }

        assertEquals(listOf(signing.keyId, generalFido2.keyId), offered)
    }

    @Test
    fun `a cancelled lookup is not a failed one`() {
        assertThrows(CancellationException::class.java) { offered { throw CancellationException(SECRET) } }
    }

    // --- the screen ----------------------------------------------------

    private var settings: ActivityController<SettingsActivity>? = null

    /**
     * Closes Settings and waits until its stores take a write. They live as
     * long as the test JVM and run an edit on the main thread of its caller: an
     * edit still queued there when the looper is reset would block every later
     * write, also those of other test classes.
     */
    @After
    fun closeSettings() {
        val controller = settings ?: return
        controller.pause().stop().destroy()
        val writes = CoroutineScope(Dispatchers.IO).launch {
            BootstrapSettingsRepository(context).clearSettings()
            BiometricSettingsRepository(context).clearSettings()
            CredentialProviderSettingsRepository(context).clearSettings()
            TrustedComputingSettingsRepository(context).clearSettings()
            PinSettingsRepository(context).clearSettings()
            // The spinner stored the first key it listed.
            MediaSigningSettingsRepository(context).setSigningKeyId(null)
        }
        await("the settings stores take a write") { writes.isCompleted }
        assertFalse("a settings store refused the write", writes.isCancelled)
    }

    /** Opens Settings with all [rows] stored and returns the keys its spinner lists. */
    private fun listed(alias: (String) -> String): List<String> {
        runBlocking { rows.forEach { real.keyDao().insert(it) } }
        mockkConstructor(KeystoreManager::class)
        every { anyConstructed<KeystoreManager>().keyRowAlias(any(), any(), any()) } answers { alias(firstArg()) }

        val controller = open(SettingsActivity::class.java).also { settings = it }
        await("the media keys are listed") { mediaKeys(controller).isNotEmpty() }
        return mediaKeys(controller)
    }

    /** The ids of [rows] in the one spinner that lists keys. */
    private fun mediaKeys(controller: ActivityController<*>): List<String> =
        views(controller.get().window.decorView).filterIsInstance<Spinner>()
            .map { spinner -> (0 until spinner.count).map { spinner.getItemAtPosition(it).toString() } }
            .firstOrNull { items -> items.any { it.startsWith(generalFido2.keyId) } }
            .orEmpty()
            .map { it.substringBefore(" (") }

    @Test
    fun `Settings leaves the passkey out of the list`() {
        assertEquals(setOf(signing.keyId, generalFido2.keyId), listed(::aliasOf).toSet())
    }

    @Test
    fun `Settings looks the aliases up off the main thread`() {
        val onMain = CopyOnWriteArrayList<Boolean>()

        listed { keyId ->
            onMain += Looper.getMainLooper().isCurrentThread
            aliasOf(keyId)
        }

        assertEquals(List(rows.size) { false }, onMain.toList())
    }

    @Test
    fun `Settings still lists the keys when one lookup fails`() {
        val listed = listed { keyId ->
            if (keyId == signing.keyId) throw IllegalStateException(SECRET)
            aliasOf(keyId)
        }

        assertEquals(setOf(signing.keyId, generalFido2.keyId), listed.toSet())
    }
}
