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

import android.content.Intent
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.KeyInfoUnavailableException
import com.automatethethings.xkey.crypto.KeySecurityLevel
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.MlDsaParameterSet
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.storage.entity.KeyEntity
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import java.security.KeyPairGenerator
import java.security.KeyStoreException
import java.security.Security

/** The key screen says "TEE" of a key the Android Keystore holds, and never of one the app holds in software. */
@RunWith(RobolectricTestRunner::class)
class KeyDetailTeeIndicatorTest : LoadFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    /** The shared ML-DSA store outlives a test, and every test uses [KEY_ID]. */
    @Before
    @After
    fun clearSharedStore() = PqcSoftwareKeyStore.clearSharedForTest()

    /** The provider [withoutKeyStore] puts back is shared by the whole JVM. */
    @After
    fun clearKeystore() = FakeAndroidKeyStore.clear()

    private fun row(algorithm: String, keyType: String = "signing", exportable: Boolean = false, source: String = "local") =
        KeyEntity(
            keyId = KEY_ID, keyType = keyType, algorithm = algorithm, label = ROW, keySizeBits = 256,
            exportable = exportable, source = source
        )

    /** The screen opened for [key], once its security card is there. */
    private fun openScreen(key: KeyEntity): ActivityController<KeyDetailActivity> {
        runBlocking { real.keyDao().insert(key) }
        val screen = open(
            KeyDetailActivity::class.java,
            Intent(context, KeyDetailActivity::class.java).putExtra(KeyDetailActivity.EXTRA_KEY_ID, KEY_ID)
        )
        awaitText(screen, text(R.string.key_detail_exportable))
        return screen
    }

    /** Whether the screen opened for [key] shows the indicator. */
    private fun showsTee(key: KeyEntity): Boolean = shownTexts(openScreen(key)).any { it == "TEE" }

    /** Puts a key under [KEY_ID] in the Keystore; its level cannot be read on the JVM. */
    private fun storeInKeystore() {
        FakeAndroidKeyStore.keys[KeystoreManager.generalKeyAlias(KEY_ID)] =
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().private
    }

    @Test
    fun `a key made on the phone in the Keystore shows TEE`() {
        storeInKeystore()
        assertTrue(showsTee(row("ES256")))
    }

    @Test
    fun `an ML-DSA key in the Keystore shows TEE`() {
        storeInKeystore()
        assertTrue(showsTee(row("ML-DSA-65")))
    }

    @Test
    fun `an exportable key whose row says local does not show TEE`() =
        assertEquals(false, showsTee(row("AES-256", keyType = "secret", exportable = true)))

    @Test
    fun `an ML-DSA key held in software does not show TEE`() {
        PqcSoftwareKeyStore.registerShared(context)
            .generate(KeystoreManager.generalKeyAlias(KEY_ID), MlDsaParameterSet.ML_DSA_65)
        assertHeldInSoftware()
        assertEquals(false, showsTee(row("ML-DSA-65")))
    }

    @Test
    fun `an Ed25519 key held in software does not show TEE`() {
        val alias = KeystoreManager.generalKeyAlias(KEY_ID)
        val prefs = checkNotNull(KeystoreManager(context).ed25519Prefs())
        // The check asks only whether the entry is there, never for the key in it.
        assertTrue(prefs.edit().putString(alias, "entry").commit())
        try {
            assertHeldInSoftware()
            assertEquals(false, showsTee(row("Ed25519")))
        } finally {
            prefs.edit().remove(alias).commit()
        }
    }

    /** The store answers: a failed read hides the indicator too, so its absence alone would not show that. */
    private fun assertHeldInSoftware() =
        assertEquals(KeySecurityLevel.SOFTWARE, KeystoreManager(context).generalKeySecurityLevel(KEY_ID))

    @Test
    fun `a key made by a paired computer does not show TEE`() {
        storeInKeystore()
        assertEquals(false, showsTee(row("ES256", source = "remote_usb")))
    }

    @Test
    fun `a StrongBox key does not show TEE`() {
        storeInKeystore()
        assertEquals(false, showsTee(row("ES256").copy(strongBoxBacked = true)))
    }

    @Test
    fun `a key whose store fails is shown without TEE`() {
        storeInKeystore()
        mockkConstructor(KeystoreManager::class)
        every { anyConstructed<KeystoreManager>().generalKeySecurityLevel(any()) } throws IllegalStateException(SECRET)

        assertEquals(false, showsTee(row("ES256")))
        assertNothingEscaped()
    }

    /** Runs [block] while no [KeystoreManager] can be constructed, as the key store does not open. */
    private fun withoutKeyStore(block: () -> Unit) {
        Security.removeProvider("AndroidKeyStore")
        try {
            assertThrows(KeyStoreException::class.java) { KeystoreManager(context) }
            block()
        } finally {
            FakeAndroidKeyStore.install()
        }
    }

    @Test
    fun `a key is shown without TEE when the key store does not open`() = withoutKeyStore {
        assertEquals(false, showsTee(row("ES256")))
        assertNothingEscaped()
    }

    @Test
    fun `a delete when the key store does not open says so and keeps the key`() = withoutKeyStore {
        val key = row("ES256")
        val screen = openScreen(key)
        val stored = checkNotNull(runBlocking { real.keyDao().getByKeyId(KEY_ID) })

        KeyDetailActivity::class.java.getDeclaredMethod("deleteKey", KeyEntity::class.java)
            .apply { isAccessible = true }
            .invoke(screen.get(), stored)
        awaitText(screen, text(R.string.key_delete_failed))

        assertEquals(stored, runBlocking { real.keyDao().getByKeyId(KEY_ID) })
        assertEquals("the screen stays open", false, screen.get().isFinishing)
        assertNothingEscaped()
    }

    // --- the software check itself ---------------------------------------

    /** A key manager whose read of the level of [KEY_ID] ends with [read]. */
    private fun manager(read: () -> KeySecurityLevel?): KeystoreManager = mockk {
        every { generalKeySecurityLevel(KEY_ID) } answers { read() }
    }

    @Test
    fun `a key whose store cannot be read counts as held in software`() {
        for (failure in listOf(KeyStoreException(SECRET), IllegalStateException(SECRET))) {
            assertEquals(failure.javaClass.name, true, manager { throw failure }.isHeldInSoftware(row("ES256")))
        }
    }

    @Test
    fun `a Keystore key whose level is unknown does not count as held in software`() =
        assertEquals(
            false,
            manager { throw KeyInfoUnavailableException(KEY_ID, null) }.isHeldInSoftware(row("ES256"))
        )

    @Test
    fun `a cancelled check and an error are not failed reads`() {
        assertThrows(CancellationException::class.java) {
            manager { throw CancellationException(SECRET) }.isHeldInSoftware(row("ES256"))
        }
        assertThrows(LinkageError::class.java) {
            manager { throw LinkageError(SECRET) }.isHeldInSoftware(row("ES256"))
        }
    }

    @Test
    fun `a passkey does not take the level of the general key of its id`() {
        val keys = manager { KeySecurityLevel.SOFTWARE }
        assertEquals(true, keys.isHeldInSoftware(row("ES256")))
        assertEquals(false, keys.isHeldInSoftware(row("ES256", keyType = "fido2")))
    }

    private companion object {
        const val KEY_ID = "tee-1"
    }
}
