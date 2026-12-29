/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.content.Intent
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.MlDsaParameterSet
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.storage.entity.KeyEntity
import java.security.KeyPairGenerator
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** The key screen says "TEE" of a key the Android Keystore holds, and never of one the app holds in software. */
@RunWith(RobolectricTestRunner::class)
class KeyDetailTeeIndicatorTest : LoadFailureTestBase() {

    private fun row(algorithm: String, keyType: String = "signing", exportable: Boolean = false, source: String = "local") =
        KeyEntity(
            keyId = KEY_ID, keyType = keyType, algorithm = algorithm, label = ROW, keySizeBits = 256,
            exportable = exportable, source = source
        )

    /** Whether the screen opened for [key] shows the indicator, once its security card is there. */
    private fun showsTee(key: KeyEntity): Boolean {
        runBlocking { real.keyDao().insert(key) }
        val screen = open(
            KeyDetailActivity::class.java,
            Intent(context, KeyDetailActivity::class.java).putExtra(KeyDetailActivity.EXTRA_KEY_ID, KEY_ID)
        )
        awaitText(screen, text(R.string.key_detail_exportable))
        return shownTexts(screen).any { it == "TEE" }
    }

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
        assertEquals(false, showsTee(row("ML-DSA-65")))
    }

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

    private companion object {
        const val KEY_ID = "tee-1"
    }
}
