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
package com.automatethethings.xkey.e2e

import android.content.Context
import android.os.Bundle
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.automatethethings.xkey.ble.NoiseSession
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Live-E2E setup helper, not a functional test. Reports the public key a
 * paired desktop stores for this phone, so that a desktop-side test can start
 * for an already paired phone. It reports the key of the link the app has: the
 * Noise static key today, and the TLS key when that link replaces it.
 *
 * The app makes the key here when it has none yet. The key goes out as the
 * instrumentation status `linkPublicKey`, in standard base64 on one line, and
 * only after every check has passed. No private key is reported or logged, or
 * put into an assertion message.
 *
 * `make e2e-device` runs this and prints the key. By hand (`-r` makes
 * `am instrument` print the status):
 * ```
 * adb shell am instrument -w -r \
 *   -e class com.automatethethings.xkey.e2e.LinkKeyReporter \
 *   com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
 * ```
 */
@RunWith(AndroidJUnit4::class)
class LinkKeyReporter {

    @Test
    fun reportLinkPublicKey() = runBlocking<Unit> {
        val context = ApplicationProvider.getApplicationContext<Context>()

        val publicKey = loadPublicKey(context)
        assertEquals("size of the link public key", PUBLIC_KEY_SIZE, publicKey.size)
        assertArrayEquals(
            "a fresh session must load the same public key",
            publicKey,
            loadPublicKey(context)
        )

        val stored = NoiseSession.getStoredStaticKeyPair(context)
        stored?.privateKey?.fill(0)
        assertArrayEquals("the store must hold the same public key", publicKey, stored?.publicKey)

        InstrumentationRegistry.getInstrumentation().sendStatus(
            REPORT_STATUS,
            Bundle().apply {
                putString(LINK_PUBLIC_KEY, Base64.getEncoder().encodeToString(publicKey))
            }
        )
    }

    /** The public key a fresh session loads from the store; the session's secrets are overwritten. */
    private suspend fun loadPublicKey(context: Context): ByteArray {
        val session = NoiseSession()
        try {
            session.loadStaticKey(context)
            val publicKey = session.getStaticPublicKey()
            assertNotNull("the session has no public key", publicKey)
            return publicKey!!
        } finally {
            // reset() keeps the static key pair, so overwrite the live arrays.
            session.secretArraysForTest().values.forEach { it.fill(0) }
        }
    }

    private companion object {
        const val LINK_PUBLIC_KEY = "linkPublicKey"
        const val PUBLIC_KEY_SIZE = 32

        /**
         * The test runner reports test progress with codes 1, 0 and negatives;
         * 2 is outside that set, so result parsers ignore this status.
         */
        const val REPORT_STATUS = 2
    }
}
