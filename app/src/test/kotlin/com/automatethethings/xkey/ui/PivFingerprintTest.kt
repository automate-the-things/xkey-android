// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ui

import android.app.Application
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** The fingerprint the PIV slot screen shows and copies is the key's whole SHA-256. */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class, sdk = [36])
class PivFingerprintTest {

    @Test
    fun `the fingerprint is upper case with a colon between the bytes`() {
        val screen = Robolectric.buildActivity(PivSlotDetailActivity::class.java).get()
        assertEquals(
            "77:28:AE:2F:2C:36:E2:AA:AF:BE:79:CA:14:C8:7A:E2:" +
                "F8:9E:7C:88:C4:39:0E:CB:BF:82:DC:E8:87:06:95:8D",
            screen.computeSha256Fingerprint(ByteArray(300) { it.toByte() })
        )
    }
}
