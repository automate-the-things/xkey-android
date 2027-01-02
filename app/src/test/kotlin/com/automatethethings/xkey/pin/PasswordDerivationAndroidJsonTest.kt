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
package com.automatethethings.xkey.pin

import android.app.Application
import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The record of a derivation with Android's own `org.json`, which writes a
 * `/` as `\/` and orders and types members in its own way: the record's text
 * is the same as with any other parser.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class PasswordDerivationAndroidJsonTest {

    @Test
    fun `the parser under test is Android's`() {
        assertFalse(RuntimeException::class.java.isAssignableFrom(JSONException::class.java))
    }

    @Test
    fun `the text of a record is go-xkms's, byte for byte`() {
        assertEquals(SLASH_AND_PLUS_RECORD, PasswordKeyParams.version1(SLASH_AND_PLUS_SALT).text())
    }

    @Test
    fun `a record is read back, with a slash as it is or escaped`() {
        val byAndroid = JSONObject(SLASH_AND_PLUS_RECORD).toString()
        assertTrue(byAndroid, "\\/" in byAndroid)
        for (text in listOf(SLASH_AND_PLUS_RECORD, SLASH_AND_PLUS_RECORD.replace("/", "\\/"), byAndroid)) {
            for (read in listOf(PasswordKeyParams.parse(text), PasswordKeyParams.fromJson(JSONObject(text)))) {
                assertArrayEquals(SLASH_AND_PLUS_SALT, read.salt)
                assertEquals(SLASH_AND_PLUS_RECORD, read.text())
            }
        }
    }

    @Test
    fun `a record that is not known is refused`() {
        val texts = listOf(
            "", "example", "[1]",
            SLASH_AND_PLUS_RECORD.replace("\"version\":1", "\"version\":2"),
            SLASH_AND_PLUS_RECORD.replace("\"version\":1", "\"version\":\"1\""),
            SLASH_AND_PLUS_RECORD.replace("\"time\":3", "\"time\":3.0"),
            SLASH_AND_PLUS_RECORD.replace("\"threads\":4,", ""),
            SLASH_AND_PLUS_RECORD.replace("\"threads\":4", "\"threads\":4,\"iterations\":600000")
        )
        for (text in texts) {
            assertThrows(text, UnknownDerivationException::class.java) { PasswordKeyParams.parse(text) }
        }
    }
}
