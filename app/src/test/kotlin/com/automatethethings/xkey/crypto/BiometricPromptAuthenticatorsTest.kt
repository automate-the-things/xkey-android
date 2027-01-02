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
package com.automatethethings.xkey.crypto

import android.app.Application
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * A prompt that accepts the screen lock (the audit log's deletion
 * confirmation) keeps the strong biometric beside it, and the helper picks
 * the combination in one place.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class BiometricPromptAuthenticatorsTest {

    @Test
    fun `a prompt keeps BIOMETRIC_STRONG with the screen lock`() {
        assertEquals(BIOMETRIC_STRONG or DEVICE_CREDENTIAL, BiometricHelper.promptAuthenticators(true))
    }

    @Test
    fun `without the screen lock the prompt is BIOMETRIC_STRONG only`() {
        assertEquals(BIOMETRIC_STRONG, BiometricHelper.promptAuthenticators(false))
    }

    @Test
    fun `every prompt in the helper takes its authenticators from promptAuthenticators`() {
        val rel = "src/main/kotlin/com/automatethethings/xkey/crypto/BiometricHelper.kt"
        val source = listOf(File(rel), File("app/$rel")).first { it.isFile }
        val text = source.readLines()
            .filterNot { it.trimStart().startsWith("//") || it.trimStart().startsWith("*") }
            .joinToString("\n")
        val calls = Regex("""setAllowedAuthenticators\(\s*([A-Za-z_]+)""").findAll(text).toList()
        assertTrue("no setAllowedAuthenticators call found", calls.isNotEmpty())
        for (call in calls) {
            assertEquals(
                "setAllowedAuthenticators takes a literal combination: ${call.value}",
                "promptAuthenticators",
                call.groupValues[1]
            )
        }
    }
}
