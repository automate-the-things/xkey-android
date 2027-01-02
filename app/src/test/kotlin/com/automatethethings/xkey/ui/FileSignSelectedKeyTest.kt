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
package com.automatethethings.xkey.ui

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * A file signature names its key by the fingerprint of a public key, so the
 * key named and the key signed with must be one: the file screen reads the
 * selected key's public key once, before hashing, fingerprints that DER and
 * hands the same DER to the signer, which signs only if the key under the
 * alias is still it. A key id never stands in for the fingerprint.
 */
class FileSignSelectedKeyTest {

    private val activity = File("src/main/kotlin/com/automatethethings/xkey/ui/FileOperationActivity.kt")

    private fun performSign(): String {
        val source = activity.readText()
        val start = source.indexOf("private fun performSign()")
        assertTrue("performSign exists", start >= 0)
        return source.substring(start, source.indexOf("\n    }\n", start))
    }

    /** The name of the DER the signer is handed: its second argument. */
    private fun signerDer(body: String): String {
        val call = Regex("""signApprovedWithPrompt\(\s*(\w+),\s*(\w+),""").find(body)
        assertNotNull("performSign calls the prompting signer", call)
        return call!!.groupValues[2]
    }

    @Test
    fun `the fingerprint is of the DER the signer signs with`() {
        val body = performSign()
        val der = signerDer(body)
        assertTrue("fingerprint of $der", Regex("""MediaHasher\.hashBytes\(\s*$der\s*\)""").containsMatchIn(body))
        assertFalse("a key id never stands in for the fingerprint", Regex("""\bkey\.keyId\s*\n?\s*}""").containsMatchIn(body))
    }

    @Test
    fun `the selected key's DER is read once, before the file is hashed`() {
        val body = performSign()
        val der = signerDer(body)
        val read = body.indexOf("val $der =")
        assertTrue("$der is read before hashing", read >= 0 && read < body.indexOf("hashCanonicalUri("))
        assertTrue("the row's public key is the one selected", body.substring(read).substringBefore("\n").contains("key.publicKeyDer"))
    }
}
