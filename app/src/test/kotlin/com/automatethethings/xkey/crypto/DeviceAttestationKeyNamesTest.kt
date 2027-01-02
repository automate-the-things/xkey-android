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
package com.automatethethings.xkey.crypto

import android.app.Application
import com.automatethethings.xkey.ca.AttestingKeyStore
import java.security.KeyStore
import java.security.cert.Certificate
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Two [DeviceAttestationKey] objects under different aliases share one
 * Keystore, and neither touches the key of the other: not when it makes one,
 * not when it signs, not when it rotates, not when it replaces an unusable one.
 *
 * The device tests rely on this. They run inside the app, so the key they
 * rotate and delete has an alias of its own.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DeviceAttestationKeyNamesTest {

    @Before
    fun setUp() = AttestingKeyStore.install()

    @After
    fun tearDown() = AttestingKeyStore.remove()

    @Test
    fun `the app's key keeps its alias`() {
        DeviceAttestationKey().chain()

        assertEquals("xkey_device_attestation_key", DeviceAttestationKey.ALIAS)
        assertEquals(setOf(APP_ALIAS), AttestingKeyStore.entries.keys)
    }

    @Test
    fun `a key under another alias leaves the app's key alone`() {
        assertLeavesAlone(DeviceAttestationKey(OTHER_ALIAS), OTHER_ALIAS, DeviceAttestationKey(), APP_ALIAS)
    }

    @Test
    fun `the app's key leaves a key under another alias alone`() {
        assertLeavesAlone(DeviceAttestationKey(), APP_ALIAS, DeviceAttestationKey(OTHER_ALIAS), OTHER_ALIAS)
    }

    @Test
    fun `a key under another alias does not see the app's key`() {
        DeviceAttestationKey().chain()

        assertFalse(DeviceAttestationKey(OTHER_ALIAS).exists())
    }

    /** Has [actor] mint, sign, rotate and replace, and compares the entry of [bystander] after each step. */
    private fun assertLeavesAlone(
        actor: DeviceAttestationKey,
        actorAlias: String,
        bystander: DeviceAttestationKey,
        bystanderAlias: String,
    ) {
        val fingerprint = bystander.fingerprintHex()
        val entry = AttestingKeyStore.entries.getValue(bystanderAlias)

        fun assertUntouched(step: String) {
            assertEquals("entry after $step", entry, AttestingKeyStore.entries[bystanderAlias])
            assertEquals("fingerprint after $step", fingerprint, bystander.fingerprintHex())
        }

        val minted = actor.fingerprintHex()
        assertNotEquals("each alias has a key of its own", fingerprint, minted)
        assertUntouched("a mint")

        actor.sign("message".toByteArray())
        assertUntouched("a signature")

        actor.rotate()
        assertNotEquals("the rotation took effect", minted, actor.fingerprintHex())
        assertUntouched("a rotation")

        plantLoneCertificate(actorAlias)
        assertTrue("the unusable entry was replaced", actor.chain().size >= 2)
        assertUntouched("a replacement")
    }

    /** Puts a key with a lone self-signed certificate under [alias], which `chain()` replaces. */
    private fun plantLoneCertificate(alias: String) {
        val pair = AttestingKeyStore.softwareKeyPair()
        val lone = arrayOf<Certificate>(AttestingKeyStore.certify(pair.public, "CN=Phone", pair))
        AttestingKeyStore.entries[alias] = KeyStore.PrivateKeyEntry(pair.private, lone)
    }

    private companion object {
        // Written out: this names the key an installed app has stored.
        const val APP_ALIAS = "xkey_device_attestation_key"
        const val OTHER_ALIAS = "names_test_attestation_key"
    }
}
