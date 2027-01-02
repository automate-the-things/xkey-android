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

import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.GeneratedKeyDiscard
import com.automatethethings.xkey.crypto.KeySecurityLevel
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.enterprise.appliedPolicy
import com.automatethethings.xkey.enterprise.gateOver
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The certificate screen's signing key goes through the enterprise policy's
 * key creation gate before it is made and its StrongBox backstop before its
 * row is stored; a refused key is never left behind.
 */
class CertificateSigningKeyTest {

    private val der = byteArrayOf(0x30, 0x59, 0x01)
    private val keyId = "cert-key"
    private val material = mutableSetOf<String>()
    private val rows = mutableListOf<ByteArray>()
    private lateinit var keystore: KeystoreManager

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.w(any(), any<String>()) } returns 0
        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } returns Unit
        keystore = mockk(relaxed = true)
        coEvery { keystore.generateKeyForAlgorithm(keyId, CERTIFICATE_KEY_ALGORITHM, -1, any(), any()) } answers {
            material += keyId
            der
        }
        every { keystore.discardGeneratedKey(KeystoreManager.generalKeyAlias(keyId)) } answers {
            if (material.remove(keyId)) GeneratedKeyDiscard.DELETED else GeneratedKeyDiscard.ABSENT
        }
    }

    @After
    fun tearDown() = releaseMocks()

    private fun create(policy: EffectivePolicy): Result<ByteArray> = runCatching {
        runBlocking {
            createCertificateSigningKey(
                gateOver(policy),
                keystore,
                keyId,
                KeyPolicyStore.KeyMaterialHeld(keyId),
                insertRow = { rows += it },
                auditKeyCreated = {}
            )
        }
    }

    @Test
    fun `a certificate key whose algorithm the policy does not list is refused before it is made`() {
        val result = create(appliedPolicy(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("Ed25519"))))

        assertTrue("got $result", result.exceptionOrNull() is PolicyLockedException)
        coVerify(exactly = 0) { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) }
        assertTrue("no row", rows.isEmpty())
        verify(exactly = 1) { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) }
    }

    @Test
    fun `an unreadable policy refuses a certificate key before it is made`() {
        val result = create(EffectivePolicy.Unreadable)

        assertTrue("got $result", result.exceptionOrNull() is PolicyLockedException)
        coVerify(exactly = 0) { keystore.generateKeyForAlgorithm(any(), any(), any(), any(), any()) }
        assertTrue("no row", rows.isEmpty())
    }

    @Test
    fun `a certificate key placed outside StrongBox is discarded with no row when the policy requires StrongBox`() {
        every { keystore.isStrongBoxAvailable() } returns true
        every { keystore.generalKeySecurityLevel(keyId) } returns KeySecurityLevel.TEE

        val result = create(appliedPolicy(PhonePolicy(phoneRequireStrongbox = true)))

        assertTrue("got $result", result.exceptionOrNull() is PolicyLockedException)
        assertEquals("the refused key must be discarded", emptySet<String>(), material)
        assertTrue("no row", rows.isEmpty())
    }

    @Test
    fun `a certificate key in StrongBox is stored when the policy requires StrongBox`() {
        every { keystore.isStrongBoxAvailable() } returns true
        every { keystore.generalKeySecurityLevel(keyId) } returns KeySecurityLevel.STRONGBOX

        val made = create(appliedPolicy(PhonePolicy(phoneRequireStrongbox = true))).getOrThrow()

        assertArrayEquals(der, made)
        assertEquals(setOf(keyId), material)
        assertEquals(1, rows.size)
    }
}
