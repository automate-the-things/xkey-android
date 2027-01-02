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
package com.automatethethings.xkey.storage

import android.content.Context
import com.automatethethings.xkey.crypto.FakeSharedPreferences
import com.automatethethings.xkey.crypto.KeyPresence
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.MlDsaParameterSet
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.crypto.SoftwareKeyStore
import com.automatethethings.xkey.crypto.UserKeyKind
import com.automatethethings.xkey.storage.dao.KeyPolicyDao
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.spyk
import java.security.KeyStore
import java.security.PublicKey
import java.security.cert.Certificate
import java.util.Base64
import java.util.Collections
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * A public key that leaves the app (the key detail screen's copy, the
 * contacts screen's QR, the co-sign screen's fingerprints) is the key's
 * validated public key: a software ML-DSA record whose clear public key was
 * substituted, or that was replaced by an obsolete record of its alias, is
 * refused, never published under the selected key's identity. An intact
 * software key and a hardware key export their own public key.
 */
class OwnPublicKeyValidatedExportTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var store: PqcSoftwareKeyStore
    private lateinit var keystore: KeystoreManager
    private val certificates = HashMap<String, ByteArray>()

    @Before
    fun setUp() {
        PqcSoftwareKeyStore.clearSharedForTest()
        mockkStatic(android.util.Log::class)
        every { android.util.Log.d(any(), any<String>()) } returns 0
        every { android.util.Log.w(any(), any<String>()) } returns 0
        every { android.util.Log.w(any(), any<String>(), any()) } returns 0
        every { android.util.Log.e(any(), any<String>(), any()) } returns 0
        mockkStatic(android.util.Base64::class)
        every { android.util.Base64.encodeToString(any(), any()) } answers {
            Base64.getEncoder().encodeToString(firstArg<ByteArray>())
        }
        val platform = mockk<KeyStore>(relaxed = true)
        every { platform.containsAlias(any()) } answers { firstArg<String>() in certificates }
        every { platform.aliases() } answers { Collections.enumeration(certificates.keys.toList()) }
        every { platform.getCertificate(any()) } answers {
            certificates[firstArg()]?.let { der ->
                mockk<Certificate>(relaxed = true) {
                    every { publicKey } returns mockk<PublicKey> { every { encoded } returns der.copyOf() }
                }
            }
        }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance(any<String>()) } returns platform

        val cipher = mockk<KeystoreAeadCipher>()
        // A stand-in seal: the bytes reversed.
        every { cipher.encrypt(any()) } answers { firstArg<ByteArray>().reversedArray() }
        every { cipher.decrypt(any()) } answers { firstArg<ByteArray>().reversedArray() }
        val context = mockk<Context>(relaxed = true)
        every { context.applicationContext } returns context
        every { context.filesDir } returns tmp.root
        store = PqcSoftwareKeyStore(context, cipher)
        keystore = spyk(KeystoreManager(context, sdkInt = 34, pqcStore = store))
        every { keystore.ed25519Prefs() } returns FakeSharedPreferences()
        val software = mockk<SoftwareKeyStore>()
        every { software.presence(any()) } returns KeyPresence.ABSENT
        every { keystore.softwareKeys() } returns software
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    @Test
    fun `an intact software key exports its own public key`() {
        val spki = store.generate(ALIAS, SET)

        assertExported(spki)
    }

    @Test
    fun `a software key whose recorded public key was substituted is refused`() {
        store.generate(ALIAS, SET)
        val other = store.generate(OTHER, SET)
        val record = PqcSoftwareKeyStore.Record.decode(store.fileFor(ALIAS).readBytes())
        store.fileFor(ALIAS).writeBytes(record.copy(spki = other).encode())

        assertRefused()
    }

    @Test
    fun `a software key whose record was replaced by an obsolete one is refused`() {
        store.generate(ALIAS, SET)
        val older = store.fileFor(ALIAS).readBytes()
        store.generate(ALIAS, SET)
        store.fileFor(ALIAS).writeBytes(older)

        assertRefused()
    }

    @Test
    fun `a hardware key exports its certificate's public key`() {
        val der = byteArrayOf(0x30, 0x03, 0x01, 0x02, 0x03)
        certificates[ALIAS] = der

        assertExported(der)
    }

    /** A gate with no delete of any key owed: the reads run under its use permit. */
    private val gate = KeyPolicyStore(
        mockk<KeyPolicyDao>(relaxed = true) { coEvery { deletion(any()) } returns null },
        object : KeyPolicyStore.Transactor {
            override suspend fun <T> run(block: suspend () -> T): T = block()
        }
    )

    private fun assertExported(spki: ByteArray) {
        val pem = runBlocking { keystore.readOwnPublicKey(gate, ID) }
        assertTrue("PEM export: $pem", pem is KeyRead.Value)
        assertArrayEquals(spki, pemBody((pem as KeyRead.Value).value))
        val der = runBlocking { keystore.readOwnPublicKeyDer(gate, ID, UserKeyKind.GENERAL) }
        assertTrue("DER export: $der", der is KeyRead.Value)
        assertArrayEquals(spki, (der as KeyRead.Value).value)
    }

    private fun assertRefused() {
        val pem = runBlocking { keystore.readOwnPublicKey(gate, ID) }
        assertTrue("PEM export of a refused record: ${(pem as? KeyRead.Value)?.value}", pem !is KeyRead.Value)
        val der = runBlocking { keystore.readOwnPublicKeyDer(gate, ID, UserKeyKind.GENERAL) }
        assertTrue("DER export of a refused record: $der", der !is KeyRead.Value)
    }

    private fun pemBody(pem: String): ByteArray {
        val lines = pem.lines().filter { it.isNotBlank() }
        assertEquals("-----BEGIN PUBLIC KEY-----", lines.first())
        assertEquals("-----END PUBLIC KEY-----", lines.last())
        return Base64.getDecoder().decode(lines.drop(1).dropLast(1).joinToString(""))
    }

    private companion object {
        val SET = MlDsaParameterSet.ML_DSA_65
        const val ID = "export-key"
        const val OTHER_ID = "other-key"
        val ALIAS = KeystoreManager.userKeyAlias(ID, UserKeyKind.GENERAL)
        val OTHER = KeystoreManager.userKeyAlias(OTHER_ID, UserKeyKind.GENERAL)
    }
}
