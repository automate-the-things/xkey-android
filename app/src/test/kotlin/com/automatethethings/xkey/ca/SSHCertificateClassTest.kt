/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.ca

import android.app.Application
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.automatethethings.xkey.crypto.AlgorithmClass
import com.automatethethings.xkey.crypto.FormatAlgorithm
import com.automatethethings.xkey.crypto.SSHCertificateEncoder
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.verify
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * An SSH certificate names its class, and by default it is signed by the
 * authority's own key `xkey_ssh_ca`, which is made once, on first use.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class)
class SSHCertificateClassTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val subject: PublicKey = ecKeys().public

    /** Made before the generator is mocked; each generation takes the next. */
    private val spareKeys = ArrayDeque(List(3) { ecKeys() })

    /** The entries of the Keystore, by alias. */
    private val entries = ConcurrentHashMap<String, KeyPair>()

    private val specs = CopyOnWriteArrayList<KeyGenParameterSpec>()
    private val keyStore = mockk<KeyStore>(relaxed = true)

    /** What a generation does before it stores the key. */
    private var beforeGenerate: (KeyGenParameterSpec) -> Unit = {}

    private lateinit var authority: SSHCertificateAuthority

    private fun ecKeys(): KeyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()

    @Before
    fun setUp() {
        every { keyStore.getKey(any(), any()) } answers { entries[firstArg<String>()]?.private }
        every { keyStore.containsAlias(any()) } answers { entries.containsKey(firstArg<String>()) }
        every { keyStore.deleteEntry(any()) } answers { entries.remove(firstArg<String>()) }
        every { keyStore.getCertificate(any()) } answers {
            entries[firstArg<String>()]?.let { keys ->
                mockk<Certificate> { every { publicKey } returns keys.public }
            }
        }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        entries[AndroidCA.INTERMEDIATE_CA_ALIAS] = ecKeys()
        mockkStatic(KeyPairGenerator::class)
        every {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        } answers { generator() }

        authority = SSHCertificateAuthority(RuntimeEnvironment.getApplication())
    }

    private fun generator(): KeyPairGenerator {
        lateinit var spec: KeyGenParameterSpec
        return mockk(relaxed = true) {
            every { initialize(any<AlgorithmParameterSpec>()) } answers { spec = firstArg() }
            every { generateKeyPair() } answers {
                specs += spec
                beforeGenerate(spec)
                synchronized(spareKeys) { spareKeys.removeFirst() }.also { entries[spec.keystoreAlias] = it }
            }
        }
    }

    private suspend fun issueUser(): IssuedSSHCertificate =
        authority.issueUserCertificate(subject, "alice@example.com", listOf("alice"))

    private suspend fun issueHost(): IssuedSSHCertificate =
        authority.issueHostCertificate(subject, "server.example.com", listOf("server.example.com"))

    /** Asserts that [issued] names the public key of [ca] as its CA and carries that key's signature. */
    private fun assertSignedBy(ca: PublicKey, issued: IssuedSSHCertificate) {
        val blob = ByteBuffer.wrap(Base64.getDecoder().decode(issued.certificate.substringAfter(' ')))
        fun ByteBuffer.string() = ByteArray(getInt()).also { get(it) }
        repeat(4) { blob.string() } // type, nonce, curve, point
        blob.position(blob.position() + 12) // serial, certificate type
        repeat(2) { blob.string() } // key ID, principals
        blob.position(blob.position() + 16) // validity
        repeat(3) { blob.string() } // critical options, extensions, reserved
        assertArrayEquals(SSHCertificateEncoder.encodePublicKeyBlob(ca), blob.string())
        val body = blob.array().copyOf(blob.position())

        val signature = ByteBuffer.wrap(blob.string())
        assertEquals("ecdsa-sha2-nistp256", String(signature.string()))
        val rs = ByteBuffer.wrap(signature.string())
        val integers = ByteArrayOutputStream()
        repeat(2) {
            val value = rs.string()
            integers.write(byteArrayOf(0x02, value.size.toByte()) + value)
        }
        val verified = Signature.getInstance("SHA256withECDSA").run {
            initVerify(ca)
            update(body)
            verify(byteArrayOf(0x30, integers.size().toByte()) + integers.toByteArray())
        }
        assertTrue("the signature is not of the CA key", verified)
    }

    @Test
    fun `a user and a host certificate are classical and say so`() = runBlocking {
        for (issued in listOf(issueUser(), issueHost())) {
            assertEquals(AlgorithmClass.CLASSICAL, issued.algorithmClass)
            assertEquals(FormatAlgorithm.SSH_ECDSA_P256.algorithmClass, issued.algorithmClass)
            assertEquals("Classical", RuntimeEnvironment.getApplication().getString(issued.algorithmClassLabel))
            assertTrue(issued.certificate.startsWith(FormatAlgorithm.SSH_ECDSA_P256.contractName + " "))
        }
    }

    @Test
    fun `the class is shown by its own text`() = runBlocking {
        val hybrid = issueUser().copy(algorithmClass = AlgorithmClass.HYBRID)
        assertEquals("Hybrid", RuntimeEnvironment.getApplication().getString(hybrid.algorithmClassLabel))
    }

    @Test
    fun `both kinds are signed by xkey_ssh_ca, made once, and never by the intermediate`() = runBlocking {
        val user = issueUser()
        val host = issueHost()

        val own = entries.getValue("xkey_ssh_ca").public
        assertSignedBy(own, user)
        assertSignedBy(own, host)

        val spec = specs.single()
        assertEquals("xkey_ssh_ca", spec.keystoreAlias)
        assertEquals("secp256r1", (spec.algorithmParameterSpec as ECGenParameterSpec).name)
        assertEquals(KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY, spec.purposes)
        assertEquals(listOf(KeyProperties.DIGEST_SHA256), spec.digests.toList())
        assertFalse(spec.isUserAuthenticationRequired)
        assertTrue(spec.isStrongBoxBacked)
        verify(exactly = 0) { keyStore.getKey(AndroidCA.INTERMEDIATE_CA_ALIAS, any()) }
    }

    @Test
    fun `two first uses at the same time make one key`() = runBlocking {
        // The first generation waits for a second one, which the lock must not let in.
        val generations = CountDownLatch(2)
        beforeGenerate = {
            generations.countDown()
            generations.await(1, TimeUnit.SECONDS)
        }

        val issued = listOf(
            async(Dispatchers.IO) { issueUser() },
            // Another instance: the lock is the process's.
            async(Dispatchers.IO) {
                SSHCertificateAuthority(RuntimeEnvironment.getApplication())
                    .issueHostCertificate(subject, "server.example.com", listOf("server.example.com"))
            }
        ).awaitAll()

        assertEquals(1, specs.size)
        issued.forEach { assertSignedBy(entries.getValue("xkey_ssh_ca").public, it) }
    }

    @Test
    fun `a key StrongBox cannot make is made in the TEE without the half-made entry`() = runBlocking {
        beforeGenerate = { spec ->
            if (spec.isStrongBoxBacked) {
                entries[spec.keystoreAlias] = entries.getValue(AndroidCA.INTERMEDIATE_CA_ALIAS)
                throw StrongBoxUnavailableException()
            }
            assertFalse("the half-made entry is left", entries.containsKey(spec.keystoreAlias))
        }

        val issued = issueUser()

        assertEquals(listOf(true, false), specs.map { it.isStrongBoxBacked })
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    @Test
    fun `another alias that exists signs, and one that does not is never made`() = runBlocking {
        val other = entries.getValue(AndroidCA.INTERMEDIATE_CA_ALIAS).public
        assertSignedBy(
            other,
            authority.issueUserCertificate(
                subject, "alice", listOf("alice"), signingAlias = AndroidCA.INTERMEDIATE_CA_ALIAS
            )
        )

        val failure = runCatching {
            authority.issueUserCertificate(subject, "alice", listOf("alice"), signingAlias = "no_such_alias")
        }.exceptionOrNull()

        assertTrue("$failure", failure is IllegalStateException)
        assertTrue(specs.isEmpty())
    }

    @Test
    fun `a key that is there but cannot be read is an error and is kept`() = runBlocking {
        val reads = listOf<() -> Key?>({ throw UnrecoverableKeyException("unreadable") }, { null })
        val kept = ecKeysBeforeMock
        for (read in reads) {
            entries["xkey_ssh_ca"] = kept
            every { keyStore.getKey("xkey_ssh_ca", any()) } answers { read() }

            assertNotNull(runCatching { issueUser() }.exceptionOrNull())

            assertTrue(specs.isEmpty())
            assertEquals(kept, entries["xkey_ssh_ca"])
            verify(exactly = 0) { keyStore.deleteEntry(any()) }
        }
    }

    private val ecKeysBeforeMock: KeyPair = ecKeys()
}
