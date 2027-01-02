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

import android.util.Log
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockkStatic
import io.mockk.verify
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.security.InvalidKeyException
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.ProviderException
import java.security.spec.InvalidKeySpecException
import java.security.spec.KeySpec
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.SecretKeyFactorySpi
import javax.security.auth.DestroyFailedException

/**
 * [ApprovedPbkdf2] with the PBKDF2 of the machine the tests run on. Android's
 * own is ApprovedPbkdf2InstrumentedTest's.
 */
class ApprovedPbkdf2Test {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val platform = ApprovedPbkdf2.platform
    private val generator = PinHasher.generator

    /** The debug lines written, message only. */
    private val debugLines = mutableListOf<String>()

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.d(any(), any<String>()) } answers {
            debugLines += secondArg<String>()
            0
        }
    }

    @After
    fun tearDown() {
        ApprovedPbkdf2.platform = platform
        PinHasher.generator = generator
    }

    private fun bytes(hex: String) = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** The key of a version 2 record with [VERSION_2_SALT]. */
    private fun version2Key(input: ByteArray): ByteArray =
        PasswordKeyParams.derive(PasswordKeyParams.parse(VERSION_2_RECORD), input, "test")

    // RFC 7914, section 11.
    @Test
    fun `the PBKDF2-HMAC-SHA-256 vectors of RFC 7914 match`() {
        assertArrayEquals(
            bytes(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" +
                    "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
            ),
            ApprovedPbkdf2.derive("passwd".toByteArray(), "salt".toByteArray(), 1, 64, "test")
        )
        assertArrayEquals(
            bytes(
                "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56" +
                    "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
            ),
            ApprovedPbkdf2.derive("Password".toByteArray(), "NaCl".toByteArray(), 80000, 64, "test")
        )
    }

    // go-xkms publishes no fixed version 2 key. The keys of this test and of
    // the next two were computed with Python's hashlib.pbkdf2_hmac and
    // go-xkms's version 2 parameters, not with go-xkms itself.
    @Test
    fun `a version 2 key computed with Python's hashlib is reproduced`() {
        val input = bytes("7061737377643136")
        assertArrayEquals(
            bytes("a69075c41efeb78a7a02ae8820bcd47710fd12fb88d7fb5732aa8ce6f77861e0"),
            version2Key(input)
        )
        assertArrayEquals("the input is not changed", bytes("7061737377643136"), input)
    }

    @Test
    fun `a PIN of six bytes is derived`() {
        assertArrayEquals(
            bytes("986a4569fac76c81c60fc7358defd6c97c6aa42a07290058445f44314d1df5b1"),
            version2Key(bytes("313233343536"))
        )
    }

    /** Characters of two, three and four bytes in UTF-8. */
    @Test
    fun `a passphrase that is not ASCII gives the key of Python's hashlib`() {
        assertArrayEquals(
            bytes("783183df5c8ee4381f2a7671254b913091056ba9ca01b348af3944f412557bf7"),
            version2Key(bytes("4772c3bcc39f652de282ac2df09f9880"))
        )
    }

    @Test
    fun `bytes that are not UTF-8 are refused`() {
        var calls = 0
        ApprovedPbkdf2.platform = {
            calls++
            platform()
        }
        for (input in listOf(
            "ff", // never in UTF-8
            "31323380", // a continuation byte alone
            "313233c3", // cut off in a character
            "c080", // an overlong form
            "eda080", // a surrogate
            "f4908080" // past the last code point
        )) {
            val refusal = assertThrows(input, ApprovedDerivationException::class.java) { version2Key(bytes(input)) }
            assertEquals("PBKDF2 test: the input is not UTF-8", refusal.message)
        }
        assertEquals("the platform is not asked", 0, calls)
    }

    @Test
    fun `a platform without the algorithm is a typed refusal and derives nothing`() {
        PinHasher.generator = { _, _, _ -> error("Argon2id took the place of PBKDF2") }
        val failures = listOf(
            NoSuchAlgorithmException("none"),
            InvalidKeySpecException("no such key"),
            InvalidKeyException("no such key"),
            ProviderException("failed"),
            IllegalArgumentException("not this salt"),
            NullPointerException("a fault of the provider")
        )
        for (failure in failures) {
            ApprovedPbkdf2.platform = { throw failure }
            val refusal = assertThrows("$failure", ApprovedDerivationException::class.java) {
                version2Key(bytes("313233343536"))
            }
            assertSame(failure, refusal.cause)
        }
    }

    @Test
    fun `a platform whose code gives no key of the length asked for is refused`() {
        for (encoded in listOf(null, ByteArray(0), ByteArray(20), ByteArray(33))) {
            ApprovedPbkdf2.platform = { FactoryGiving(encoded) }
            val refusal = assertThrows(ApprovedDerivationException::class.java) { version2Key(bytes("313233343536")) }
            assertTrue(refusal.message, refusal.message!!.contains("no key of 32 bytes"))
        }
    }

    @Test
    fun `the platform's key is destroyed once its bytes are read, whether it can be or not`() {
        val encoded = ByteArray(32) { it.toByte() }
        for (cannot in listOf(null, DestroyFailedException("example"))) {
            val calls = mutableListOf<String>()
            ApprovedPbkdf2.platform = {
                FactoryGiving(encoded, read = { calls += "read" }) {
                    calls += "destroyed"
                    cannot?.let { throw it }
                }
            }
            assertArrayEquals("$cannot", encoded, version2Key(bytes("313233343536")))
            assertEquals("$cannot", listOf("read", "destroyed"), calls)
        }
    }

    @Test
    fun `a key that clears the array it gave out when it is destroyed still gives its bytes`() {
        val encoded = ByteArray(32) { (it + 1).toByte() }
        ApprovedPbkdf2.platform = { FactoryGiving(encoded) { own -> own!!.fill(0) } }
        assertArrayEquals(encoded, version2Key(bytes("313233343536")))
    }

    @Test
    fun `the array a key gave is cleared after the key is destroyed, also when that fails`() {
        val encoded = ByteArray(32) { (it + 1).toByte() }
        for (failure in listOf(null, DestroyFailedException("example"), ProviderException("failed"))) {
            var given: ByteArray? = null
            var atDestroy: ByteArray? = null
            ApprovedPbkdf2.platform = {
                FactoryGiving(encoded) { own ->
                    given = own
                    atDestroy = own?.copyOf()
                    failure?.let { throw it }
                }
            }
            assertArrayEquals("$failure: the right bytes", encoded, version2Key(bytes("313233343536")))
            assertArrayEquals("$failure: not cleared before the key is destroyed", encoded, atDestroy)
            assertArrayEquals("$failure: cleared afterwards", ByteArray(32), given)
        }
    }

    /** Many keys of a platform cannot be destroyed and say so; only an undeclared failure is worth a line. */
    @Test
    fun `an undeclared failure to destroy a key is one debug line with its class name only`() {
        val encoded = ByteArray(32) { (it + 1).toByte() }
        for ((failure, lines) in listOf(
            null to 0,
            DestroyFailedException("example text") to 0,
            ProviderException("example text") to 1
        )) {
            debugLines.clear()
            ApprovedPbkdf2.platform = { FactoryGiving(encoded) { failure?.let { throw it } } }

            assertArrayEquals("$failure: the right bytes", encoded, version2Key(bytes("313233343536")))

            assertEquals("$failure: $debugLines", lines, debugLines.size)
            debugLines.forEach { line ->
                assertTrue("no class name: $line", "ProviderException" in line)
                assertFalse("the text of the exception: $line", "example text" in line)
            }
        }
        verify(exactly = 0) { Log.d(any(), any<String>(), any()) }
    }

    @Test
    fun `a key whose bytes cannot be read is refused with that failure, also when it cannot be destroyed`() {
        for (destroyFailure in listOf(null, DestroyFailedException("example"), IllegalStateException("failed"))) {
            val readFailure = ProviderException("no bytes")
            var destroyed = 0
            ApprovedPbkdf2.platform = {
                FactoryGiving(ByteArray(32), read = { throw readFailure }) {
                    destroyed++
                    destroyFailure?.let { throw it }
                }
            }
            val refusal = assertThrows("$destroyFailure", ApprovedDerivationException::class.java) {
                version2Key(bytes("313233343536"))
            }
            assertSame("$destroyFailure", readFailure, refusal.cause)
            assertEquals("$destroyFailure: the key is destroyed", 1, destroyed)
        }
    }

    @Test
    fun `the bytes of a PIN are cleared after its hash, also when that fails`() {
        lateinit var given: ByteArray
        PinHasher.generator = { _, input, _ -> given = input }
        PinHasher.hashPin("123456", ByteArray(32))
        assertArrayEquals(ByteArray(6), given)

        PinHasher.generator = { _, input, _ ->
            given = input
            throw OutOfMemoryError("test heap")
        }
        assertThrows(Argon2MemoryException::class.java) { PinHasher.hashPin("123456", ByteArray(32)) }
        assertArrayEquals(ByteArray(6), given)
    }

    /**
     * A platform's factory whose keys all have the bytes [encoded], and tell
     * when they are [read] and [destroyed]. Each key holds its own copy of the
     * bytes and gives out that array itself; [destroyed] is handed it too.
     */
    private class FactoryGiving(
        encoded: ByteArray?,
        read: () -> Unit = {},
        destroyed: (ByteArray?) -> Unit = {}
    ) : SecretKeyFactory(
        object : SecretKeyFactorySpi() {
            override fun engineGenerateSecret(keySpec: KeySpec?): SecretKey = object : SecretKey {
                private val own = encoded?.copyOf()
                override fun getAlgorithm() = "test"
                override fun getFormat() = "RAW"
                override fun getEncoded(): ByteArray? = own.also { read() }
                override fun destroy() = destroyed(own)
            }

            override fun engineGetKeySpec(key: SecretKey?, keySpec: Class<*>?): KeySpec =
                throw InvalidKeySpecException()

            override fun engineTranslateKey(key: SecretKey?): SecretKey = throw InvalidKeyException()
        },
        object : Provider("test", 1.0, "a factory of a test") {},
        "test"
    )
}
