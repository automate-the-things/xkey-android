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
package com.automatethethings.xkey.ca

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.verify
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Collections
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * The order in which [DeviceIdentity.storeCredential] and [DeviceIdentity.reset]
 * write: the new state is saved before a key is deleted, so a process that ends
 * or a write that fails in between never leaves a credential without its key.
 *
 * The preferences are a fake that keeps memory and file apart, because a
 * `commit()` that answers false has still changed the values in memory. A new
 * [DeviceIdentity] over [FakePreferences.restarted] is the app after a restart.
 */
class DeviceIdentityTest {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    private val prefs = FakePreferences()
    private val keys = sortedMapOf<String, KeyStore.PrivateKeyEntry>()

    /** Each deleted alias, with the generation the file named at that moment. */
    private val deletions = mutableListOf<Pair<String, Any?>>()
    private var deletionFailure: Exception? = null

    private lateinit var identity: DeviceIdentity

    @Before
    fun setUp() {
        mockkStatic(Log::class)
        every { Log.i(any(), any()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0

        val keyStore = mockk<KeyStore>()
        every { keyStore.load(null) } returns Unit
        every { keyStore.aliases() } answers { Collections.enumeration(keys.keys.toList()) }
        every { keyStore.containsAlias(any()) } answers { firstArg<String>() in keys }
        every { keyStore.getEntry(any(), null) } answers { keys[firstArg<String>()] }
        every { keyStore.deleteEntry(any()) } answers {
            deletionFailure?.let { throw it }
            deletions += firstArg<String>() to prefs.file[GENERATION]
            keys.remove(firstArg<String>())
        }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        identity = identityOver(prefs)
    }

    @Test
    fun `a first enrolment is saved and deletes no key`() {
        val key = pendingKey(0)
        val issued = certificateFor(key, "CN=First CA")
        val issuer = certificateFor(softwareKeyPair(), "CN=First CA")

        val stored = identity.storeCredential(issued, listOf(issuer))

        assertEquals(issued.notAfter.time, stored.notAfter)
        assertTrue(deletions.isEmpty())
        for (answering in listOf(identity, identityOver(prefs.restarted()))) {
            assertInForce(answering, FIRST_ALIAS, issued)
            assertEquals(listOf(issuer), answering.credentialChain())
        }
        assertFalse("The request is answered", PENDING in prefs.file)
    }

    @Test
    fun `a renewal deletes the previous key only after the new state is in the file`() {
        enrol()
        val renewed = certificateFor(pendingKey(1), "CN=Second CA")

        identity.storeCredential(renewed)

        assertEquals(listOf(FIRST_ALIAS to 1), deletions)
        assertEquals(setOf(SECOND_ALIAS), keys.keys)
        assertInForce(identity, SECOND_ALIAS, renewed)
        assertInForce(identityOver(prefs.restarted()), SECOND_ALIAS, renewed)
    }

    @Test
    fun `a renewal that cannot be saved keeps the old credential and both keys`() {
        val original = enrol()
        val renewed = certificateFor(pendingKey(1), "CN=Second CA")
        val before = prefs.all
        prefs.failCommits = true

        assertThrows(DeviceIdentitySaveException::class.java) { identity.storeCredential(renewed) }

        assertTrue(deletions.isEmpty())
        assertEquals(setOf(FIRST_ALIAS, SECOND_ALIAS), keys.keys)
        assertEquals("Memory must agree with the file again", before, prefs.all)
        assertInForce(identity, FIRST_ALIAS, original)
        assertInForce(identityOver(prefs.restarted()), FIRST_ALIAS, original)

        prefs.failCommits = false
        identity.storeCredential(renewed)

        assertInForce(identity, SECOND_ALIAS, renewed)
        assertEquals(listOf(FIRST_ALIAS to 1), deletions)
    }

    @Test
    fun `a first enrolment that cannot be saved leaves the device unenrolled`() {
        val issued = certificateFor(pendingKey(0), "CN=First CA")
        prefs.failCommits = true

        assertThrows(DeviceIdentityException::class.java) { identity.storeCredential(issued) }

        assertFalse(identity.isEnrolled())
        assertNull(identity.activeAlias())
        assertNull(identity.credential())
        assertEquals("The request stays pending", mapOf(PENDING to FIRST_ALIAS), prefs.all)
        assertEquals(setOf(FIRST_ALIAS), keys.keys)
    }

    @Test
    fun `a previous key that cannot be deleted does not undo the renewal`() {
        enrol()
        val renewed = certificateFor(pendingKey(1), "CN=Second CA")
        deletionFailure = KeyStoreException("busy")

        val stored = identity.storeCredential(renewed)

        assertEquals(renewed.notAfter.time, stored.notAfter)
        assertEquals(setOf(FIRST_ALIAS, SECOND_ALIAS), keys.keys)
        assertInForce(identity, SECOND_ALIAS, renewed)
        assertInForce(identityOver(prefs.restarted()), SECOND_ALIAS, renewed)
    }

    @Test
    fun `a certificate for another key changes nothing`() {
        val original = enrol()
        pendingKey(1)
        val before = prefs.all

        assertThrows(DeviceIdentityException::class.java) {
            identity.storeCredential(certificateFor(softwareKeyPair(), "CN=Wrong Key"))
        }

        assertTrue(deletions.isEmpty())
        assertEquals(setOf(FIRST_ALIAS, SECOND_ALIAS), keys.keys)
        assertEquals(before, prefs.all)
        assertEquals(before, prefs.file)
        assertInForce(identity, FIRST_ALIAS, original)
    }

    @Test
    fun `a reset clears the file before it deletes the first key`() {
        enrol()
        val renewed = certificateFor(pendingKey(1), "CN=Second CA")
        deletionFailure = KeyStoreException("busy")
        identity.storeCredential(renewed)
        deletionFailure = null
        assertEquals(setOf(FIRST_ALIAS, SECOND_ALIAS), keys.keys)

        identity.reset()

        assertEquals(listOf(FIRST_ALIAS to null, SECOND_ALIAS to null), deletions)
        assertNothingLeft()
    }

    @Test
    fun `a reset that cannot be saved keeps the credential and its key`() {
        val original = enrol()
        val before = prefs.all
        prefs.failCommits = true

        assertThrows(DeviceIdentityException::class.java) { identity.reset() }

        assertTrue(deletions.isEmpty())
        assertEquals(setOf(FIRST_ALIAS), keys.keys)
        assertEquals("Memory must agree with the file again", before, prefs.all)
        assertInForce(identity, FIRST_ALIAS, original)
        assertInForce(identityOver(prefs.restarted()), FIRST_ALIAS, original)

        prefs.failCommits = false
        identity.reset()

        assertNothingLeft()
    }

    @Test
    fun `a key that cannot be deleted does not keep the credential or the other keys`() {
        enrol()
        pendingKey(1)
        failNextDeletionOf(FIRST_ALIAS)

        identity.reset()

        assertEquals("The other key is deleted", setOf(FIRST_ALIAS), keys.keys)
        assertFalse(identity.isEnrolled())
        assertFalse(identityOver(prefs.restarted()).isEnrolled())
        verify(exactly = 1) {
            Log.w(any(), match<String> { "KeyStoreException" in it && "busy" !in it })
        }

        identity.reset()

        assertNothingLeft()
    }

    @Test
    fun `a reset with a request waiting removes the request and both keys`() {
        enrol()
        val answer = certificateFor(pendingKey(1), "CN=Second CA")

        identity.reset()

        assertNothingLeft()
        assertThrows(DeviceIdentityException::class.java) { identity.storeCredential(answer) }
        assertFalse(identity.isEnrolled())
    }

    @Test
    fun `a renewal also deletes an older key an earlier renewal could not delete`() {
        enrol()
        val second = certificateFor(pendingKey(1), "CN=Second CA")
        deletionFailure = KeyStoreException("busy")
        identity.storeCredential(second)
        deletionFailure = null
        val third = certificateFor(pendingKey(2), "CN=Third CA")

        identity.storeCredential(third)

        assertEquals(
            listOf(FIRST_ALIAS to 2, SECOND_ALIAS to 2),
            deletions.sortedBy { it.first }
        )
        assertEquals(setOf(THIRD_ALIAS), keys.keys)
        assertInForce(identity, THIRD_ALIAS, third)
    }

    @Test
    fun `a renewal keeps a newer key and every alias that is not a generation`() {
        enrol()
        val renewed = certificateFor(pendingKey(1), "CN=Second CA")
        val others = setOf(THIRD_ALIAS, "${DeviceIdentity.ALIAS_PREFIX}backup", "another_key_0")
        for (alias in others) keys[alias] = keys.getValue(FIRST_ALIAS)

        identity.storeCredential(renewed)

        assertEquals(listOf(FIRST_ALIAS to 1), deletions)
        assertEquals(others + SECOND_ALIAS, keys.keys)
    }

    @Test
    fun `a renewal stands when the keys cannot be listed`() {
        enrol()
        val renewed = certificateFor(pendingKey(1), "CN=Second CA")
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        every { keyStore.aliases() } throws KeyStoreException("busy")

        identity.storeCredential(renewed)

        assertEquals("The replaced key is known", listOf(FIRST_ALIAS to 1), deletions)
        assertInForce(identity, SECOND_ALIAS, renewed)
    }

    private fun assertNothingLeft() {
        assertTrue(keys.isEmpty())
        assertTrue(prefs.file.isEmpty())
        assertTrue(prefs.all.isEmpty())
    }

    /** The Keystore refuses to delete [alias] once, and does it after that. */
    private fun failNextDeletionOf(alias: String) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        every { keyStore.deleteEntry(alias) } throws
            KeyStoreException("busy") andThenAnswer { keys.remove(alias) }
    }

    private fun assertInForce(answering: DeviceIdentity, alias: String, certificate: X509Certificate) {
        assertTrue(answering.isEnrolled())
        assertEquals(alias, answering.activeAlias())
        assertEquals(certificate, answering.credential())
    }

    /** Completes a first enrolment, generation 0, and returns its certificate. */
    private fun enrol(): X509Certificate =
        certificateFor(pendingKey(0), "CN=First CA").also { identity.storeCredential(it) }

    /** Leaves an enrolment request of [generation] waiting for the CA's answer. */
    private fun pendingKey(generation: Int): KeyPair {
        val alias = "${DeviceIdentity.ALIAS_PREFIX}$generation"
        val pair = softwareKeyPair()
        keys[alias] = KeyStore.PrivateKeyEntry(
            pair.private, arrayOf(certificateFor(pair, "CN=Placeholder"))
        )
        prefs.edit().putString(PENDING, alias).apply()
        return pair
    }

    private fun identityOver(preferences: SharedPreferences): DeviceIdentity {
        val context = mockk<Context>()
        every { context.getSharedPreferences(any(), any()) } returns preferences
        return DeviceIdentity(context)
    }

    private fun softwareKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    private fun certificateFor(pair: KeyPair, issuer: String): X509Certificate {
        val now = System.currentTimeMillis()
        val holder = JcaX509v3CertificateBuilder(
            X500Name(issuer),
            BigInteger.valueOf(now),
            Date(now - DAY_MS),
            Date(now + DAY_MS),
            X500Name("CN=Phone"),
            pair.public
        ).build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
        return JcaX509CertificateConverter().getCertificate(holder)
    }

    /**
     * Preferences with the memory and the file apart, as Android keeps them:
     * a commit that fails changes [memory] and leaves [file] as it was.
     */
    private class FakePreferences(
        val file: MutableMap<String, Any> = mutableMapOf()
    ) : SharedPreferences {
        private val memory = file.toMutableMap()
        var failCommits = false

        /** What the app reads after a restart: the file, and nothing else. */
        fun restarted() = FakePreferences(file.toMutableMap())

        override fun getAll(): MutableMap<String, *> = memory.toMutableMap()
        override fun getString(key: String, defValue: String?) = memory[key] as String? ?: defValue
        override fun getInt(key: String, defValue: Int) = memory[key] as Int? ?: defValue
        override fun getLong(key: String, defValue: Long) = memory[key] as Long? ?: defValue
        override fun contains(key: String) = key in memory
        override fun edit(): SharedPreferences.Editor = Editor()

        override fun getStringSet(key: String, defValues: MutableSet<String>?) = unused()
        override fun getFloat(key: String, defValue: Float) = unused()
        override fun getBoolean(key: String, defValue: Boolean) = unused()
        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?
        ) = unused()
        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?
        ) = unused()

        private fun unused(): Nothing = throw UnsupportedOperationException()

        private inner class Editor : SharedPreferences.Editor {
            private val changes = mutableMapOf<String, Any?>()
            private var cleared = false

            private fun change(key: String, value: Any?) = apply { changes[key] = value }

            override fun putString(key: String, value: String?) = change(key, value)
            override fun putInt(key: String, value: Int) = change(key, value)
            override fun putLong(key: String, value: Long) = change(key, value)
            override fun remove(key: String) = change(key, null)

            override fun putStringSet(key: String, values: MutableSet<String>?) = unused()
            override fun putFloat(key: String, value: Float) = unused()
            override fun putBoolean(key: String, value: Boolean) = unused()

            /** Applies before the other changes of this edit, whatever the order of the calls. */
            override fun clear() = apply { cleared = true }

            override fun commit(): Boolean {
                if (cleared) memory.clear()
                for ((key, value) in changes) {
                    if (value == null) memory.remove(key) else memory[key] = value
                }
                if (failCommits) return false
                file.clear()
                file.putAll(memory)
                return true
            }

            override fun apply() {
                commit()
            }
        }
    }

    private companion object {
        const val DAY_MS = 86_400_000L
        const val GENERATION = "active_generation"
        const val PENDING = "pending_alias"
        const val FIRST_ALIAS = "${DeviceIdentity.ALIAS_PREFIX}0"
        const val SECOND_ALIAS = "${DeviceIdentity.ALIAS_PREFIX}1"
        const val THIRD_ALIAS = "${DeviceIdentity.ALIAS_PREFIX}2"
    }
}
