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
package com.automatethethings.xkey.ca

import android.app.Application
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import androidx.test.core.app.ApplicationProvider
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyPairGeneratorSpi
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Two [DeviceIdentity] objects with different names share one Keystore and one
 * app, and neither touches the keys or the preferences of the other: not when
 * it makes a request, not when it replaces a credential, not when it resets.
 *
 * The device tests rely on this. They run inside the app, so the identity they
 * make and reset has names of its own.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class DeviceIdentityNamesTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private lateinit var app: DeviceIdentity
    private lateinit var other: DeviceIdentity

    @Before
    fun setUp() {
        AttestingKeyStore.install()
        app = DeviceIdentity(context)
        other = DeviceIdentity(context, OTHER_PREFIX, OTHER_PREFS)
    }

    @After
    fun tearDown() {
        AttestingKeyStore.remove()
    }

    @Test
    fun `the app's identity keeps its names`() {
        enrol(app)

        assertEquals("xkey_device_identity_", DeviceIdentity.ALIAS_PREFIX)
        assertEquals(setOf("${APP_PREFIX}0"), AttestingKeyStore.entries.keys)
        assertTrue(preferences(APP_PREFS).isNotEmpty())
    }

    @Test
    fun `an identity with other names leaves the app's keys and preferences alone`() {
        assertLeavesAlone(actor = other, bystander = app, APP_PREFIX, APP_PREFS)
        assertTrue("its own keys are gone", keysOf(OTHER_PREFIX).isEmpty())
        assertTrue("its own preferences are gone", preferences(OTHER_PREFS).isEmpty())
    }

    @Test
    fun `the app's identity leaves the keys and preferences of other names alone`() {
        assertLeavesAlone(actor = app, bystander = other, OTHER_PREFIX, OTHER_PREFS)
        assertTrue("its own keys are gone", keysOf(APP_PREFIX).isEmpty())
        assertTrue("its own preferences are gone", preferences(APP_PREFS).isEmpty())
    }

    @Test
    fun `an identity with other names does not see the app's enrolment`() {
        enrol(app)

        assertFalse(other.isEnrolled())
        assertNull(other.activeAlias())
        assertNull(other.credential())

        enrol(other)
        assertEquals("generations are counted apart", "${OTHER_PREFIX}0", other.activeAlias())
    }

    @Test
    fun `a prefix that takes in the app's keys, or lies among them, is refused`() {
        for (prefix in listOf("", "xkey_", "xkey_device_identity", "${APP_PREFIX}test_")) {
            assertThrows("prefix '$prefix'", IllegalArgumentException::class.java) {
                DeviceIdentity(context, prefix, OTHER_PREFS)
            }
        }
    }

    @Test
    fun `other names for only the keys or only the preferences are refused`() {
        assertThrows(IllegalArgumentException::class.java) { DeviceIdentity(context, OTHER_PREFIX, APP_PREFS) }
        assertThrows(IllegalArgumentException::class.java) { DeviceIdentity(context, APP_PREFIX, OTHER_PREFS) }
    }

    /**
     * Enrols [bystander] and leaves it a request waiting, then has [actor]
     * make, replace, abandon and reset, and compares what [bystander] holds
     * under [prefix] and in [prefs] after each step.
     */
    private fun assertLeavesAlone(actor: DeviceIdentity, bystander: DeviceIdentity, prefix: String, prefs: String) {
        val credential = enrol(bystander)
        bystander.createEnrollmentRequest("waiting".toByteArray())
        val keys = keysOf(prefix)
        val values = preferences(prefs)
        assertEquals("precondition: a live key and a waiting one", 2, keys.size)

        fun assertUntouched(step: String) {
            assertEquals("keys after $step", keys, keysOf(prefix))
            assertEquals("preferences after $step", values, preferences(prefs))
            assertTrue("enrolled after $step", bystander.isEnrolled())
            assertEquals("credential after $step", credential, bystander.credential())
        }

        enrol(actor)
        assertUntouched("a first enrolment")
        enrol(actor)
        assertUntouched("a renewal")
        actor.createEnrollmentRequest("abandoned".toByteArray())
        assertUntouched("a request")
        actor.reset()
        assertUntouched("a reset")
        assertFalse("the reset took effect", actor.isEnrolled())
    }

    private fun enrol(identity: DeviceIdentity): X509Certificate {
        val csr = PKCS10CertificationRequest(identity.createEnrollmentRequest("challenge".toByteArray()).csr)
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(csr.subjectPublicKeyInfo.encoded))
        return AttestingKeyStore.certify(key, "CN=Test CA", AttestingKeyStore.softwareKeyPair())
            .also { identity.storeCredential(it) }
    }

    /** The Keystore entries under [prefix], by alias; an entry made again is not equal to the old one. */
    private fun keysOf(prefix: String): Map<String, KeyStore.PrivateKeyEntry> =
        AttestingKeyStore.entries.filterKeys { it.startsWith(prefix) }

    private fun preferences(name: String): Map<String, *> =
        context.getSharedPreferences(name, Context.MODE_PRIVATE).all.toMap()

    private companion object {
        // Written out: these name what an installed app has stored.
        const val APP_PREFIX = "xkey_device_identity_"
        const val APP_PREFS = "xkey_device_identity"
        const val OTHER_PREFIX = "names_test_identity_"
        const val OTHER_PREFS = "names_test_identity"
    }
}

/**
 * An AndroidKeyStore provider in software whose EC keys carry a two-certificate
 * chain, as a phone's attested keys do. [entries] is the whole Keystore.
 */
internal object AttestingKeyStore {
    private const val NAME = "AndroidKeyStore"
    private const val DAY_MS = 86_400_000L
    private val bouncyCastle = BouncyCastleProvider()

    val entries: MutableMap<String, KeyStore.PrivateKeyEntry> = ConcurrentHashMap()

    /** Starts empty, in place of whatever provider another test left. */
    fun install() {
        remove()
        Security.addProvider(SoftwareProvider())
    }

    fun remove() {
        Security.removeProvider(NAME)
        entries.clear()
    }

    fun softwareKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC", bouncyCastle)
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    /** A certificate over [key] that [signer] signs in the name of [issuer]. */
    fun certify(key: PublicKey, issuer: String, signer: KeyPair): X509Certificate {
        val now = System.currentTimeMillis()
        val holder = JcaX509v3CertificateBuilder(
            X500Name(issuer),
            BigInteger.valueOf(System.nanoTime()),
            Date(now - DAY_MS),
            Date(now + DAY_MS),
            X500Name("CN=Phone"),
            key
        ).build(JcaContentSignerBuilder("SHA256withECDSA").build(signer.private))
        return JcaX509CertificateConverter().getCertificate(holder)
    }

    class SoftwareProvider : Provider(NAME, 1.0, "Software AndroidKeyStore with certificate chains") {
        init {
            put("KeyStore.$NAME", Store::class.java.name)
            put("KeyPairGenerator.EC", EcGenerator::class.java.name)
        }
    }

    class Store : KeyStoreSpi() {
        override fun engineGetEntry(alias: String, protParam: KeyStore.ProtectionParameter?): KeyStore.Entry? =
            entries[alias]
        override fun engineGetKey(alias: String, password: CharArray?): Key? = entries[alias]?.privateKey
        override fun engineGetCertificateChain(alias: String): Array<Certificate>? = entries[alias]?.certificateChain
        override fun engineGetCertificate(alias: String): Certificate? = entries[alias]?.certificate
        override fun engineGetCreationDate(alias: String): Date? = if (alias in entries) Date(0) else null
        override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<Certificate>?) =
            throw UnsupportedOperationException()
        override fun engineSetKeyEntry(alias: String, key: ByteArray, chain: Array<Certificate>?) =
            throw UnsupportedOperationException()
        override fun engineSetCertificateEntry(alias: String, cert: Certificate) =
            throw UnsupportedOperationException()
        override fun engineDeleteEntry(alias: String) {
            entries.remove(alias)
        }
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys.toList())
        override fun engineContainsAlias(alias: String): Boolean = alias in entries
        override fun engineSize(): Int = entries.size
        override fun engineIsKeyEntry(alias: String): Boolean = alias in entries
        override fun engineIsCertificateEntry(alias: String): Boolean = false
        override fun engineGetCertificateAlias(cert: Certificate): String? = null
        override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    }

    class EcGenerator : KeyPairGeneratorSpi() {
        private lateinit var spec: KeyGenParameterSpec

        override fun initialize(keysize: Int, random: SecureRandom?) = throw UnsupportedOperationException()
        override fun initialize(params: AlgorithmParameterSpec, random: SecureRandom?) {
            spec = params as KeyGenParameterSpec
        }
        override fun generateKeyPair(): KeyPair {
            val pair = softwareKeyPair()
            val root = softwareKeyPair()
            val chain = arrayOf<Certificate>(
                certify(pair.public, "CN=Attestation Root", root),
                certify(root.public, "CN=Attestation Root", root)
            )
            entries[spec.keystoreAlias] = KeyStore.PrivateKeyEntry(pair.private, chain)
            return pair
        }
    }
}
