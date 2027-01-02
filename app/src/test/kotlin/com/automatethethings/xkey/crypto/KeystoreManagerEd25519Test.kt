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

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.settings.InMemorySharedPreferences
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.spyk
import com.automatethethings.xkey.testing.releaseMocks
import io.mockk.verify
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec

/** Ed25519 general keys come from the Android Keystore on API 33+ and from nowhere else. */
class KeystoreManagerEd25519Test {

    private val keyStore = mockk<KeyStore>(relaxed = true)
    private val context = mockk<Context>(relaxed = true)
    private val requestedSpecs = mutableListOf<AlgorithmParameterSpec>()
    private val generator = mockk<KeyPairGenerator>(relaxed = true)
    // The stand-in Keystore pair is made before KeyPairGenerator is mocked, so no call is recorded for it.
    private val standInPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    // The shared-id pairs are made here for the same reason: a call through the static mock can be refused.
    private val legacyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    private val credentialPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    private val stalePair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    @Before
    fun setUp() {
        PqcSoftwareKeyStore.clearSharedForTest()
        mockkStatic(Log::class)
        every { Log.d(any(), any<String>()) } returns 0
        every { Log.i(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>()) } returns 0
        every { Log.w(any(), any<String>(), any()) } returns 0
        every { Log.e(any(), any<String>()) } returns 0
        every { Log.e(any(), any<String>(), any()) } returns 0

        every { context.applicationContext } returns context
        every { context.filesDir } returns java.nio.file.Files.createTempDirectory("xkey-files").toFile().apply { deleteOnExit() }
        every { keyStore.containsAlias(any()) } returns false
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        mockkObject(AuditLogger)
        every { AuditLogger.logKeyCreated(any(), any(), any(), any(), any()) } returns Unit
        every { AuditLogger.logKeyDeleted(any(), any(), any()) } returns Unit

        mockkConstructor(KeyGenParameterSpec.Builder::class)
        val builder = { b: Any? -> b as KeyGenParameterSpec.Builder }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setAlgorithmParameterSpec(any()) } answers {
            requestedSpecs += firstArg<AlgorithmParameterSpec>()
            builder(self)
        }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setKeySize(any()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setDigests(*anyVararg()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setUserAuthenticationRequired(any()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setUserAuthenticationParameters(any(), any()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setIsStrongBoxBacked(any()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().setAttestationChallenge(any()) } answers { builder(self) }
        every { anyConstructed<KeyGenParameterSpec.Builder>().build() } returns mockk()

        every { generator.initialize(any<AlgorithmParameterSpec>()) } returns Unit
        every { generator.generateKeyPair() } returns standInPair
        mockkStatic(KeyPairGenerator::class)
        every { KeyPairGenerator.getInstance(any<String>(), "AndroidKeyStore") } returns generator
    }

    @After
    fun tearDown() {
        PqcSoftwareKeyStore.clearSharedForTest()
        releaseMocks()
    }

    /** A manager on [sdk] whose legacy software Ed25519 store is [prefs]. */
    private fun manager(sdk: Int, prefs: InMemorySharedPreferences = InMemorySharedPreferences()): KeystoreManager {
        val manager = spyk(KeystoreManager(context, sdkInt = sdk, pqcStore = noPqcKeys()))
        every { manager.softwareEd25519Supported() } returns (sdk >= 33)
        every { manager.ed25519Prefs() } returns prefs
        return manager
    }

    @Test
    fun `EdDSA on API 33+ is an AndroidKeyStore EC generator with the ed25519 spec and returns SPKI DER`() = runBlocking {
        val prefs = InMemorySharedPreferences()
        val der = manager(34, prefs).generateKeyForAlgorithm("k", "EdDSA", -1, true)

        verify { KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") }
        verify(exactly = 0) { KeyPairGenerator.getInstance("Ed25519") }
        assertEquals(listOf("ed25519"), requestedSpecs.map { (it as ECGenParameterSpec).name })
        verify(exactly = 0) { anyConstructed<KeyGenParameterSpec.Builder>().setIsStrongBoxBacked(true) }
        val key = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(der))
        assertEquals("X.509", key.format)
        assertTrue("no software key is written", prefs.all.isEmpty())
    }

    @Test
    fun `the UI name Ed25519 makes the same Keystore key`() = runBlocking {
        val prefs = InMemorySharedPreferences()
        manager(34, prefs).generateKeyForAlgorithm("k", "Ed25519", -1, false)

        verify { KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") }
        assertEquals(listOf("ed25519"), requestedSpecs.map { (it as ECGenParameterSpec).name })
        assertTrue(prefs.all.isEmpty())
    }

    @Test
    fun `EdDSA on API 32 is refused as an unsupported algorithm and makes no key`() {
        assertThrows(UnsupportedAlgorithmException::class.java) {
            runBlocking { manager(32).generateKeyForAlgorithm("k", "EdDSA", -1, false) }
        }
        verify(exactly = 0) { generator.generateKeyPair() }
    }

    @Test
    fun `a legacy software Ed25519 key holding the id is not overwritten by a new key`() {
        val prefs = InMemorySharedPreferences()
        prefs.edit().putString("xkey_key_ed", "encoded-private-key").commit()

        assertThrows(KeyGenerationException::class.java) {
            runBlocking { manager(34, prefs).generateKeyForAlgorithm("ed", "EdDSA", -1, false) }
        }
        verify(exactly = 0) { generator.generateKeyPair() }
        assertTrue(prefs.contains("xkey_key_ed"))
    }

    @Test
    fun `a legacy software Ed25519 key is listed software and its delete removes the prefs entry`() {
        val prefs = InMemorySharedPreferences()
        prefs.edit().putString("xkey_key_ed", "encoded-private-key").commit()
        val manager = manager(34, prefs)

        assertTrue(manager.hasSoftwareEd25519Key("xkey_key_ed"))
        assertEquals(KeySecurityLevel.SOFTWARE, manager.generalKeySecurityLevel("ed"))
        assertTrue(manager.deleteGeneralKey("ed"))
        assertFalse(prefs.contains("xkey_key_ed"))
        assertNull(manager.resolveKeystoreAlias("ed", UserKeyKind.GENERAL))
    }

    /**
     * A manager on API 34 whose Keystore holds a credential under "ed" with
     * [credentialDer] and whose software store holds the legacy general key
     * [legacy] under the same id, as the PKCS#8 entry older builds wrote.
     */
    private fun sharedIdManager(prefs: InMemorySharedPreferences, legacy: java.security.KeyPair, credentialDer: ByteArray): KeystoreManager {
        mockkStatic(android.util.Base64::class)
        every { android.util.Base64.decode(any<String>(), any()) } answers { java.util.Base64.getDecoder().decode(firstArg<String>()) }
        prefs.edit().putString("xkey_key_ed", java.util.Base64.getEncoder().encodeToString(legacy.private.encoded)).commit()
        val manager = manager(34, prefs)
        every { manager.getPublicKeyDER("ed", UserKeyKind.CREDENTIAL, any()) } returns credentialDer
        every { manager.getPublicKeyDER("ed", UserKeyKind.GENERAL, any()) } returns null
        every { manager.getRecordedPublicKeyDER("ed", UserKeyKind.CREDENTIAL) } returns credentialDer
        every { manager.getRecordedPublicKeyDER("ed", UserKeyKind.GENERAL) } returns null
        every { manager.getCOSEPublicKey("ed", any()) } returns null
        return manager
    }

    private val sharedIdGeneration = setOf("keystore:xkey_credential_ed", "ed25519:xkey_key_ed")

    /**
     * PR #400 review (P1): a stale row, a replacement credential and an
     * unrelated legacy Ed25519 key share an id, and the row's key is
     * neither's. The row is no key's: the delete is refused, and the legacy
     * key is not taken for the row's because the credential's key differs.
     */
    @Test
    fun `a row matching neither the credential nor the legacy Ed25519 key under its id is refused`() {
        val prefs = InMemorySharedPreferences()
        val legacy = legacyPair
        val credential = credentialPair
        val stale = stalePair
        val manager = sharedIdManager(prefs, legacy, credential.public.encoded)

        assertThrows(KeyOwnershipUnknownException::class.java) {
            manager.rowKeyKind("ed", "signing", { RowPublicKey(stale.public.encoded, null) }, sharedIdGeneration)
        }
        assertTrue("the unrelated legacy key is gone", prefs.contains("xkey_key_ed"))
    }

    /** The same shared id: a row whose key is the legacy Ed25519 key's is that key's, read from its stored public half. */
    @Test
    fun `a row matching the legacy Ed25519 key under a shared id is the general key's`() {
        val prefs = InMemorySharedPreferences()
        val legacy = legacyPair
        val credential = credentialPair
        val manager = sharedIdManager(prefs, legacy, credential.public.encoded)

        assertEquals(
            UserKeyKind.GENERAL,
            manager.rowKeyKind("ed", "signing", { RowPublicKey(legacy.public.encoded, null) }, sharedIdGeneration)
        )
        assertEquals(
            UserKeyKind.CREDENTIAL,
            manager.rowKeyKind("ed", "fido2", { RowPublicKey(credential.public.encoded, null) }, sharedIdGeneration)
        )
    }

    @Test
    fun `EdDSA and Ed25519 sign with the JCA Ed25519 signature`() {
        assertEquals("Ed25519", KeystoreManager.jcaSignatureAlgorithm("EdDSA"))
        assertEquals("Ed25519", KeystoreManager.jcaSignatureAlgorithm("Ed25519"))
    }

    /**
     * PR #400 review 2 (P1): a Keystore Ed25519 private key names its
     * algorithm "EdDSA", for which AndroidKeyStore has no KeyFactory; its
     * KeyInfo is read through the EC factory, as PivKeyManager reads it. A
     * failed read would make generation drop the key and the sign skip its
     * CryptoObject.
     */
    @Test
    fun `a Keystore Ed25519 key's KeyInfo is read through the EC KeyFactory`() {
        val alias = "xkey_key_ed"
        val key = mockk<java.security.PrivateKey>(relaxed = true)
        every { key.algorithm } returns "EdDSA"
        every { keyStore.containsAlias(alias) } returns true
        every { keyStore.getKey(alias, null) } returns key
        val info = mockk<android.security.keystore.KeyInfo>(relaxed = true)
        every { info.isUserAuthenticationRequired } returns true
        every { info.userAuthenticationValidityDurationSeconds } returns 0
        every { info.isInsideSecureHardware } returns true
        val ecFactory = mockk<KeyFactory>(relaxed = true)
        every { ecFactory.getKeySpec(key, android.security.keystore.KeyInfo::class.java) } returns info
        mockkStatic(KeyFactory::class)
        every { KeyFactory.getInstance("EdDSA", "AndroidKeyStore") } throws java.security.NoSuchAlgorithmException("EdDSA")
        every { KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") } returns ecFactory
        val manager = manager(34)

        assertTrue("an Ed25519 key's KeyInfo is unread", manager.isPerOperationKey(alias))
        org.junit.Assert.assertNotNull(manager.generalKeySecurityLevel("ed"))
    }

    /**
     * On an API 37 device a Keystore Ed25519 private key names its algorithm
     * by its OID, 1.3.101.112, not "EdDSA"; AndroidKeyStore has no KeyFactory
     * under that name either, so its KeyInfo is read through the EC factory
     * too. Before this, local.generateKey EdDSA discarded the key it made and
     * answered INTERNAL_ERROR (RequestHandlerErrorPathTest on the phone).
     */
    @Test
    fun `a Keystore Ed25519 key named by its OID has its KeyInfo read through the EC KeyFactory`() {
        val alias = "xkey_key_ed-oid"
        val key = mockk<java.security.PrivateKey>(relaxed = true)
        every { key.algorithm } returns "1.3.101.112"
        every { keyStore.containsAlias(alias) } returns true
        every { keyStore.getKey(alias, null) } returns key
        val info = mockk<android.security.keystore.KeyInfo>(relaxed = true)
        every { info.isUserAuthenticationRequired } returns true
        every { info.userAuthenticationValidityDurationSeconds } returns 0
        every { info.isInsideSecureHardware } returns true
        val ecFactory = mockk<KeyFactory>(relaxed = true)
        every { ecFactory.getKeySpec(key, android.security.keystore.KeyInfo::class.java) } returns info
        mockkStatic(KeyFactory::class)
        every { KeyFactory.getInstance("1.3.101.112", "AndroidKeyStore") } throws
            java.security.NoSuchAlgorithmException("no such algorithm: 1.3.101.112 for provider AndroidKeyStore")
        every { KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") } returns ecFactory
        val manager = manager(37)

        assertTrue("an OID-named Ed25519 key's KeyInfo is unread", manager.isPerOperationKey(alias))
        org.junit.Assert.assertNotNull(manager.generalKeySecurityLevel("ed-oid"))
    }

    /**
     * A manager whose Keystore holds the per-operation Ed25519 key
     * [approved] under [alias]: its certificate carries the approved public
     * key and its KeyInfo (read through the EC factory) needs the user for
     * every use. Only the Keystore edge is stubbed; the sign and its verify
     * run as they do on a phone.
     */
    private fun perOperationEd25519Manager(alias: String, approved: java.security.KeyPair): KeystoreManager {
        val handle = mockk<java.security.PrivateKey>(relaxed = true)
        every { handle.algorithm } returns "EdDSA"
        val certificate = mockk<java.security.cert.Certificate>(relaxed = true)
        every { certificate.publicKey } returns approved.public
        every { keyStore.containsAlias(alias) } returns true
        every { keyStore.getKey(alias, null) } returns handle
        every { keyStore.getCertificate(alias) } returns certificate
        val info = mockk<android.security.keystore.KeyInfo>(relaxed = true)
        every { info.isUserAuthenticationRequired } returns true
        every { info.userAuthenticationValidityDurationSeconds } returns 0
        val ecFactory = mockk<KeyFactory>(relaxed = true)
        every { ecFactory.getKeySpec(handle, android.security.keystore.KeyInfo::class.java) } returns info
        mockkStatic(KeyFactory::class)
        every { KeyFactory.getInstance("EdDSA", "AndroidKeyStore") } throws java.security.NoSuchAlgorithmException("EdDSA")
        every { KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") } returns ecFactory
        return manager(34)
    }

    /** The CryptoObject prompt's signature, made here by the software key [signer]. */
    private fun promptSigningWith(signer: java.security.KeyPair) = CryptoObjectSigner { _, jcaAlgorithm, data ->
        java.security.Signature.getInstance(jcaAlgorithm).run {
            initSign(signer.private)
            update(data)
            sign()
        }
    }

    /**
     * PR #400 review 3 (P1): a per-operation Ed25519 key signs through its
     * CryptoObject prompt, and the real signApproved verifies the result
     * under the approved key with Ed25519. The approved key's signature is
     * returned; another Ed25519 key's is refused.
     */
    @Test
    fun `signApproved verifies a per-operation Ed25519 signature under the approved key`() = runBlocking {
        val alias = "xkey_key_ed"
        val approved = credentialPair
        val other = stalePair
        val data = "challenge".toByteArray()
        val manager = perOperationEd25519Manager(alias, approved)
        val algorithm = KeystoreManager.jcaSignatureAlgorithm("EdDSA")

        val signature = manager.signApproved(alias, approved.public.encoded, data, algorithm, promptSigningWith(approved))
        val verifier = java.security.Signature.getInstance("Ed25519")
        verifier.initVerify(approved.public)
        verifier.update(data)
        assertTrue("the approved key's signature is returned", verifier.verify(signature))

        assertThrows(ApprovedKeyChangedException::class.java) {
            runBlocking { manager.signApproved(alias, approved.public.encoded, data, algorithm, promptSigningWith(other)) }
        }
        Unit
    }

    /**
     * Some Android versions have no provider that reads an X.509 Ed25519
     * public key. The check of a signature asks none for that algorithm, so a
     * valid signature is accepted there too, and every other one is refused.
     */
    @Test
    fun `an Ed25519 signature is checked without a platform provider`() {
        val message = "challenge".toByteArray()
        val own = signed("Ed25519", credentialPair, message)
        val other = signed("Ed25519", stalePair, message)
        val der = credentialPair.public.encoded
        mockkStatic(KeyFactory::class)
        every { KeyFactory.getInstance("Ed25519") } throws java.security.NoSuchAlgorithmException("Ed25519")
        mockkStatic(java.security.Signature::class)
        every { java.security.Signature.getInstance("Ed25519") } throws java.security.NoSuchAlgorithmException("Ed25519")
        val manager = manager(34)
        fun verifies(data: ByteArray, signature: ByteArray, key: ByteArray = der) =
            manager.verifiesUnder(key, "Ed25519", null, data, signature)

        assertTrue("the key's own signature is refused", verifies(message, own))
        assertFalse("another key's signature is accepted", verifies(message, other))
        assertFalse("the signature is accepted under another key", verifies(message, own, stalePair.public.encoded))
        assertFalse("a signature over other data is accepted", verifies("changed".toByteArray(), own))
        assertFalse("a cut signature is accepted", verifies(message, own.copyOf(own.size - 1)))
        assertFalse("an empty signature is accepted", verifies(message, ByteArray(0)))
        assertFalse("a lengthened signature is accepted", verifies(message, own + 0))
        assertFalse("a key that is no X.509 key is accepted", verifies(message, own, byteArrayOf(1, 2, 3)))
        assertFalse("an EC key is accepted as an Ed25519 key", verifies(message, own, EC_PAIR.public.encoded))
        verify(exactly = 0) { KeyFactory.getInstance("Ed25519") }
        verify(exactly = 0) { java.security.Signature.getInstance("Ed25519") }
    }

    @Test
    fun `RSA, EC and ML-DSA signatures are checked under their own key`() {
        val message = "challenge".toByteArray()
        val changed = "changed".toByteArray()
        val manager = manager(34)
        for ((algorithm, pair) in listOf("SHA256withRSA" to RSA_PAIR, "SHA256withECDSA" to EC_PAIR)) {
            val signature = signed(algorithm, pair, message)
            assertTrue(algorithm, manager.verifiesUnder(pair.public.encoded, algorithm, null, message, signature))
            assertFalse("$algorithm over other data", manager.verifiesUnder(pair.public.encoded, algorithm, null, changed, signature))
            assertFalse(
                "$algorithm under an Ed25519 key",
                manager.verifiesUnder(credentialPair.public.encoded, algorithm, null, message, signature)
            )
        }

        val set = MlDsaParameterSet.ML_DSA_44
        val mlDsa = org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator().apply {
            init(
                org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters(
                    java.security.SecureRandom(),
                    PqcSoftwareKeyStore.bcParameters(set)
                )
            )
        }.generateKeyPair()
        val spki = org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(mlDsa.public).encoded
        val signature = org.bouncycastle.crypto.signers.MLDSASigner().run {
            init(true, mlDsa.private)
            update(message, 0, message.size)
            generateSignature()
        }
        assertTrue("ML-DSA", manager.verifiesUnder(spki, "ML-DSA", set, message, signature))
        assertFalse("ML-DSA over other data", manager.verifiesUnder(spki, "ML-DSA", set, changed, signature))
    }

    private fun signed(algorithm: String, pair: java.security.KeyPair, data: ByteArray): ByteArray =
        java.security.Signature.getInstance(algorithm).run {
            initSign(pair.private)
            update(data)
            sign()
        }

    private companion object {
        // Made with the class, before any test mocks KeyPairGenerator.
        val RSA_PAIR: java.security.KeyPair =
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val EC_PAIR: java.security.KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    }
}
