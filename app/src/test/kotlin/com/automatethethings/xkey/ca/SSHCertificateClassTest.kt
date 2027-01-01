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
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.automatethethings.xkey.audit.AuditLogger
import com.automatethethings.xkey.crypto.AlgorithmClass
import com.automatethethings.xkey.crypto.FormatAlgorithm
import com.automatethethings.xkey.crypto.KeyDeletionException
import com.automatethethings.xkey.crypto.KeyInfoUnavailableException
import com.automatethethings.xkey.crypto.SSHCertificateEncoder
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.enterprise.PolicyLockedException
import com.automatethethings.xkey.enterprise.appliedPolicy
import com.automatethethings.xkey.enterprise.enterprisePolicyFlow
import com.automatethethings.xkey.password.VaultFiles
import com.automatethethings.xkey.policy.PhonePolicy
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.verify
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.security.spec.InvalidKeySpecException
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
    private val spareKeys = ArrayDeque(List(5) { ecKeys() })

    /** The entries of the Keystore, by alias. */
    private val entries = ConcurrentHashMap<String, KeyPair>()

    /** The aliases whose entry has a key and no certificate. */
    private val withoutCertificate = mutableSetOf<String>()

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
        every { keyStore.deleteEntry(any()) } answers { remove(firstArg()) }
        every { keyStore.getCertificate(any()) } answers { certificate(firstArg()) }
        mockkStatic(KeyStore::class)
        every { KeyStore.getInstance("AndroidKeyStore") } returns keyStore

        entries[AndroidCA.INTERMEDIATE_CA_ALIAS] = ecKeys()
        mockkStatic(KeyPairGenerator::class)
        every {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        } answers { generator() }

        mockkStatic(KeyFactory::class)
        every { KeyFactory.getInstance("EC", "AndroidKeyStore") } returns mockk {
            every { getKeySpec(any(), KeyInfo::class.java) } answers {
                val level = reportedLevel()
                mockk<KeyInfo> {
                    // Before API 31 there is no such getter.
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) every { securityLevel } returns level
                    @Suppress("DEPRECATION")
                    every { isInsideSecureHardware } returns (
                        level != KeyProperties.SECURITY_LEVEL_SOFTWARE &&
                            level != KeyProperties.SECURITY_LEVEL_UNKNOWN
                        )
                }
            }
        }

        mockkObject(AuditLogger)
        every { AuditLogger.logPolicyDenied(any(), any(), any(), any(), any(), any()) } just Runs

        authority = newAuthority()
    }

    /** What the Keystore answers when it is asked for the level of a key. */
    private var reportedLevel: () -> Int = { KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT }

    /** The enterprise policy of the phone. */
    private var policy: EffectivePolicy = EffectivePolicy.None

    /** An authority under [policy]. */
    private fun newAuthority() = SSHCertificateAuthority(context, EnterprisePolicyGate(flow { emit(policy) }))

    private val context: Context = RuntimeEnvironment.getApplication()

    /** The record of the authority's own key. */
    private val record = File(context.noBackupFilesDir, "xkey_ssh_ca")

    /** Where a new record is written before it takes the place of the old one. */
    private val unfinished = File(context.noBackupFilesDir, "xkey_ssh_ca.new")

    /** What is under the name of the record: null for nothing, or what tells it from anything else. */
    private fun recorded(): String? = when {
        Files.isSymbolicLink(record.toPath()) -> "a link to ${Files.readSymbolicLink(record.toPath())}"
        record.isDirectory -> "a directory"
        record.exists() -> record.readText()
        else -> null
    }

    /** What the record says of [key] once it was made. */
    private fun ready(key: PublicKey): String = "ready ${Base64.getEncoder().encodeToString(key.encoded)}\n"

    /** Lets no record be written from now on: a directory with a file in it is in the way. */
    private fun blockRecord() = assertTrue(File(unfinished, "file").mkdirs())

    /** Lets a record be written again. */
    private fun unblockRecord() = assertTrue(unfinished.deleteRecursively())

    /** The certificate of the entry [alias], or null when it has none. */
    private fun certificate(alias: String): Certificate? =
        entries[alias]?.takeIf { alias !in withoutCertificate }?.let { keys ->
            mockk<Certificate> { every { publicKey } returns keys.public }
        }

    private fun remove(alias: String) {
        entries.remove(alias)
        withoutCertificate -= alias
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
                newAuthority()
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

    @Test
    fun `a key that signed and is reported absent by both lookups is an error and is kept`() = runBlocking {
        issueUser()
        val own = entries.getValue("xkey_ssh_ca")
        every { keyStore.getKey("xkey_ssh_ca", any()) } returns null
        every { keyStore.containsAlias("xkey_ssh_ca") } returns false

        val failure = runCatching { issueUser() }.exceptionOrNull()

        assertTrue("$failure", failure is IllegalStateException)
        assertSame("the key is not the one that signed", own, entries["xkey_ssh_ca"])
        assertEquals("a second key was made", 1, specs.size)
        verify(exactly = 0) { keyStore.deleteEntry(any()) }
    }

    /** Asserts that an issuance fails and that it makes, deletes and changes no key. */
    private suspend fun assertRefusedAndNothingChanged() {
        val key = entries["xkey_ssh_ca"]
        val before = recorded()
        val made = specs.size

        val failure = runCatching { issueUser() }.exceptionOrNull()

        assertTrue("$failure", failure is Exception)
        assertSame(key, entries["xkey_ssh_ca"])
        assertEquals(before, recorded())
        assertEquals("a key was made", made, specs.size)
        verify(exactly = 0) { keyStore.deleteEntry(any()) }
    }

    @Test
    fun `a key that signed and has no certificate any more is an error and is kept`() = runBlocking {
        issueUser()
        withoutCertificate += "xkey_ssh_ca"
        assertRefusedAndNothingChanged()
    }

    @Test
    fun `a key that signed and cannot be read any more is an error and is kept`() = runBlocking {
        issueUser()
        every { keyStore.getKey("xkey_ssh_ca", any()) } throws UnrecoverableKeyException("unreadable")
        assertRefusedAndNothingChanged()
    }

    @Test
    fun `another key in place of the one that signed is an error and is kept`() = runBlocking {
        issueUser()
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        assertRefusedAndNothingChanged()
    }

    @Test
    fun `a key from before the record is taken as it is and is not made again`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock

        assertSignedBy(ecKeysBeforeMock.public, issueUser())

        assertEquals(ready(ecKeysBeforeMock.public), recorded())
        assertTrue(specs.isEmpty())
        entries.remove("xkey_ssh_ca")
        assertRefusedAndNothingChanged()
    }

    /** Keys the authority does not make: another curve, one of the same size, and another algorithm. */
    private val otherKeys: Map<String, KeyPair> = mapOf(
        "P-384" to KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair(),
        "secp256k1" to KeyPairGenerator.getInstance("EC", BouncyCastleProvider())
            .apply { initialize(ECGenParameterSpec("secp256k1")) }.generateKeyPair(),
        "RSA" to KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    )

    @Test
    fun `a key from before the record that is no P-256 key is refused and kept`() = runBlocking {
        // The Keystore tells the level of an RSA key too.
        val keyInfo = KeyFactory.getInstance("EC", "AndroidKeyStore")
        every { KeyFactory.getInstance("RSA", "AndroidKeyStore") } returns keyInfo
        for ((name, key) in otherKeys) {
            entries["xkey_ssh_ca"] = key
            try {
                assertRefusedAndNothingChanged()
                assertNull(recorded())
            } catch (e: AssertionError) {
                throw AssertionError("a key that is $name", e)
            }
        }
    }

    @Test
    fun `a made key on another curve is refused and deleted`() = runBlocking<Unit> {
        spareKeys.addFirst(otherKeys.getValue("P-384"))
        assertMadeKeyRefused<IllegalStateException>(true)
    }

    @Test
    fun `a key from before the record without a certificate is an error and is kept`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        withoutCertificate += "xkey_ssh_ca"
        assertRefusedAndNothingChanged()
    }

    @Test
    fun `a key from before the record is kept when its record cannot be stored`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        blockRecord()
        assertRefusedAndNothingChanged()

        unblockRecord()
        assertSignedBy(ecKeysBeforeMock.public, issueUser())
    }

    // --- a damaged record ---------------------------------------------

    /** Files under the name of the record that are not a complete record. */
    private val damagedFiles: Map<String, String> = ready(ecKeysBeforeMock.public).let { whole ->
        mapOf(
            "empty" to "",
            "no state" to "\n",
            "no state before the key" to whole.removePrefix("ready"),
            "an unknown state" to "other\n",
            "an unknown state with a key" to whole.replace("ready", "other"),
            "ready without a key" to "ready\n",
            "ready with an empty key" to "ready \n",
            "ready with no Base64" to "ready ***\n",
            "making, cut short" to "maki",
            "making, without its end" to "making",
            "removing, without its end" to "removing",
            "ready, cut short in the state" to whole.take(3),
            "ready, cut short in the key" to whole.take(whole.length / 2),
            "ready, without its end" to whole.dropLast(1),
            "more after the record" to whole + "making\n"
        )
    }

    /** Puts each damaged file under the name of the record in turn, with and without a key, and runs [check]. */
    private suspend fun withEachDamagedRecord(check: suspend (name: String) -> Unit) {
        for ((name, content) in damagedFiles) {
            for (key in listOf(null, ecKeysBeforeMock)) {
                entries.remove("xkey_ssh_ca")
                key?.let { entries["xkey_ssh_ca"] = it }
                record.writeText(content)
                try {
                    check(name)
                } catch (e: AssertionError) {
                    throw AssertionError("a record that is damaged ($name), with key: ${key != null}", e)
                }
            }
        }
    }

    @Test
    fun `a damaged record is an error, and nothing is made, adopted or deleted`() = runBlocking {
        withEachDamagedRecord { assertRefusedAndNothingChanged() }
    }

    @Test
    fun `a record that cannot be opened is an error, not a missing one`() = runBlocking {
        for (key in listOf(null, ecKeysBeforeMock)) {
            key?.let { entries["xkey_ssh_ca"] = it }
            // A link to itself cannot be opened by any user, and File.exists() says there is none.
            Files.createSymbolicLink(record.toPath(), record.toPath().fileName)
            assertFalse(record.exists())
            assertRefusedAndNothingChanged()
            Files.delete(record.toPath())

            assertTrue(record.mkdir())
            assertRefusedAndNothingChanged()
            assertTrue(record.delete())
        }
    }

    @Test
    fun `a reset removes a damaged record too, and the next issuance makes a key`() = runBlocking {
        withEachDamagedRecord {
            reset()
            assertNull(recorded())
            assertFalse(entries.containsKey("xkey_ssh_ca"))
        }
        Files.createSymbolicLink(record.toPath(), record.toPath().fileName)
        reset()
        assertNull(recorded())

        val issued = issueUser()
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    @Test
    fun `an unfinished file of a process that ended is not a record`() = runBlocking {
        unfinished.writeText(ready(ecKeysBeforeMock.public))
        val issued = issueUser()
        val own = entries.getValue("xkey_ssh_ca").public
        assertSignedBy(own, issued)
        assertEquals(1, specs.size)
        assertFalse("the unfinished file is left", unfinished.exists())

        // The old record stays the one that counts, and a reset takes both.
        unfinished.writeText("rea")
        assertSignedBy(own, issueHost())
        assertEquals(ready(own), recorded())
        reset()
        assertFalse("the unfinished file is left", unfinished.exists())
        assertNull(recorded())
    }

    // --- the record on the disk ---------------------------------------

    /** The syncs of the record's directory, with what the record said then, and the signatures, in order. */
    private val steps = CopyOnWriteArrayList<String>()

    /** Whether the sync of the record's directory fails, by what the record says then. */
    private var syncFails: (String?) -> Boolean = { false }

    /** Notes [steps] from now on, and lets a sync fail as [syncFails] says. */
    private fun watchDisk() {
        mockkObject(VaultFiles)
        every { VaultFiles.syncDirectory(context.noBackupFilesDir.toPath()) } answers {
            steps += "synced: ${recorded()}"
            if (syncFails(recorded())) throw IOException("no sync")
            callOriginal()
        }
        mockkObject(SSHCertificateEncoder)
        every { SSHCertificateEncoder.buildSignedCertificate(any(), any(), any()) } answers {
            steps += "signed"
            callOriginal()
        }
    }

    /** Asserts that an issuance fails and that nothing is signed. */
    private suspend fun assertNothingSigned() {
        val failure = runCatching { issueUser() }.exceptionOrNull()
        assertTrue("$failure", failure is Exception)
        assertFalse("$steps", "signed" in steps)
    }

    @Test
    fun `a key signs only after its ready record is in place and the directory is synced`() = runBlocking {
        watchDisk()
        issueUser()
        val ready = ready(entries.getValue("xkey_ssh_ca").public)
        assertEquals(listOf("synced: making\n", "synced: $ready", "signed"), steps.toList())

        // The process that stored the record may have ended before its sync.
        steps.clear()
        issueHost()
        assertEquals(listOf("synced: $ready", "signed"), steps.toList())
    }

    @Test
    fun `a key from before the record signs only after its record is synced`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        watchDisk()
        issueUser()
        assertEquals(listOf("synced: ${ready(ecKeysBeforeMock.public)}", "signed"), steps.toList())
    }

    @Test
    fun `a new key whose ready record is not synced signs nothing and is made again`() = runBlocking {
        watchDisk()
        syncFails = { it.orEmpty().startsWith("ready") }
        assertNothingSigned()
        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())

        syncFails = { false }
        val issued = issueUser()
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
        assertEquals(2, specs.size)
    }

    @Test
    fun `a new key signs nothing as long as no record can be synced`() = runBlocking {
        watchDisk()
        beforeGenerate = { syncFails = { true } }
        assertNothingSigned()
        val left = entries.getValue("xkey_ssh_ca")
        assertEquals("removing\n", recorded())

        assertNothingSigned()
        assertSame(left, entries["xkey_ssh_ca"])
        assertEquals(1, specs.size)

        syncFails = { false }
        assertMadeAgain("removing\n")
    }

    @Test
    fun `a key from before the record signs nothing until its record is synced, and is kept`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        watchDisk()
        syncFails = { true }
        // The first one stores the record, and the second one finds it.
        repeat(2) {
            assertNothingSigned()
            assertSame(ecKeysBeforeMock, entries["xkey_ssh_ca"])
            assertEquals(ready(ecKeysBeforeMock.public), recorded())
        }

        syncFails = { false }
        assertSignedBy(ecKeysBeforeMock.public, issueUser())
        assertTrue(specs.isEmpty())
    }

    @Test
    fun `no key is made before the record of its generation is synced`() = runBlocking {
        watchDisk()
        syncFails = { true }
        assertNothingSigned()
        assertTrue(specs.isEmpty())

        syncFails = { false }
        assertMadeAgain()
    }

    @Test
    fun `a reset syncs the record before it deletes the key and after it removed the record`() = runBlocking {
        issueUser()
        watchDisk()
        every { keyStore.deleteEntry("xkey_ssh_ca") } answers {
            steps += "deleted"
            remove("xkey_ssh_ca")
        }
        // Each step fails once, and the next reset goes on from there.
        syncFails = { it == "removing\n" }
        assertTrue(runCatching { reset() }.exceptionOrNull() is KeyDeletionException)
        assertTrue("the key was deleted", entries.containsKey("xkey_ssh_ca"))
        syncFails = { it == null }
        assertTrue(runCatching { reset() }.exceptionOrNull() is KeyDeletionException)

        steps.clear()
        syncFails = { false }
        reset()
        assertEquals(listOf("synced: removing\n", "deleted", "synced: null"), steps.toList())
        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())
    }

    // --- a link under a name of the record ----------------------------

    @Test
    fun `a link under the name of the record is an error, also when its target is missing`() = runBlocking {
        val target = File(context.noBackupFilesDir, "target")
        for (key in listOf(null, ecKeysBeforeMock)) {
            key?.let { entries["xkey_ssh_ca"] = it }
            for (content in listOf(null, ready(ecKeysBeforeMock.public))) {
                content?.let { target.writeText(it) }
                Files.createSymbolicLink(record.toPath(), target.toPath())
                assertRefusedAndNothingChanged()
                assertEquals(content, target.takeIf { it.exists() }?.readText())
                Files.delete(record.toPath())
                target.delete()
            }
        }
    }

    @Test
    fun `a reset removes a link under the name of the record and the key`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        Files.createSymbolicLink(record.toPath(), File(context.noBackupFilesDir, "missing").toPath())

        reset()

        assertNull(recorded())
        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertEquals(emptyList<String>(), context.noBackupFilesDir.list().orEmpty().toList())
    }

    @Test
    fun `a link under the name of the unfinished file is replaced and not followed`() = runBlocking {
        val target = File(context.noBackupFilesDir, "target")
        for (content in listOf(null, "of another file")) {
            content?.let { target.writeText(it) }
            Files.createSymbolicLink(unfinished.toPath(), target.toPath())

            val issued = issueUser()

            val own = entries.getValue("xkey_ssh_ca").public
            assertSignedBy(own, issued)
            assertEquals(ready(own), recorded())
            assertEquals(content, target.takeIf { it.exists() }?.readText())
            assertFalse("the link is left", Files.isSymbolicLink(unfinished.toPath()))
            reset()
        }
    }

    // --- a generation that was cut off --------------------------------

    /** Asserts that an issuance goes on by itself, with a new key, from the [state] a dead process left. */
    private suspend fun assertMadeAgain(state: String = "making\n") {
        record.writeText(state)
        val left = entries["xkey_ssh_ca"]
        val before = specs.size
        beforeGenerate = { assertFalse("the entry is left", entries.containsKey("xkey_ssh_ca")) }

        val issued = issueUser()

        val made = entries.getValue("xkey_ssh_ca")
        assertNotSame(left, made)
        assertSignedBy(made.public, issued)
        assertEquals(before + 1, specs.size)
        assertEquals(ready(made.public), recorded())
        assertSignedBy(made.public, issueHost())
        assertEquals(before + 1, specs.size)
    }

    @Test
    fun `a process that ended before the key was made does not stop the next issuance`() = runBlocking {
        assertMadeAgain()
    }

    @Test
    fun `a process that ended before the key had its certificate does not stop the next issuance`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        withoutCertificate += "xkey_ssh_ca"
        assertMadeAgain()
    }

    @Test
    fun `a process that ended before the key was marked ready does not stop the next issuance`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        assertMadeAgain()
    }

    @Test
    fun `a process that ended while it marked the key ready does not stop the next issuance`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        unfinished.writeText(ready(ecKeysBeforeMock.public).dropLast(9))
        assertMadeAgain()
    }

    @Test
    fun `the record says making while the key is made and names the key after it`() = runBlocking {
        val during = mutableListOf<String?>()
        beforeGenerate = { during += recorded() }

        issueUser()

        assertEquals(listOf<String?>("making\n"), during)
        assertEquals(ready(entries.getValue("xkey_ssh_ca").public), recorded())
    }

    @Test
    fun `a record that cannot be stored stops before the key is made`() = runBlocking {
        blockRecord()
        assertRefusedAndNothingChanged()
        assertTrue(specs.isEmpty())

        unblockRecord()
        assertSignedBy(issueUser().let { entries.getValue("xkey_ssh_ca").public }, issueHost())
    }

    @Test
    fun `a key that cannot be marked ready is removed and made again`() = runBlocking {
        beforeGenerate = { blockRecord() }
        assertNotNull(runCatching { issueUser() }.exceptionOrNull())
        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())

        beforeGenerate = {}
        unblockRecord()
        val issued = issueUser()
        assertEquals(2, specs.size)
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    @Test
    fun `a failed generation whose entry cannot be removed is still marked making`() = runBlocking {
        withoutCertificate += "xkey_ssh_ca"
        every { keyStore.deleteEntry("xkey_ssh_ca") } throws KeyStoreException("entry is busy")

        val failure = runCatching { issueUser() }.exceptionOrNull()

        assertTrue("$failure", failure is IllegalStateException)
        // A coroutine can hand on a copy of the exception, with the thrown one as its cause.
        val suppressed = generateSequence(failure) { it.cause }.flatMap { it.suppressed.asSequence() }
        assertTrue(suppressed.any { it is KeyStoreException })
        assertEquals("making\n", recorded())
        assertTrue("the entry must go first", runCatching { issueUser() }.exceptionOrNull() is KeyStoreException)
        assertEquals(1, specs.size)

        every { keyStore.deleteEntry("xkey_ssh_ca") } answers { remove("xkey_ssh_ca") }
        val issued = issueUser()
        assertEquals(2, specs.size)
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    @Test
    fun `a generation that fails everywhere leaves nothing and is tried again`() = runBlocking {
        beforeGenerate = { spec ->
            entries[spec.keystoreAlias] = ecKeysBeforeMock
            throw ProviderException("no key")
        }
        assertTrue(runCatching { issueUser() }.exceptionOrNull() is ProviderException)
        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())

        beforeGenerate = {}
        val issued = issueUser()
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    // --- the security level -------------------------------------------

    /** Asserts that the first issuance fails with an [E], and that only the key it made is deleted. */
    private suspend inline fun <reified E : Exception> assertMadeKeyRefused(vararg strongBoxAttempts: Boolean): E {
        val failure = runCatching { issueUser() }.exceptionOrNull()

        assertTrue("$failure", failure is E)
        assertEquals(strongBoxAttempts.toList(), specs.map { it.isStrongBoxBacked })
        assertEquals(setOf(AndroidCA.INTERMEDIATE_CA_ALIAS), entries.keys.toSet())
        assertNull(recorded())
        verify(exactly = 0) { keyStore.deleteEntry(neq("xkey_ssh_ca")) }
        return failure as E
    }

    @Test
    fun `a key in StrongBox or in the TEE signs`() = runBlocking {
        val hardware = listOf(
            KeyProperties.SECURITY_LEVEL_STRONGBOX,
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE
        )
        for (level in hardware) {
            reportedLevel = { level }
            val issued = listOf(issueUser(), issueHost())
            issued.forEach { assertSignedBy(entries.getValue("xkey_ssh_ca").public, it) }
            SSHCertificateAuthority.removeSigningKey(context, keyStore)
        }
        assertEquals(hardware.size, specs.size)
    }

    @Test
    fun `a software key of the StrongBox attempt is refused and deleted`() = runBlocking<Unit> {
        reportedLevel = { KeyProperties.SECURITY_LEVEL_SOFTWARE }
        assertMadeKeyRefused<IllegalStateException>(true)
    }

    @Test
    fun `a software key of the TEE attempt is refused and deleted`() = runBlocking<Unit> {
        beforeGenerate = { if (it.isStrongBoxBacked) throw StrongBoxUnavailableException() }
        reportedLevel = { KeyProperties.SECURITY_LEVEL_SOFTWARE }
        assertMadeKeyRefused<IllegalStateException>(true, false)
    }

    @Test
    fun `a made key whose level cannot be read is an error and is deleted`() = runBlocking<Unit> {
        reportedLevel = { throw InvalidKeySpecException("no KeyInfo") }
        assertMadeKeyRefused<KeyInfoUnavailableException>(true)
    }

    @Test
    fun `a made key whose level the phone does not know is an error and is deleted`() = runBlocking<Unit> {
        reportedLevel = { KeyProperties.SECURITY_LEVEL_UNKNOWN }
        assertMadeKeyRefused<KeyInfoUnavailableException>(true)
    }

    /** The levels an entry that is there is refused at. */
    private val refusedLevels = listOf<() -> Int>(
        { KeyProperties.SECURITY_LEVEL_SOFTWARE },
        { KeyProperties.SECURITY_LEVEL_UNKNOWN },
        { throw InvalidKeySpecException("no KeyInfo") }
    )

    @Test
    fun `a key that signed and is not reported in hardware any more is refused and kept`() = runBlocking {
        issueUser()
        for (level in refusedLevels) {
            reportedLevel = level
            assertRefusedAndNothingChanged()
        }
    }

    @Test
    fun `a key from before the record that is not reported in hardware is refused and kept`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        for (level in refusedLevels) {
            reportedLevel = level
            assertRefusedAndNothingChanged()
        }
    }

    // --- the enterprise policy ----------------------------------------

    private fun phoneHasStrongBox() = shadowOf(RuntimeEnvironment.getApplication().packageManager)
        .setSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, true)

    /** Asserts that the policy refuses the first issuance, and that one works once there is no policy. */
    private suspend fun assertPolicyRefuses(field: String?, vararg strongBoxAttempts: Boolean) {
        val refusal = assertMadeKeyRefused<PolicyLockedException>(*strongBoxAttempts)
        if (field != null) assertEquals(field, refusal.policyField)

        policy = EffectivePolicy.None
        beforeGenerate = {}
        val issued = issueUser()
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    @Test
    fun `a policy without ES256 refuses the first issuance`() = runBlocking {
        policy = appliedPolicy(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("Ed25519")))
        assertPolicyRefuses(EnterprisePolicyGate.FIELD_ALGORITHMS)
    }

    @Test
    fun `a policy that requires StrongBox refuses a phone without it`() = runBlocking {
        policy = appliedPolicy(PhonePolicy(phoneRequireStrongbox = true))
        assertPolicyRefuses(EnterprisePolicyGate.FIELD_STRONGBOX)
    }

    @Test
    fun `a policy that requires StrongBox lets no key be made in the TEE`() = runBlocking {
        phoneHasStrongBox()
        policy = appliedPolicy(PhonePolicy(phoneRequireStrongbox = true))
        beforeGenerate = { if (it.isStrongBoxBacked) throw StrongBoxUnavailableException() }
        assertPolicyRefuses(EnterprisePolicyGate.FIELD_STRONGBOX, true)
    }

    @Test
    fun `a policy that requires StrongBox refuses a key that is reported in the TEE`() = runBlocking {
        phoneHasStrongBox()
        policy = appliedPolicy(PhonePolicy(phoneRequireStrongbox = true))
        assertPolicyRefuses(EnterprisePolicyGate.FIELD_STRONGBOX, true)
    }

    @Test
    fun `a policy that requires StrongBox allows a key in it`() = runBlocking {
        phoneHasStrongBox()
        policy = appliedPolicy(
            PhonePolicy(phoneAllowedKeyAlgorithms = listOf("ES256"), phoneRequireStrongbox = true)
        )
        reportedLevel = { KeyProperties.SECURITY_LEVEL_STRONGBOX }
        val issued = issueUser()
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    /** Asserts that the key is refused when the policy loses ES256 during the last of [strongBoxAttempts]. */
    private suspend fun assertRefusedWithoutEs256During(vararg strongBoxAttempts: Boolean) {
        beforeGenerate = {
            if (it.isStrongBoxBacked != strongBoxAttempts.last()) throw StrongBoxUnavailableException()
            policy = appliedPolicy(PhonePolicy(phoneAllowedKeyAlgorithms = listOf("Ed25519")))
        }
        assertPolicyRefuses(EnterprisePolicyGate.FIELD_ALGORITHMS, *strongBoxAttempts)
    }

    @Test
    fun `a policy that loses ES256 while StrongBox makes the key leaves no key`() = runBlocking {
        phoneHasStrongBox()
        reportedLevel = { KeyProperties.SECURITY_LEVEL_STRONGBOX }
        assertRefusedWithoutEs256During(true)
    }

    @Test
    fun `a policy that loses ES256 while the TEE makes the key leaves no key`() = runBlocking {
        assertRefusedWithoutEs256During(true, false)
    }

    @Test
    fun `a policy that cannot be read refuses the first issuance`() = runBlocking {
        policy = EffectivePolicy.Unreadable
        assertPolicyRefuses(field = null)
    }

    @Test
    fun `the app's authority asks the policy of the phone`() = runBlocking<Unit> {
        mockkStatic("com.automatethethings.xkey.enterprise.EnterprisePolicyFlowKt")
        every { enterprisePolicyFlow(context) } returns flowOf(EffectivePolicy.Unreadable)
        authority = SSHCertificateAuthority(context)
        assertMadeKeyRefused<PolicyLockedException>()
    }

    // --- before API 31, where a key does not say its level -------------

    /** Runs [block] with the version of API 30 and gives the static, which other classes share, its value back. */
    private fun onApi30(block: suspend () -> Unit) {
        val original = Build.VERSION.SDK_INT
        ReflectionHelpers.setStaticField(Build.VERSION::class.java, "SDK_INT", Build.VERSION_CODES.R)
        try {
            runBlocking { block() }
        } finally {
            ReflectionHelpers.setStaticField(Build.VERSION::class.java, "SDK_INT", original)
        }
    }

    @Test
    fun `on API 30 a software key is refused and deleted`() = onApi30 {
        reportedLevel = { KeyProperties.SECURITY_LEVEL_SOFTWARE }
        assertMadeKeyRefused<IllegalStateException>(true)
    }

    @Test
    fun `on API 30 the key of the StrongBox attempt is accepted as one in StrongBox`() = onApi30 {
        phoneHasStrongBox()
        policy = appliedPolicy(PhonePolicy(phoneRequireStrongbox = true))
        val issued = issueUser()
        assertEquals(listOf(true), specs.map { it.isStrongBoxBacked })
        assertSignedBy(entries.getValue("xkey_ssh_ca").public, issued)
    }

    @Test
    fun `on API 30 a policy that requires StrongBox leaves no key in the TEE`() = onApi30 {
        phoneHasStrongBox()
        policy = appliedPolicy(PhonePolicy(phoneRequireStrongbox = true))
        beforeGenerate = { if (it.isStrongBoxBacked) throw StrongBoxUnavailableException() }
        assertPolicyRefuses(EnterprisePolicyGate.FIELD_STRONGBOX, true)
    }

    // --- the reset of the authority -----------------------------------

    private suspend fun reset() = AndroidCA(context) { keyStore }.reset()

    @Test
    fun `a reset removes the key and its record, and the next issuance makes a new key`() = runBlocking {
        issueUser()
        val old = entries.getValue("xkey_ssh_ca")

        reset()

        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())
        val issued = issueUser()
        val made = entries.getValue("xkey_ssh_ca")
        assertNotSame(old, made)
        assertSignedBy(made.public, issued)
        assertEquals(2, specs.size)
    }

    @Test
    fun `a reset removes a key that is reported absent`() = runBlocking {
        issueUser()
        every { keyStore.containsAlias("xkey_ssh_ca") } returns false

        reset()

        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())
    }

    @Test
    fun `a reset that cannot delete the key fails, and the key still signs`() = runBlocking {
        issueUser()
        val own = entries.getValue("xkey_ssh_ca").public
        every { keyStore.deleteEntry("xkey_ssh_ca") } throws KeyStoreException("entry is busy")

        val failure = runCatching { reset() }.exceptionOrNull()

        assertTrue("$failure", failure is KeyDeletionException)
        assertEquals(ready(own), recorded())
        assertSignedBy(own, issueUser())
        assertEquals(1, specs.size)
    }

    /**
     * Asserts that a reset whose deletion fails leaves the key signing, when the Keystore
     * answers [lookup] to whoever asks for the key after it, and that a second reset removes it.
     */
    private suspend fun assertKeySignsAfterFailedReset(lookup: () -> Certificate?) {
        issueUser()
        val own = entries.getValue("xkey_ssh_ca").public
        var deletionFailed = false
        every { keyStore.deleteEntry("xkey_ssh_ca") } answers {
            deletionFailed = true
            throw KeyStoreException("entry is busy")
        }
        every { keyStore.getCertificate("xkey_ssh_ca") } answers {
            if (deletionFailed) lookup() else certificate("xkey_ssh_ca")
        }

        assertTrue(runCatching { reset() }.exceptionOrNull() is KeyDeletionException)

        assertTrue(deletionFailed)
        assertEquals(ready(own), recorded())
        every { keyStore.getCertificate("xkey_ssh_ca") } answers { certificate("xkey_ssh_ca") }
        assertSignedBy(own, issueUser())
        assertEquals(1, specs.size)

        every { keyStore.deleteEntry("xkey_ssh_ca") } answers { remove("xkey_ssh_ca") }
        reset()
        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())
    }

    @Test
    fun `a key that is reported absent after its deletion failed still signs`() = runBlocking {
        assertKeySignsAfterFailedReset { null }
    }

    @Test
    fun `a key that cannot be looked up after its deletion failed still signs`() = runBlocking {
        assertKeySignsAfterFailedReset { throw KeyStoreException("no answer") }
    }

    @Test
    fun `a reset that cannot delete a key from before the record fails, and the key still signs`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        every { keyStore.deleteEntry("xkey_ssh_ca") } throws KeyStoreException("entry is busy")

        assertTrue(runCatching { reset() }.exceptionOrNull() is KeyDeletionException)

        assertNull(recorded())
        assertSignedBy(ecKeysBeforeMock.public, issueUser())
        assertTrue(specs.isEmpty())
    }

    @Test
    fun `a reset that was cut off goes on with the next issuance or the next reset`() = runBlocking {
        issueUser()
        val old = entries.getValue("xkey_ssh_ca")
        val during = mutableListOf<String?>()
        every { keyStore.deleteEntry("xkey_ssh_ca") } answers {
            during += recorded()
            remove("xkey_ssh_ca")
            during += recorded()
        }
        reset()
        // What a process that dies before the deletion, or after it, leaves in the record.
        assertEquals(listOf<String?>("removing\n", "removing\n"), during)

        // The last one died while it cleared the record, which goes before the unfinished file.
        val leftBehind = listOf("before the deletion", "after the deletion", "before the record is cleared")
        for (stop in leftBehind) {
            fun leave() {
                entries.remove("xkey_ssh_ca")
                if (stop == "before the deletion") entries["xkey_ssh_ca"] = old
                if (stop == "before the record is cleared") unfinished.writeText("removing\n")
                record.writeText("removing\n")
            }
            leave()
            assertMadeAgain("removing\n")

            leave()
            reset()
            assertFalse("$stop: the key is left", entries.containsKey("xkey_ssh_ca"))
            assertNull(stop, recorded())
            assertFalse("$stop: an unfinished file is left", unfinished.exists())
        }
    }

    @Test
    fun `a removal that cannot be finished stops the issuance and is tried again`() = runBlocking {
        entries["xkey_ssh_ca"] = ecKeysBeforeMock
        record.writeText("removing\n")
        every { keyStore.deleteEntry("xkey_ssh_ca") } throws KeyStoreException("entry is busy")

        assertTrue(runCatching { issueUser() }.exceptionOrNull() is KeyStoreException)
        assertEquals("removing\n", recorded())
        assertTrue(specs.isEmpty())

        every { keyStore.deleteEntry("xkey_ssh_ca") } answers { remove("xkey_ssh_ca") }
        assertMadeAgain("removing\n")
    }

    @Test
    fun `a reset whose SSH part fails leaves the X509 authority as it is and can be run again`() = runBlocking {
        issueUser()
        entries[AndroidCA.ROOT_CA_ALIAS] = ecKeysBeforeMock
        preferences("xkey_ca").edit().putString("root_ca_cert_der", "the app's certificate").commit()
        val held = appState()
        every { keyStore.deleteEntry("xkey_ssh_ca") } throws KeyStoreException("entry is busy")

        assertTrue(runCatching { reset() }.exceptionOrNull() is KeyDeletionException)
        assertEquals(held, appState())

        every { keyStore.deleteEntry("xkey_ssh_ca") } answers { remove("xkey_ssh_ca") }
        reset()
        assertEquals(listOf(listOf(null, null, null), null, emptyMap<String, Any?>()), appState())
    }

    @Test
    fun `a reset waits for the generation that runs`() = runBlocking {
        val started = CountDownLatch(1)
        val end = CountDownLatch(1)
        beforeGenerate = {
            started.countDown()
            end.await(30, TimeUnit.SECONDS)
        }
        val issuing = async(Dispatchers.IO) { issueUser() }
        assertTrue(started.await(30, TimeUnit.SECONDS))
        val resetting = async(Dispatchers.IO) { reset() }

        delay(500)
        assertFalse("the reset did not wait", resetting.isCompleted)
        verify(exactly = 0) { keyStore.deleteEntry("xkey_ssh_ca") }

        end.countDown()
        issuing.await()
        resetting.await()
        assertFalse(entries.containsKey("xkey_ssh_ca"))
        assertNull(recorded())
    }

    @Test
    fun `a reset waits for the issuance that has looked the key up`() = runBlocking {
        issueUser()
        val own = entries.getValue("xkey_ssh_ca").public
        val lookedUp = CountDownLatch(1)
        val end = CountDownLatch(1)
        mockkObject(SSHCertificateEncoder)
        every {
            SSHCertificateEncoder.buildCertificateBody(
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any()
            )
        } answers {
            lookedUp.countDown()
            end.await(30, TimeUnit.SECONDS)
            callOriginal()
        }
        val issuing = async(Dispatchers.IO) { issueUser() }
        val resetting = try {
            assertTrue(lookedUp.await(30, TimeUnit.SECONDS))
            async(Dispatchers.IO) { reset() }.also {
                delay(500)
                assertFalse("the reset did not wait", it.isCompleted)
                assertSame("the key is not the one looked up", own, entries["xkey_ssh_ca"]?.public)
            }
        } finally {
            end.countDown()
        }

        assertSignedBy(own, issuing.await())
        resetting.await()
        assertFalse(entries.containsKey("xkey_ssh_ca"))

        val next = issueUser()
        val made = entries.getValue("xkey_ssh_ca").public
        assertNotEquals(own, made)
        assertSignedBy(made, next)
    }

    // --- an authority with names of its own ---------------------------

    /** What the app holds under its own names: the keys, the record and the certificates. */
    private fun appState(): List<Any?> = listOf(
        listOf(AndroidCA.ROOT_CA_ALIAS, AndroidCA.INTERMEDIATE_CA_ALIAS, "xkey_ssh_ca").map { entries[it] },
        recorded(),
        preferences("xkey_ca").all.toMap()
    )

    private fun preferences(name: String): SharedPreferences =
        RuntimeEnvironment.getApplication().getSharedPreferences(name, Context.MODE_PRIVATE)

    @Test
    fun `an authority with other names leaves what the app holds alone`() = runBlocking {
        every { AuditLogger.logCertificateIssued(any(), any(), any()) } just Runs
        every { AuditLogger.logCRLGenerated(any()) } just Runs
        every { keyStore.getEntry(any(), any()) } answers {
            val keys = entries.getValue(firstArg())
            mockk<KeyStore.PrivateKeyEntry> {
                every { certificate } returns mockk { every { publicKey } returns keys.public }
                every { privateKey } returns keys.private
            }
        }
        issueUser()
        entries[AndroidCA.ROOT_CA_ALIAS] = ecKeysBeforeMock
        preferences("xkey_ca").edit().putString("root_ca_cert_der", "the app's certificate").commit()
        val held = appState()

        val other = AndroidCA(
            context,
            rootAlias = "other_root",
            intermediateAlias = "other_intermediate",
            prefsName = "other_ca",
            sshAlias = "other_ssh",
            sshRecordName = "other_ssh_record"
        ) { keyStore }
        other.certificateDao = mockk(relaxed = true) { coEvery { getRevoked() } returns emptyList() }
        val generated = other.initialize()
        assertTrue("$generated", generated is CAInitResult.Success)

        val intermediate = entries.getValue("other_intermediate").public
        val requester = requesterKeys
        val csr = JcaPKCS10CertificationRequestBuilder(X500Name("CN=requester"), requester.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(requester.private)).encoded
        val profile = CertificateProfile.IDevID()
        val issued = listOf(
            other.issueIDevIDCertificate(csr, "device"),
            other.issueCertificate(csr, profile),
            other.issueForPublicKey(requester.public, X500Name("CN=requester"), profile)
        )
        val x509 = CertificateFactory.getInstance("X.509")
        for (certificate in issued) {
            x509.generateCertificate(certificate.certificate.inputStream()).verify(intermediate)
            assertEquals("the chain has the intermediate and the root", 3, certificate.chain.size)
        }
        (x509.generateCRL(other.generateCRL().inputStream()) as X509CRL).verify(intermediate)
        val ssh = SSHCertificateAuthority(
            context, EnterprisePolicyGate(flowOf(EffectivePolicy.None)), alias = "other_ssh", recordName = "other_ssh_record"
        )
        val sshCertificates = listOf(
            ssh.issueUserCertificate(subject, "alice@example.com", listOf("alice")),
            ssh.issueHostCertificate(subject, "server.example.com", listOf("server.example.com"))
        )
        sshCertificates.forEach { assertSignedBy(entries.getValue("other_ssh").public, it) }
        assertEquals("the issuance changed what the app holds", held, appState())

        other.reset()

        assertEquals("the reset changed what the app holds", held, appState())
        assertTrue("a key is left", entries.keys.none { it.startsWith("other_") })
        assertTrue("a certificate is left", preferences("other_ca").all.isEmpty())
        assertEquals("a file is left", listOf("xkey_ssh_ca"), context.noBackupFilesDir.list().orEmpty().toList())
        val names = listOf(AndroidCA.ROOT_CA_ALIAS, AndroidCA.INTERMEDIATE_CA_ALIAS, "xkey_ssh_ca")
        verify(exactly = 0) { keyStore.deleteEntry(match { it in names }) }
    }

    private val requesterKeys: KeyPair = ecKeys()
}
