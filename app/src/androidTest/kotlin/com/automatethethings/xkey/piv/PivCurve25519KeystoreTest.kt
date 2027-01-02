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
package com.automatethethings.xkey.piv

import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.crypto.PqcSoftwareKeyStore
import com.automatethethings.xkey.storage.XKeyDatabase
import kotlinx.coroutines.runBlocking
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID

/**
 * Ed25519 and X25519 PIV slot keys in the device's real Android Keystore,
 * over an in-memory `piv_slots` database. Signatures and agreements are
 * checked with Bouncy Castle, not with the Keystore that made them.
 *
 * The positive cases need Android 13 and a TEE with curve 25519; on a device
 * without them they check the refusal instead. The keys go in slot 95 (retired
 * 20), which people rarely use; when it is in use, every test here fails before
 * it changes anything, see [RunPivSlot].
 */
@RunWith(AndroidJUnit4::class)
class PivCurve25519KeystoreTest {

    private lateinit var database: XKeyDatabase
    private lateinit var dao: PivSlotDao
    private lateinit var manager: PivKeyManager
    private val slot = PivSlot.RETIRED_20
    private val ownSlot = RunPivSlot(slot)

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        database = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).build()
        dao = database.pivSlotDao()
        manager = PivKeyManager(dao)
        runBlocking { ownSlot.claim(context) }
    }

    @After
    fun tearDown() {
        try {
            ownSlot.remove()
        } finally {
            database.close()
        }
    }

    @Test
    fun ed25519SlotKeySignsTheRawMessageVerifiedByBouncyCastle() = runBlocking {
        val info = generateOrCheckTheRefusal(PivAlgorithm.ED25519) ?: return@runBlocking
        val raw = PivPublicKeyEncoding.pivPublicKeyValue(info.publicKeyDer!!)
        val message = "xKey PIV Ed25519 on the device".toByteArray()

        val signature = manager.sign(slot, message)

        assertEquals(64, signature.size)
        val verifier = Ed25519Signer().apply {
            init(false, Ed25519PublicKeyParameters(raw, 0))
            update(message, 0, message.size)
        }
        assertTrue("Bouncy Castle rejects the Keystore's Ed25519 signature", verifier.verifySignature(signature))
        assertEquals(PivAlgorithm.ED25519.name, dao.getBySlotId(slot.hexId)?.algorithm)
    }

    @Test
    fun x25519SlotKeyAgreesWithBouncyCastle() = runBlocking {
        val info = generateOrCheckTheRefusal(PivAlgorithm.X25519) ?: return@runBlocking
        val phoneRaw = PivPublicKeyEncoding.pivPublicKeyValue(info.publicKeyDer!!)
        val peer = X25519KeyPairGenerator().run {
            init(X25519KeyGenerationParameters(SecureRandom()))
            generateKeyPair()
        }
        val peerRaw = (peer.public as X25519PublicKeyParameters).encoded

        val secret = manager.agree(slot, peerRaw)

        val expected = ByteArray(32)
        X25519Agreement().run {
            init(peer.private as X25519PrivateKeyParameters)
            calculateAgreement(X25519PublicKeyParameters(phoneRaw, 0), expected, 0)
        }
        assertArrayEquals(expected, secret)
    }

    @Test
    fun x25519SlotKeyCannotSignAndHasNoCertificate() = runBlocking {
        generateOrCheckTheRefusal(PivAlgorithm.X25519) ?: return@runBlocking

        val error = runCatching { manager.sign(slot, byteArrayOf(1, 2, 3)) }.exceptionOrNull()

        assertTrue("got $error", error is IllegalArgumentException)
        assertEquals("X25519 keys cannot sign", error?.message)
        assertNull(manager.getCertificate(slot))
    }

    @Test
    fun belowAndroid13Curve25519IsRefusedAndTheSlotKeepsItsKey() = runBlocking {
        val existing = manager.generateKey(slot, PivAlgorithm.ES256)
        ownSlot.made()
        val olderPlatform = PivKeyManager(dao, sdkInt = Build.VERSION_CODES.S_V2)

        listOf(PivAlgorithm.ED25519, PivAlgorithm.X25519).forEach { algorithm ->
            val error = runCatching { olderPlatform.generateKey(slot, algorithm) }.exceptionOrNull()
            assertTrue("$algorithm: got $error", error is PivAlgorithmUnavailableException)
            assertTrue(error?.message, error?.message?.contains("Android 13 secure hardware") == true)
        }

        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertArrayEquals(existing.publicKeyDer, keyStore.getCertificate(slot.keystoreAlias)?.publicKey?.encoded)
        assertEquals(PivAlgorithm.ES256.name, dao.getBySlotId(slot.hexId)?.algorithm)
    }

    @Test
    fun aKeyThatGetsIntoTheSlotAfterTheCheckStays() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val late = RunPivSlot(slot)
        late.claim(context)
        val existing = manager.generateKey(slot, PivAlgorithm.ES256)
        ownSlot.made()

        val error = runCatching { late.manager(context, dao).generateKey(slot, PivAlgorithm.ES256) }.exceptionOrNull()
        late.remove(dao)

        assertTrue("got $error", error is IllegalStateException)
        assertTrue("the key that was there is gone", ownSlot.holdsOwnKey())
        assertArrayEquals(existing.publicKeyDer, dao.getBySlotId(slot.hexId)?.publicKeyDer)
    }

    @Test
    fun theSlotIsEmptyAgainAfterTheTestRemovedItsOwnKey() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val own = RunPivSlot(slot)
        val foldersBefore = foldersOfManagers(context)
        try {
            own.manager(context, dao).generateKey(slot, PivAlgorithm.ES256)
            assertTrue("the key of the request is not noted as the test's", own.holdsOwnKey())
            assertEquals("the manager has no folder", foldersBefore.size + 1, foldersOfManagers(context).size)
        } finally {
            own.remove(dao)
        }

        assertFalse("the key of the test is still there", own.holdsAKey())
        assertNull(dao.getBySlotId(slot.hexId))
        assertEquals("the folder of the manager is still there", foldersBefore, foldersOfManagers(context))
    }

    @Test
    fun aFolderThatCannotBeDeletedLeavesNoRowAndNoKey() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val own = RunPivSlot(slot)
        val foldersBefore = foldersOfManagers(context)
        val keyManager = own.manager(context, dao)
        val folder = File(context.cacheDir, (foldersOfManagers(context) - foldersBefore).single())
        try {
            keyManager.generateKey(slot, PivAlgorithm.ES256)
            assertTrue(File(folder, "file").createNewFile())
            assertTrue("the folder can still be changed", folder.setWritable(false))

            val error = runCatching { own.remove(dao) }.exceptionOrNull()

            assertTrue("got $error", error is IllegalStateException)
            assertTrue(error?.message, error?.message.orEmpty().contains(folder.name))
            assertTrue("the folder went, so this test shows nothing", folder.exists())
            assertNull("the row is still there", dao.getBySlotId(slot.hexId))
            assertFalse("the key of the test is still there", own.holdsAKey())
        } finally {
            folder.setWritable(true)
            own.remove(dao)
        }
        assertEquals("the folder of the manager is still there", foldersBefore, foldersOfManagers(context))
    }

    @Test
    fun aRowThatCannotBeDeletedStopsNeitherTheKeyNorTheFolders() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val own = RunPivSlot(slot)
        val foldersBefore = foldersOfManagers(context)
        try {
            own.manager(context, dao).generateKey(slot, PivAlgorithm.ES256)
            val cause = IllegalStateException("the database does not open")
            val closed = object : PivSlotDao by dao {
                override suspend fun deleteBySlotId(slotId: String): Int = throw cause
            }

            val error = runCatching { own.remove(closed) }.exceptionOrNull()

            assertEquals(cause, error)
            assertFalse("the key of the test is still there", own.holdsAKey())
            assertEquals("the folder of the manager is still there", foldersBefore, foldersOfManagers(context))
        } finally {
            own.remove(dao)
        }
        assertNull(dao.getBySlotId(slot.hexId))
    }

    private fun foldersOfManagers(context: Context): Set<String> =
        context.cacheDir.list().orEmpty().filter { it.startsWith(RunPivSlot.FOLDER_PREFIX) }.toSet()

    @Test
    fun theRealManagerRefusesCurve25519ForItsVersionOnlyOnAnOlderDevice() = runBlocking {
        val info = generateOrCheckTheRefusal(PivAlgorithm.ED25519)

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            assertNull("Android 12 and older cannot make this key", info)
        }
    }

    /**
     * Generates [algorithm] in the slot. A device that cannot make it in secure
     * hardware has to say so with [PivAlgorithmUnavailableException], name its
     * version as the reason only when it is older than Android 13, and leave the
     * slot empty; the result is then null.
     */
    private suspend fun generateOrCheckTheRefusal(algorithm: PivAlgorithm): PivSlotInfo? {
        val result = runCatching { manager.generateKey(slot, algorithm) }
        ownSlot.made()
        val error = result.exceptionOrNull()
        if (error !is PivAlgorithmUnavailableException) return result.getOrThrow()
        assertEquals(
            "got ${error.message} on API level ${Build.VERSION.SDK_INT}",
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU,
            error.message.orEmpty().contains("this device runs API level")
        )
        assertNull(dao.getBySlotId(slot.hexId))
        assertFalse("the refusal left a key in the slot", ownSlot.holdsAKey())
        return null
    }
}

/**
 * A PIV slot a test makes keys in. The Keystore aliases of the slots are fixed,
 * so a test shares them with the person who uses the app: [claim] fails when the
 * slot is in use, and [remove] deletes only the key named with [made].
 */
internal class RunPivSlot(private val slot: PivSlot) {

    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** The public key of the key the test made last. */
    private var own: ByteArray? = null

    /** What [manager] made in the cache of the app. */
    private val folders = mutableListOf<File>()

    /** Fails when the slot holds a key or the app has a row for it. Call it before any change. */
    suspend fun claim(context: Context) {
        assertFalse(
            "PIV slot ${slot.hexId} holds a key in the Keystore (${slot.keystoreAlias}). It may be a person's " +
                "key, or one a killed run left behind, so this test does not touch it. Empty the slot to run it.",
            holdsAKey()
        )
        assertNull(
            "The app has a key in PIV slot ${slot.hexId}. This test would replace it. Empty the slot to run it.",
            XKeyDatabase.getInstance(context).pivSlotDao().getBySlotId(slot.hexId)
        )
    }

    /**
     * A manager over [dao] that makes no key over one that got into the slot after
     * [claim]. It makes the key itself, as the app does for the EC algorithms, and
     * refuses while the slot is in use. The manager asks it under the lock of the
     * slot, so no other caller can come in between. The key it makes is the test's,
     * without a call of [made].
     *
     * That guards the key only when [dao] has its row: after a refusal
     * [PivKeyManager] empties a slot whose key is not the one the row describes, so
     * a key without a row in [dao] is deleted. The row of a key that is not the
     * test's stays in either case.
     *
     * The software ML-DSA keys of the app are out of its reach, so a slot that
     * holds one is listed as empty. The folder it has in their place goes with [remove].
     */
    fun manager(context: Context, dao: PivSlotDao): PivKeyManager {
        val files = File(context.cacheDir, "$FOLDER_PREFIX${UUID.randomUUID()}")
        folders += files
        check(files.mkdirs()) { "could not make $files" }
        val ofTheRun = object : ContextWrapper(context) {
            override fun getFilesDir(): File = files
            override fun getApplicationContext(): Context = this
        }
        // A request that was refused clears the row of a slot it finds no key for.
        val ownRowOnly = object : PivSlotDao by dao {
            override suspend fun deleteBySlotId(slotId: String): Int =
                if (isOwn(dao.getBySlotId(slotId)?.publicKeyDer)) dao.deleteBySlotId(slotId) else 0
        }
        return PivKeyManager(
            ownRowOnly,
            generateKeyPair = { alias, algorithm ->
                val row = runBlocking { dao.getBySlotId(slot.hexId) }
                check(!holdsAKey() && row == null) {
                    "PIV slot ${slot.hexId} got a key after this test had found it empty. The key stays as it is."
                }
                generateEcKey(alias, algorithm).also { own = it.public.encoded }
            },
            pqcStore = PqcSoftwareKeyStore(ofTheRun)
        )
    }

    private fun generateEcKey(alias: String, algorithm: PivAlgorithm): KeyPair {
        require(algorithm.keyAlgorithm == "EC") { "RunPivSlot makes EC keys only, not $algorithm" }
        val purposes = KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        return KeyPairGenerator.getInstance(algorithm.keyAlgorithm, "AndroidKeyStore").run {
            initialize(
                KeyGenParameterSpec.Builder(alias, purposes)
                    .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384)
                    .setKeySize(algorithm.keySizeBits)
                    .build()
            )
            generateKeyPair()
        }
    }

    /**
     * Notes that the key now in the slot was made by the test. Call it right after
     * each attempt to make one, also after one that failed.
     */
    fun made() {
        own = publicKey()
    }

    fun holdsAKey(): Boolean = keyStore.containsAlias(slot.keystoreAlias)

    /** Whether the slot holds the key the test made last. */
    fun holdsOwnKey(): Boolean = isOwn(publicKey())

    private fun isOwn(key: ByteArray?): Boolean = key != null && own.contentEquals(key)

    /**
     * Deletes the key of the slot when it is still the one the test made, and then the
     * folders of the managers that [manager] made. Both are tried; a failure is thrown after that.
     */
    fun remove() {
        val failures = mutableListOf<Throwable>()
        failures.noteFailureOf { deleteOwnKey() }
        failures.noteFailureOf { deleteFolders() }
        failures.throwFirst()
    }

    /**
     * [remove], and the row of that key in [dao]. The key and the row go under the
     * lock of the slot, so a key that replaces the test's at this moment stays. The
     * folders go last, because a row that stays makes every later [claim] fail.
     */
    suspend fun remove(dao: PivSlotDao) {
        val failures = mutableListOf<Throwable>()
        failures.noteFailureOf {
            PivSlotLocks.withSlot(slot) {
                failures.noteFailureOf { deleteOwnKey() }
                failures.noteFailureOf {
                    if (isOwn(dao.getBySlotId(slot.hexId)?.publicKeyDer)) dao.deleteBySlotId(slot.hexId)
                }
            }
        }
        failures.noteFailureOf { deleteFolders() }
        failures.throwFirst()
    }

    private fun deleteOwnKey() {
        if (holdsOwnKey()) keyStore.deleteEntry(slot.keystoreAlias)
    }

    private fun deleteFolders() {
        val left = folders.filterNot { it.deleteRecursively() }
        check(left.isEmpty()) { "could not delete $left" }
    }

    /** Runs [step] and keeps what it throws, so that the next step runs too. */
    private inline fun MutableList<Throwable>.noteFailureOf(step: () -> Unit) {
        runCatching(step).onFailure { add(it) }
    }

    /** Throws the first failure, with the later ones added to it. */
    private fun List<Throwable>.throwFirst() {
        val first = firstOrNull() ?: return
        drop(1).forEach(first::addSuppressed)
        throw first
    }

    private fun publicKey(): ByteArray? = keyStore.getCertificate(slot.keystoreAlias)?.publicKey?.encoded

    companion object {
        /** How the name of a folder starts that [manager] makes in the cache of the app. */
        const val FOLDER_PREFIX = "xkey-test-piv-"
    }
}
