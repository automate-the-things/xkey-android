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
package com.automatethethings.xkey.piv

import android.content.Context
import android.os.Build
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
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
import java.security.KeyStore
import java.security.SecureRandom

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
     * Notes that the key now in the slot was made by the test. Call it right after
     * each attempt to make one, also after one that failed.
     */
    fun made() {
        own = publicKey()
    }

    fun holdsAKey(): Boolean = keyStore.containsAlias(slot.keystoreAlias)

    /** Whether the slot holds the key the test made last. */
    fun holdsOwnKey(): Boolean = own?.contentEquals(publicKey()) == true

    /** Deletes the key of the slot when it is still the one the test made. */
    fun remove() {
        if (holdsOwnKey()) keyStore.deleteEntry(slot.keystoreAlias)
    }

    private fun publicKey(): ByteArray? = keyStore.getCertificate(slot.keystoreAlias)?.publicKey?.encoded
}
