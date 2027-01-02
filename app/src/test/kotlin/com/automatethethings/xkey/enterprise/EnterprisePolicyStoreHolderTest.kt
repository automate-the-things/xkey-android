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
package com.automatethethings.xkey.enterprise

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.Provider
import java.security.Security
import java.time.Clock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * [EnterprisePolicyStoreHolder]: a Keystore that fails when the app first
 * reads the policy leaves it unreadable only until the first use five seconds
 * later, and a record that is damaged stays unreadable. Where time matters, the
 * holder gets a store whose clock moves only when the test moves it ([restart]).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class EnterprisePolicyStoreHolderTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val file = File(app.filesDir, EnterprisePolicyStore.FILE_NAME)
    private val soKey = PolicyTestSigner.p256()

    /** What the clock of a store made by [restart] shows; another thread may read it. */
    @Volatile
    private var millis = 0L

    @Before
    fun setUp() {
        keystoreWorks()
        FakeAndroidKeyStore.clear()
        EnterprisePolicyStoreHolder.resetForTest()
    }

    @After
    fun tearDown() {
        keystoreWorks()
        FakeAndroidKeyStore.clear()
        EnterprisePolicyStoreHolder.resetForTest()
    }

    private fun keystoreWorks() = FakeAndroidKeyStore.install()

    /** Makes [provider] the AndroidKeyStore; null leaves none. */
    private fun keystoreFails(provider: Provider?) {
        Security.removeProvider("AndroidKeyStore")
        provider?.let(Security::addProvider)
    }

    /** No Keystore, one that does not open, and one that opens and then fails at every call. */
    private fun failingKeystores() = mapOf(
        "no Keystore" to null,
        "a Keystore that does not open" to EnterprisePolicyStoreTest.ThrowingKeystoreProvider(failOnLoad = true),
        "a Keystore that opens and fails" to EnterprisePolicyStoreTest.ThrowingKeystoreProvider(failOnLoad = false)
    )

    /**
     * Starts the app anew: the holder's store is a new one on the same file,
     * as [EnterprisePolicyStoreHolder.get] builds it but for its clock, [millis].
     */
    private fun restart() = EnterprisePolicyStoreHolder.installForTest(
        EnterprisePolicyStore(
            file,
            Clock.systemUTC(),
            PolicyAuditSink.Default,
            KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX,
            monotonicMillis = { millis }
        )
    )

    /** Moves the store's clock past the limit on reading an unreadable policy again. */
    private fun limitPasses() {
        millis += 5_000
    }

    private fun inForce() = EnterprisePolicyStoreHolder.get(app).effectivePolicy.value

    private fun serialInForce() = (inForce() as? EffectivePolicy.Applied)?.policy?.policySerial

    private fun apply(serial: Long): ApplyResult = runBlocking {
        val payload = PolicyTestSigner.payload(serial = serial, expires = "2099-01-01T00:00:00Z")
        EnterprisePolicyStoreHolder.get(app).applyPolicy(
            PolicyTestSigner.sign(payload, soKey),
            PolicySourceKind.USER_IMPORT,
            managedPin = null,
            offeredKey = PolicyTestSigner.spki(soKey)
        )
    }

    @Test
    fun `a phone without a policy has none as soon as a failed Keystore works again`() {
        failingKeystores().forEach { (what, keystore) ->
            keystoreFails(keystore)
            restart()
            val store = EnterprisePolicyStoreHolder.get(app)
            assertEquals("$what: fails closed", EffectivePolicy.Unreadable, store.effectivePolicy.value)
            assertEquals("$what: and stays closed", EffectivePolicy.Unreadable, inForce())
            limitPasses()
            assertEquals("$what: also when read again", EffectivePolicy.Unreadable, inForce())

            keystoreWorks()
            limitPasses()

            assertEquals("$what: read again", EffectivePolicy.None, inForce())
            assertSame("$what: one store in the process", store, EnterprisePolicyStoreHolder.get(app))
            assertEquals("$what: who already had it sees it", EffectivePolicy.None, store.effectivePolicy.value)
        }
    }

    @Test
    fun `an applied policy is in force again as soon as a failed Keystore works again`() {
        assertTrue(apply(serial = 3) is ApplyResult.Applied)
        val record = file.readBytes()

        failingKeystores().forEach { (what, keystore) ->
            keystoreFails(keystore)
            restart()
            assertEquals("$what: fails closed", EffectivePolicy.Unreadable, inForce())

            keystoreWorks()
            limitPasses()

            assertEquals("$what: read again", 3L, serialInForce())
            assertArrayEquals("$what: the record is untouched", record, file.readBytes())
        }
    }

    @Test
    fun `the app's policy flow reads again after a failed Keystore`() {
        keystoreFails(null)
        restart()
        val flow = enterprisePolicyFlow(app)
        assertEquals(EffectivePolicy.Unreadable, runBlocking { flow.first() })

        keystoreWorks()
        limitPasses()

        assertEquals(EffectivePolicy.None, runBlocking { flow.first() })
    }

    @Test
    fun `a damaged or a removed record stays unreadable however often it is read`() {
        assertTrue(apply(serial = 3) is ApplyResult.Applied)
        val damaged = file.readBytes().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        file.writeBytes(damaged)
        restart()

        repeat(3) {
            assertEquals("damaged, read $it", EffectivePolicy.Unreadable, inForce())
            limitPasses()
        }
        assertEquals(ApplyResult.Refused(RefusalReason.STORE_UNREADABLE), apply(serial = 4))
        assertEquals("after a refused policy", EffectivePolicy.Unreadable, inForce())
        assertArrayEquals("the record is untouched", damaged, file.readBytes())

        assertTrue(file.delete())
        repeat(3) {
            limitPasses()
            assertEquals("removed, read $it", EffectivePolicy.Unreadable, inForce())
        }
    }

    @Test
    fun `an unreadable policy is read again at most once in five seconds`() {
        var opened = 0
        keystoreFails(EnterprisePolicyStoreTest.ThrowingKeystoreProvider(failOnLoad = true) { opened++ })
        restart()
        val store = EnterprisePolicyStoreHolder.get(app)
        assertEquals("the first read", 1, opened)

        for (reads in 1..3) {
            repeat(5) { assertSame(store, EnterprisePolicyStoreHolder.get(app)) }
            millis += 4_999
            assertEquals(EffectivePolicy.Unreadable, inForce())
            assertEquals("inside the five seconds", reads, opened)

            millis += 1
            assertEquals(EffectivePolicy.Unreadable, inForce())
            assertEquals("after the five seconds", reads + 1, opened)
        }
    }

    @Test
    fun `a policy that can be read again counts after five seconds for who already collects it`() {
        assertTrue(apply(serial = 3) is ApplyResult.Applied)
        keystoreFails(null)
        restart()
        val seen = mutableListOf<EffectivePolicy>()

        runBlocking {
            val collecting = launch(start = CoroutineStart.UNDISPATCHED) { enterprisePolicyFlow(app).collect { seen += it } }
            keystoreWorks()
            assertEquals("inside the five seconds", EffectivePolicy.Unreadable, inForce())
            yield()
            assertEquals(listOf<EffectivePolicy>(EffectivePolicy.Unreadable), seen)

            limitPasses()
            assertEquals("after the five seconds", 3L, serialInForce())
            yield()
            collecting.cancelAndJoin()
        }

        assertEquals(listOf(null, 3L), seen.map { (it as? EffectivePolicy.Applied)?.policy?.policySerial })
    }

    @Test
    fun `a call does not wait for the read another thread makes`() {
        val reading = CountDownLatch(1)
        val finish = CountDownLatch(1)
        var block = false
        keystoreFails(
            EnterprisePolicyStoreTest.ThrowingKeystoreProvider(failOnLoad = true) {
                if (block) {
                    reading.countDown()
                    finish.await()
                }
            }
        )
        restart()
        val store = EnterprisePolicyStoreHolder.get(app)
        block = true
        limitPasses()
        val threads = Executors.newFixedThreadPool(2)
        try {
            val reader = threads.submit<EnterprisePolicyStore> { EnterprisePolicyStoreHolder.get(app) }
            assertTrue("the other thread reads", reading.await(30, TimeUnit.SECONDS))

            val other = threads.submit<EnterprisePolicyStore> { EnterprisePolicyStoreHolder.get(app) }
            assertSame("returns at once", store, other.get(10, TimeUnit.SECONDS))
            assertEquals(EffectivePolicy.Unreadable, store.effectivePolicy.value)
            assertFalse("the other thread still reads", reader.isDone)

            finish.countDown()
            assertSame(store, reader.get(30, TimeUnit.SECONDS))
        } finally {
            finish.countDown()
            threads.shutdown()
        }
    }

    @Test
    fun `the store the holder builds fails closed and stays the one store`() {
        failingKeystores().forEach { (what, keystore) ->
            EnterprisePolicyStoreHolder.resetForTest()
            keystoreFails(keystore)
            val store = EnterprisePolicyStoreHolder.get(app)
            assertEquals("$what: fails closed", EffectivePolicy.Unreadable, store.effectivePolicy.value)
            assertSame("$what: one store in the process", store, EnterprisePolicyStoreHolder.get(app))
            assertEquals("$what: and stays closed", EffectivePolicy.Unreadable, inForce())
        }
    }

    @Test
    fun `a policy that was read stays in force when the Keystore fails later`() {
        assertTrue(apply(serial = 3) is ApplyResult.Applied)

        keystoreFails(null)

        assertEquals(3L, serialInForce())
    }
}
