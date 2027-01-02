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
import com.automatethethings.xkey.ui.FakeAndroidKeyStore
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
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

/**
 * [EnterprisePolicyStoreHolder]: a Keystore that fails when the app first
 * reads the policy leaves it unreadable only until the next use, and a record
 * that is damaged stays unreadable.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], application = Application::class)
class EnterprisePolicyStoreHolderTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val file = File(app.filesDir, EnterprisePolicyStore.FILE_NAME)
    private val soKey = PolicyTestSigner.p256()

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
            EnterprisePolicyStoreHolder.resetForTest()
            keystoreFails(keystore)
            val store = EnterprisePolicyStoreHolder.get(app)
            assertEquals("$what: fails closed", EffectivePolicy.Unreadable, store.effectivePolicy.value)
            assertEquals("$what: and stays closed", EffectivePolicy.Unreadable, inForce())

            keystoreWorks()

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
            EnterprisePolicyStoreHolder.resetForTest()
            keystoreFails(keystore)
            assertEquals("$what: fails closed", EffectivePolicy.Unreadable, inForce())

            keystoreWorks()

            assertEquals("$what: read again", 3L, serialInForce())
            assertArrayEquals("$what: the record is untouched", record, file.readBytes())
        }
    }

    @Test
    fun `the app's policy flow reads again after a failed Keystore`() {
        keystoreFails(null)
        val flow = enterprisePolicyFlow(app)
        assertEquals(EffectivePolicy.Unreadable, runBlocking { flow.first() })

        keystoreWorks()

        assertEquals(EffectivePolicy.None, runBlocking { flow.first() })
    }

    @Test
    fun `a damaged or a removed record stays unreadable however often it is read`() {
        assertTrue(apply(serial = 3) is ApplyResult.Applied)
        val damaged = file.readBytes().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        file.writeBytes(damaged)
        EnterprisePolicyStoreHolder.resetForTest()

        repeat(3) { assertEquals("damaged, read $it", EffectivePolicy.Unreadable, inForce()) }
        assertEquals(ApplyResult.Refused(RefusalReason.STORE_UNREADABLE), apply(serial = 4))
        assertEquals("after a refused policy", EffectivePolicy.Unreadable, inForce())
        assertArrayEquals("the record is untouched", damaged, file.readBytes())

        assertTrue(file.delete())
        repeat(3) { assertEquals("removed, read $it", EffectivePolicy.Unreadable, inForce()) }
    }

    @Test
    fun `a policy that was read stays in force when the Keystore fails later`() {
        assertTrue(apply(serial = 3) is ApplyResult.Applied)

        keystoreFails(null)

        assertEquals(3L, serialInForce())
    }
}
