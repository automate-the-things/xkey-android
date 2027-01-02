/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.enterprise

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AlertDialog
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.KeystoreAeadCipher
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.p256
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.payload
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.sign
import com.automatethethings.xkey.enterprise.PolicyFlowSigner.spki
import com.automatethethings.xkey.ui.PolicyImportActivity
import com.automatethethings.xkey.ui.SettingsActivity
import com.automatethethings.xkey.ui.SettingsFlowSupport.assertEventuallyShows
import com.automatethethings.xkey.ui.SettingsFlowSupport.awaitInitialized
import com.automatethethings.xkey.ui.awaitCondition
import java.io.File
import java.security.KeyStore
import java.time.Clock
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A user import end to end on a device, through the app's own screens.
 *
 * A user import never offers a key: with no key pinned it is refused. So the
 * test first pins a throwaway security officer key by applying a serial-1
 * policy straight to the store as managed configuration, then shares a
 * serial-2 envelope to [PolicyImportActivity], confirms it, and checks that
 * Settings shows the organization and serial 2. Sharing the serial-1
 * envelope again is refused as a lower serial, and serial 2 stays in force.
 *
 * The store the screens open is this test's own ([RunPolicyStore]), so a policy
 * the app holds or receives meanwhile is neither read nor changed.
 */
@RunWith(AndroidJUnit4::class)
class PolicyImportFlowTest {

    private lateinit var context: Context
    private lateinit var policy: RunPolicyStore
    private val soKey = p256()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        policy = RunPolicyStore(context)
        policy.install()
    }

    @After
    fun tearDown() {
        if (::policy.isInitialized) policy.remove()
    }

    @Test
    fun userImport_afterPinnedKey_appliesHigherSerialAndRefusesLowerOne() {
        val serial1 = sign(payload(1), soKey)
        val serial2 = sign(payload(2), soKey)
        val store = policy.store
        val pinned = runBlocking {
            store.applyPolicy(
                serial1, PolicySourceKind.MANAGED_CONFIGURATION, null, ManagedKeyName { Bundle() }, spki(soKey)
            )
        }
        assertTrue("pinned: $pinned", pinned is ApplyResult.Applied)

        ActivityScenario.launch<PolicyImportActivity>(sharedText(serial2)).use { scenario ->
            awaitCondition("the import should ask for confirmation") {
                onImport(scenario) { it.confirmDialog != null }
            }
            scenario.onActivity { it.confirmDialog!!.getButton(AlertDialog.BUTTON_POSITIVE).performClick() }
            awaitCondition("the import should apply serial 2") { appliedSerial(store) == 2L }
        }

        ActivityScenario.launch(SettingsActivity::class.java).use { scenario ->
            awaitInitialized(scenario)
            assertEventuallyShows(
                scenario,
                context.getString(R.string.enterprise_policy_status_applied, "example.org", "example.org", 2L),
            )
        }

        val refused = context.getString(
            R.string.policy_import_refused,
            context.getString(PolicyImportActivity.refusalText(RefusalReason.LOW_SERIAL)),
        )
        ActivityScenario.launch<PolicyImportActivity>(sharedText(serial1)).use { scenario ->
            awaitCondition("the import should refuse the lower serial") {
                onImport(scenario) { it.statusView.text.toString() == refused }
            }
            scenario.onActivity { assertNull(it.confirmDialog) }
        }
        assertEquals(2L, appliedSerial(store))
    }

    private fun sharedText(bytes: ByteArray) = Intent(context, PolicyImportActivity::class.java)
        .setAction(Intent.ACTION_SEND)
        .setType("application/json")
        .putExtra(Intent.EXTRA_TEXT, String(bytes, Charsets.UTF_8))

    /** [check] on the import screen's main thread. */
    private fun onImport(
        scenario: ActivityScenario<PolicyImportActivity>,
        check: (PolicyImportActivity) -> Boolean,
    ): Boolean {
        var result = false
        scenario.onActivity { result = check(it) }
        return result
    }

    private fun appliedSerial(store: EnterprisePolicyStore): Long? =
        (store.effectivePolicy.value as? EffectivePolicy.Applied)?.policy?.policySerial
}

/**
 * A policy store that belongs to one test: its record is in a directory and its
 * keys are under an alias prefix that both carry an id of the run. A run that is
 * killed leaves files and keys the app never opens, so no policy stays in force.
 */
internal class RunPolicyStore(context: Context, audit: PolicyAuditSink = PolicyAuditSink.Default) {

    private val id = UUID.randomUUID().toString()

    private val directory = File(context.cacheDir, "policy-test-$id").apply { mkdirs() }

    /**
     * Key sync lists each Keystore entry it does not know as a key of the user.
     * It leaves out what starts with the probe prefix, and nothing deletes by
     * that prefix, so these keys are not listed while a test runs.
     */
    private val aliasPrefix = "${KeystoreAeadCipher.PQC_PROBE_ALIAS_PREFIX}policy_test_$id."

    val store = EnterprisePolicyStore(
        File(directory, EnterprisePolicyStore.FILE_NAME),
        Clock.systemUTC(),
        audit,
        aliasPrefix
    )

    /** Makes the app's screens and settings that open the store from now on get this one. */
    fun install() = EnterprisePolicyStoreHolder.installForTest(store)

    /** Hands the app its own store back, and deletes this test's directory and keys. */
    fun remove() {
        EnterprisePolicyStoreHolder.resetForTest()
        directory.deleteRecursively()
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(aliasPrefix) }.forEach(keyStore::deleteEntry)
    }
}
