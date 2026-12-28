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
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A user import end to end on a device, against the app's real policy store.
 *
 * A user import never offers a key: with no key pinned it is refused. So the
 * test first pins a throwaway security officer key by applying a serial-1
 * policy straight to the store as managed configuration, then shares a
 * serial-2 file to [PolicyImportActivity], confirms it, and checks that
 * Settings shows the organization, serial 2 and a classical signature. Sharing
 * the serial-1 file again is refused as a lower serial, and serial 2 stays in
 * force.
 *
 * The test touches only the app's own policy record and its Keystore keys,
 * which it deletes before and after.
 */
@RunWith(AndroidJUnit4::class)
class PolicyImportFlowTest {

    private lateinit var context: Context
    private val soKey = p256()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        clearPolicyStore()
    }

    @After
    fun tearDown() {
        clearPolicyStore()
    }

    @Test
    fun userImport_afterPinnedKey_appliesHigherSerialAndRefusesLowerOne() {
        val serial1 = sign(payload(1), soKey)
        val serial2 = sign(payload(2), soKey)
        val store = EnterprisePolicyStoreHolder.get(context)
        val pinned = runBlocking {
            store.applyPolicy(serial1, PolicySourceKind.MANAGED_CONFIGURATION, null, spki(soKey))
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
                context.getString(
                    R.string.enterprise_policy_status_applied,
                    "example.org",
                    "example.org",
                    2L,
                    context.getString(R.string.policy_signature_classical),
                ),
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

    /** Deletes the app's policy record, its Keystore keys and the process's store. */
    private fun clearPolicyStore() {
        val record = File(context.filesDir, EnterprisePolicyStore.FILE_NAME)
        record.delete()
        File(record.path + ".tmp").delete()
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList()
            .filter { it.startsWith(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX) }
            .forEach { keyStore.deleteEntry(it) }
        EnterprisePolicyStoreHolder.resetForTest()
    }
}
