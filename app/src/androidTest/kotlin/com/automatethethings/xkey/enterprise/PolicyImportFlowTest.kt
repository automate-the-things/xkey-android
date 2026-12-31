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
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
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
import java.util.UUID
import javax.crypto.KeyGenerator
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
 * serial-2 envelope to [PolicyImportActivity], confirms it, and checks that
 * Settings shows the organization and serial 2. Sharing the serial-1
 * envelope again is refused as a lower serial, and serial 2 stays in force.
 *
 * The screens use the app's own policy record and Keystore keys, so the test
 * fails at its start in an app that holds any, and otherwise deletes them after
 * ([AppPolicyGuard]).
 */
@RunWith(AndroidJUnit4::class)
class PolicyImportFlowTest {

    private lateinit var context: Context
    private val policyGuard = AppPolicyGuard(ApplicationProvider.getApplicationContext())
    private val soKey = p256()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        policyGuard.requireTheAppHoldsNoPolicy()
    }

    @After
    fun tearDown() {
        policyGuard.deleteTheTestsPolicy()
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
 * Keeps a test that goes through the app's own policy store away from a policy
 * the app holds.
 *
 * [requireTheAppHoldsNoPolicy] fails the test, before anything is changed,
 * unless the app is seen to hold no policy record, no temporary record and no
 * policy key. Only after that is a policy found there the test's own, and only
 * then does [deleteTheTestsPolicy] delete anything.
 */
internal class AppPolicyGuard(private val context: Context) {

    private val recordName = EnterprisePolicyStore.FILE_NAME
    private val temporaryName = "$recordName.tmp"
    private val keyStore by lazy { KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) } }

    /** True once this run has seen that the app holds no policy. */
    var appHeldNoPolicy = false
        private set

    fun requireTheAppHoldsNoPolicy() {
        assertTrue(
            "This test replaces the app's enterprise policy. It stopped before it changed " +
                "anything, because the app holds a policy or because it could not be checked " +
                "that it holds none.",
            holdsNoPolicy()
        )
        appHeldNoPolicy = true
        EnterprisePolicyStoreHolder.resetForTest()
    }

    /** Deletes the policy record and keys the test stored, and the process's store. */
    fun deleteTheTestsPolicy() {
        if (!appHeldNoPolicy) return
        File(context.filesDir, recordName).delete()
        File(context.filesDir, temporaryName).delete()
        keyStore.aliases().toList().filter(::isPolicyKey).forEach { keyStore.deleteEntry(it) }
        EnterprisePolicyStoreHolder.resetForTest()
    }

    /** False also when it cannot be told: a directory or a Keystore that does not answer. */
    private fun holdsNoPolicy(): Boolean = try {
        val files = context.filesDir.list()
        files != null && recordName !in files && temporaryName !in files && listsNoPolicyKey()
    } catch (e: Exception) {
        Log.w("AppPolicyGuard", "The app's policy store could not be checked", e)
        false
    }

    /**
     * The Keystore reports a failed listing as an empty or a short one. So a
     * key of this check's own, which sorts after the policy keys, has to be in
     * the listing before it counts as an answer.
     */
    private fun listsNoPolicyKey(): Boolean {
        val probe = "zz_policy_check_${UUID.randomUUID()}"
        try {
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
                init(
                    KeyGenParameterSpec.Builder(probe, KeyProperties.PURPOSE_ENCRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .build()
                )
                generateKey()
            }
            val aliases = keyStore.aliases().toList()
            return probe in aliases && aliases.none(::isPolicyKey)
        } finally {
            keyStore.deleteEntry(probe)
        }
    }

    private fun isPolicyKey(alias: String): Boolean =
        alias.startsWith(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX)

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
    }
}
