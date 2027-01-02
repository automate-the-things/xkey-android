// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.ui

import android.content.Context
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.espresso.Espresso.closeSoftKeyboard
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.action.ViewActions.replaceText
import androidx.test.espresso.action.ViewActions.scrollTo
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withHint
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.AppAuthority
import com.automatethethings.xkey.ca.CaTestSupport
import com.automatethethings.xkey.ca.RunAuthority
import com.automatethethings.xkey.ca.RunKeys
import com.automatethethings.xkey.ca.commonNameOf
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.storage.XKeyDatabase
import com.automatethethings.xkey.storage.dao.KeyDao
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore

/**
 * Rollback behaviour of `CertificateManagementActivity.issueCertificate`.
 *
 * Issuance generates an Android Keystore key and writes a `keys` row *before* it
 * builds the CSR and asks the CA to sign it. Everything after that point can
 * throw, and every throw lands in one catch that reports the failure and returns
 * — so a failed issuance used to leave a Keystore alias and a key row behind
 * with no certificate referencing them and nothing to notice.
 *
 * The failure this suite provokes is an ordinary user mistake: a common name of
 * 65 characters. `subjectName` refuses more than 64 (RFC 5280 ub-common-name),
 * after the key exists and before the CSR is built. A comma in the common name
 * is no failure: it is part of the name, and one test here issues it.
 *
 * ## Shared state
 *
 * The authority is this class's own, under names that carry an id of the run:
 * the screen gets it through [AppAuthority], so the app's authority is never
 * read, reset or issued from. The `keys` and `certificates` tables, the Android
 * Keystore and the audit log are the app's, so a test asks only about, and
 * removes only, the certificates its own authority signed and the keys whose
 * label holds the run's id.
 */
@RunWith(AndroidJUnit4::class)
class CertificateIssuanceRollbackTest {

    private lateinit var context: Context
    private lateinit var keyDao: KeyDao

    private val runId = System.nanoTime().toString()

    /** How the app opens its authority, put back once the screen is closed. */
    private val appAuthority = AppAuthority.open

    /** The screen the test launched. */
    private var launched: ActivityScenario<CertificateManagementActivity>? = null

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        keyDao = XKeyDatabase.getInstance(context).keyDao()
        AppAuthority.open = AUTHORITY::open
    }

    @After
    fun tearDown() {
        try {
            launched?.close()
        } finally {
            AppAuthority.open = appAuthority
        }
        runBlocking {
            AUTHORITY.removeIssued(context)
            RunKeys.remove(context, runId)
        }
    }

    // -----------------------------------------------------------------
    // A failed issuance
    // -----------------------------------------------------------------

    /**
     * The failure is reported, and neither half of the abandoned key survives it.
     *
     * The error snackbar is asserted first: if the subject ever stopped throwing,
     * the cleanup assertions below would pass for the wrong reason.
     */
    @Test
    fun anIssuanceThatFailsAfterKeyGeneration_leavesNoKeyBehind() {
        val scenario = launch()

        issue(scenario, commonName = tooLong("Rollback Fail $runId"))

        assertIssuanceFailed(scenario)
        // The row and the alias may be gone already; the audit log still names
        // the key the issuance made.
        awaitCondition(
            "The issuance should have recorded the key it made in the audit log",
            ROLLBACK_TIMEOUT_MS
        ) { keyIds().isNotEmpty() }
        val abandoned = keyIds()
        awaitCondition(
            "The abandoned keys row should have been deleted",
            ROLLBACK_TIMEOUT_MS
        ) { ownKeyRows().isEmpty() }
        awaitCondition(
            "The abandoned Keystore alias should have been deleted",
            ROLLBACK_TIMEOUT_MS
        ) { abandoned.none(::isInKeystore) }
    }

    /** A failure that rolls back its key must not have issued anything either. */
    @Test
    fun anIssuanceThatFails_storesNoCertificate() {
        val scenario = launch()

        issue(scenario, commonName = tooLong("Rollback None $runId"))

        assertIssuanceFailed(scenario)
        assertEquals(
            "A failed issuance must not write a certificate row",
            0,
            issued().size
        )
    }

    // -----------------------------------------------------------------
    // A successful issuance
    // -----------------------------------------------------------------

    /**
     * The rollback must fire only on failure: a certificate whose signing key had
     * been deleted out from under it would be unusable.
     */
    @Test
    fun aSuccessfulIssuance_keepsItsSigningKey() {
        val scenario = launch()
        val commonName = "rollback-ok-$runId"

        issue(scenario, commonName)

        // The snackbar is LENGTH_SHORT and issuance is slow enough on an
        // emulator that it can come and go, so the certificate row is what
        // proves the happy path ran.
        awaitCondition(
            "A certificate for CN=$commonName should have been issued",
            ISSUE_TIMEOUT_MS
        ) {
            issued().any { it.subjectDN.contains("CN=$commonName") }
        }
        awaitCondition(
            "The signing key should still be recorded after a successful issuance",
            ROLLBACK_TIMEOUT_MS
        ) { ownKeyRows().any { row -> row.label.startsWith(commonName) } }
        val keyId = ownKeyRows().first { it.label.startsWith(commonName) }.keyId
        assertTrue(
            "The signing key should still be in the Keystore",
            isInKeystore(keyId)
        )
    }

    /** A comma is part of the common name, never the start of another attribute. */
    @Test
    fun aCommonNameWithAComma_isIssuedAsTyped() {
        val scenario = launch()
        val commonName = "Acme, Inc. $runId"

        issue(scenario, commonName)

        awaitCondition(
            "A certificate for \"$commonName\" should have been issued",
            ISSUE_TIMEOUT_MS
        ) {
            issued().any { commonNameOf(it.subjectDN) == commonName }
        }
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /** [name] made one character longer than a common name may be. */
    private fun tooLong(name: String): String = name.padEnd(65, 'x')

    private fun launch(): ActivityScenario<CertificateManagementActivity> =
        ActivityScenario.launch(CertificateManagementActivity::class.java).also { launched = it }

    private fun string(
        scenario: ActivityScenario<CertificateManagementActivity>,
        resId: Int
    ): String = withActivity(scenario) { it.getString(resId) }

    /** Opens the issue dialog, fills in [commonName] only, and confirms. */
    private fun issue(
        scenario: ActivityScenario<CertificateManagementActivity>,
        commonName: String
    ) {
        clickClickableWithExactText(scenario, string(scenario, R.string.cert_issue_title))
        onView(withText(R.string.cert_issue_profile))
            .inRoot(isDialog())
            .check(matches(isDisplayed()))
        onView(withHint(R.string.cert_issue_subject_cn_hint))
            .inRoot(isDialog())
            .perform(scrollTo(), replaceText(commonName))
        closeSoftKeyboard()
        // The positive button repeats the dialog title and the FAB label, so a
        // text matcher would be ambiguous.
        onView(withId(android.R.id.button1)).inRoot(isDialog()).perform(click())
    }

    /**
     * Asserts that the issuance reported a failure.
     *
     * Generating the key is slow enough on an emulator to outlast the default
     * polling budget, so this waits as long as an issuance itself is given. It
     * runs before every cleanup assertion: without it, a subject that had
     * stopped throwing would let "nothing was left behind" pass for the wrong
     * reason.
     */
    private fun assertIssuanceFailed(
        scenario: ActivityScenario<CertificateManagementActivity>
    ) {
        assertTrue(
            "The issuance should have reported a failure",
            awaitShownTextInTree(scenario, ISSUE_ERROR_PREFIX, ISSUE_TIMEOUT_MS)
        )
    }

    /** The certificates this class's authority signed. */
    private fun issued() = runBlocking { AUTHORITY.issued(context) }

    /** The ids of the keys made for this run, also of those removed again. */
    private fun keyIds(): Set<String> = runBlocking { RunKeys.idsOf(context, runId) }

    private fun ownKeyRows() =
        runBlocking { keyDao.getAll() }.filter { runId in it.label }

    private fun isInKeystore(keyId: String): Boolean =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            .containsAlias(KeystoreManager.generalKeyAlias(keyId))

    // JUnit needs the lifecycle hooks below to be public statics, so the
    // companion cannot be private.
    companion object {

        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        /**
         * The stable prefix of `cert_issue_error`, whose suffix is the parser's
         * own message and therefore not worth asserting.
         */
        private const val ISSUE_ERROR_PREFIX = "Failed to issue certificate"

        /** Key generation plus CSR signing needs more than the default budget. */
        private const val ISSUE_TIMEOUT_MS = 30_000L

        /** The rollback runs after the failure, on the IO dispatcher. */
        private const val ROLLBACK_TIMEOUT_MS = 15_000L

        /** The authority of this run, which the screen issues from. */
        private val AUTHORITY = RunAuthority("certificate_issuance_rollback_test")

        @JvmStatic
        @BeforeClass
        fun generateCaHierarchy() {
            CaTestSupport.ensureInitialized(
                AUTHORITY.open(ApplicationProvider.getApplicationContext()),
                AUTHORITY.subject
            )
        }

        /** Removes the class's own authority; the app's is not touched. */
        @JvmStatic
        @AfterClass
        fun removeCaHierarchy() {
            runBlocking { AUTHORITY.remove(ApplicationProvider.getApplicationContext()) }
        }
    }
}
