/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.app.Activity
import android.content.Intent
import android.widget.EditText
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.ca.IssuedCertificate
import com.automatethethings.xkey.ca.subjectName
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.enterprise.EffectivePolicy
import com.automatethethings.xkey.enterprise.EnterprisePolicyGate
import com.automatethethings.xkey.storage.KeyPolicyStore
import com.automatethethings.xkey.testing.ReleaseMocks
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import java.util.concurrent.CopyOnWriteArrayList
import javax.security.auth.x500.X500Principal
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController

/** A certificate's name is issued as it is typed and shown in full. */
@RunWith(RobolectricTestRunner::class)
class CertificateNamesTest : WriteFailureTestBase() {

    @get:Rule
    val releaseMocks = ReleaseMocks()

    // --- Issuing ---

    /** Every subject the dialog asked the CA to issue. */
    private val issued = CopyOnWriteArrayList<X500Name>()

    private fun setLazy(screen: Activity, name: String, value: Any) {
        screen.javaClass.getDeclaredField("$name\$delegate").apply { isAccessible = true }.set(screen, lazyOf(value))
    }

    /** The certificates screen with a CA that records the subject, and a key store that makes any key. */
    private fun openForIssuing(): ActivityController<CertificateManagementActivity> {
        val controller = open(CertificateManagementActivity::class.java)
        val ca = mockk<AndroidCA> {
            every { isInitialized() } returns true
            every { createCSR(any(), any()) } returns byteArrayOf(1)
            coEvery { issueCertificate(any(), any(), any(), any()) } answers {
                issued += thirdArg<X500Name>()
                IssuedCertificate(byteArrayOf(1), listOf(byteArrayOf(1)), "1", "CN=x", 0, "ab")
            }
        }
        val keystore = mockk<KeystoreManager>(relaxed = true) {
            coEvery { generateKeyForAlgorithm(any(), any(), any(), any(), any()) } returns byteArrayOf(1)
        }
        setLazy(controller.get(), "androidCA", ca)
        setLazy(controller.get(), "keystoreManager", keystore)
        setLazy(controller.get(), "policyGate", EnterprisePolicyGate(flowOf(EffectivePolicy.None)))
        setLazy(
            controller.get(), "keyPolicyStore",
            KeyPolicyStore(real.keyPolicyDao(), object : KeyPolicyStore.Transactor {
                override suspend fun <T> run(block: suspend () -> T): T = block()
            })
        )
        return controller
    }

    /** Types the two names into the issue dialog, confirms it and returns the attributes of the subject issued. */
    private fun issue(commonName: String, organisation: String): List<Pair<String, String>> {
        val controller = openForIssuing()
        call(controller.get(), "showIssueCertificateDialog")
        fun field(hint: Int) = views(latestDialog().window!!.decorView).filterIsInstance<EditText>()
            .single { it.hint?.toString() == text(hint) }
        field(R.string.cert_issue_subject_cn_hint).setText(commonName)
        field(R.string.cert_issue_organization_hint).setText(organisation)
        confirm()
        awaitText(controller, text(R.string.cert_issue_success))
        return X500Name.getInstance(issued.single().encoded).rdNs.flatMap { it.typesAndValues.toList() }
            .map { it.type.id to (it.value as ASN1String).string }
    }

    @Test
    fun `the issue dialog hands both names to the CA as typed`() {
        assertEquals(
            listOf(BCStyle.CN.id to " Acme, Inc. ", BCStyle.O.id to " Acme, Inc. "),
            issue(" Acme, Inc. ", " Acme, Inc. ")
        )
    }

    @Test
    fun `a field of the issue dialog with only spaces is empty`() {
        assertEquals(listOf(BCStyle.CN.id to ""), issue("  ", "  "))
    }

    // --- Showing ---

    /** Stores a certificate named `Acme, Inc.`, its subject written as an issued one's is. */
    private fun storeAcme() = runBlocking {
        val subject = X500Principal(subjectName("Acme, Inc.", "Acme").encoded).name
        real.certificateDao().insert(
            CertificateEntity(
                serialNumber = "1", subjectDN = subject, issuerDN = "CN=ca", notBefore = 0,
                notAfter = System.currentTimeMillis() + 3_600_000, profile = "tls-server", fingerprint = "ab",
                certificatePEM = ""
            )
        )
    }

    private fun assertNameShown(controller: ActivityController<*>) {
        awaitText(controller, "Acme")
        val shown = shownTexts(controller)
        assertTrue("the whole name is a text of its own: $shown", "Acme, Inc." in shown)
    }

    @Test
    fun `the certificate list shows a name with a comma in full`() {
        storeAcme()
        assertNameShown(open(CertificateManagementActivity::class.java))
    }

    @Test
    fun `the certificate detail heading shows a name with a comma in full`() {
        storeAcme()
        val intent = Intent(context, CertificateDetailActivity::class.java)
            .putExtra(CertificateDetailActivity.EXTRA_SERIAL_NUMBER, "1")
        assertNameShown(open(CertificateDetailActivity::class.java, intent))
    }
}
