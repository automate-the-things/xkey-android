// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.app.Activity
import android.content.Intent
import android.widget.EditText
import android.widget.Spinner
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.ca.CertificateProfile
import com.automatethethings.xkey.ca.IssuedCertificate
import com.automatethethings.xkey.ca.TcgDeviceIdentityName
import com.automatethethings.xkey.ca.subjectName
import com.automatethethings.xkey.crypto.KeystoreManager
import com.automatethethings.xkey.crypto.SoftwareTpm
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

    /** The profile of each of them. */
    private val profiles = CopyOnWriteArrayList<CertificateProfile>()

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
                profiles += secondArg<CertificateProfile>()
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

    // --- The names of the profiles ---

    /** The profiles the issue dialog offers, in its words. */
    private fun profileChoice(): Spinner =
        views(latestDialog().window!!.decorView).filterIsInstance<Spinner>().single()

    private fun Spinner.choices(): List<String> = (0 until count).map { getItemAtPosition(it).toString() }

    @Test
    fun `the issue dialog names the device identity of a key of this phone`() {
        val controller = openForIssuing()
        call(controller.get(), "showIssueCertificateDialog")
        val choices = profileChoice().choices()
        assertTrue("$choices", "Device Identity (key on this phone)" in choices)
        // Certificates for the keys of a desktop's TPM are not issued here.
        for (name in listOf("LDevID", "LAK", "Attestation")) {
            assertTrue("$name is offered: $choices", choices.none { name in it })
        }

        profileChoice().setSelection(choices.indexOf(text(R.string.cert_issue_profile_device_identity)))
        confirm()
        awaitText(controller, text(R.string.cert_issue_success))
        assertEquals(CertificateProfile.IDevID(validityDays = 365), profiles.single())
    }

    /** What the filter and the detail screen call the profile, which three kinds of certificates are stored under. */
    @Test
    fun `the name of a stored device certificate fits each that is stored under it`() {
        assertEquals("Device Identity or Attestation", text(R.string.cert_filter_idevid))
        val tpm = TcgDeviceIdentityName(SoftwareTpm().ekCertificate)
        for (profile in listOf(
            CertificateProfile.IDevID(), CertificateProfile.TcgIAK(tpm), CertificateProfile.TcgIDevID(tpm)
        )) assertEquals("idevid", profile.profileName)
        storeAcme(profile = "idevid")

        awaitText(open(CertificateManagementActivity::class.java), text(R.string.cert_filter_idevid))
        val intent = Intent(context, CertificateDetailActivity::class.java)
            .putExtra(CertificateDetailActivity.EXTRA_SERIAL_NUMBER, "1")
        awaitText(open(CertificateDetailActivity::class.java, intent), text(R.string.cert_filter_idevid))
    }

    // --- Showing ---

    /** Stores a certificate named `Acme, Inc.`, its subject written as an issued one's is. */
    private fun storeAcme(profile: String = "tls-server") = runBlocking {
        val subject = X500Principal(subjectName("Acme, Inc.", "Acme").encoded).name
        real.certificateDao().insert(
            CertificateEntity(
                serialNumber = "1", subjectDN = subject, issuerDN = "CN=ca", notBefore = 0,
                notAfter = System.currentTimeMillis() + 3_600_000, profile = profile, fingerprint = "ab",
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
