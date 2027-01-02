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

package com.automatethethings.xkey.ui

import android.content.Context
import android.content.Intent
import com.automatethethings.xkey.R
import com.automatethethings.xkey.ca.AndroidCA
import com.automatethethings.xkey.ca.CertificateEntity
import com.automatethethings.xkey.ca.CertificateProfile
import com.google.android.material.floatingactionbutton.ExtendedFloatingActionButton
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowDialog
import org.robolectric.shadows.ShadowLog
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date

/** The class of a certificate and of the authority, as the two certificate screens show it. */
@RunWith(RobolectricTestRunner::class)
class CertificateClassTest : LoadFailureTestBase() {

    private val prefs get() = context.getSharedPreferences("xkey_ca", Context.MODE_PRIVATE)

    private val authorityLine = Regex("Authority class: .*")

    @After
    fun removeAuthority() {
        prefs.edit().clear().commit()
    }

    private fun keys(algorithm: String, bits: Int): KeyPair =
        KeyPairGenerator.getInstance(algorithm).apply { initialize(bits) }.generateKeyPair()

    private fun selfSigned(keys: KeyPair, signature: String): X509Certificate {
        val now = System.currentTimeMillis()
        val name = X500Name("CN=Test Root")
        val holder = JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date(now - DAY), Date(now + 1000 * DAY), name, keys.public
        ).build(JcaContentSignerBuilder(signature).build(keys.private))
        return JcaX509CertificateConverter().getCertificate(holder)
    }

    /** Stores an authority as [AndroidCA] does; one key serves as the root's and the intermediate's. */
    private fun storeAuthority(root: String = "SHA256withECDSA", intermediate: String = root) {
        val keys = keys("EC", 256)
        fun certificate(signature: String) = Base64.getEncoder().encodeToString(selfSigned(keys, signature).encoded)
        FakeAndroidKeyStore.keys[AndroidCA.ROOT_CA_ALIAS] = keys.private
        FakeAndroidKeyStore.keys[AndroidCA.INTERMEDIATE_CA_ALIAS] = keys.private
        prefs.edit()
            .putString("root_ca_cert_der", certificate(root))
            .putString("intermediate_ca_cert_der", certificate(intermediate))
            .commit()
    }

    private fun storeCertificate(certificate: X509Certificate): String {
        val pem = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(certificate.encoded)
        runBlocking {
            real.certificateDao().insert(
                CertificateEntity(
                    serialNumber = "1", subjectDN = "CN=$ROW", issuerDN = "CN=$ROW",
                    notBefore = certificate.notBefore.time, notAfter = certificate.notAfter.time,
                    profile = "tls-server", fingerprint = "ab",
                    certificatePEM = "-----BEGIN CERTIFICATE-----\n$pem\n-----END CERTIFICATE-----\n"
                )
            )
        }
        return "1"
    }

    /** The texts of the detail screen from the signature algorithm's label on. */
    private fun signatureLines(serialNumber: String): List<String> {
        val intent = Intent(context, CertificateDetailActivity::class.java)
            .putExtra(CertificateDetailActivity.EXTRA_SERIAL_NUMBER, serialNumber)
        val controller = open(CertificateDetailActivity::class.java, intent)
        awaitText(controller, text(R.string.cert_detail_signature_algorithm))
        return shownTexts(controller).dropWhile { it != text(R.string.cert_detail_signature_algorithm) }.take(4)
    }

    private fun authorityLines(controller: ActivityController<*>) =
        shownTexts(controller).filter { authorityLine.matches(it) }

    private fun awaitAuthorityLines(controller: ActivityController<*>, vararg lines: String) =
        await("the card shows ${lines.toList()}") { authorityLines(controller) == lines.toList() }

    private fun openCertificates(): ActivityController<CertificateManagementActivity> {
        store()
        return open(CertificateManagementActivity::class.java).also { awaitText(it, ROW) }
    }

    /** Leaves the screen and comes back; `restart()` also starts it, and `start()` alone would make the next stop a no-op. */
    private fun startAgain(controller: ActivityController<*>) {
        controller.pause().stop().restart().resume()
    }

    /** Opens the issue dialog by its button and returns a reader of its texts. */
    private fun openIssueDialog(controller: ActivityController<*>): () -> List<String> {
        views(controller.get().window.decorView).filterIsInstance<ExtendedFloatingActionButton>().single().performClick()
        val dialog = ShadowDialog.getLatestDialog()
        return { shownTexts(dialog.window!!.decorView) }
    }

    @Test
    fun `a certificate the authority issued shows Classical under its signature algorithm`() {
        storeAuthority()
        val ca = AndroidCA(context).apply { certificateDao = real.certificateDao() }
        val issued = runBlocking {
            ca.issueForPublicKey(keys("EC", 256).public, X500Name("CN=$ROW"), CertificateProfile.TLSServer())
        }

        assertEquals(
            listOf("Signature Algorithm", "SHA256withECDSA", "Signature class", "Classical"),
            signatureLines(issued.serialNumber)
        )
    }

    @Test
    fun `a certificate signed with an algorithm the app does not know shows Unknown`() {
        val certificate = selfSigned(keys("EC", 256), "SHA1withECDSA")

        assertEquals(
            listOf("Signature Algorithm", "SHA1withECDSA", "Signature class", "Unknown"),
            signatureLines(storeCertificate(certificate))
        )
    }

    @Test
    fun `a certificate signed with RSA shows Classical`() {
        val certificate = selfSigned(keys("RSA", 2048), "SHA256withRSA")

        assertEquals(
            listOf("Signature Algorithm", "SHA256withRSA", "Signature class", "Classical"),
            signatureLines(storeCertificate(certificate))
        )
    }

    @Test
    fun `the certificates screen shows the authority's class on its card and in the issue dialog`() {
        storeAuthority()
        val controller = openCertificates()
        awaitAuthorityLines(controller, "Authority class: Classical")

        val dialogTexts = openIssueDialog(controller)

        await("the dialog shows the class") { "Authority class: Classical" in dialogTexts() }
    }

    @Test
    fun `the card shows the root's class and the issue dialog the class of the intermediate that signs`() {
        storeAuthority(root = "SHA256withECDSA", intermediate = "SHA1withECDSA")
        val controller = openCertificates()
        awaitAuthorityLines(controller, "Authority class: Classical")

        val dialogTexts = openIssueDialog(controller)

        await("the dialog shows a class") { dialogTexts().any { authorityLine.matches(it) } }
        assertEquals(listOf("Authority class: Unknown"), dialogTexts().filter { authorityLine.matches(it) })
        assertEquals(listOf("Authority class: Classical"), authorityLines(controller))
    }

    @Test
    fun `the issue dialog shows no class when the intermediate's certificate cannot be read`() {
        storeAuthority()
        prefs.edit().putString("intermediate_ca_cert_der", "AAAA").commit()
        val controller = openCertificates()
        awaitAuthorityLines(controller, "Authority class: Classical")

        val dialogTexts = openIssueDialog(controller)

        // The root's certificate is readable, so only the dialog's read can log this.
        await("the dialog's read failed, or a class is shown") {
            ShadowLog.getLogs().any { it.tag == "CertManagement" && "cannot be read" in it.msg.orEmpty() } ||
                dialogTexts().any { authorityLine.matches(it) }
        }
        assertTrue("the dialog is open", text(R.string.cert_issue_profile) in dialogTexts())
        assertEquals(emptyList<String>(), dialogTexts().filter { authorityLine.matches(it) })
        assertEquals(listOf("Authority class: Classical"), authorityLines(controller))
    }

    @Test
    fun `an authority signed with an algorithm the app does not know shows Unknown`() {
        storeAuthority("SHA1withECDSA")

        awaitAuthorityLines(openCertificates(), "Authority class: Unknown")
    }

    @Test
    fun `no class is shown without an authority, and the card follows when one is made or reset`() {
        val controller = openCertificates()
        assertEquals("no authority yet", emptyList<String>(), authorityLines(controller))

        storeAuthority()
        startAgain(controller)
        awaitAuthorityLines(controller, "Authority class: Classical")

        FakeAndroidKeyStore.clear()
        prefs.edit().clear().commit()
        startAgain(controller)
        awaitAuthorityLines(controller)

        val dialogTexts = openIssueDialog(controller)
        assertTrue("the dialog is open", text(R.string.cert_issue_profile) in dialogTexts())
        assertTrue("the dialog names no class", dialogTexts().none { authorityLine.matches(it) })
    }

    @Test
    fun `an authority's certificate that cannot be read shows no class`() {
        storeAuthority()
        val controller = openCertificates()
        awaitAuthorityLines(controller, "Authority class: Classical")

        prefs.edit().putString("root_ca_cert_der", "AAAA").commit()
        startAgain(controller)

        awaitAuthorityLines(controller)
    }

    private companion object {
        const val DAY = 24L * 60 * 60 * 1000
    }
}
