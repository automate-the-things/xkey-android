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
package com.automatethethings.xkey.ca

import android.app.Application
import com.automatethethings.xkey.crypto.AlgorithmClass
import com.automatethethings.xkey.crypto.FormatAlgorithm
import com.automatethethings.xkey.crypto.SSHCertificateEncoder
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * OpenSSH reads the certificates the authority issues: `ssh-keygen -L` accepts one, and
 * refuses it when its signature or its signed content was altered.
 */
@RunWith(RobolectricTestRunner::class)
@Config(application = Application::class)
class SSHCertificateOpenSshTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val ca = ecKeys()
    private val aliases = mutableListOf<String>()

    /** How often the CA key signed. */
    private var signatures = 0

    private val authority = SSHCertificateAuthority { alias ->
        aliases += alias
        SSHCertificateSigner(ca.public) { data ->
            signatures++
            Signature.getInstance("SHA256withECDSA").run {
                initSign(ca.private)
                update(data)
                sign()
            }
        }
    }

    private fun ecKeys(): KeyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()

    private fun issue(): IssuedSSHCertificate = runBlocking {
        authority.issueUserCertificate(ecKeys().public, "alice@example.com", listOf("alice", "deploy"))
    }

    /** The exit code and the output of `ssh-keygen -L` on [certificate]. */
    private fun list(certificate: String): Pair<Int, String> {
        val file = folder.newFile().apply { writeText("$certificate\n") }
        // The output goes to a file: reading it from the program would wait for the
        // program without the limit.
        val output = folder.newFile()
        val program = ProcessBuilder("ssh-keygen", "-L", "-f", file.path)
            .redirectErrorStream(true)
            .redirectOutput(output)
        val process = try {
            program.start()
        } catch (e: IOException) {
            throw AssertionError("This test needs ssh-keygen of the OpenSSH client, which did not start", e)
        }
        try {
            process.outputStream.close()
            assertTrue("ssh-keygen did not end", process.waitFor(30, TimeUnit.SECONDS))
            return process.exitValue() to output.readText()
        } finally {
            process.destroyForcibly()
        }
    }

    /** The certificate line [certificate] with [change] made to its bytes. */
    private fun altered(certificate: String, change: (ByteArray) -> Unit): String {
        val (type, data) = certificate.split(' ')
        val bytes = Base64.getDecoder().decode(data).also(change)
        return "$type ${Base64.getEncoder().encodeToString(bytes)}"
    }

    private fun assertRefused(certificate: String) {
        val (exit, output) = list(certificate)
        assertNotEquals(output, 0, exit)
        assertTrue(output, "Signing CA:" !in output)
    }

    @Test
    fun `OpenSSH accepts a user certificate and prints what was issued`() {
        val issued = issue()
        val (exit, output) = list(issued.certificate)

        assertEquals(output, 0, exit)
        val lines = output.lines().map { it.trim() }
        val name = FormatAlgorithm.SSH_ECDSA_P256.contractName
        assertTrue(output, "Type: $name user certificate" in lines)
        assertEquals(AlgorithmClass.CLASSICAL, issued.algorithmClass)

        val digest = MessageDigest.getInstance("SHA-256")
            .digest(SSHCertificateEncoder.encodePublicKeyBlob(ca.public))
        val fingerprint = Base64.getEncoder().withoutPadding().encodeToString(digest)
        assertTrue(output, "Signing CA: ECDSA SHA256:$fingerprint (using ecdsa-sha2-nistp256)" in lines)

        assertTrue(output, "Key ID: \"alice@example.com\"" in lines)
        assertTrue(output, "Serial: ${issued.serialNumber}" in lines)
        val principals = lines.subList(lines.indexOf("Principals:") + 1, lines.indexOf("Critical Options: (none)"))
        assertEquals(output, listOf("alice", "deploy"), principals)
        assertTrue(output, "permit-pty" in lines.drop(lines.indexOf("Extensions:")))
        assertEquals(listOf("xkey_ssh_ca"), aliases)
    }

    @Test
    fun `OpenSSH reads options with an empty value next to the flags`() {
        val issued = runBlocking {
            authority.issueUserCertificate(
                ecKeys().public,
                "alice@example.com",
                listOf("alice"),
                criticalOptions = mapOf("force-command" to "", "source-address" to "192.0.2.0/24,2001:db8::1")
            )
        }
        val (exit, output) = list(issued.certificate)

        assertEquals(output, 0, exit)
        val lines = output.lines().map { it.trim() }
        val options = lines.subList(lines.indexOf("Critical Options:") + 1, lines.indexOf("Extensions:"))
        assertEquals(output, listOf("force-command", "source-address 192.0.2.0/24,2001:db8::1"), options)
        assertTrue(output, "permit-pty" in lines.drop(lines.indexOf("Extensions:")))
    }

    /** sshd rejects a certificate with such a list, so none is signed. */
    @Test
    fun `an address list with an empty entry is refused before anything is signed`() = runBlocking {
        val refused = listOf("", " ", ",", "192.0.2.1,", ",192.0.2.1", "192.0.2.1,,192.0.2.2", "192.0.2.1, ,192.0.2.2")
        for (addresses in refused) {
            val failure = runCatching {
                authority.issueUserCertificate(
                    ecKeys().public,
                    "alice@example.com",
                    listOf("alice"),
                    criticalOptions = mapOf("force-command" to "", "source-address" to addresses)
                )
            }.exceptionOrNull()

            assertTrue("\"$addresses\": $failure", failure is IllegalArgumentException)
            assertEquals("\"$addresses\" was signed", 0, signatures)
        }
    }

    /** OpenSSH refuses a certificate with such a flag, so none is signed. */
    @Test
    fun `a flag with a value is refused before anything is signed`() = runBlocking {
        val flag = mapOf("permit-pty" to "yes")
        val requests = listOf(flag to emptyMap(), emptyMap<String, String>() to flag)
        for ((extensions, criticalOptions) in requests) {
            val failure = runCatching {
                authority.issueUserCertificate(
                    ecKeys().public,
                    "alice@example.com",
                    listOf("alice"),
                    extensions = extensions,
                    criticalOptions = criticalOptions
                )
            }.exceptionOrNull()

            assertTrue("$failure", failure is IllegalArgumentException)
            assertEquals("the certificate was signed", 0, signatures)
        }
    }

    @Test
    fun `OpenSSH refuses a certificate whose signature was altered`() {
        // The last byte is the low byte of the signature's s: the encoding stays valid.
        assertRefused(altered(issue().certificate) { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() })
    }

    @Test
    fun `OpenSSH refuses a certificate whose principal was altered`() {
        assertRefused(
            altered(issue().certificate) {
                val at = String(it, Charsets.ISO_8859_1).indexOf("deploy")
                assertTrue(at > 0)
                it[at] = 'x'.code.toByte()
            }
        )
    }
}
