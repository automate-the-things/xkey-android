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

import com.automatethethings.xkey.policy.PolicyFile
import com.automatethethings.xkey.policy.PolicySignature
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.util.BigIntegers

/**
 * Builds signed policy files on the device, the way the policy signer does:
 * a compact JWS with an ES256 signature, written as the 64-byte r||s, and
 * `kid` the hex SHA-256 of the signer's SPKI. The key is a throwaway made in
 * software, never in the Keystore, and the validity window is taken from the
 * device clock so the fixture never lapses.
 */
object PolicyFlowSigner {

    /** A throwaway P-256 key pair. */
    fun p256(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    fun spki(key: KeyPair): ByteArray = key.public.encoded

    /**
     * A payload for `example.org` with [serial], valid from a day ago for 30
     * days, with [extra] (comma-separated `"name":value` fields) appended
     * when not empty.
     */
    fun payload(serial: Long, now: Instant = Instant.now(), extra: String = ""): String {
        val notBefore = now.minus(Duration.ofDays(1)).truncatedTo(ChronoUnit.SECONDS)
        val expires = now.plus(Duration.ofDays(30)).truncatedTo(ChronoUnit.SECONDS)
        return (
            listOf(
                "\"policy_version\":1",
                "\"policy_serial\":$serial",
                "\"org_id\":\"example.org\"",
                "\"not_before\":\"$notBefore\"",
                "\"expires\":\"$expires\"",
            ) + listOf(extra).filter { it.isNotEmpty() }
            ).joinToString(",", "{", "}")
    }

    /** A policy file holding [payload], signed by [signer]. */
    fun sign(payload: String, signer: KeyPair): ByteArray {
        val header = """{"alg":"ES256","kid":"${PolicySignature.keyId(spki(signer))}","typ":"${PolicyFile.TYP}"}"""
        val signingInput = "${b64(header.toByteArray(Charsets.UTF_8))}.${b64(payload.toByteArray(Charsets.UTF_8))}"
        val signature = b64(signRaw(signer, signingInput.toByteArray(Charsets.US_ASCII)))
        return "$signingInput.$signature".toByteArray(Charsets.US_ASCII)
    }

    private fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun signRaw(key: KeyPair, message: ByteArray): ByteArray {
        val der = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(message)
            sign()
        }
        val seq = ASN1Sequence.getInstance(der)
        val r = ASN1Integer.getInstance(seq.getObjectAt(0)).positiveValue
        val s = ASN1Integer.getInstance(seq.getObjectAt(1)).positiveValue
        return BigIntegers.asUnsignedByteArray(32, r) + BigIntegers.asUnsignedByteArray(32, s)
    }
}
