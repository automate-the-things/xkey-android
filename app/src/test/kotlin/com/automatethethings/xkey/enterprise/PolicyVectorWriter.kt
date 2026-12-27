package com.automatethethings.xkey.enterprise

import java.io.File
import java.security.KeyPair
import java.security.MessageDigest
import java.util.Base64

/**
 * Writes the policy file test vector that this app and the desktop both read
 * in their tests. Every run makes new keys in memory and writes only their
 * public halves, so nobody can sign a further file for a written vector: a
 * changed vector is always a whole new one.
 */
object PolicyVectorWriter {
    const val SO_KEY = "so-key.spki.hex"
    const val ENVELOPE_SO_KEY = "envelope-so-key.spki.hex"
    const val COMPOSITE_SO_KEY = "composite-so-key.spki.hex"
    const val ACCEPTED = "accepted.jws"
    const val ACCEPTED_COMPOSITE = "accepted-composite.jws"
    const val CASES = "cases.json"
    const val SUMS = "SHA256SUMS"

    /** The outcome of an accepted file in [CASES]; any other outcome is a [RefusalReason]'s name. */
    const val APPLIED = "APPLIED"

    /** The time to verify at, inside the validity of the golden payload. */
    const val VERIFY_AT = "2026-06-01T00:00:00Z"

    private class Case(val file: String, val key: String, val outcome: String, val bytes: ByteArray)

    /** Writes every file of a new vector into [dir], which exists. */
    fun write(dir: File) {
        val soKey = PolicyTestSigner.p256()
        val envelopeKey = PolicyTestSigner.p256()
        val compositeKey = PolicyTestSigner.composite()
        val files = sortedMapOf(
            SO_KEY to publicHex(soKey),
            ENVELOPE_SO_KEY to publicHex(envelopeKey),
            COMPOSITE_SO_KEY to publicHex(compositeKey),
        )
        val cases = cases(soKey, envelopeKey) + compositeCases(compositeKey)
        cases.associateTo(files) { it.file to it.bytes }
        files[CASES] = casesJson(cases).toByteArray(Charsets.UTF_8)
        files[SUMS] = files.entries.joinToString("") { (name, bytes) -> "${sha256(bytes)}  $name\n" }
            .toByteArray(Charsets.US_ASCII)
        files.forEach { (name, bytes) -> File(dir, name).writeBytes(bytes) }
    }

    /** The lowercase hex SHA-256 of [bytes], as [SUMS] lists it. */
    fun sha256(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun cases(soKey: KeyPair, envelopeKey: KeyPair): List<Case> {
        val payload = goldenPayload()
        val accepted = PolicyTestSigner.sign(payload, soKey)
        val (header, body, signature) = String(accepted, Charsets.US_ASCII).split('.')
        val spacedHeader = PolicyTestSigner.b64(
            String(Base64.getUrlDecoder().decode(header), Charsets.UTF_8).change(",", ", ").toByteArray(Charsets.UTF_8),
        )
        val raisedBody = PolicyTestSigner.b64(
            payload.change("\"policy_serial\":17,", "\"policy_serial\":18,").toByteArray(Charsets.UTF_8),
        )
        return listOf(
            Case(ACCEPTED, SO_KEY, APPLIED, accepted),
            refused("refused-header-changed.jws", RefusalReason.BAD_SIGNATURE, ascii("$spacedHeader.$body.$signature")),
            refused("refused-payload-changed.jws", RefusalReason.BAD_SIGNATURE, ascii("$header.$raisedBody.$signature")),
            refused("refused-typ.jws", RefusalReason.BAD_FORMAT, PolicyTestSigner.sign(payload, soKey, typ = "JWT")),
            refused("refused-alg.jws", RefusalReason.BAD_ALG, PolicyTestSigner.sign(payload, soKey, alg = "ES384")),
            refused(
                "refused-extra-header.jws",
                RefusalReason.BAD_FORMAT,
                PolicyTestSigner.sign(payload, soKey, extraHeader = "\"cty\":\"json\""),
            ),
            refused(
                "refused-envelope.json",
                RefusalReason.BAD_FORMAT,
                PolicyTestSigner.envelope(payload, envelopeKey),
                ENVELOPE_SO_KEY,
            ),
        )
    }

    /** The files under a composite key: one with both signature parts good and one with each part altered. */
    private fun compositeCases(key: KeyPair): List<Case> {
        val accepted = PolicyTestSigner.sign(goldenPayload(), key)
        val signature = accepted.lastIndexOf('.'.code.toByte()) + 1
        fun altered(change: (ByteArray) -> ByteArray): ByteArray {
            val value = Base64.getUrlDecoder().decode(accepted.copyOfRange(signature, accepted.size))
            return accepted.copyOf(signature) + ascii(PolicyTestSigner.b64(change(value)))
        }
        return listOf(
            Case(ACCEPTED_COMPOSITE, COMPOSITE_SO_KEY, APPLIED, accepted),
            refused(
                "refused-composite-ecdsa-part.jws",
                RefusalReason.BAD_SIGNATURE,
                altered(PolicyTestSigner::alterEcdsaPart),
                COMPOSITE_SO_KEY,
            ),
            refused(
                "refused-composite-ml-dsa-part.jws",
                RefusalReason.BAD_SIGNATURE,
                altered(PolicyTestSigner::alterMlDsaPart),
                COMPOSITE_SO_KEY,
            ),
        )
    }

    private fun refused(file: String, reason: RefusalReason, bytes: ByteArray, key: String = SO_KEY) =
        Case(file, key, reason.name, bytes)

    /**
     * The golden payload without `next_so_key_spki`: its value there is a
     * placeholder that is not a key, which the verifier refuses.
     */
    private fun goldenPayload(): String {
        val golden = javaClass.classLoader!!.getResourceAsStream("enterprise-policy/golden-policy.json")!!
            .use { String(it.readBytes(), Charsets.UTF_8) }
        val member = checkNotNull(Regex("\"next_so_key_spki\":\"[^\"]*\",").find(golden)).value
        return golden.change(member, "")
    }

    private fun casesJson(cases: List<Case>): String = cases.joinToString(",\n", "{\"cases\":[\n", "\n]}\n") {
        "{\"file\":\"${it.file}\",\"key\":\"${it.key}\",\"verify_at\":\"$VERIFY_AT\",\"outcome\":\"${it.outcome}\"}"
    }

    /** This text with the first [old] replaced by [new]; an [old] that is not there is an error. */
    private fun String.change(old: String, new: String): String {
        check(old in this) { "nothing to change: $old" }
        return replaceFirst(old, new)
    }

    private fun publicHex(key: KeyPair): ByteArray = ascii(hex(PolicyTestSigner.spki(key)) + "\n")

    private fun ascii(text: String): ByteArray = text.toByteArray(Charsets.US_ASCII)

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
}
