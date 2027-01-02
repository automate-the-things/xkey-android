// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.security.MessageDigest

/** Reads a TLS exporter: label, context (null for none) and length give the value, or null when there is none. */
typealias Exporter = (label: String, context: ByteArray?, length: Int) -> ByteArray?

/** One exporter value as one end reads it: a value, no value ([value] and [error] null), or an error. */
class Exported(val label: String, val withContext: Boolean, val length: Int, val value: ByteArray?, val error: String?)

/**
 * What one end tells the other after the handshake, as one line: the group it
 * saw and its exporter values, over the connection they belong to. Fields are
 * separated by tabs: the word peer (openssl takes some first letters of a line as
 * commands), the group (empty when not read), then for each value the label, 1
 * with the context or 0 without, the length and the hexadecimal value (empty for
 * none).
 */
object PeerLine {
    fun write(group: String?, values: List<Exported>): String =
        (listOf(START, group.orEmpty()) + values.flatMap { one ->
            listOf(one.label, if (one.withContext) "1" else "0", "${one.length}", one.value?.toHexString().orEmpty())
        }).joinToString("\t")

    fun parse(line: String): Pair<String?, List<Exported>> {
        val fields = line.split('\t')
        require(fields[0] == START && fields.size > FIELDS && fields.size % FIELDS == 2) {
            "no peer line: ${fields.size} fields, ${line.length} characters"
        }
        return fields[1].ifEmpty { null } to fields.drop(2).chunked(FIELDS) { (label, context, length, value) ->
            require(context == "0" || context == "1") { "context $context" }
            Exported(label, context == "1", length.toInt(), value.ifEmpty { null }?.hexToByteArray(), null)
        }
    }

    private const val START = "peer"
    private const val FIELDS = 4
}

/** The exporter values a run reads and how two ends' values compare. */
object Exporters {
    const val CHANNEL = "EXPORTER-xkey-link-channel-v1"
    const val SAS = "EXPORTER-xkey-link-sas-v1"

    /** RFC 9261, section 5.1. Read with no context, as long as the cipher suite's hash. */
    val AUTHENTICATOR = listOf(
        "EXPORTER-client authenticator handshake context", "EXPORTER-server authenticator handshake context",
        "EXPORTER-client authenticator finished key", "EXPORTER-server authenticator finished key",
    )

    private const val LINK_LENGTH = 32

    fun context(clientSpki: ByteArray, serverSpki: ByteArray): ByteArray = sha256(clientSpki) + sha256(serverSpki)

    fun hashLength(cipherSuite: String): Int = when {
        cipherSuite.endsWith("_SHA384") -> 48
        cipherSuite.endsWith("_SHA256") -> 32
        else -> throw IllegalArgumentException("no hash known for the cipher suite $cipherSuite")
    }

    fun read(exporter: Exporter, cipherSuite: String, clientSpki: ByteArray, serverSpki: ByteArray): List<Exported> {
        val link = listOf(CHANNEL, SAS).flatMap { label ->
            listOf(null, context(clientSpki, serverSpki)).map { one(exporter, label, it, LINK_LENGTH) }
        }
        return link + AUTHENTICATOR.map { one(exporter, it, null, hashLength(cipherSuite)) }
    }

    fun one(exporter: Exporter, label: String, context: ByteArray?, length: Int): Exported {
        val result = runCatching { exporter(label, context, length) }
        return Exported(
            label, context != null, length, result.getOrNull(), result.exceptionOrNull()?.let(ResultFile::errorText)
        )
    }

    /**
     * The [own] values for the result file, compared with [peer]'s. The values
     * themselves are secret and are not in it.
     */
    fun report(own: List<Exported>, peer: List<Exported>): List<Map<String, Any>> = own.map { mine ->
        val theirs = peer.firstOrNull { it.label == mine.label && it.withContext == mine.withContext }
        mapOf(
            "label" to mine.label,
            "context" to if (mine.withContext) "both SPKI hashes" else "none",
            "length" to mine.length,
            "present" to present(mine),
            "present_at_peer" to present(theirs),
            "error" to (mine.error ?: theirs?.error?.let { "peer: $it" } ?: ""),
            "equal_to_peer" to (equal(mine, theirs) ?: ResultFile.NOT_READ),
        )
    }

    private fun present(one: Exported?): Any =
        if (one == null || one.error != null) ResultFile.NOT_READ else one.value != null

    /** Whether both ends have the same value of the asked length; null when an end has none. */
    private fun equal(mine: Exported, theirs: Exported?): Boolean? {
        val a = mine.value ?: return null
        val b = theirs?.value ?: return null
        return a.size == mine.length && a.contentEquals(b)
    }

    /**
     * Whether [values] differ from the [first] connection's, label by label; null
     * when there is no label both have. Two connections with one value for a
     * label have no channel binding.
     */
    fun allDiffer(first: List<Exported>, values: List<Exported>): Boolean? {
        val pairs = first.zip(values).mapNotNull { (a, b) -> a.value?.let { x -> b.value?.let { y -> x to y } } }
        return if (pairs.isEmpty()) null else pairs.none { (x, y) -> x.contentEquals(y) }
    }

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
}
