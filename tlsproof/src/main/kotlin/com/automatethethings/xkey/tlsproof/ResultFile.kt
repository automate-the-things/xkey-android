// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.io.Closeable
import java.io.File
import java.io.FileOutputStream

/**
 * The result file: one JSON object per line, appended and written through to the
 * file line by line, so a run that dies leaves every line before it.
 */
class ResultFile(file: File) : Closeable {
    private val out = FileOutputStream(file, true)

    @Synchronized
    fun append(line: String) {
        require('\n' !in line) { "one object is one line" }
        out.write((line + "\n").toByteArray())
        out.flush()
        out.fd.sync()
    }

    override fun close() = out.close()

    companion object {
        /** Written for a value the app could not read. Never null, false or a guess. */
        const val NOT_READ = "not read"

        /** Written for a value the run has none of, such as the MTU of a TCP connection. */
        const val NOT_APPLICABLE = "not applicable"

        /** Every field of a run. README.md describes them. */
        val RUN_FIELDS = listOf(
            "record", "session", "part", "result", "error", "peer_error", "transport", "role", "peer", "api", "repeat", "cold",
            "protocol", "cipher_suite", "group_server_hello", "group_peer", "hello_retry",
            "key_curve", "key_digests", "key_purposes", "key_asked_location", "key_location", "key_challenge",
            "certificate_form", "certificate_count", "certificate_bytes",
            "connect_to_finished_ms", "bytes_out", "bytes_in", "messages_out", "messages_in", "mtu", "mtu_granted",
            "flights_out", "flights_in",
            "first_server_flight_bytes", "first_server_flight_messages",
            "resumed", "resumption_case", "engine_supported", "exporter_before_handshake", "exporters",
            "exporter_differs_from_first",
        )

        /** One run. A field that is missing from [values] or null there is written as not read. */
        fun run(values: Map<String, Any?>): String {
            val unknown = values.keys - RUN_FIELDS.toSet()
            require(unknown.isEmpty()) { "fields not in RUN_FIELDS: $unknown" }
            return json(RUN_FIELDS.associateWith { values[it] ?: NOT_READ })
        }

        /** A line that is no run, such as the start of a session. A null value is written as not read. */
        fun other(record: String, values: Map<String, Any?>): String =
            json(mapOf("record" to record) + values.mapValues { it.value ?: NOT_READ })

        fun json(values: Map<String, Any?>): String = StringBuilder().also { write(it, values) }.toString()

        /** The error with its causes, one line, at most 1000 characters. */
        fun errorText(error: Throwable): String =
            generateSequence(error) { it.cause }.take(MAX_CAUSES)
                .joinToString(" <- ") { "${it.javaClass.simpleName}: ${it.message ?: "no message"}" }
                .take(MAX_ERROR)

        fun name(model: String, apiLevel: Int): String {
            val safe = model.replace(Regex("[^A-Za-z0-9.-]+"), "_").trim('_')
            return "tlsproof-${safe.ifEmpty { "unknown" }}-api$apiLevel.jsonl"
        }

        /** [text] without Bluetooth addresses, e-mail style accounts and serial numbers. */
        fun clean(text: String): String = REMOVED.fold(text) { left, pattern -> pattern.replace(left, "[removed]") }

        private const val MAX_CAUSES = 8
        private const val MAX_ERROR = 1000
        private val REMOVED = listOf(
            // Android masks an address as XX:XX:XX:XX:12:34 in newer versions; both forms go.
            Regex("\\b(?:[0-9A-Fa-fXx]{2}[:-]){5}[0-9A-Fa-fXx]{2}\\b"),
            Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+"),
            Regex("(?i)\\bserial(?:[ _-]?(?:number|no))?\\s*[:= ]\\s*[A-Za-z0-9]*[0-9][A-Za-z0-9]*"),
        )

        private fun write(out: StringBuilder, value: Any?) {
            when (value) {
                null -> out.append("null")
                is Boolean, is Int, is Long -> out.append(value.toString())
                is Double -> {
                    require(value.isFinite()) { "JSON has no $value" }
                    out.append(value.toString())
                }
                is String -> writeString(out, clean(value))
                is Map<*, *> -> {
                    out.append('{')
                    value.entries.forEachIndexed { i, (key, item) ->
                        if (i > 0) out.append(',')
                        writeString(out, key as String)
                        out.append(':')
                        write(out, item)
                    }
                    out.append('}')
                }
                is List<*> -> {
                    out.append('[')
                    value.forEachIndexed { i, item ->
                        if (i > 0) out.append(',')
                        write(out, item)
                    }
                    out.append(']')
                }
                else -> throw IllegalArgumentException("no JSON form for ${value.javaClass.name}")
            }
        }

        private fun writeString(out: StringBuilder, text: String) {
            out.append('"')
            for (c in text) when {
                c == '"' -> out.append("\\\"")
                c == '\\' -> out.append("\\\\")
                c == '\n' -> out.append("\\n")
                c == '\r' -> out.append("\\r")
                c == '\t' -> out.append("\\t")
                // The two line separators are legal JSON, but some readers end a line there.
                c < ' ' || c.code in 0x2028..0x2029 -> out.append("\\u%04x".format(c.code))
                else -> out.append(c)
            }
            out.append('"')
        }
    }
}
