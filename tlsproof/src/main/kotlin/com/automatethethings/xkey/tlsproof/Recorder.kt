// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.net.SocketTimeoutException
import java.util.concurrent.TimeoutException

/** Writes the lines of one session: a failed run is a line with its error, and never ends the session. */
class Recorder(
    private val file: ResultFile, private val session: String, private val part: String,
    private val limitMillis: Long = LIMIT_MILLIS
) {
    var passed = 0
        private set
    var failed = 0
        private set

    /** A line that is no run. */
    fun other(record: String, values: Map<String, Any?>) =
        file.append(ResultFile.other(record, mapOf("session" to session, "part" to part) + values))

    /**
     * [count] runs of one setting, each with what [open] gives, which has no time
     * limit here and whose failure ends the part. Two runs in a row without an end
     * stop the setting, and a line says how many runs were left out.
     */
    fun <T> repeats(
        setting: Map<String, Any?>, count: Int, open: () -> T, body: (T, Int, Findings) -> List<Exported>
    ) {
        var first: List<Exported>? = null
        var hung = 0
        for (repeat in 0 until count) {
            val with = open()
            val found = Findings()
            var error: Throwable? = null
            try {
                val values = Connections.limited(limitMillis) { body(with, repeat, found) }
                found["exporter_differs_from_first"] =
                    first?.let { Exporters.allDiffer(it, values) ?: ResultFile.NOT_READ } ?: ResultFile.NOT_APPLICABLE
                first = first ?: values
            } catch (e: Throwable) {
                error = e
            }
            if (error == null) passed++ else failed++
            file.append(ResultFile.run(setting + found.snapshot() + mapOf(
                "record" to "run", "session" to session, "part" to part, "repeat" to repeat, "cold" to (repeat == 0),
                "result" to if (error == null) "ok" else "failed",
                "error" to (error?.let(ResultFile::errorText) ?: "none"),
            )))
            hung = if (error != null && timedOut(error)) hung + 1 else 0
            if (hung == MAX_HUNG && repeat + 1 < count) {
                other("stopped", setting + mapOf("runs_left_out" to count - repeat - 1))
                return
            }
        }
    }

    private fun timedOut(error: Throwable) = generateSequence(error) { it.cause }.take(MAX_HUNG * MAX_HUNG)
        .any { it is TimeoutException || it is SocketTimeoutException }

    private companion object {
        const val LIMIT_MILLIS = 30_000L
        const val MAX_HUNG = 2
    }
}
