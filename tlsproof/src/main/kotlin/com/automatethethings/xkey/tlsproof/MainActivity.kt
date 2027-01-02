// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.time.Instant
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext

/**
 * One screen: a button for each part, and what the running one does. The same
 * parts start with an intent (README.md), which is how the script and an
 * emulator run start them.
 */
class MainActivity : Activity() {
    private lateinit var status: TextView
    private val buttons = mutableListOf<Button>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        status = TextView(this).apply { setText(R.string.ready) }
        val padding = (PADDING_DP * resources.displayMetrics.density).toInt()
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding, padding, padding)
            fitsSystemWindows = true
            addView(status)
        }
        // Part B needs the key of the script that is its peer, so only an intent starts it.
        for ((part, label) in listOf(
            PART_A to R.string.start_a, GATT_SERVER to R.string.start_c_server, GATT_CLIENT to R.string.start_c_client
        )) {
            column.addView(Button(this).apply {
                setText(label)
                setOnClickListener { begin(Intent().putExtra(PART, part)) }
                buttons += this
            })
        }
        setContentView(ScrollView(this).apply { addView(column) })
        if (savedInstanceState == null) begin(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        begin(intent)
    }

    private fun begin(asked: Intent) {
        val part = asked.getStringExtra(PART) ?: return
        if (part == GATT_SERVER || part == GATT_CLIENT) {
            val missing = BLUETOOTH.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
            if (missing.isNotEmpty()) {
                intent = asked
                requestPermissions(missing.toTypedArray(), 0)
                return
            }
        }
        if (!running.compareAndSet(false, true)) return
        buttons.forEach { it.isEnabled = false }
        Thread({
            try {
                session(part, asked)
            } catch (e: Throwable) {
                // Only the file itself can fail here; session() writes every other failure into it.
                show("failed: ${ResultFile.errorText(e)}")
            } finally {
                running.set(false)
                runOnUiThread { buttons.forEach { it.isEnabled = true } }
            }
        }, "tlsproof").start()
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<String>, results: IntArray) {
        super.onRequestPermissionsResult(code, permissions, results)
        if (results.isNotEmpty() && results.all { it == PackageManager.PERMISSION_GRANTED }) begin(intent)
        else status.setText(R.string.no_permission)
    }

    private fun show(text: String) = runOnUiThread { status.text = text }

    private fun session(part: String, asked: Intent) {
        val folder = checkNotNull(getExternalFilesDir(null)) { "no external storage" }
        val session = asked.getStringExtra(SESSION) ?: Instant.now().toString()
        // One line with what the script waits for: the session and its state.
        fun state(text: String) {
            File(folder, STATUS_FILE).writeText("$session $text\n")
            show(text)
        }
        ResultFile(File(folder, ResultFile.name(Build.MODEL, Build.VERSION.SDK_INT))).use { file ->
            val out = Recorder(file, session, part)
            val repeats = asked.getIntExtra(REPEATS, 0).takeIf { it > 0 } ?: when (part) {
                PART_A -> REPEATS_A
                TCP_SERVER, TCP_CLIENT -> REPEATS_B
                else -> REPEATS_C
            }
            var error: Throwable? = null
            var deleted = 0
            state("starting")
            try {
                out.other("start", start(repeats) + ("keys_of_a_broken_run_deleted" to TestKeys.deleteAll()))
                when (part) {
                    PART_A -> PartA(out, repeats, ::show).run()
                    TCP_SERVER -> partB(out, repeats, asked, ::state).server()
                    TCP_CLIENT -> partB(out, repeats, asked, ::state).client()
                    GATT_SERVER -> PartC(this, out, repeats, ::state).server()
                    GATT_CLIENT -> PartC(this, out, repeats, ::state).client()
                    else -> throw IllegalArgumentException("no part $part")
                }
            } catch (e: Throwable) {
                error = e
            } finally {
                try {
                    deleted = TestKeys.deleteAll()
                } catch (e: Exception) {
                    if (error == null) error = e else error.addSuppressed(e)
                }
            }
            out.other("end", mapOf(
                "result" to if (error == null) "ok" else "failed",
                "error" to (error?.let(ResultFile::errorText) ?: "none"),
                "runs_ok" to out.passed, "runs_failed" to out.failed, "keys_deleted_at_the_end" to deleted,
            ))
            state(
                (if (error == null) "done" else "ended early: ${ResultFile.clean(ResultFile.errorText(error))}") +
                    ", ${out.passed} runs ok, ${out.failed} failed"
            )
        }
    }

    private fun partB(out: Recorder, repeats: Int, asked: Intent, state: (String) -> Unit): PartB {
        val hash = requireNotNull(asked.getStringExtra(PEER)) { "part B needs the hash of the peer's key" }.hexToByteArray()
        require(hash.size == SHA256_SIZE) { "the hash of the peer's key has ${hash.size} bytes" }
        return PartB(out, repeats, hash, state)
    }

    /** What the runs of this session ran on. */
    private fun start(repeats: Int): Map<String, Any?> {
        val tls = SSLContext.getInstance("TLSv1.3")
        tls.init(null, null, null)
        return mapOf(
            "started" to Instant.now().toString(), "repeats" to repeats, "model" to Build.MODEL,
            "manufacturer" to Build.MANUFACTURER, "api" to Build.VERSION.SDK_INT,
            "android" to Build.VERSION.RELEASE, "security_patch" to Build.VERSION.SECURITY_PATCH,
            "tls_protocol_name" to tls.protocol, "tls_provider" to tls.provider.name,
            "tls_protocols_supported" to tls.supportedSSLParameters.protocols.toList(),
            "conscrypt_module_version" to runCatching {
                packageManager.getPackageInfo("com.google.android.conscrypt", PackageManager.MATCH_APEX).longVersionCode
            }.getOrNull(),
            "strongbox_version" to feature(PackageManager.FEATURE_STRONGBOX_KEYSTORE),
            "hardware_keystore_version" to feature(PackageManager.FEATURE_HARDWARE_KEYSTORE),
        )
    }

    /** The version of a feature the phone says it has. */
    private fun feature(name: String): Any =
        packageManager.systemAvailableFeatures.firstOrNull { it.name == name }?.version ?: "not present"

    private companion object {
        /** One session at a time, also when the activity was made anew. */
        val running = AtomicBoolean()

        const val PART = "part"
        const val SESSION = "session"
        const val REPEATS = "repeats"
        const val PEER = "peer"
        const val STATUS_FILE = "status.txt"

        const val PART_A = "a"
        const val TCP_SERVER = "b-server"
        const val TCP_CLIENT = "b-client"
        const val GATT_SERVER = "c-server"
        const val GATT_CLIENT = "c-client"

        const val REPEATS_A = 20
        const val REPEATS_B = 5
        const val REPEATS_C = 10
        const val SHA256_SIZE = 32
        const val PADDING_DP = 16

        val BLUETOOTH = listOf(
            Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_SCAN
        )
    }
}
