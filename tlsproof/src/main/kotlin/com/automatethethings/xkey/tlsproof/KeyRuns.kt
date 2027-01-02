// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import java.security.Signature

/** Makes the Keystore keys of a part and writes what each one is. */
class KeyRuns(private val out: Recorder) {

    /** Makes the key of [setting], writes a line about it, and hands it to [use] when there is one. */
    fun withKey(setting: KeySetting, use: (TestKey) -> Unit) {
        val name = "key"
        try {
            val key = try {
                Connections.limited(CREATE_MILLIS) { TestKeys.create(setting, name) }
            } catch (e: Throwable) {
                // No key, no runs: this line stands for all of them.
                out.other("key", setting.fields() + mapOf("result" to "failed", "error" to ResultFile.errorText(e)))
                return
            }
            out.other("key", setting.fields() + mapOf(
                "result" to "ok", "error" to "none", "key_location" to key.location,
                "signatures" to SIGNATURES.map { trial(it, key) },
            ) + TestKeys.describe(key))
            use(key)
        } finally {
            TestKeys.delete(name)
        }
    }

    /** Hands [key] with each of the [forms] to [use]. A certificate that cannot be made is a line, and the next form runs. */
    fun withCertificates(
        setting: KeySetting, key: TestKey, forms: List<String> = TestKey.FORMS, use: (String, Identity) -> Unit
    ) {
        for (form in forms) {
            val identity = try {
                Connections.limited(CREATE_MILLIS) { key.identity(form) }
            } catch (e: Throwable) {
                out.other("certificate", setting.fields() + mapOf(
                    "certificate_form" to form, "result" to "failed", "error" to ResultFile.errorText(e)
                ))
                continue
            }
            use(form, identity)
        }
    }

    /** One signature of the key outside TLS, so a failed handshake can be told from a key that cannot sign. */
    private fun trial(algorithm: String, key: TestKey): Map<String, Any> {
        val data = Exporters.sha256(algorithm.toByteArray())
        return try {
            val started = System.nanoTime()
            val signature = Connections.limited(CREATE_MILLIS) { TestKeys.sign(algorithm, key.private, data) }
            val millis = (System.nanoTime() - started) / 1e6
            val verified = Signature.getInstance(algorithm).run {
                initVerify(key.chain[0].publicKey)
                update(data)
                verify(signature)
            }
            mapOf("algorithm" to algorithm, "result" to "ok", "verifies" to verified, "ms" to millis)
        } catch (e: Throwable) {
            mapOf("algorithm" to algorithm, "result" to "failed", "error" to ResultFile.errorText(e))
        }
    }

    companion object {
        const val CREATE_MILLIS = 120_000L
        private val SIGNATURES = listOf("NONEwithECDSA", "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA")

        const val SERVER = "TLS server"
        const val CLIENT = "TLS client"

        /** The fields every run of one key, certificate form and role has. */
        fun fields(
            setting: KeySetting, key: TestKey, form: String, identity: Identity, client: Boolean, transport: String,
            peer: String
        ): Map<String, Any?> = setting.fields() + mapOf(
            "transport" to transport, "role" to if (client) CLIENT else SERVER, "peer" to peer, "api" to "SSLEngine",
            "key_location" to key.location, "key_challenge" to true, "certificate_form" to form,
            "certificate_count" to identity.chain.size, "certificate_bytes" to identity.chain.sumOf { it.encoded.size },
            // Part A sets this where there is another end to ask; the rest name it in the error.
            "peer_error" to ResultFile.NOT_APPLICABLE, "resumption_case" to NEW_CONTEXT,
        )

        const val NEW_CONTEXT = "new SSLContext at this end"
    }
}
