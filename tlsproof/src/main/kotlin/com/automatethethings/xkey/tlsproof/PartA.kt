// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.tlsproof

import android.net.ssl.SSLEngines
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Signature
import javax.net.ssl.SSLEngine

/**
 * Both ends in this process. The key under test is only at this end; the other
 * end has a key in memory, so a failure belongs to one of them.
 */
class PartA(private val out: Recorder, private val repeats: Int, private val show: (String) -> Unit) {
    private val peer = Identity.inMemory()
    private val peerSpkiHash = Exporters.sha256(peer.spki)
    private val keys = KeyRuns(out)

    fun run() {
        show("The ML-DSA key")
        mlDsa()
        show("Resumption")
        keys.withKey(KeySetting.PLAIN, ::resumption)
        KeySetting.ALL.forEachIndexed { index, setting ->
            show("Key ${index + 1} of ${KeySetting.ALL.size}: ${setting.fields().values.joinToString()}")
            keys.withKey(setting) { key -> matrix(setting, key) }
        }
    }

    private fun matrix(setting: KeySetting, key: TestKey) {
        keys.withCertificates(setting, key) { form, own ->
            for (client in listOf(false, true)) {
                val peerSide = Connections.Side(Tls.context(peer, Exporters.sha256(own.spki)), peer)
                fun ownSide() = Connections.Side(Tls.context(own, peerSpkiHash), own)
                out.repeats(
                    KeyRuns.fields(setting, key, form, own, client, MEMORY, "SSLEngine in this process"), repeats, {}
                ) { _, repeat, found ->
                    val mtu = FragmentCount.MTUS[repeat % FragmentCount.MTUS.size]
                    found["mtu_granted"] = ResultFile.NOT_APPLICABLE
                    Connections.engineToEngine(ownSide(), peerSide, client, mtu, PlatformExporters, found)
                }
                out.repeats(
                    KeyRuns.fields(setting, key, form, own, client, LOOPBACK, "SSLSocket in this process"), repeats, {}
                ) { _, _, found ->
                    found["mtu_granted"] = ResultFile.NOT_APPLICABLE
                    Connections.engineToSocket(
                        ownSide(), peerSide, client, SOCKET_MILLIS, PlatformExporters, found
                    )
                }
            }
        }
    }

    /** Whether a later connection is resumed: with the link's rule of a new context each, and with what would allow it. */
    private fun resumption(key: TestKey) = keys.withCertificates(KeySetting.PLAIN, key, ONE) { form, own ->
        for (client in listOf(false, true)) for (tickets in listOf(false, true)) for (same in listOf(false, true)) {
            val prepare = { engine: SSLEngine -> if (tickets) SSLEngines.setUseSessionTickets(engine, true) }
            fun side() = Connections.Side(Tls.context(own, peerSpkiHash), own, prepare)
            val kept = side()
            val peerSide = Connections.Side(Tls.context(peer, Exporters.sha256(own.spki)), peer, prepare)
            val case = (if (same) "one SSLContext at each end" else KeyRuns.NEW_CONTEXT) +
                if (tickets) ", session tickets on" else ""
            val fields = KeyRuns.fields(
                KeySetting.PLAIN, key, form, own, client, MEMORY, "SSLEngine in this process"
            ) + ("resumption_case" to case)
            out.repeats(fields, RESUMPTION_RUNS, {}) { _, _, found ->
                found["mtu_granted"] = ResultFile.NOT_APPLICABLE
                Connections.engineToEngine(
                    if (same) kept else side(), peerSide, client, FragmentCount.MTUS.last(), PlatformExporters, found
                )
            }
        }
    }

    /** One line per try: in StrongBox, where the Keystore puts it, and in memory when the Keystore makes none. */
    private fun mlDsa() {
        for (strongBox in listOf(true, false)) for (algorithm in ML_DSA) {
            val asked = if (strongBox) "StrongBox" else "Keystore default"
            if (mlDsaTry(algorithm, asked) { keystoreMlDsa(algorithm, strongBox) }) return
        }
        for (algorithm in ML_DSA) if (mlDsaTry(algorithm, "memory of the app") { memoryMlDsa(algorithm) }) return
    }

    private fun mlDsaTry(algorithm: String, asked: String, make: () -> Map<String, Any?>): Boolean {
        val name = mapOf("algorithm" to algorithm, "key_asked_location" to asked)
        return try {
            out.other("ml_dsa", name + mapOf("result" to "ok", "error" to "none") +
                Connections.limited(KeyRuns.CREATE_MILLIS, make))
            true
        } catch (e: Throwable) {
            out.other("ml_dsa", name + mapOf("result" to "failed", "error" to ResultFile.errorText(e)))
            false
        }
    }

    private fun keystoreMlDsa(algorithm: String, strongBox: Boolean): Map<String, Any?> {
        val name = "ml_dsa"
        try {
            val key = TestKeys.create(algorithm, name, KeyProperties.PURPOSE_SIGN, strongBox) {}
            val started = System.nanoTime()
            val signature = TestKeys.sign(algorithm, key.private, DATA)
            val millis = (System.nanoTime() - started) / 1e6
            return mapOf(
                "key_location" to key.location, "signature_ms" to millis, "signature_bytes" to signature.size,
                "signature_verifies" to verifies(algorithm, key.chain[0].publicKey, signature),
                "chain" to key.chain.map { Base64.encodeToString(it.encoded, Base64.NO_WRAP) },
            ) + TestKeys.describe(key)
        } finally {
            TestKeys.delete(name)
        }
    }

    private fun memoryMlDsa(algorithm: String): Map<String, Any?> {
        val pair = KeyPairGenerator.getInstance(algorithm).generateKeyPair()
        val started = System.nanoTime()
        val signature = TestKeys.sign(algorithm, pair.private, DATA)
        val millis = (System.nanoTime() - started) / 1e6
        return mapOf(
            "key_location" to "memory of the app", "signature_ms" to millis, "signature_bytes" to signature.size,
            "signature_verifies" to verifies(algorithm, pair.public, signature), "chain" to ResultFile.NOT_APPLICABLE,
        )
    }

    /** True or false when the platform can check the signature, else why not. */
    private fun verifies(algorithm: String, key: PublicKey, signature: ByteArray): Any = try {
        Signature.getInstance(algorithm).run {
            initVerify(key)
            update(DATA)
            verify(signature)
        }
    } catch (e: Exception) {
        "${ResultFile.NOT_READ}: ${ResultFile.errorText(e)}"
    }

    private companion object {
        const val MEMORY = "memory, in Bluetooth LE fragments"
        const val LOOPBACK = "TCP loopback"
        const val SOCKET_MILLIS = 20_000
        const val RESUMPTION_RUNS = 3
        val ONE = listOf(TestKey.ONE_CERTIFICATE)
        val ML_DSA = listOf("ML-DSA-65", "ML-DSA")
        val DATA = "tlsproof".toByteArray()
    }
}
