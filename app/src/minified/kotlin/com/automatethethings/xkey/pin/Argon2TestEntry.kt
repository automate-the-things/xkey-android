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
package com.automatethethings.xkey.pin

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.automatethethings.xkey.password.Argon2PassphraseHasher
import com.automatethethings.xkey.settings.PinSettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.function.Consumer
import java.util.function.Predicate

/**
 * What `PinHasherInstrumentedTest` calls in the app, and all it calls there.
 *
 * The build type `minified` has this class in the app, and its rules
 * (`proguard-minified-test.pro`) keep this class and not the classes behind it,
 * so R8 shrinks and optimises those as it does for a release. For every other
 * build type this file is compiled into the test APK, and no app has it
 * (`build.gradle.kts`).
 *
 * Every function takes and returns types of the platform only, because R8
 * renames and removes those of Kotlin and of the app.
 */
object Argon2TestEntry {

    @JvmStatic
    fun generateSalt(): ByteArray = PinHasher.generateSalt()

    @JvmStatic
    fun hashPin(pin: String, salt: ByteArray): ByteArray = PinHasher.hashPin(pin, salt)

    @JvmStatic
    fun verifyPin(pin: String, salt: ByteArray, hash: ByteArray): Boolean = PinHasher.verifyPin(pin, salt, hash)

    @JvmStatic
    fun vaultVerifier(passphrase: String, salt: ByteArray): ByteArray = Argon2PassphraseHasher.hash(passphrase, salt)

    /** The names of the code that computed each derivation of [block], in order. */
    @JvmStatic
    fun computedBy(block: Runnable): List<String> {
        val names = CopyOnWriteArrayList<String>()
        PinHasher.observer = { names.add(it) }
        try {
            block.run()
        } finally {
            PinHasher.observer = null
        }
        return names
    }

    /** Runs [block] with the library left out. */
    @JvmStatic
    fun withBouncyCastle(block: Runnable) {
        val present = PinHasher.generator
        PinHasher.generator = PinHasher::generateWithBouncyCastle
        try {
            block.run()
        } finally {
            PinHasher.generator = present
        }
    }

    /**
     * Stores [pin] as the SO PIN and gives [block] the check of it by
     * [PinManager]: true for the right PIN and false for a wrong one, for which
     * [PinManager] throws [PinIncorrectException]. Every other exception reaches
     * the caller. The settings file is one of its own in [folder], which is
     * deleted afterwards: the app's PINs stay as they are.
     */
    @JvmStatic
    fun withStoredPin(folder: File, pin: String, block: Consumer<Predicate<String>>) {
        val file = File.createTempFile("argon2-timing", ".preferences_pb", folder)
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            // DataStore reads an empty file as no settings.
            val settings = PreferenceDataStoreFactory.create(scope = scope) { file }
            val manager = PinManager(PinSettingsRepository(settings), { false })
            runBlocking { manager.setSOPIN(null, pin) }
            block.accept(
                Predicate { entered ->
                    try {
                        runBlocking { manager.verifySOPIN(entered) }
                    } catch (_: PinIncorrectException) {
                        false
                    }
                }
            )
        } finally {
            scope.cancel()
            file.delete()
        }
    }
}
