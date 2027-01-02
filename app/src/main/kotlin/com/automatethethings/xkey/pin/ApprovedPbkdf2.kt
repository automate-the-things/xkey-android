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
package com.automatethethings.xkey.pin

import android.util.Log
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.GeneralSecurityException
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.security.auth.DestroyFailedException

/**
 * PBKDF2-HMAC-SHA-256 (NIST SP 800-132, RFC 8018) as Android computes it: the
 * one call of the app into the platform's `PBKDF2WithHmacSHA256`.
 *
 * PBKDF2 is an approved algorithm; the code that computes it here is not a
 * validated module. No provider is named, so the platform chooses its own; the
 * app registers none. PBKDF2 gives the same key whichever code computes it, so
 * another implementation can take this one's place and no stored record changes.
 *
 * A platform that does not have the algorithm, or whose code fails, is refused
 * with an [ApprovedDerivationException]. No other algorithm takes its place.
 */
internal object ApprovedPbkdf2 {

    /** The iteration count of version 2 of [PasswordKeyParams]. */
    const val ITERATIONS = 600_000

    /** The hash under PBKDF2, as a record names it. */
    const val HASH = "SHA-256"

    /** The length in bytes of a version 2 key. */
    const val KEY_LENGTH = 32

    private const val ALGORITHM = "PBKDF2WithHmacSHA256"

    private const val TAG = "ApprovedPbkdf2"

    /**
     * Gives the platform's PBKDF2 to every [derive]. Tests swap it for a
     * platform that has none or whose code fails, and restore it afterwards.
     */
    @Volatile
    internal var platform: () -> SecretKeyFactory = { SecretKeyFactory.getInstance(ALGORITHM) }

    /**
     * PBKDF2-HMAC-SHA-256 of [input], [keyLength] bytes long.
     *
     * The platform takes characters and encodes them as UTF-8, so [input] is
     * decoded first, and only bytes that are UTF-8 give their own key: others
     * are refused, never replaced. The characters are cleared after use.
     *
     * It takes long, so callers run it off the main thread.
     *
     * @param what Names the derivation in the error, e.g. "PIN hash".
     * @throws ApprovedDerivationException if nothing could be derived.
     */
    fun derive(input: ByteArray, salt: ByteArray, iterations: Int, keyLength: Int, what: String): ByteArray {
        val characters = decode(input, what)
        var spec: PBEKeySpec? = null
        val key: ByteArray? = try {
            spec = PBEKeySpec(characters, salt, iterations, keyLength * Byte.SIZE_BITS)
            encodedOf(platform().generateSecret(spec))
        } catch (e: GeneralSecurityException) {
            throw failed(what, e)
        } catch (e: RuntimeException) {
            // A provider also fails with exceptions it does not declare.
            throw failed(what, e)
        } finally {
            spec?.clearPassword()
            characters.fill('\u0000')
        }
        if (key == null || key.size != keyLength) {
            throw ApprovedDerivationException("PBKDF2 $what: the platform gave no key of $keyLength bytes")
        }
        return key
    }

    /**
     * A copy of the bytes of [key], which is then asked to destroy its own.
     * Many keys of a platform cannot, and say so; the bytes are the caller's
     * either way. Any other failure to destroy it is a fault of the platform's
     * code: the log names its class, and the bytes are still the caller's.
     *
     * The interface does not say whether the array a key gives is its internal
     * one, which it may clear when it is destroyed, so the bytes are copied
     * first. The array it gave is cleared last: [key] was made for this one
     * call and nobody else holds it.
     */
    private fun encodedOf(key: SecretKey): ByteArray? {
        var given: ByteArray? = null
        try {
            given = key.encoded
            return given?.copyOf()
        } finally {
            try {
                key.destroy()
            } catch (e: DestroyFailedException) {
                Unit
            } catch (e: RuntimeException) {
                // A provider also fails with exceptions it does not declare.
                Log.d(TAG, "A derived key was not destroyed: ${e.javaClass.simpleName}")
            } finally {
                given?.fill(0)
            }
        }
    }

    /** The characters of [input]; the caller clears them. */
    private fun decode(input: ByteArray, what: String): CharArray {
        // UTF-8 never gives more characters than it has bytes.
        val buffer = CharBuffer.allocate(input.size)
        try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val result = decoder.decode(ByteBuffer.wrap(input), buffer, true)
            if (result.isError || decoder.flush(buffer).isError) {
                throw ApprovedDerivationException("PBKDF2 $what: the input is not UTF-8")
            }
            return buffer.array().copyOf(buffer.position())
        } finally {
            buffer.array().fill('\u0000')
        }
    }

    private fun failed(what: String, cause: Exception) =
        ApprovedDerivationException("PBKDF2 $what: the platform cannot compute $ALGORITHM", cause)
}

/**
 * A derivation with the approved algorithm did not take place: the platform
 * does not have it, its code failed, or the input is not text. Nothing was
 * derived, and no other algorithm was used.
 */
internal class ApprovedDerivationException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)
