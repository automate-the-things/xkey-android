/*
 * Copyright (c) 2025 Jeremy Hahn
 * Copyright (c) 2025 Automate The Things, LLC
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
package com.automatethethings.xkey.crypto

import android.os.Build
import android.os.Looper
import android.util.Log
import androidx.annotation.VisibleForTesting
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.automatethethings.xkey.auth.NotificationKeys
import com.automatethethings.xkey.auth.PromptOwnership
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Helper for biometric authentication in xKey.
 *
 * This class provides a coroutine-based API for biometric authentication,
 * supporting both standalone authentication and crypto-bound authentication
 * where the biometric unlocks a cryptographic operation.
 *
 * Usage:
 * ```kotlin
 * val helper = BiometricHelper(activity)
 *
 * // Check availability
 * if (helper.isBiometricAvailable()) {
 *     // Authenticate for a crypto operation
 *     helper.authenticate(cryptoObject, "Sign In", "Verify to sign in to example.com")
 * }
 * ```
 *
 * @param activity The FragmentActivity to show biometric prompts on.
 */
class BiometricHelper(
    private val activity: FragmentActivity
) {
    private val executor: Executor = ContextCompat.getMainExecutor(activity)
    private val biometricManager: BiometricManager = BiometricManager.from(activity)

    /**
     * Check if strong biometric authentication is available on this device.
     *
     * This checks for Class 3 (formerly "Strong") biometrics as required for
     * FIDO2 authenticators. Returns false if:
     * - No biometric hardware is present
     * - Biometric hardware is unavailable (e.g., in use by another app)
     * - No biometrics are enrolled
     * - Biometric security requirements cannot be met
     *
     * @return true if biometric authentication can be used.
     */
    fun isBiometricAvailable(): Boolean {
        return when (biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        )) {
            BiometricManager.BIOMETRIC_SUCCESS -> true
            else -> false
        }
    }

    /**
     * Whether a prompt can verify the user with the screen lock (PIN, pattern
     * or password) alone. Android answers this from API 30; below it this is
     * false.
     */
    fun isScreenLockAvailable(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            biometricManager.canAuthenticate(BiometricManager.Authenticators.DEVICE_CREDENTIAL) ==
            BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Get detailed biometric availability status.
     *
     * @return A [BiometricStatus] describing the current biometric state.
     */
    fun getBiometricStatus(): BiometricStatus {
        return when (biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        )) {
            BiometricManager.BIOMETRIC_SUCCESS -> BiometricStatus.AVAILABLE
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> BiometricStatus.NO_HARDWARE
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> BiometricStatus.HARDWARE_UNAVAILABLE
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> BiometricStatus.NONE_ENROLLED
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                BiometricStatus.SECURITY_UPDATE_REQUIRED
            BiometricManager.BIOMETRIC_STATUS_UNKNOWN -> BiometricStatus.UNKNOWN
            else -> BiometricStatus.UNKNOWN
        }
    }

    /**
     * Authenticate with biometric for a cryptographic operation.
     *
     * This method shows a biometric prompt and, upon successful authentication,
     * unlocks the provided [CryptoObject] for use. The prompt uses Class 3
     * (Strong) biometrics, ensuring FIDO2 compliance, and the screen lock
     * only when [allowDeviceCredential] asks for it.
     *
     * This is a suspend function that completes when:
     * - Authentication succeeds (returns normally)
     * - Authentication fails permanently (throws exception)
     * - User cancels (throws [UserCancelledException])
     *
     * Note: Failed authentication attempts (wrong fingerprint, etc.) do not
     * throw immediately - the user can retry. Only permanent failures throw.
     *
     * @param cryptoObject The [BiometricPrompt.CryptoObject] to unlock.
     * @param title Title shown in the biometric prompt.
     * @param subtitle Subtitle providing context (e.g., relying party name).
     * @param description Optional additional description.
     * @throws UserCancelledException if the user cancels authentication.
     * @throws BiometricLockoutException if too many failed attempts occurred.
     * The prompt waits for its turn in the one prompt queue
     * ([PromptOwnership.turn]) and raises nothing while another approval
     * holds the screen; [onTurn] runs first on that turn, with its queue key,
     * to post the notification that wakes a locked phone for it.
     *
     * @param onTurn Called with the turn's key just before the prompt shows.
     * @param allowDeviceCredential Whether the screen lock (PIN, pattern,
     *   password) is accepted in place of a biometric. It counts from API 30;
     *   below it the prompt stays biometric only. Ask for it only when the key
     *   behind [cryptoObject] allows the screen lock: Keystore refuses the
     *   signature otherwise.
     * @throws BiometricException for other authentication errors, and
     *   [BiometricPrompt.ERROR_TIMEOUT] when the turn never came.
     */
    suspend fun authenticate(
        cryptoObject: BiometricPrompt.CryptoObject,
        title: String = DEFAULT_TITLE,
        subtitle: String = DEFAULT_SUBTITLE,
        description: String? = null,
        onTurn: (key: String) -> Unit = {},
        allowDeviceCredential: Boolean = false
    ) = inTurn(onTurn) { prompt(title, subtitle, description, cryptoObject, allowDeviceCredential) }

    /**
     * Authenticate with biometric without a crypto object.
     *
     * This performs standalone biometric verification, useful when you need
     * to verify user presence but don't have a specific cryptographic operation
     * to perform. For FIDO2 operations, prefer [authenticate] with a CryptoObject.
     * It takes its queue turn as [authenticate] does.
     *
     * @param title Title shown in the biometric prompt.
     * @param subtitle Subtitle providing context.
     * @param description Optional additional description.
     * @param onTurn As for [authenticate].
     * @param allowDeviceCredential Whether the screen lock (PIN, pattern,
     *   password) is accepted in place of a biometric.
     * @throws UserCancelledException if the user cancels authentication.
     * @throws BiometricLockoutException if too many failed attempts occurred.
     * @throws BiometricException for other authentication errors.
     */
    suspend fun authenticateWithoutCrypto(
        title: String = DEFAULT_TITLE,
        subtitle: String = DEFAULT_SUBTITLE,
        description: String? = null,
        onTurn: (key: String) -> Unit = {},
        allowDeviceCredential: Boolean = false
    ) = inTurn(onTurn) {
        prompt(title, subtitle, description, cryptoObject = null, allowDeviceCredential = allowDeviceCredential)
    }

    /**
     * Runs [prompt] on a queue turn of its own, after [onTurn]; inside a turn
     * its caller already holds ([inOneTurn]), on that turn.
     */
    private suspend fun inTurn(onTurn: (key: String) -> Unit, prompt: suspend () -> Unit) {
        currentCoroutineContext()[HeldTurn]?.let { held ->
            onTurn(held.turnKey)
            return prompt()
        }
        val key = NotificationKeys.wakeOnly("biometric")
        PromptOwnership.process.turn(key) {
            onTurn(key)
            prompt()
        } ?: throw BiometricException(
            BiometricPrompt.ERROR_TIMEOUT,
            "Another approval prompt held the screen past this request's deadline"
        )
    }

    /**
     * Shows one Class 3 prompt, bound to [cryptoObject] when there is one, and
     * waits for its answer. Only a queue turn ([inTurn]) calls this.
     *
     * A cancelled prompt returns only once its dismissal ran: prompts on one
     * activity share its biometric state, so a dismissal still pending when
     * the turn goes to the next prompt would cancel that prompt instead.
     */
    private suspend fun prompt(
        title: String,
        subtitle: String,
        description: String?,
        cryptoObject: BiometricPrompt.CryptoObject?,
        allowDeviceCredential: Boolean = false
    ) {
        val pendingDismissal = AtomicReference<CompletableDeferred<Unit>?>(null)
        try {
            showAndWait(title, subtitle, description, cryptoObject, allowDeviceCredential, pendingDismissal)
        } catch (e: CancellationException) {
            pendingDismissal.get()?.let { awaitDismissal(it) }
            throw e
        }
    }

    /**
     * Shows the prompt [prompt] describes and waits for its answer; on
     * cancellation it dismisses the prompt on the main thread and puts the
     * posted dismissal, when it could not run inline, in [pendingDismissal].
     */
    private suspend fun showAndWait(
        title: String,
        subtitle: String,
        description: String?,
        cryptoObject: BiometricPrompt.CryptoObject?,
        allowDeviceCredential: Boolean,
        pendingDismissal: AtomicReference<CompletableDeferred<Unit>?>,
    ): Unit = suspendCancellableCoroutine { continuation ->
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (continuation.isActive) {
                    continuation.resume(Unit)
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (continuation.isActive) {
                    val exception = mapErrorToException(errorCode, errString.toString())
                    continuation.resumeWithException(exception)
                }
            }

            override fun onAuthenticationFailed() {
                // Called on each failed attempt (wrong fingerprint, etc.)
                // Don't fail the continuation - user can retry
                // The system will call onAuthenticationError after too many failures
            }
        }

        val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setConfirmationRequired(true)
        // Android binds a prompt that accepts the screen lock to a
        // CryptoObject from API 30.
        val allowCredential = allowDeviceCredential &&
            (cryptoObject == null || Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
        promptInfoBuilder.setAllowedAuthenticators(promptAuthenticators(allowCredential))
        if (!allowCredential) {
            // The screen lock draws its own cancel, so a negative button is
            // set only when the screen lock is not accepted.
            promptInfoBuilder.setNegativeButtonText(NEGATIVE_BUTTON_TEXT)
        }

        if (description != null) {
            promptInfoBuilder.setDescription(description)
        }

        val promptInfo = promptInfoBuilder.build()
        val biometricPrompt = BiometricPrompt(activity, executor, callback)

        // A cancellation handler must never throw: what escapes it takes the
        // app process down. The dismissal runs on the main thread, where the
        // prompt's fragment lives, and what it throws is logged there; when
        // it has to be posted, [prompt] waits for it before the turn ends.
        continuation.invokeOnCancellation {
            pendingDismissal.set(dismissSafely(executor, biometricPrompt))
        }

        if (cryptoObject != null) {
            biometricPrompt.authenticate(promptInfo, cryptoObject)
        } else {
            biometricPrompt.authenticate(promptInfo)
        }
    }

    /**
     * Map BiometricPrompt error codes to typed exceptions.
     */
    private fun mapErrorToException(errorCode: Int, errorMessage: String): XKeyCryptoException {
        return when (errorCode) {
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON -> {
                UserCancelledException()
            }
            BiometricPrompt.ERROR_LOCKOUT -> {
                BiometricLockoutException(isPermanent = false)
            }
            BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> {
                BiometricLockoutException(isPermanent = true)
            }
            BiometricPrompt.ERROR_NO_BIOMETRICS -> {
                BiometricUnavailableException("No biometrics enrolled")
            }
            BiometricPrompt.ERROR_HW_NOT_PRESENT -> {
                BiometricUnavailableException("No biometric hardware")
            }
            BiometricPrompt.ERROR_HW_UNAVAILABLE -> {
                BiometricUnavailableException("Biometric hardware unavailable")
            }
            BiometricPrompt.ERROR_UNABLE_TO_PROCESS -> {
                BiometricException(errorCode, "Unable to process: $errorMessage")
            }
            BiometricPrompt.ERROR_TIMEOUT -> {
                BiometricException(errorCode, "Authentication timed out")
            }
            BiometricPrompt.ERROR_CANCELED -> {
                // The system dismissed the prompt; the user did not choose to.
                UserCancelledException(byUser = false)
            }
            BiometricPrompt.ERROR_NO_SPACE -> {
                BiometricException(errorCode, "Not enough storage space")
            }
            BiometricPrompt.ERROR_VENDOR -> {
                BiometricException(errorCode, "Vendor error: $errorMessage")
            }
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL -> {
                BiometricUnavailableException("No device credentials set up")
            }
            BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED -> {
                BiometricUnavailableException("Security update required")
            }
            else -> {
                BiometricException(errorCode, errorMessage)
            }
        }
    }

    /** A queue turn [inOneTurn] holds for the coroutine it runs. */
    private class HeldTurn(val turnKey: String) : AbstractCoroutineContextElement(HeldTurn) {
        companion object : CoroutineContext.Key<HeldTurn>
    }

    companion object {
        /**
         * Runs [block] on one queue turn of its own: every prompt [authenticate]
         * and [authenticateWithoutCrypto] show inside it shows on that turn,
         * so whatever [block] does after the first prompt (a passkey's
         * counter, then its signature) happens while no other approval holds
         * the screen. Inside a turn its caller already holds, [block] runs
         * on that turn: a second turn would wait behind its own holder.
         *
         * @throws BiometricException [BiometricPrompt.ERROR_TIMEOUT] when the turn never came.
         */
        suspend fun <T> inOneTurn(operation: String, block: suspend () -> T): T {
            if (currentCoroutineContext()[HeldTurn] != null) return block()
            val key = NotificationKeys.wakeOnly(operation)
            var ran = false
            val result = PromptOwnership.process.turn(key) {
                ran = true
                withContext(HeldTurn(key)) { block() }
            }
            if (!ran) {
                throw BiometricException(
                    BiometricPrompt.ERROR_TIMEOUT,
                    "Another approval prompt held the screen past this request's deadline"
                )
            }
            @Suppress("UNCHECKED_CAST")
            return result as T
        }

        private const val TAG = "BiometricHelper"

        /**
         * Dismisses a prompt with [cancel] on the calling thread, which must
         * be the main thread, and never throws.
         * `BiometricPrompt.cancelAuthentication` throws while the prompt's
         * fragment is not attached (not yet, or no longer: its view model is
         * null); there is nothing on screen to dismiss then, so what it
         * throws is logged and dropped. Every dismissal of a prompt in the
         * app goes through here.
         */
        internal fun dismissSafely(cancel: () -> Unit) {
            try {
                cancel()
            } catch (e: RuntimeException) {
                logDropped("The prompt could not be dismissed; it was not attached", e)
            }
        }

        /** Logs a dismissal dropped or late; never throws, so neither does [dismissSafely]. */
        private fun logDropped(message: String, e: RuntimeException? = null) {
            try {
                Log.w(TAG, message, e)
            } catch (_: RuntimeException) {
                // No logger on a plain JVM: the dismissal is dropped all the same.
            }
        }

        /** Dismisses [prompt], when there is one, as [dismissSafely] does: never throws. */
        internal fun dismissSafely(prompt: BiometricPrompt?) {
            if (prompt != null) dismissSafely { prompt.cancelAuthentication() }
        }

        /**
         * Dismisses [prompt] on the main thread and never throws: inline when
         * the caller is on it, which returns null, otherwise posted to
         * [mainExecutor], which returns what completes once the dismissal
         * ran. Null too when it could not be posted: the main looper has
         * quit, so no prompt is on screen.
         */
        internal fun dismissSafely(mainExecutor: Executor, prompt: BiometricPrompt): CompletableDeferred<Unit>? {
            if (Looper.myLooper() == Looper.getMainLooper()) {
                dismissSafely(prompt)
                return null
            }
            val dismissed = CompletableDeferred<Unit>()
            return try {
                mainExecutor.execute {
                    try {
                        dismissSafely(prompt)
                    } finally {
                        dismissed.complete(Unit)
                    }
                }
                dismissed
            } catch (e: RuntimeException) {
                logDropped("The prompt's dismissal could not be posted", e)
                null
            }
        }

        /**
         * Waits, whatever cancelled the caller, until a posted dismissal
         * ran, at most [DISMISSAL_WAIT_MILLIS]: a stuck main thread must not
         * hold the prompt queue for ever. A wait cut short is logged.
         */
        private suspend fun awaitDismissal(dismissed: CompletableDeferred<Unit>) {
            withContext(NonCancellable) {
                if (withTimeoutOrNull(DISMISSAL_WAIT_MILLIS) { dismissed.await() } == null) {
                    logDropped("The prompt's dismissal had not run after $DISMISSAL_WAIT_MILLIS ms")
                }
            }
        }

        /** How long a cancelled prompt's turn waits for its posted dismissal. */
        private const val DISMISSAL_WAIT_MILLIS = 5_000L

        private const val DEFAULT_TITLE = "xKey Authentication"
        private const val DEFAULT_SUBTITLE = "Verify your identity"
        private const val NEGATIVE_BUTTON_TEXT = "Cancel"

        /** The authenticators of a prompt; BIOMETRIC_STRONG | DEVICE_CREDENTIAL is refused by PromptInfo before API 30. */
        @VisibleForTesting
        internal fun promptAuthenticators(allowDeviceCredential: Boolean, sdkInt: Int = Build.VERSION.SDK_INT): Int =
            when {
                !allowDeviceCredential -> BiometricManager.Authenticators.BIOMETRIC_STRONG
                sdkInt >= Build.VERSION_CODES.R ->
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
                // Android 9 and 10 accept the screen lock only beside BIOMETRIC_WEAK.
                else ->
                    BiometricManager.Authenticators.BIOMETRIC_WEAK or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
            }
    }
}

/**
 * Detailed biometric availability status.
 */
enum class BiometricStatus {
    /** Biometric authentication is available and can be used. */
    AVAILABLE,

    /** No biometric hardware is present on the device. */
    NO_HARDWARE,

    /** Biometric hardware is currently unavailable. */
    HARDWARE_UNAVAILABLE,

    /** No biometrics are enrolled on the device. */
    NONE_ENROLLED,

    /** A security update is required before biometrics can be used. */
    SECURITY_UPDATE_REQUIRED,

    /** The biometric status could not be determined. */
    UNKNOWN
}
