/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */
package com.automatethethings.xkey.ui

import android.app.Activity
import android.app.KeyguardManager
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Log
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.addCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.annotation.VisibleForTesting
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.lock.AppSeal
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import javax.crypto.Cipher
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * The unseal screen: asks for the device credential (PIN, pattern or password,
 * never a biometric) to open the sealed app data key, then unlocks the app.
 *
 * [com.automatethethings.xkey.lock.AppLockGate] starts it in front of every
 * gated screen while the app is sealed. A cancel leaves the app sealed.
 */
class UnsealActivity : FragmentActivity() {

    /**
     * Shows the credential prompt with the given info and crypto object and
     * returns the cipher it authorized. Tests replace it.
     */
    @VisibleForTesting
    internal var credentialPrompt: suspend (
        FragmentActivity,
        BiometricPrompt.PromptInfo,
        BiometricPrompt.CryptoObject,
    ) -> Cipher = defaultPromptRef

    @VisibleForTesting
    internal lateinit var unsealButton: Button
        private set

    @VisibleForTesting
    internal lateinit var messageView: TextView
        private set

    private var unsealing: Job? = null
    private var legacyConfirm: CompletableDeferred<Boolean>? = null

    private val confirmCredential =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            legacyConfirm?.complete(result.resultCode == Activity.RESULT_OK)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureScreens.protect(window)
        setContentView(buildContent())
        onBackPressedDispatcher.addCallback(this) { moveTaskToBack(true) }
    }

    override fun onStart() {
        super.onStart()
        if (!AppSeal.isSealed) {
            finish()
            return
        }
        requestUnseal()
    }

    private fun requestUnseal() {
        if (unsealing?.isActive == true) return
        if (!isDeviceSecure()) {
            showMessage(R.string.app_seal_no_screen_lock)
            return
        }
        messageView.visibility = View.GONE
        unsealing = lifecycleScope.launch {
            try {
                AppSeal.unsealWith(authorizedCipher())
            } catch (e: CancellationException) {
                throw e
            } catch (e: UserCancelledException) {
                return@launch
            } catch (e: KeyPermanentlyInvalidatedException) {
                Log.w(TAG, "unseal key invalidated")
                showMessage(R.string.app_seal_key_lost)
                return@launch
            } catch (e: Exception) {
                Log.w(TAG, "unseal failed: ${e.javaClass.simpleName}")
                showMessage(R.string.app_seal_failed)
                return@launch
            }
            finish()
        }
    }

    private suspend fun authorizedCipher(): Cipher {
        val ring = checkNotNull(AppSeal.keyring) { "No app seal keyring" }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R && credentialPrompt === defaultPromptRef) {
            // Before API 30 the credential-only prompt takes no crypto object;
            // the key opens for a few seconds after the screen lock is confirmed.
            confirmLegacy()
            return ring.unsealCipher()
        }
        return credentialPrompt(this, promptInfo(), BiometricPrompt.CryptoObject(ring.unsealCipher()))
    }

    private suspend fun confirmLegacy() {
        val keyguard = checkNotNull(getSystemService(KeyguardManager::class.java))
        @Suppress("DEPRECATION")
        val intent = keyguard.createConfirmDeviceCredentialIntent(
            getString(R.string.app_seal_prompt_title),
            getString(R.string.app_seal_prompt_subtitle),
        ) ?: throw IllegalStateException("No screen lock")
        val done = CompletableDeferred<Boolean>()
        legacyConfirm = done
        confirmCredential.launch(intent)
        if (!done.await()) throw UserCancelledException()
    }

    private fun promptInfo(): BiometricPrompt.PromptInfo =
        BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.app_seal_prompt_title))
            .setSubtitle(getString(R.string.app_seal_prompt_subtitle))
            .setAllowedAuthenticators(Authenticators.DEVICE_CREDENTIAL)
            .build()

    private fun isDeviceSecure(): Boolean =
        getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    private fun showMessage(@StringRes message: Int) {
        messageView.setText(message)
        messageView.visibility = View.VISIBLE
    }

    private fun buildContent(): View {
        val padding = (24 * resources.displayMetrics.density).toInt()
        val title = TextView(this).apply {
            setText(R.string.app_seal_title)
            textSize = 22f
            gravity = Gravity.CENTER
        }
        val explain = TextView(this).apply {
            setText(R.string.app_seal_explain)
            gravity = Gravity.CENTER
            setPadding(0, padding, 0, 0)
        }
        messageView = TextView(this).apply {
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(0, padding, 0, 0)
        }
        unsealButton = Button(this).apply {
            setText(R.string.app_seal_unseal)
            setOnClickListener { requestUnseal() }
        }
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(padding, padding, padding, padding)
            addView(title)
            addView(explain)
            addView(messageView)
            addView(unsealButton)
        }
    }

    private companion object {
        const val TAG = "UnsealActivity"

        val defaultPromptRef: suspend (
            FragmentActivity,
            BiometricPrompt.PromptInfo,
            BiometricPrompt.CryptoObject,
        ) -> Cipher = { activity, info, crypto -> showCredentialPrompt(activity, info, crypto) }

        /** The canceling error codes: the user, the system or a negative button. */
        val CANCEL_CODES = setOf(
            BiometricPrompt.ERROR_USER_CANCELED,
            BiometricPrompt.ERROR_CANCELED,
            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        )

        suspend fun showCredentialPrompt(
            activity: FragmentActivity,
            info: BiometricPrompt.PromptInfo,
            crypto: BiometricPrompt.CryptoObject,
        ): Cipher = suspendCancellableCoroutine { cont ->
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val cipher = result.cryptoObject?.cipher
                        if (cipher == null) {
                            cont.resumeWithException(IllegalStateException("No cipher"))
                        } else {
                            cont.resume(cipher)
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (!cont.isActive) return
                        if (errorCode in CANCEL_CODES) {
                            cont.resumeWithException(UserCancelledException())
                        } else {
                            cont.resumeWithException(IllegalStateException("Prompt error $errorCode"))
                        }
                    }
                },
            )
            cont.invokeOnCancellation { prompt.cancelAuthentication() }
            prompt.authenticate(info, crypto)
        }
    }
}
