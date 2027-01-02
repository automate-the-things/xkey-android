// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xkey-android.
 *
 * xkey-android is dual-licensed:
 *
 * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.ui

import android.app.KeyguardManager
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.addCallback
import androidx.annotation.StringRes
import androidx.annotation.VisibleForTesting
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.automatethethings.xkey.R
import com.automatethethings.xkey.crypto.BiometricHelper
import com.automatethethings.xkey.crypto.UserCancelledException
import com.automatethethings.xkey.lock.AppLock
import com.automatethethings.xkey.lock.AppLockGate
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * The lock screen. [AppLockGate] starts it over any gated screen while the app
 * is locked. It shows no secret: a title, an Unlock button and, when the
 * unlock cannot run, a message.
 *
 * On start, and on the Unlock button, it asks for a biometric or the device
 * credential; success unlocks [AppLock.machine] and finishes, uncovering the
 * screen below. A cancel or error leaves the app locked on this screen. Back
 * moves the task to the background and leaves it locked. With no screen lock
 * set on the phone the prompt cannot run, so it says to set one and stays
 * locked.
 *
 * It is a [FragmentActivity], so [PromptActivityTracker] may host a paired
 * desktop's key prompt on it while the app is locked; that is wanted, as key
 * prompts keep working while locked.
 */
class AppLockActivity : FragmentActivity() {

    /** Asks the user to authenticate; returns on success, throws otherwise. */
    @VisibleForTesting
    internal var authenticator: suspend (FragmentActivity) -> Unit = { activity ->
        BiometricHelper(activity).authenticateWithoutCrypto(
            title = activity.getString(R.string.app_lock_prompt_title),
            subtitle = activity.getString(R.string.app_lock_prompt_subtitle),
            allowDeviceCredential = true
        )
    }

    @VisibleForTesting
    internal lateinit var unlockButton: Button
        private set

    @VisibleForTesting
    internal lateinit var messageView: TextView
        private set

    private var unlocking: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureScreens.protect(window)
        setContentView(buildContent())
        onBackPressedDispatcher.addCallback(this) { moveTaskToBack(true) }
    }

    override fun onStart() {
        super.onStart()
        if (!AppLock.machine.isLocked) {
            finish()
            return
        }
        requestUnlock()
    }

    private fun requestUnlock() {
        if (unlocking?.isActive == true) return
        if (!isDeviceSecure()) {
            showMessage(R.string.app_lock_no_screen_lock)
            return
        }
        messageView.visibility = View.GONE
        unlocking = lifecycleScope.launch {
            try {
                authenticator(this@AppLockActivity)
            } catch (e: CancellationException) {
                throw e
            } catch (e: UserCancelledException) {
                return@launch
            } catch (e: Exception) {
                Log.w(TAG, "unlock failed: ${e.javaClass.simpleName}")
                showMessage(R.string.app_lock_failed)
                return@launch
            }
            AppLock.machine.unlocked()
            finish()
        }
    }

    private fun isDeviceSecure(): Boolean =
        getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    private fun showMessage(@StringRes message: Int) {
        messageView.setText(message)
        messageView.visibility = View.VISIBLE
    }

    private fun buildContent(): View {
        val padding = (24 * resources.displayMetrics.density).toInt()
        val title = TextView(this).apply {
            setText(R.string.app_lock_title)
            textSize = 22f
            gravity = Gravity.CENTER
        }
        messageView = TextView(this).apply {
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(0, padding, 0, 0)
        }
        unlockButton = Button(this).apply {
            setText(R.string.app_lock_unlock)
            setOnClickListener { requestUnlock() }
        }
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(padding, padding, padding, padding)
            addView(title)
            addView(messageView)
            addView(
                unlockButton,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = padding }
            )
        }
    }

    private companion object {
        const val TAG = "AppLockActivity"
    }
}
