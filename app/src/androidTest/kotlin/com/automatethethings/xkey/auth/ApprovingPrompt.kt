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

package com.automatethethings.xkey.auth

import io.mockk.coEvery
import io.mockk.mockk
import java.util.concurrent.atomic.AtomicInteger

/**
 * The shared approving prompt for instrumented handler tests: a
 * [BiometricActivityLauncher] whose user is present and approves every
 * prompt the handler raises, so a case that expects a signature, an
 * assertion, a decryption or a derivation gets it through the handler's
 * real, mandatory prompt instead of a missing launcher's refusal.
 *
 * Only the two answers a test user can give are stubbed:
 * - the presence check ([BiometricActivityLauncher.requestAccountChoice],
 *   answered with the first entry, the confirm), counted in [presenceAsked];
 * - the verification prompt ([BiometricActivityLauncher.requestAuthentication],
 *   which returns normally when the user verifies), counted in
 *   [verificationAsked].
 *
 * Every other launcher call (a crypto-object signature, which needs a real
 * prompt to unlock a Keystore key) is unstubbed and fails the case loudly,
 * so a case never passes on a prompt it did not expect. A case asserts the
 * counters for the prompt it expects: presence only (user verification
 * disabled) or verification. A refusal case keeps a refusing or absent
 * launcher instead.
 */
class ApprovingPrompt {

    /** How many presence checks the handler asked for. */
    val presenceAsked = AtomicInteger()

    /** How many verification prompts the handler asked for. */
    val verificationAsked = AtomicInteger()

    /** The launcher to build the handler with. */
    val launcher: BiometricActivityLauncher = mockk<BiometricActivityLauncher>().also { launcher ->
        coEvery { launcher.requestAccountChoice(any(), any(), any(), any(), any()) } answers {
            presenceAsked.incrementAndGet()
            0
        }
        coEvery { launcher.requestAuthentication(any(), any(), any(), any(), any()) } answers {
            verificationAsked.incrementAndGet()
        }
    }

    /** Forgets the prompts counted so far, for a per-case reset. */
    fun reset() {
        presenceAsked.set(0)
        verificationAsked.set(0)
    }
}
