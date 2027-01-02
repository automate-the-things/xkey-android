// SPDX-License-Identifier: AGPL-3.0-only
package com.automatethethings.xkey.enterprise

import com.automatethethings.xkey.protocol.KeyDescriptionParser
import com.automatethethings.xkey.protocol.KeyDescriptionParser.RootOfTrust
import com.automatethethings.xkey.util.sha256
import com.automatethethings.xkey.util.toLowerHex

/**
 * Decides whether the phone's own operating system, as its key attestation
 * reports it, is one the security officer policy accepts
 * (`phone_trusted_boot_keys`).
 *
 * A locked `VERIFIED` boot state always passes. A `SELF_SIGNED` boot state
 * (an alternate operating system with its own verified-boot key) passes only
 * with a locked bootloader and its boot key digest in the trusted list. An
 * unlocked bootloader, `UNVERIFIED`, `FAILED` and any other state never pass.
 */
internal object BootStateGate {

    /** Length in bytes of a SHA-256 digest. */
    private const val SHA256_LENGTH = 32

    /**
     * True when [rootOfTrust] is accepted with [trustedBootKeys] (lowercase
     * 64-hex SHA-256 digests) as the list of trusted verified-boot keys.
     */
    fun accepts(rootOfTrust: RootOfTrust, trustedBootKeys: List<String>): Boolean {
        if (!rootOfTrust.deviceLocked) return false
        return when (rootOfTrust.bootState) {
            KeyDescriptionParser.BOOT_STATE_VERIFIED -> true
            KeyDescriptionParser.BOOT_STATE_SELF_SIGNED -> {
                val digest = bootKeyDigest(rootOfTrust.verifiedBootKey)
                digest != null && digest in trustedBootKeys
            }
            else -> false
        }
    }

    /**
     * The lowercase hex SHA-256 digest of the verified-boot key, as the
     * policy lists it, or null when the attestation reports no key.
     *
     * KeyMint and Keymaster 4 report `verifiedBootKey` as the SHA-256 digest
     * of the boot key already, and an operating system publishes that same
     * value as its verified-boot key fingerprint, so a 32-byte value is used
     * as it is. A value of any other length is the key itself and is hashed.
     */
    fun bootKeyDigest(verifiedBootKey: ByteArray): String? {
        if (verifiedBootKey.isEmpty()) return null
        val digest = if (verifiedBootKey.size == SHA256_LENGTH) {
            verifiedBootKey
        } else {
            sha256(verifiedBootKey)
        }
        return digest.toLowerHex()
    }

    /**
     * Why [policy] refuses [rootOfTrust], or null when it accepts it.
     *
     * No policy and an applied policy that does not name boot keys lock
     * nothing. An applied list, empty included, is checked with [accepts]. A
     * policy that cannot be read fails closed: only a locked `VERIFIED` boot
     * state passes. The text names the state, never key bytes.
     */
    fun refusalReason(policy: EffectivePolicy, rootOfTrust: RootOfTrust): String? = when (policy) {
        EffectivePolicy.None -> null
        is EffectivePolicy.Applied -> {
            val keys = policy.policy.phone.phoneTrustedBootKeys
            if (keys == null || accepts(rootOfTrust, keys)) {
                null
            } else {
                val listed = bootKeyDigest(rootOfTrust.verifiedBootKey)?.let { it in keys } ?: false
                "enterprise policy does not accept boot state ${stateName(rootOfTrust.bootState)} " +
                    "(bootloader locked: ${rootOfTrust.deviceLocked}, boot key " +
                    (if (listed) "in" else "not in") + " phone_trusted_boot_keys)"
            }
        }
        EffectivePolicy.Unreadable ->
            if (accepts(rootOfTrust, emptyList())) {
                null
            } else {
                "enterprise policy unreadable: only a verified boot state is accepted"
            }
    }

    /** The `VerifiedBootState` name of [bootState]. */
    fun stateName(bootState: Int): String = when (bootState) {
        KeyDescriptionParser.BOOT_STATE_VERIFIED -> "VERIFIED"
        KeyDescriptionParser.BOOT_STATE_SELF_SIGNED -> "SELF_SIGNED"
        KeyDescriptionParser.BOOT_STATE_UNVERIFIED -> "UNVERIFIED"
        KeyDescriptionParser.BOOT_STATE_FAILED -> "FAILED"
        else -> "UNKNOWN($bootState)"
    }
}
