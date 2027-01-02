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
package com.automatethethings.xkey.password

import java.io.File
import java.io.IOException
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

private val VAULT_SUBJECT = Regex("[0-9a-f]{64}")

/** Whether [text] has the form of a vault's subject: a SHA-256 in lower-case hex. */
internal fun isVaultSubject(text: String): Boolean = VAULT_SUBJECT.matches(text)

/**
 * One desktop vault's counter of failed unlocks and recoveries, held to the
 * PIN's lockout rule ([com.automatethethings.xkey.pin.PinLockout]).
 *
 * @property failedAttempts Number of consecutive failures.
 * @property lockedUntil Informational epoch-ms deadline (0 = not locked).
 * @property remainingMs Lockout time left as of the anchor.
 * @property anchorElapsedMs `elapsedRealtime` of the anchor, or -1 when unanchored.
 * @property anchorBootId Boot identifier of the anchor.
 */
data class VaultUnlockAttempts(
    val failedAttempts: Int = 0,
    val lockedUntil: Long = 0,
    val remainingMs: Long = 0,
    val anchorElapsedMs: Long = -1,
    val anchorBootId: String? = null
)

/**
 * The failed-attempt counters of the desktop vaults, one file per subject in
 * [directory], so that failures against one vault never count against another.
 * They outlive a [PasswordVault] instance: neither a USB reconnect nor an app
 * restart resets one.
 *
 * The directory lies outside the vaults' own: [VaultKeyring.list] refuses any
 * file there that is not a factor.
 *
 * Calls for one subject are the caller's to serialise.
 *
 * @param syncDirectory makes a directory's entries durable, or throws an [IOException].
 */
class VaultAttempts internal constructor(directory: File, private val syncDirectory: (Path) -> Unit) {

    /** The counters in [directory], whose writes are synced to the disk. */
    constructor(directory: File) : this(directory, VaultFiles::syncDirectory)

    // Absolute, so that it has the parent its own entry is synced in.
    private val directory: Path = directory.toPath().toAbsolutePath()

    /**
     * The counter of [subject]; zero if none was ever written.
     *
     * @throws PasswordVaultFactorsUnreadableException if there is one that
     *   cannot be read whole. It is never taken for zero: that would lift a lockout.
     */
    suspend fun read(subject: String): VaultUnlockAttempts {
        val file = fileOf(subject)
        return withContext(Dispatchers.IO) {
            try {
                parse(VaultFiles.readObject(file))
            } catch (e: NoSuchFileException) {
                VaultUnlockAttempts()
            } catch (e: IOException) {
                throw PasswordVaultFactorsUnreadableException(e)
            }
        }
    }

    /**
     * Replaces the counter of [subject]. A crash leaves the old one or the new
     * one; once this returns, the new one is durable.
     *
     * @throws IOException if it may not be durable. The old one stays, unless
     *   only the last sync failed: then the new one is already in place.
     */
    suspend fun write(subject: String, attempts: VaultUnlockAttempts) {
        val file = fileOf(subject)
        val json = JSONObject().apply {
            put(FAILED_ATTEMPTS, attempts.failedAttempts)
            put(LOCKED_UNTIL, attempts.lockedUntil)
            put(REMAINING_MS, attempts.remainingMs)
            put(ANCHOR_ELAPSED_MS, attempts.anchorElapsedMs)
            if (attempts.anchorBootId != null) put(ANCHOR_BOOT_ID, attempts.anchorBootId)
        }
        withContext(Dispatchers.IO) {
            VaultFiles.createDirectories(directory, outermost = directory, syncDirectory)
            VaultFiles.replace(
                file,
                file.resolveSibling(file.fileName.toString() + ".tmp"),
                json.toString().toByteArray(Charsets.UTF_8),
                syncDirectory
            )
        }
    }

    private fun parse(json: JSONObject) = VaultUnlockAttempts(
        failedAttempts = json.count(FAILED_ATTEMPTS, from = 0)
            .also { if (it > Int.MAX_VALUE) throw malformedField(FAILED_ATTEMPTS) }.toInt(),
        lockedUntil = json.count(LOCKED_UNTIL, from = 0),
        remainingMs = json.count(REMAINING_MS, from = 0),
        anchorElapsedMs = json.count(ANCHOR_ELAPSED_MS, from = -1),
        anchorBootId = json.optionalText(ANCHOR_BOOT_ID)
    )

    /** The whole number [name], [from] or more. */
    private fun JSONObject.count(name: String, from: Long): Long {
        val value = when (val number = opt(name)) {
            is Int -> number.toLong()
            is Long -> number
            else -> throw malformedField(name)
        }
        if (value < from) throw malformedField(name)
        return value
    }

    private fun fileOf(subject: String): Path {
        require(isVaultSubject(subject)) { "the subject is not 64 lower-case hex digits" }
        return directory.resolve("$subject.json")
    }

    private companion object {
        const val FAILED_ATTEMPTS = "failed_attempts"
        const val LOCKED_UNTIL = "locked_until"
        const val REMAINING_MS = "remaining_ms"
        const val ANCHOR_ELAPSED_MS = "anchor_elapsed_ms"
        const val ANCHOR_BOOT_ID = "anchor_boot_id"
    }
}
