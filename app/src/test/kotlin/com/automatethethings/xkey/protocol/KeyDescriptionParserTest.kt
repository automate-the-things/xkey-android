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
package com.automatethethings.xkey.protocol

import com.automatethethings.xkey.protocol.KeyDescriptionParser.BOOT_STATE_SELF_SIGNED
import com.automatethethings.xkey.protocol.KeyDescriptionParser.BOOT_STATE_UNVERIFIED
import com.automatethethings.xkey.protocol.KeyDescriptionParser.BOOT_STATE_VERIFIED
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * [KeyDescriptionParser] against attestation extensions laid out as Keystore
 * emits them: every AuthorizationList field EXPLICIT-tagged, tag numbers above
 * 30 in high-tag-number form, and RootOfTrust under `[704]` = `BF 85 40`.
 */
class KeyDescriptionParserTest {

    private val bootKey = ByteArray(32) { (it + 1).toByte() }
    private val bootHash = ByteArray(32) { (0xF0 - it).toByte() }

    // ------------------------------------------------------------------
    // RootOfTrust is read
    // ------------------------------------------------------------------

    @Test
    fun `the RootOfTrust tag 704 is encoded in high-tag-number form`() {
        val encoded = contextTag(704, rootOfTrust(bootKey, true, BOOT_STATE_SELF_SIGNED, bootHash))

        assertArrayEquals(byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x40), encoded.copyOfRange(0, 3))
    }

    @Test
    fun `a self-signed locked device in teeEnforced reads as boot state 1 and locked`() {
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareList(rootOfTrust(bootKey, true, BOOT_STATE_SELF_SIGNED, bootHash))
        )

        val description = KeyDescriptionParser.parseExtensionValue(extension)
        val rootOfTrust = assertNotNullRoot(description)

        assertEquals(1, description.securityLevel)
        assertEquals(1, rootOfTrust.bootState)
        assertTrue(rootOfTrust.deviceLocked)
        assertArrayEquals(bootKey, rootOfTrust.verifiedBootKey)
        assertArrayEquals(bootHash, rootOfTrust.verifiedBootHash)
    }

    @Test
    fun `a self-signed unlocked device reads as boot state 1 and unlocked`() {
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareList(rootOfTrust(bootKey, false, BOOT_STATE_SELF_SIGNED, bootHash))
        )

        val rootOfTrust = assertNotNullRoot(KeyDescriptionParser.parseExtensionValue(extension))

        assertEquals(1, rootOfTrust.bootState)
        assertFalse(rootOfTrust.deviceLocked)
    }

    @Test
    fun `a verified unlocked device reads as boot state 0 and unlocked`() {
        val extension = extension(
            securityLevel = 2,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareList(rootOfTrust(bootKey, false, BOOT_STATE_VERIFIED, bootHash))
        )

        val description = KeyDescriptionParser.parseExtensionValue(extension)
        val rootOfTrust = assertNotNullRoot(description)

        assertEquals(2, description.securityLevel)
        assertEquals(0, rootOfTrust.bootState)
        assertFalse(rootOfTrust.deviceLocked)
    }

    @Test
    fun `a RootOfTrust without verifiedBootHash is read with an empty hash`() {
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareList(rootOfTrust(bootKey, true, BOOT_STATE_VERIFIED, null))
        )

        val rootOfTrust = assertNotNullRoot(KeyDescriptionParser.parseExtensionValue(extension))

        assertEquals(0, rootOfTrust.bootState)
        assertTrue(rootOfTrust.deviceLocked)
        assertArrayEquals(bootKey, rootOfTrust.verifiedBootKey)
        assertEquals(0, rootOfTrust.verifiedBootHash.size)
    }

    @Test
    fun `a RootOfTrust in softwareEnforced only is still found`() {
        val extension = extension(
            securityLevel = 0,
            softwareEnforced = softwareList(rootOfTrust(bootKey, false, BOOT_STATE_UNVERIFIED, bootHash)),
            hardwareEnforced = hardwareList(null)
        )

        val description = KeyDescriptionParser.parseExtensionValue(extension)
        val rootOfTrust = assertNotNullRoot(description)

        assertEquals(0, description.securityLevel)
        assertEquals(2, rootOfTrust.bootState)
        assertFalse(rootOfTrust.deviceLocked)
    }

    @Test
    fun `teeEnforced is preferred over softwareEnforced`() {
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(rootOfTrust(ByteArray(32), true, BOOT_STATE_VERIFIED, null)),
            hardwareEnforced = hardwareList(rootOfTrust(bootKey, false, BOOT_STATE_SELF_SIGNED, bootHash))
        )

        val rootOfTrust = assertNotNullRoot(KeyDescriptionParser.parseExtensionValue(extension))

        assertEquals(1, rootOfTrust.bootState)
        assertFalse(rootOfTrust.deviceLocked)
        assertArrayEquals(bootKey, rootOfTrust.verifiedBootKey)
    }

    @Test
    fun `long-form lengths throughout the extension are read`() {
        // A 300-byte application id pushes the hardware list, and the whole
        // KeyDescription, past 255 bytes, so they take two-byte long-form lengths.
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(applicationId = ByteArray(300) { 0x5A }),
            hardwareEnforced = hardwareList(
                rootOfTrust(bootKey, true, BOOT_STATE_SELF_SIGNED, bootHash),
                extra = contextTag(709, tlv(0x04, ByteArray(300) { 0x33 }))
            )
        )

        val rootOfTrust = assertNotNullRoot(KeyDescriptionParser.parseExtensionValue(extension))

        assertEquals(1, rootOfTrust.bootState)
        assertTrue(rootOfTrust.deviceLocked)
    }

    // ------------------------------------------------------------------
    // RootOfTrust absent or unreadable: never VERIFIED and locked
    // ------------------------------------------------------------------

    @Test
    fun `the unknown RootOfTrust is neither VERIFIED nor locked`() {
        val unknown = KeyDescriptionParser.UNKNOWN_ROOT_OF_TRUST

        assertEquals(BOOT_STATE_UNVERIFIED, unknown.bootState)
        assertNotEquals(BOOT_STATE_VERIFIED, unknown.bootState)
        assertFalse(unknown.deviceLocked)
        assertEquals(0, unknown.verifiedBootKey.size)
        assertEquals(0, unknown.verifiedBootHash.size)
    }

    @Test
    fun `an absent RootOfTrust yields none, and the security level is still read`() {
        val extension = extension(
            securityLevel = 2,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareList(null)
        )

        val description = KeyDescriptionParser.parseExtensionValue(extension)

        assertEquals(2, description.securityLevel)
        assertNull(description.rootOfTrust)
    }

    @Test
    fun `a truncated RootOfTrust yields none`() {
        val full = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareList(rootOfTrust(bootKey, true, BOOT_STATE_VERIFIED, bootHash))
        )
        val marker = indexOf(full, byteArrayOf(0xBF.toByte(), 0x85.toByte(), 0x40))
        assertTrue("fixture carries [704]", marker > 0)

        // Cut the extension 20 bytes into the RootOfTrust: every enclosing
        // length now overruns the bytes that remain.
        val truncated = full.copyOfRange(0, marker + 20)
        val description = KeyDescriptionParser.parseExtensionValue(truncated)

        assertNull(description.rootOfTrust)
    }

    @Test
    fun `a RootOfTrust whose own length overruns its wrapper yields none`() {
        val sequence = rootOfTrust(bootKey, true, BOOT_STATE_VERIFIED, bootHash)
        // Drop the last byte of the boot hash but keep the declared lengths.
        val shortened = sequence.copyOfRange(0, sequence.size - 1)
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareListRaw(contextTag(704, shortened))
        )

        assertNull(KeyDescriptionParser.parseExtensionValue(extension).rootOfTrust)
    }

    @Test
    fun `a RootOfTrust missing its boot state yields none`() {
        val partial = tlv(0x30, tlv(0x04, bootKey) + tlv(0x01, byteArrayOf(0xFF.toByte())))
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareListRaw(contextTag(704, partial))
        )

        assertNull(KeyDescriptionParser.parseExtensionValue(extension).rootOfTrust)
    }

    @Test
    fun `a boot state outside the enumeration yields none`() {
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareList(rootOfTrust(bootKey, true, 7, bootHash))
        )

        assertNull(KeyDescriptionParser.parseExtensionValue(extension).rootOfTrust)
    }

    @Test
    fun `an unreadable teeEnforced RootOfTrust does not fall back to softwareEnforced`() {
        val broken = tlv(0x30, tlv(0x04, bootKey))
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(rootOfTrust(bootKey, true, BOOT_STATE_VERIFIED, bootHash)),
            hardwareEnforced = hardwareListRaw(contextTag(704, broken))
        )

        assertNull(KeyDescriptionParser.parseExtensionValue(extension).rootOfTrust)
    }

    @Test
    fun `a single-byte context tag is not taken for RootOfTrust`() {
        // [0] and [2] are purpose and algorithm, not rootOfTrust, whatever they hold.
        val extension = extension(
            securityLevel = 1,
            softwareEnforced = softwareList(),
            hardwareEnforced = hardwareListRaw(
                tlv(0xA0, rootOfTrust(bootKey, true, BOOT_STATE_VERIFIED, bootHash)) +
                    tlv(0xA2, rootOfTrust(bootKey, true, BOOT_STATE_VERIFIED, bootHash))
            )
        )

        assertNull(KeyDescriptionParser.parseExtensionValue(extension).rootOfTrust)
    }

    @Test
    fun `a malformed hardwareEnforced still yields the security level`() {
        val body = keyDescriptionFields(2, softwareList()) + tlv(0x04, ByteArray(8))
        val description = KeyDescriptionParser.parseExtensionValue(tlv(0x04, tlv(0x30, body)))

        assertEquals(2, description.securityLevel)
        assertNull(description.rootOfTrust)
    }

    @Test
    fun `input that is not an attestation extension yields nothing`() {
        for (input in listOf(ByteArray(0), byteArrayOf(0x04), byteArrayOf(0x30, 0x00), byteArrayOf(0x04, 0x7F, 0x30))) {
            val description = KeyDescriptionParser.parseExtensionValue(input)
            assertNull(description.securityLevel)
            assertNull(description.rootOfTrust)
        }
    }

    // ------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------

    private fun assertNotNullRoot(description: KeyDescriptionParser.KeyDescription): KeyDescriptionParser.RootOfTrust {
        val rootOfTrust = description.rootOfTrust
        assertNotNull("RootOfTrust was not read", rootOfTrust)
        return rootOfTrust!!
    }

    /** DER length octets for [size]. */
    private fun length(size: Int): ByteArray = when {
        size < 0x80 -> byteArrayOf(size.toByte())
        size < 0x100 -> byteArrayOf(0x81.toByte(), size.toByte())
        else -> byteArrayOf(0x82.toByte(), (size shr 8).toByte(), size.toByte())
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray =
        byteArrayOf(tag.toByte()) + length(content.size) + content

    /** An EXPLICIT context tag `[number]`, in high-tag-number form when above 30. */
    private fun contextTag(number: Int, content: ByteArray): ByteArray {
        val tag = ByteArrayOutputStream()
        if (number < 31) {
            tag.write(0xA0 or number)
        } else {
            tag.write(0xBF)
            val digits = ArrayList<Int>()
            var n = number
            while (n > 0) {
                digits.add(n and 0x7F)
                n = n shr 7
            }
            for (i in digits.indices.reversed()) {
                tag.write(if (i > 0) digits[i] or 0x80 else digits[i])
            }
        }
        return tag.toByteArray() + length(content.size) + content
    }

    private fun integer(value: Int): ByteArray = tlv(0x02, byteArrayOf(value.toByte()))

    private fun rootOfTrust(key: ByteArray, locked: Boolean, state: Int, hash: ByteArray?): ByteArray {
        var body = tlv(0x04, key) +
            tlv(0x01, byteArrayOf(if (locked) 0xFF.toByte() else 0x00)) +
            tlv(0x0A, byteArrayOf(state.toByte()))
        if (hash != null) body += tlv(0x04, hash)
        return tlv(0x30, body)
    }

    /** softwareEnforced as Keystore fills it: creationDateTime [701], applicationId [709]. */
    private fun softwareList(rootOfTrust: ByteArray? = null, applicationId: ByteArray = ByteArray(40) { 0x41 }): ByteArray {
        var body = contextTag(701, tlv(0x02, byteArrayOf(0x01, 0x8C.toByte(), 0x2A, 0x10, 0x00, 0x00)))
        if (rootOfTrust != null) body += contextTag(704, rootOfTrust)
        body += contextTag(709, tlv(0x04, applicationId))
        return tlv(0x30, body)
    }

    /**
     * hardwareEnforced in tag order: purpose [1], algorithm [2], keySize [3],
     * digest [5], ecCurve [10], noAuthRequired [503], origin [702],
     * rootOfTrust [704], osVersion [705], osPatchLevel [706],
     * vendorPatchLevel [718], bootPatchLevel [719].
     */
    private fun hardwareList(rootOfTrust: ByteArray?, extra: ByteArray = ByteArray(0)): ByteArray {
        var body = contextTag(1, tlv(0x31, integer(2) + integer(3))) +
            contextTag(2, integer(3)) +
            contextTag(3, tlv(0x02, byteArrayOf(0x01, 0x00))) +
            contextTag(5, tlv(0x31, integer(4))) +
            contextTag(10, integer(1)) +
            contextTag(503, tlv(0x05, ByteArray(0))) +
            contextTag(702, integer(0))
        if (rootOfTrust != null) body += contextTag(704, rootOfTrust)
        body += contextTag(705, tlv(0x02, byteArrayOf(0x02, 0x49, 0xF0.toByte()))) +
            contextTag(706, tlv(0x02, byteArrayOf(0x03, 0x16, 0xF5.toByte()))) +
            extra +
            contextTag(718, tlv(0x02, byteArrayOf(0x01, 0x34, 0x6F, 0x8D.toByte()))) +
            contextTag(719, tlv(0x02, byteArrayOf(0x01, 0x34, 0x6F, 0x8D.toByte())))
        return tlv(0x30, body)
    }

    private fun hardwareListRaw(content: ByteArray): ByteArray =
        tlv(0x30, contextTag(1, tlv(0x31, integer(2))) + content)

    private fun keyDescriptionFields(securityLevel: Int, softwareEnforced: ByteArray): ByteArray =
        integer(200) +                                   // attestationVersion (KeyMint 200)
            tlv(0x0A, byteArrayOf(securityLevel.toByte())) + // attestationSecurityLevel
            integer(200) +                               // keyMintVersion
            tlv(0x0A, byteArrayOf(securityLevel.toByte())) + // keyMintSecurityLevel
            tlv(0x04, ByteArray(32) { 0x7E }) +          // attestationChallenge
            tlv(0x04, ByteArray(0)) +                    // uniqueId
            softwareEnforced

    /** The extension value as `getExtensionValue` returns it: OCTET STRING { KeyDescription }. */
    private fun extension(securityLevel: Int, softwareEnforced: ByteArray, hardwareEnforced: ByteArray): ByteArray =
        tlv(0x04, tlv(0x30, keyDescriptionFields(securityLevel, softwareEnforced) + hardwareEnforced))

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
