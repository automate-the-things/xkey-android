// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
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
package com.automatethethings.xkey.bootstrap

import java.net.InetAddress
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The entries `address[:port][#name]` that [DnsTlsServer.parse] reads and refuses. */
class DnsTlsServerTest {

    private class Good(val entry: String, val address: String, val port: Int, val name: String?)

    @Test
    fun readsAddressPortAndName() {
        val longLabel = "a".repeat(63)
        listOf(
            Good("192.0.2.1", "192.0.2.1", 853, null),
            Good("192.0.2.1:8853", "192.0.2.1", 8853, null),
            Good("192.0.2.1#dns.example", "192.0.2.1", 853, "dns.example"),
            Good("192.0.2.1:1#dns.example", "192.0.2.1", 1, "dns.example"),
            Good("0.0.0.0:65535", "0.0.0.0", 65535, null),
            Good("255.255.255.255#$longLabel.example", "255.255.255.255", 853, "$longLabel.example"),
            Good("2001:db8::1", "2001:db8::1", 853, null),
            Good("2001:db8::1#dns.example", "2001:db8::1", 853, "dns.example"),
            Good("[2001:db8::1]", "2001:db8::1", 853, null),
            Good("[2001:db8::1]:8853#dns.example", "2001:db8::1", 8853, "dns.example"),
            Good("2001:DB8:0:0:0:0:0:1", "2001:db8::1", 853, null),
            Good("::1", "::1", 853, null),
            Good("::", "::", 853, null),
            Good("1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0", 853, null),
            Good("2001:db8::192.0.2.1", "2001:db8::c000:201", 853, null)
        ).forEach { good ->
            val server = DnsTlsServer.parse(good.entry)
            val endpoint = server.socketAddress()
            assertEquals(good.entry, InetAddress.getByName(good.address), endpoint.address)
            assertEquals(good.entry, good.port, endpoint.port)
            assertEquals(good.entry, good.port, server.port)
            assertEquals(good.entry, good.name, server.name)
            if (good.name != null) assertEquals(good.entry, good.name, endpoint.hostString)
        }
    }

    @Test
    fun refusesAnythingElse() {
        listOf(
            "", " ", "#dns.example", ":853", "dns.example", "dns.example:853", "dns.example#dns.example",
            "localhost", "1", "127.1", "192.0.2", "192.0.2.1.1", "192.0.2.256", "192.0.2.01", "192.0.2.0x1",
            "192.0.2.", ".192.0.2.1", "192.0.2.+1", "١٩٢.0.2.1", " 192.0.2.1", "192.0.2.1 ", "192.0.2.1\n",
            "192.0.2.1:", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:99999999999", "192.0.2.1:+853",
            "192.0.2.1:0853", "192.0.2.1:853x", "192.0.2.1: 853", "[192.0.2.1]", "[192.0.2.1]:853",
            "fe80::1%wlan0", "[fe80::1%1]:853", "[2001:db8::1", "2001:db8::1]", "[2001:db8::1]853",
            "[2001:db8::1]:", "[2001:db8::1]x", "[]", "[]:853", "[[::1]]", ":::", "::::", "1::2::3",
            "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4::5:6:7:8", "12345::", "g::1", ":1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:", "::192.0.2", "::192.0.2.1:1", "192.0.2.1::", "::-1",
            "192.0.2.1#", "192.0.2.1#dns example", "192.0.2.1#dns.example ", "192.0.2.1# dns.example",
            "192.0.2.1#dns..example", "192.0.2.1#.example", "192.0.2.1#dns.example.", "192.0.2.1#-dns.example",
            "192.0.2.1#dns-.example", "192.0.2.1#dns_1.example", "192.0.2.1#dns.example#x",
            "192.0.2.1#dns.example:853", "192.0.2.1#192.0.2.1", "192.0.2.1#2001:db8::1", "192.0.2.1#dns.1",
            "192.0.2.1#dn\u00e9.example", "192.0.2.1#${"a".repeat(64)}.example",
            "192.0.2.1#${"a.".repeat(126)}ab", "192.0.2.1,192.0.2.2", "192.0.2.1#dns.example,192.0.2.2"
        ).forEach { entry ->
            val failure = assertThrows("'$entry'", IllegalArgumentException::class.java) {
                DnsTlsServer.parse(entry)
            }
            assertTrue("'$entry': ${failure.message}", failure.message!!.contains("IP") || failure.message!!.contains("DNS server"))
        }
    }

    @Test
    fun showsTheEntryInTheFormItReads() {
        listOf(
            "192.0.2.1", "192.0.2.1:8853", "192.0.2.1#dns.example", "192.0.2.1:8853#dns.example",
            "2001:db8::1", "2001:db8::1#dns.example", "[2001:db8::1]:8853#dns.example"
        ).forEach { assertEquals(it, DnsTlsServer.parse(it).toString()) }
        assertEquals("192.0.2.1#dns.example", DnsTlsServer.parse("192.0.2.1:853#dns.example").toString())
    }

    @Test
    fun aHostNameOfFullLengthIsRead() {
        val name = "a.".repeat(125) + "abc"
        assertEquals(253, name.length)
        assertEquals(name, DnsTlsServer.parse("192.0.2.1#$name").name)
    }

    @Test
    fun anAddressLiteralGivesItsBytes() {
        assertArrayEquals(byteArrayOf(192.toByte(), 0, 2, 1), DnsTlsServer.literalAddress("192.0.2.1"))
        assertEquals(16, DnsTlsServer.literalAddress("2001:db8::1")!!.size)
        listOf("", "kms.example", "fe80::1%1", "[::1]", "1.2.3").forEach {
            assertNull(it, DnsTlsServer.literalAddress(it))
        }
    }
}
