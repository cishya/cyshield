package com.cishya.cyshield.core.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsPacketParserTest {

    @Test
    fun parsesIpv4UdpDnsQueryAndBuildsNxdomainSinkholeResponse() {
        val dnsPayload = buildSampleDnsQuery("te1egram-verify.top")
        val packet = DnsPacketParser.wrapIpv4UdpPacket(
            srcIp = byteArrayOf(10, 88, 0, 1),
            dstIp = byteArrayOf(10, 88, 0, 2),
            srcPort = 51234,
            dstPort = 53,
            payload = dnsPayload
        )

        val parsed = DnsPacketParser.parseIpv4UdpDnsQuery(packet, packet.size)
        assertNotNull(parsed)
        assertEquals("te1egram-verify.top", parsed!!.domainName)
        assertEquals(51234, parsed.srcPort)
        assertEquals(53, parsed.dstPort)

        val nxResponse = DnsPacketParser.buildNxdomainUdpResponse(parsed)
        assertTrue(nxResponse.size >= 28 + 12)
        // Src/Dst IPs swapped
        assertEquals(10, nxResponse[12].toInt() and 0xFF)
        assertEquals(2, nxResponse[15].toInt() and 0xFF)
        assertEquals(10, nxResponse[16].toInt() and 0xFF)
        assertEquals(1, nxResponse[19].toInt() and 0xFF)
        // QR = 1 and RCODE = 3 (NXDOMAIN)
        val flagsHigh = nxResponse[28 + 2].toInt() and 0xFF
        val flagsLow = nxResponse[28 + 3].toInt() and 0xFF
        assertTrue((flagsHigh and 0x80) != 0)
        assertEquals(3, flagsLow and 0x0F)
    }

    private fun buildSampleDnsQuery(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        // Transaction ID + Flags + QDCOUNT=1 + AN/NS/AR=0
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00) // End QNAME
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // QTYPE A, QCLASS IN
        return out.toByteArray()
    }
}
