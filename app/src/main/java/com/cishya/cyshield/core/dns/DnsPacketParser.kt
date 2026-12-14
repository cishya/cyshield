package com.cishya.cyshield.core.dns

/**
 * Pure-Kotlin IPv4 + UDP + RFC-1035 DNS packet inspector and sinkhole builder
 * powering CyShield's on-device per-app local DNS firewall.
 */
object DnsPacketParser {

    data class ParsedUdpDnsQuery(
        val ipHeaderLength: Int,
        val totalLength: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val dnsPayload: ByteArray,
        val domainName: String
    )

    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int): ParsedUdpDnsQuery? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ipHeaderLength = (packet[0].toInt() and 0x0F) * 4
        if (ipHeaderLength < 20 || length < ipHeaderLength + 8) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null // UDP only

        val srcPort = ((packet[ipHeaderLength].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 1].toInt() and 0xFF)
        val dstPort = ((packet[ipHeaderLength + 2].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val udpLength = ((packet[ipHeaderLength + 4].toInt() and 0xFF) shl 8) or
            (packet[ipHeaderLength + 5].toInt() and 0xFF)
        val dnsOffset = ipHeaderLength + 8
        val dnsLength = minOf(udpLength - 8, length - dnsOffset)
        if (dnsLength < 12) return null

        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)
        val domainName = extractQueryDomain(dnsPayload) ?: return null

        return ParsedUdpDnsQuery(
            ipHeaderLength = ipHeaderLength,
            totalLength = length,
            srcIp = packet.copyOfRange(12, 16),
            dstIp = packet.copyOfRange(16, 20),
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dnsPayload,
            domainName = domainName
        )
    }

    fun extractQueryDomain(dnsPayload: ByteArray): String? {
        if (dnsPayload.size < 13) return null
        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val labels = mutableListOf<String>()
        var idx = 12
        var steps = 0
        while (idx < dnsPayload.size && steps++ < 64) {
            val len = dnsPayload[idx].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) != 0) break
            idx++
            if (idx + len > dnsPayload.size) return null
            labels.add(String(dnsPayload, idx, len, Charsets.US_ASCII))
            idx += len
        }
        return if (labels.isEmpty()) null else labels.joinToString(".").lowercase()
    }

    /**
     * Builds an IPv4 + UDP + DNS NXDOMAIN (RCODE=3) sinkhole response packet
     * to immediately drop suspicious domains locally without reaching the network.
     */
    fun buildNxdomainUdpResponse(query: ParsedUdpDnsQuery): ByteArray {
        val dnsResp = query.dnsPayload.copyOf()
        if (dnsResp.size >= 4) {
            // QR=1 (response), preserve RD, RA=1, RCODE=3 (NXDOMAIN)
            dnsResp[2] = ((dnsResp[2].toInt() and 0x01) or 0x81).toByte()
            dnsResp[3] = 0x83.toByte()
            // Zero answer/authority/additional counts
            if (dnsResp.size >= 12) {
                for (i in 6..11) dnsResp[i] = 0
            }
        }
        return wrapIpv4UdpPacket(
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            payload = dnsResp
        )
    }

    fun wrapIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + payload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)

        // IPv4 header
        out[0] = 0x45
        out[1] = 0x00
        out[2] = (totalLen ushr 8).toByte()
        out[3] = totalLen.toByte()
        out[4] = 0x00
        out[5] = 0x01
        out[6] = 0x40 // Don't fragment
        out[7] = 0x00
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)

        val ipChecksum = computeIpv4Checksum(out, ipHeaderLen)
        out[10] = (ipChecksum ushr 8).toByte()
        out[11] = ipChecksum.toByte()

        // UDP header
        out[20] = (srcPort ushr 8).toByte()
        out[21] = srcPort.toByte()
        out[22] = (dstPort ushr 8).toByte()
        out[23] = dstPort.toByte()
        out[24] = (udpLen ushr 8).toByte()
        out[25] = udpLen.toByte()
        out[26] = 0x00 // UDP checksum optional in IPv4
        out[27] = 0x00

        System.arraycopy(payload, 0, out, 28, payload.size)
        return out
    }

    private fun computeIpv4Checksum(header: ByteArray, length: Int): Int {
        var sum = 0L
        var i = 0
        while (i < length) {
            if (i == 10) {
                i += 2
                continue
            }
            val word = ((header[i].toInt() and 0xFF) shl 8) or (header[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }
}
