package com.cishya.cyshield.core.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceIntrusionInspectorTest {

    @Test
    fun detectsOpenAdbListeningPortAndRemoteC2SocketInProcNetTcp() {
        val sampleProcLines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 1001 1 00000000 100 0 0 10 0",
            "   1: 0100A8C0:9F12 0565DCB9:115C 01 00000000:00000000 02:00000100 00000000 10123        0 1002 1 00000000 20 0 0 10 0",
            "   2: 0100A8C0:A001 08080808:01BB 01 00000000:00000000 02:00000100 00000000 10124        0 1003 1 00000000 20 0 0 10 0"
        )
        // Line 0: local 0.0.0.0:5555 (0x15B3) LISTEN (0A) -> ADB over TCP!
        // Line 1: remote 185.220.101.5:4444 (0x115C) ESTABLISHED (01) -> Remote C2 port!
        // Line 2: remote 8.8.8.8:443 (0x01BB) ESTABLISHED (01) -> Clean HTTPS!

        val report = DeviceIntrusionInspector.parseProcNetLines(sampleProcLines, "TCP", isIpv6 = false)
        assertTrue(report.procAccessible)
        assertEquals(3, report.totalActiveSockets)
        assertEquals(1, report.listeningSockets)
        assertEquals(2, report.findings.size)
        assertEquals("0.0.0.0:5555", report.findings[0].localEndpoint)
        assertEquals("LISTEN", report.findings[0].stateLabel)
        assertEquals("185.220.101.5:4444", report.findings[1].remoteEndpoint)
        assertEquals("ESTABLISHED", report.findings[1].stateLabel)
    }
}
