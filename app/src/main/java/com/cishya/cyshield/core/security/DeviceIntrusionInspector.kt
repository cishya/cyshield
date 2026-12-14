package com.cishya.cyshield.core.security

import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Locale

data class SocketRiskFinding(
    val protocol: String,
    val localEndpoint: String,
    val remoteEndpoint: String,
    val stateLabel: String,
    val reason: String,
    val riskScore: Int
)

data class NetworkSocketAuditReport(
    val procAccessible: Boolean,
    val totalActiveSockets: Int,
    val listeningSockets: Int,
    val findings: List<SocketRiskFinding>
)

/**
 * Pure-Kotlin /proc/net socket parser and Android CA store inspector.
 * Inspects active sockets for unexpected remote-shell/ADB listeners or suspicious
 * outbound C2 ports, and checks for user-installed MITM root certificates.
 */
object DeviceIntrusionInspector {

    private val highRiskPorts = mapOf(
        5555 to "ADB over TCP/Wi-Fi remote debugging port",
        4444 to "Common reverse-shell / Metasploit control port",
        31337 to "Classic backdoor / remote administration port",
        1337 to "Unencrypted remote command port",
        6667 to "Botnet / IRC command channel port",
        23 to "Unencrypted Telnet remote shell port",
        3389 to "Exposed Remote Desktop port",
        9050 to "Tor SOCKS proxy port"
    )

    fun inspectProcNetSockets(): NetworkSocketAuditReport {
        val tcpFile = File("/proc/net/tcp")
        val tcp6File = File("/proc/net/tcp6")

        if (!tcpFile.canRead() && !tcp6File.canRead()) {
            return NetworkSocketAuditReport(
                procAccessible = false,
                totalActiveSockets = 0,
                listeningSockets = 0,
                findings = emptyList()
            )
        }

        val allFindings = mutableListOf<SocketRiskFinding>()
        var total = 0
        var listening = 0

        if (tcpFile.canRead()) {
            val lines = runCatching { tcpFile.readLines() }.getOrDefault(emptyList())
            val parsed = parseProcNetLines(lines, "TCP", isIpv6 = false)
            total += parsed.totalActiveSockets
            listening += parsed.listeningSockets
            allFindings.addAll(parsed.findings)
        }

        if (tcp6File.canRead()) {
            val lines = runCatching { tcp6File.readLines() }.getOrDefault(emptyList())
            val parsed = parseProcNetLines(lines, "TCP6", isIpv6 = true)
            total += parsed.totalActiveSockets
            listening += parsed.listeningSockets
            allFindings.addAll(parsed.findings)
        }

        return NetworkSocketAuditReport(
            procAccessible = true,
            totalActiveSockets = total,
            listeningSockets = listening,
            findings = allFindings
        )
    }

    fun parseProcNetLines(
        lines: List<String>,
        protocol: String,
        isIpv6: Boolean
    ): NetworkSocketAuditReport {
        var total = 0
        var listening = 0
        val findings = mutableListOf<SocketRiskFinding>()

        for (rawLine in lines.drop(1)) {
            val cols = rawLine.trim().split(Regex("\\s+"))
            if (cols.size < 4) continue
            val localParts = cols[1].split(':')
            val remoteParts = cols[2].split(':')
            if (localParts.size != 2 || remoteParts.size != 2) continue

            val localPort = localParts[1].toIntOrNull(16) ?: continue
            val remotePort = remoteParts[1].toIntOrNull(16) ?: continue
            val stateHex = cols[3].uppercase(Locale.ROOT)
            val localIp = decodeHexIp(localParts[0], isIpv6)
            val remoteIp = decodeHexIp(remoteParts[0], isIpv6)

            total++
            if (stateHex == "0A") { // TCP_LISTEN
                listening++
                val portDesc = highRiskPorts[localPort]
                if (portDesc != null) {
                    findings.add(
                        SocketRiskFinding(
                            protocol = protocol,
                            localEndpoint = "$localIp:$localPort",
                            remoteEndpoint = "$remoteIp:$remotePort",
                            stateLabel = "LISTEN",
                            reason = "Open listening port $localPort ($portDesc)",
                            riskScore = 88
                        )
                    )
                }
            } else if (stateHex == "01") { // TCP_ESTABLISHED
                val portDesc = highRiskPorts[remotePort]
                if (portDesc != null) {
                    findings.add(
                        SocketRiskFinding(
                            protocol = protocol,
                            localEndpoint = "$localIp:$localPort",
                            remoteEndpoint = "$remoteIp:$remotePort",
                            stateLabel = "ESTABLISHED",
                            reason = "Active outbound connection to high-risk port $remotePort ($portDesc)",
                            riskScore = 92
                        )
                    )
                }
            }
        }

        return NetworkSocketAuditReport(
            procAccessible = true,
            totalActiveSockets = total,
            listeningSockets = listening,
            findings = findings
        )
    }

    fun inspectUserInstalledRootCertificates(): List<String> {
        return runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            val userCerts = mutableListOf<String>()
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                if (alias.startsWith("user:")) {
                    val cert = ks.getCertificate(alias) as? X509Certificate
                    val subject = cert?.subjectX500Principal?.name ?: alias
                    userCerts.add(subject)
                }
            }
            userCerts
        }.getOrDefault(emptyList())
    }

    private fun decodeHexIp(hex: String, isIpv6: Boolean): String {
        if (isIpv6 && hex.length == 32) {
            // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
            if (hex.startsWith("0000000000000000FFFF0000", ignoreCase = true)) {
                return decodeIpv4LittleEndian(hex.substring(24, 32))
            }
            if (hex == "00000000000000000000000000000000") return "::"
            return "[ipv6]"
        }
        if (hex.length == 8) {
            return decodeIpv4LittleEndian(hex)
        }
        return hex
    }

    private fun decodeIpv4LittleEndian(hex8: String): String {
        val b0 = hex8.substring(6, 8).toIntOrNull(16) ?: 0
        val b1 = hex8.substring(4, 6).toIntOrNull(16) ?: 0
        val b2 = hex8.substring(2, 4).toIntOrNull(16) ?: 0
        val b3 = hex8.substring(0, 2).toIntOrNull(16) ?: 0
        return "$b0.$b1.$b2.$b3"
    }
}
