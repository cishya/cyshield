package com.cishya.cyshield.service

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import androidx.core.content.ContextCompat
import com.cishya.cyshield.core.dns.DnsPacketParser
import com.cishya.cyshield.core.threat.RecommendedAction
import com.cishya.cyshield.core.threat.SpreaderBehaviorDetector
import com.cishya.cyshield.core.threat.ThreatAssessment
import com.cishya.cyshield.core.threat.ThreatCategory
import com.cishya.cyshield.core.threat.ThreatVerdict
import com.cishya.cyshield.data.ProtectionRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * On-device split-DNS firewall using Android's VpnService.
 * Uses split-DNS routing (10.88.0.2/32) so normal media/calls remain fast,
 * while screening DNS lookups for selected protected apps (or all non-self apps
 * in Max Shield mode) against ThreatAnalyzer, blocked file C2 rules, and DNS worm bursts.
 */
class CyShieldVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var loopJob: Job? = null
    private val recentDomainBlocks = ConcurrentHashMap<String, Long>()
    private val spreaderDetector = SpreaderBehaviorDetector()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP_VPN) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        startTunnel()
        return START_STICKY
    }

    private fun startTunnel() {
        if (loopJob?.isActive == true) return
        val repo = ProtectionRepository.getInstance(applicationContext)

        scope.launch {
            val snap = repo.currentSnapshotSync()
            val builder = Builder()
                .setSession("cySHield Max Shield DNS Firewall")
                .addAddress("10.88.0.1", 32)
                .addDnsServer("10.88.0.2")
                .addRoute("10.88.0.2", 32)
                .setMtu(1500)

            val godTierAllApps = snap.config.godTierMode && snap.config.allAppsDnsShield
            if (godTierAllApps) {
                runCatching { builder.addDisallowedApplication(packageName) }
            } else {
                val selectedInstalled = snap.apps.filter {
                    it.isProtected && it.isInstalled && it.guardFlags.dnsFilter
                }
                if (selectedInstalled.isNotEmpty()) {
                    for (app in selectedInstalled) {
                        runCatching { builder.addAllowedApplication(app.packageName) }
                    }
                } else {
                    runCatching { builder.addDisallowedApplication(packageName) }
                }
            }

            vpnInterface?.close()
            vpnInterface = builder.establish()
            val tun = vpnInterface ?: return@launch

            loopJob = launch {
                runDnsLoop(tun, repo)
            }
        }
    }

    private suspend fun runDnsLoop(tun: ParcelFileDescriptor, repo: ProtectionRepository) {
        val input = FileInputStream(tun.fileDescriptor)
        val output = FileOutputStream(tun.fileDescriptor)
        val buffer = ByteArray(32767)
        val upstreamDns = InetAddress.getByName("1.1.1.1")

        while (scope.isActive) {
            val readLen = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (readLen <= 0) continue

            val query = DnsPacketParser.parseIpv4UdpDnsQuery(buffer, readLen) ?: continue
            val cfg = repo.snapshot.value.config
            val customBlocked = repo.isHostCustomBlocked(query.domainName)
            val burstDecision = spreaderDetector.evaluateDnsSpreaderBurst(
                domain = query.domainName,
                timestampMillis = System.currentTimeMillis(),
                strictMaxMode = cfg.strictMode || cfg.godTierMode
            )

            if (customBlocked || burstDecision.isOutbreakBlocked) {
                val nxPacket = DnsPacketParser.buildNxdomainUdpResponse(query)
                synchronized(output) {
                    runCatching { output.write(nxPacket) }
                }

                val now = System.currentTimeMillis()
                val last = recentDomainBlocks[query.domainName] ?: 0L
                if (now - last > 10_000L) {
                    recentDomainBlocks[query.domainName] = now
                    val assessment = burstDecision.triggerAssessment ?: ThreatAssessment(
                        target = query.domainName,
                        normalizedHost = query.domainName,
                        defangedTarget = query.domainName.replace(".", "[.]"),
                        verdict = ThreatVerdict.MALICIOUS,
                        category = ThreatCategory.MALWARE_DROP,
                        riskScore = 96,
                        reasons = listOf("Blocked quarantined C2 / spreader domain from local blocklist"),
                        recommendedAction = RecommendedAction.BLOCK
                    )
                    val event = repo.recordInspection(
                        assessment = assessment,
                        sourcePackage = "dns.firewall",
                        sourceAppName = if (customBlocked) "Quarantine Blocklist" else "Max Shield DNS Guard",
                        channel = "DNS Firewall",
                        wasBlocked = true
                    )
                    if (event != null) {
                        CyShieldNotificationHelper.postThreatBlockedNotification(applicationContext, event)
                    }
                }
            } else {
                scope.launch {
                    forwardDnsQuery(query, upstreamDns, output)
                }
            }
        }
    }

    private fun forwardDnsQuery(
        query: DnsPacketParser.ParsedUdpDnsQuery,
        upstreamDns: InetAddress,
        output: FileOutputStream
    ) {
        var socket: DatagramSocket? = null
        try {
            socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 3500
            val req = DatagramPacket(query.dnsPayload, query.dnsPayload.size, upstreamDns, 53)
            socket.send(req)

            val respBuf = ByteArray(4096)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            socket.receive(respPkt)
            val dnsReply = respBuf.copyOf(respPkt.length)
            val wrapped = DnsPacketParser.wrapIpv4UdpPacket(
                srcIp = query.dstIp,
                dstIp = query.srcIp,
                srcPort = query.dstPort,
                dstPort = query.srcPort,
                payload = dnsReply
            )
            synchronized(output) {
                output.write(wrapped)
            }
        } catch (_: Exception) {
            // Timed out or socket closed on shutdown
        } finally {
            socket?.close()
        }
    }

    private fun stopTunnel() {
        loopJob?.cancel()
        loopJob = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
    }

    override fun onRevoke() {
        stopTunnel()
        scope.launch {
            ProtectionRepository.getInstance(applicationContext).setDnsFirewallEnabled(false)
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START_VPN = "com.cishya.cyshield.action.START_VPN"
        const val ACTION_STOP_VPN = "com.cishya.cyshield.action.STOP_VPN"

        fun start(context: Context) {
            val intent = Intent(context, CyShieldVpnService::class.java).apply {
                action = ACTION_START_VPN
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, CyShieldVpnService::class.java).apply {
                action = ACTION_STOP_VPN
            }
            context.startService(intent)
        }
    }
}
