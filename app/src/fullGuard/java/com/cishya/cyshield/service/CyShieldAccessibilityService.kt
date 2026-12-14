package com.cishya.cyshield.service

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.cishya.cyshield.core.threat.RecommendedAction
import com.cishya.cyshield.core.threat.SpreaderBehaviorDetector
import com.cishya.cyshield.core.threat.ThreatAnalyzer
import com.cishya.cyshield.core.threat.ThreatAssessment
import com.cishya.cyshield.data.ProtectionRepository
import com.cishya.cyshield.ui.guard.ThreatBlockedActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

/**
 * Real-Time Screen, APK Drop & Anti-Spreader Guard powered by Android AccessibilityService.
 * Evaluates visible links and rapid multi-chat worm-broadcast patterns strictly within
 * user-selected apps (Telegram, Discord, WhatsApp) or the system package installer.
 */
class CyShieldAccessibilityService : AccessibilityService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val recentBlocks = ConcurrentHashMap<String, Long>()
    private val spreaderDetector = SpreaderBehaviorDetector()
    private var lastScanTimestamp = 0L

    private val installerPackages = setOf(
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.miui.packageinstaller",
        "com.samsung.android.packageinstaller"
    )

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val evt = event ?: return
        val pkg = evt.packageName?.toString() ?: return
        if (pkg == packageName) return

        val repo = ProtectionRepository.getInstance(applicationContext)
        val snap = repo.snapshot.value
        if (!snap.config.isProtectionActive) return

        val isInstaller = pkg in installerPackages && snap.config.blockApkDrops
        val guardFlags = repo.isPackageProtected(pkg)
        if (!isInstaller && (guardFlags == null || !guardFlags.screenWatch)) {
            return
        }

        val now = System.currentTimeMillis()
        if (now - lastScanTimestamp < 200L) return
        lastScanTimestamp = now

        val headerLines = mutableListOf<String>()
        val collectedText = StringBuilder()
        evt.text?.forEach { cs ->
            if (!cs.isNullOrBlank()) collectedText.append(cs).append('\n')
        }

        val root = rootInActiveWindow
        if (root != null) {
            extractVisibleText(root, collectedText, headerLines, maxNodes = 60)
        }

        val payload = collectedText.toString().trim()
        if (payload.isBlank()) return

        if (isInstaller && payload.contains(".apk", ignoreCase = true)) {
            val urls = ThreatAnalyzer.extractUrls(payload)
            val target = urls.firstOrNull() ?: "unknown-sideload-package.apk"
            val assessment = ThreatAnalyzer.analyzeUrl("https://device-sideload/$target")
            handleDetectedThreat(repo, pkg, "Package Installer", "Screen Guard", assessment, target)
            return
        }

        // Maximum Anti-Spreader: detect rapid multi-group/DM link broadcasts inside messengers
        if (snap.config.godTierMode) {
            val chatTarget = headerLines.firstOrNull { it.length in 2..48 } ?: "unknown-chat"
            val outbreak = spreaderDetector.evaluateOutboundMessengerActivity(
                SpreaderBehaviorDetector.OutboundActivityEvent(
                    timestampMillis = now,
                    appPackage = pkg,
                    chatOrGroupTarget = chatTarget,
                    payloadText = payload
                )
            )
            if (outbreak.isOutbreakBlocked && outbreak.triggerAssessment != null) {
                handleDetectedThreat(
                    repo = repo,
                    sourcePackage = pkg,
                    sourceAppName = repo.resolveAppName(pkg),
                    channel = "Anti-Spreader Shield",
                    assessment = outbreak.triggerAssessment,
                    target = outbreak.triggerAssessment.target
                )
                return
            }
        }

        val assessment = ThreatAnalyzer.analyzeText(payload)
        val shouldBlock = assessment.recommendedAction == RecommendedAction.BLOCK ||
            ((snap.config.strictMode || snap.config.godTierMode) && assessment.recommendedAction == RecommendedAction.WARN)

        if (shouldBlock) {
            handleDetectedThreat(repo, pkg, repo.resolveAppName(pkg), "Screen Guard", assessment, assessment.target)
        }
    }

    private fun handleDetectedThreat(
        repo: ProtectionRepository,
        sourcePackage: String,
        sourceAppName: String,
        channel: String,
        assessment: ThreatAssessment,
        target: String
    ) {
        val dedupKey = "$sourcePackage:${assessment.defangedTarget}"
        val now = System.currentTimeMillis()
        val prev = recentBlocks[dedupKey] ?: 0L
        if (now - prev < 8_000L) return
        recentBlocks[dedupKey] = now

        scope.launch {
            val event = repo.recordInspection(
                assessment = assessment,
                sourcePackage = sourcePackage,
                sourceAppName = sourceAppName,
                channel = channel,
                wasBlocked = true
            )
            if (event != null) {
                CyShieldNotificationHelper.postThreatBlockedNotification(applicationContext, event)
            }
        }

        val blockIntent = ThreatBlockedActivity.createIntent(
            context = applicationContext,
            sourceAppName = sourceAppName,
            sourcePackage = sourcePackage,
            channel = channel,
            targetUrl = target,
            assessment = assessment
        )
        startActivity(blockIntent)
    }

    private fun extractVisibleText(
        root: AccessibilityNodeInfo,
        out: StringBuilder,
        headers: MutableList<String>,
        maxNodes: Int
    ) {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited < maxNodes) {
            val node = queue.removeFirst()
            visited++
            val t = node.text?.toString()?.trim()
            if (!t.isNullOrBlank()) {
                if (visited <= 6 && !t.contains("://")) headers.add(t)
                out.append(t).append(' ')
            }
            val desc = node.contentDescription?.toString()?.trim()
            if (!desc.isNullOrBlank()) {
                out.append(desc).append(' ')
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
    }

    override fun onInterrupt() = Unit

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
