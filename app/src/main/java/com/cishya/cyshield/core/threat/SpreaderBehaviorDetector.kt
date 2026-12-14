package com.cishya.cyshield.core.threat

import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Behavioral Anti-Spreader Engine.
 * Detects when an installed worm/trojan hijacks a messenger account (Telegram,
 * Discord, WhatsApp, Instagram) and starts mass-broadcasting phishing links to
 * groups and private chats, or fires rapid C2/webhook/phishing DNS bursts.
 */
class SpreaderBehaviorDetector(
    private val linkBurstWindowMillis: Long = 15_000L,
    private val dnsBurstWindowMillis: Long = 20_000L,
    private val multiTargetLinkThreshold: Int = 3,
    private val rapidLinkTotalThreshold: Int = 4,
    private val dnsBurstThreshold: Int = 3
) {

    data class OutboundActivityEvent(
        val timestampMillis: Long,
        val appPackage: String,
        val chatOrGroupTarget: String,
        val payloadText: String
    )

    data class OutbreakDecision(
        val isOutbreakBlocked: Boolean,
        val riskScore: Int,
        val classification: String,
        val reason: String,
        val distinctTargetsCount: Int,
        val triggerAssessment: ThreatAssessment? = null
    )

    private val recentLinkEvents = ConcurrentHashMap<String, CopyOnWriteArrayList<OutboundActivityEvent>>()
    private val recentDnsDomains = ConcurrentHashMap<String, CopyOnWriteArrayList<Pair<Long, String>>>()

    fun evaluateOutboundMessengerActivity(event: OutboundActivityEvent): OutbreakDecision {
        val urls = ThreatAnalyzer.extractUrls(event.payloadText)
        val assessment = ThreatAnalyzer.analyzeText(event.payloadText)

        if (assessment.recommendedAction == RecommendedAction.BLOCK) {
            return OutbreakDecision(
                isOutbreakBlocked = true,
                riskScore = assessment.riskScore,
                classification = "Messenger Hijack / Malicious Link Broadcast",
                reason = assessment.reasons.firstOrNull()
                    ?: "Blocked malicious link inside ${event.appPackage}",
                distinctTargetsCount = 1,
                triggerAssessment = assessment
            )
        }

        if (urls.isEmpty()) {
            return OutbreakDecision(
                isOutbreakBlocked = false,
                riskScore = 0,
                classification = "Clean Activity",
                reason = "No outbound link spread pattern",
                distinctTargetsCount = 0
            )
        }

        val list = recentLinkEvents.getOrPut(event.appPackage) { CopyOnWriteArrayList() }
        val cutoff = event.timestampMillis - linkBurstWindowMillis
        list.removeAll { it.timestampMillis < cutoff }
        list.add(event)

        val distinctTargets = list
            .map { it.chatOrGroupTarget.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotBlank() }
            .toSet()

        if (distinctTargets.size >= multiTargetLinkThreshold || list.size >= rapidLinkTotalThreshold) {
            val sampleTarget = urls.firstOrNull() ?: event.payloadText.take(64)
            val syntheticAssessment = ThreatAssessment(
                target = sampleTarget,
                normalizedHost = assessment.normalizedHost,
                defangedTarget = ThreatAnalyzer.defang(sampleTarget),
                verdict = ThreatVerdict.MALICIOUS,
                category = ThreatCategory.ACCOUNT_HIJACK,
                riskScore = 98,
                reasons = listOf(
                    "Anti-Spreader Lock: ${list.size} outbound link spreads across ${distinctTargets.size} groups/DMs in ${linkBurstWindowMillis / 1000}s",
                    "Pattern matches compromised messenger worm mass-broadcasting links"
                ),
                recommendedAction = RecommendedAction.BLOCK
            )
            return OutbreakDecision(
                isOutbreakBlocked = true,
                riskScore = 98,
                classification = "Active Messenger Worm Spread Blocked",
                reason = "Blocked rapid link broadcast across ${distinctTargets.size} chats/groups in ${event.appPackage}",
                distinctTargetsCount = distinctTargets.size,
                triggerAssessment = syntheticAssessment
            )
        }

        return OutbreakDecision(
            isOutbreakBlocked = false,
            riskScore = assessment.riskScore,
            classification = "Normal Link Share",
            reason = "Below worm spread velocity threshold",
            distinctTargetsCount = distinctTargets.size,
            triggerAssessment = assessment
        )
    }

    fun evaluateDnsSpreaderBurst(
        domain: String,
        timestampMillis: Long,
        strictMaxMode: Boolean
    ): OutbreakDecision {
        val assessment = ThreatAnalyzer.analyzeUrl("https://$domain")
        if (assessment.recommendedAction == RecommendedAction.BLOCK ||
            (strictMaxMode && assessment.recommendedAction == RecommendedAction.WARN)
        ) {
            return OutbreakDecision(
                isOutbreakBlocked = true,
                riskScore = assessment.riskScore,
                classification = assessment.category.label,
                reason = assessment.reasons.firstOrNull() ?: "Blocked risky domain $domain",
                distinctTargetsCount = 1,
                triggerAssessment = assessment
            )
        }

        if (assessment.isDangerous || domain.contains("webhook", ignoreCase = true) ||
            domain.startsWith("api.telegram.org", ignoreCase = true)
        ) {
            val bucket = recentDnsDomains.getOrPut("global_dns") { CopyOnWriteArrayList() }
            val cutoff = timestampMillis - dnsBurstWindowMillis
            bucket.removeAll { it.first < cutoff }
            bucket.add(timestampMillis to domain.lowercase(Locale.ROOT))

            val uniqueSuspicious = bucket.map { it.second }.toSet()
            if (uniqueSuspicious.size >= dnsBurstThreshold) {
                return OutbreakDecision(
                    isOutbreakBlocked = true,
                    riskScore = 96,
                    classification = "DNS Spreader / C2 Exfil Burst",
                    reason = "Rapid lookups to ${uniqueSuspicious.size} suspicious/exfil endpoints within ${dnsBurstWindowMillis / 1000}s",
                    distinctTargetsCount = uniqueSuspicious.size,
                    triggerAssessment = assessment.copy(
                        verdict = ThreatVerdict.MALICIOUS,
                        riskScore = 96,
                        recommendedAction = RecommendedAction.BLOCK
                    )
                )
            }
        }

        return OutbreakDecision(
            isOutbreakBlocked = false,
            riskScore = assessment.riskScore,
            classification = "Clean DNS",
            reason = "No burst detected",
            distinctTargetsCount = 0,
            triggerAssessment = assessment
        )
    }

    fun reset() {
        recentLinkEvents.clear()
        recentDnsDomains.clear()
    }
}

/**
 * Evaluates installed third-party app metadata (installer store trust, declared
 * service components, and permission combinations) with zero false positives on
 * legitimate banks, Play Games, YouTube Studio, browsers, and normal games.
 */
object InstalledAppRiskScorer {

    data class InstalledAppRisk(
        val riskScore: Int,
        val classification: String,
        val reasons: List<String>
    )

    val trustedStoreInstallers: Set<String> = setOf(
        "com.android.vending",              // Google Play Store
        "com.sec.android.app.samsungapps",  // Samsung Galaxy Store
        "com.xiaomi.mipicks",               // Xiaomi GetApps
        "com.huawei.appmarket",             // Huawei AppGallery
        "com.heytap.market",                // Oppo/OnePlus App Market
        "com.oppo.market",
        "com.vivo.appstore",
        "com.amazon.venezia"                // Amazon Appstore
    )

    private val trustedWellKnownPackages = setOf(
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "org.thunderdog.challegram",
        "com.discord",
        "com.whatsapp",
        "com.whatsapp.w4b",
        "com.instagram.android",
        "com.facebook.orca",
        "org.thoughtcrime.securesms",
        "com.android.chrome",
        "org.mozilla.firefox",
        "com.yandex.browser",
        "ru.yandex.searchplugin",
        "com.google.android.play.games",
        "com.google.android.apps.youtube.creator",
        "ai.x.grok",
        "com.cishya.cyshield"
    )

    fun isTrustedOrigin(
        packageName: String,
        installerPackage: String?,
        isSystemApp: Boolean
    ): Boolean {
        if (isSystemApp) return true
        if (packageName.startsWith("com.cishya.")) return true
        if (packageName in trustedWellKnownPackages) return true
        if (installerPackage != null && installerPackage in trustedStoreInstallers) return true
        return false
    }

    fun formatInstallerLabel(installerPackage: String?, isSystemApp: Boolean): String {
        if (isSystemApp) return "System App"
        return when (installerPackage) {
            "com.android.vending" -> "Google Play Store"
            "com.sec.android.app.samsungapps" -> "Samsung Galaxy Store"
            "com.xiaomi.mipicks" -> "Xiaomi GetApps"
            "com.huawei.appmarket" -> "Huawei AppGallery"
            "com.heytap.market", "com.oppo.market" -> "App Market"
            "com.vivo.appstore" -> "Vivo App Store"
            "com.google.android.packageinstaller", "com.android.packageinstaller" -> "Sideloaded APK"
            null, "" -> "Unknown / Sideloaded"
            else -> installerPackage
        }
    }

    fun scoreInstalledApp(
        packageName: String,
        requestedPermissions: Set<String>,
        declaredServicePermissions: Set<String>,
        installerPackage: String?,
        isSystemApp: Boolean
    ): InstalledAppRisk? {
        if (isTrustedOrigin(packageName, installerPackage, isSystemApp)) {
            return null
        }

        val reqPerms = requestedPermissions.map { it.substringAfterLast('.') }.toSet()
        val svcPerms = declaredServicePermissions.map { it.substringAfterLast('.') }.toSet()

        val hasDeclaredA11y = "BIND_ACCESSIBILITY_SERVICE" in svcPerms
        val hasDeclaredNotifListener = "BIND_NOTIFICATION_LISTENER_SERVICE" in svcPerms
        val hasOverlay = "SYSTEM_ALERT_WINDOW" in reqPerms
        val hasSendSms = "SEND_SMS" in reqPerms
        val hasReadSms = "READ_SMS" in reqPerms || "RECEIVE_SMS" in reqPerms
        val hasContacts = "READ_CONTACTS" in reqPerms
        val hasInstallPkgs = "REQUEST_INSTALL_PACKAGES" in reqPerms
        val hasBoot = "RECEIVE_BOOT_COMPLETED" in reqPerms
        val hasInternet = "INTERNET" in reqPerms

        val reasons = mutableListOf<String>()
        var score = 0

        // Rule 1: Sideloaded AccessibilityService + Internet + high-risk action (worm auto-tapper / dropper)
        if (hasDeclaredA11y && hasInternet && (hasSendSms || hasInstallPkgs || hasContacts || hasOverlay)) {
            score += 82
            reasons.add("Sideloaded app registers an Accessibility Service with Internet & automation/dropper permissions")
        }

        // Rule 2: Sideloaded Accessibility + Notification Listener spyware combo
        if (hasDeclaredA11y && hasDeclaredNotifListener && hasInternet) {
            score += 80
            reasons.add("Sideloaded app registers both Accessibility & Notification Listener interception")
        }

        // Rule 3: Sideloaded SMS + Contacts worm broadcast combo
        if (hasSendSms && hasContacts && (hasReadSms || hasBoot || hasInternet)) {
            score += 78
            reasons.add("Sideloaded app combines Contact reading with silent SMS sending")
        }

        // Rule 4: Sideloaded SMS Interceptor + Forwarder
        if (hasReadSms && hasSendSms && hasInternet && !hasContacts) {
            score += 72
            reasons.add("Sideloaded app can intercept and forward 2FA/OTP SMS messages")
        }

        if (score < 65) return null

        val clamped = score.coerceAtMost(100)
        val classification = if (clamped >= 78) {
            "Sideloaded Spreader / Spyware Risk"
        } else {
            "High-Risk Sideloaded App"
        }

        return InstalledAppRisk(
            riskScore = clamped,
            classification = classification,
            reasons = reasons
        )
    }
}
