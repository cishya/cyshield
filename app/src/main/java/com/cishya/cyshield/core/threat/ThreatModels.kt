package com.cishya.cyshield.core.threat

enum class ThreatVerdict {
    SAFE,
    SUSPICIOUS,
    MALICIOUS
}

enum class ThreatCategory(val label: String) {
    CLEAN("Verified Clean"),
    ACCOUNT_HIJACK("Account Hijack Attempt"),
    PHISHING("Phishing & Credential Trap"),
    MALWARE_DROP("Malicious Payload / APK Drop"),
    HOMOGRAPH_SPOOF("Domain Spoofing / Lookalike"),
    SCAM_LURE("Scam & Social Engineering"),
    UNSAFE_REDIRECT("Masked Shortener / Redirect"),
    IP_LOGGER("IP Grabber & Device Tracker"),
    REMOTE_ACCESS_TUNNEL("Remote Tunnel / Unverified C2 Port")
}

enum class RecommendedAction {
    ALLOW,
    WARN,
    BLOCK
}

data class ThreatAssessment(
    val target: String,
    val normalizedHost: String,
    val defangedTarget: String,
    val verdict: ThreatVerdict,
    val category: ThreatCategory,
    val riskScore: Int,
    val reasons: List<String>,
    val matchedBrand: String? = null,
    val recommendedAction: RecommendedAction
) {
    val isDangerous: Boolean
        get() = verdict != ThreatVerdict.SAFE
}

data class ThreatEvent(
    val id: String,
    val timestampMillis: Long,
    val sourceAppPackage: String,
    val sourceAppName: String,
    val channel: String,
    val target: String,
    val defangedTarget: String,
    val assessment: ThreatAssessment,
    val wasBlocked: Boolean
)
