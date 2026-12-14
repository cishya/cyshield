package com.cishya.cyshield.core.threat

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Locale
import kotlin.math.min

/**
 * Deterministic on-device URL, payload, and social-engineering analyzer.
 * Designed to execute synchronously with zero network dependencies so suspicious
 * links from Telegram, Discord, SMS, and browsers are blocked before loading.
 */
object ThreatAnalyzer {

    private data class BrandSignature(
        val displayName: String,
        val keywords: List<String>,
        val officialDomains: Set<String>
    )

    private val protectedBrands = listOf(
        BrandSignature(
            displayName = "Telegram",
            keywords = listOf("telegram", "telengram", "telegra", "fragment"),
            officialDomains = setOf("telegram.org", "t.me", "telegra.ph", "telegram.me", "fragment.com", "ton.org")
        ),
        BrandSignature(
            displayName = "Discord",
            keywords = listOf("discord", "discordapp", "nitro"),
            officialDomains = setOf("discord.com", "discord.gg", "discordapp.com", "discord.media", "discordstatus.com")
        ),
        BrandSignature(
            displayName = "WhatsApp",
            keywords = listOf("whatsapp", "whatsap"),
            officialDomains = setOf("whatsapp.com", "wa.me", "whatsapp.net")
        ),
        BrandSignature(
            displayName = "Instagram",
            keywords = listOf("instagram", "instagran"),
            officialDomains = setOf("instagram.com", "instagr.am")
        ),
        BrandSignature(
            displayName = "Meta / Facebook",
            keywords = listOf("facebook", "messenger", "fb-verify"),
            officialDomains = setOf("facebook.com", "fb.com", "messenger.com", "meta.com")
        ),
        BrandSignature(
            displayName = "Steam",
            keywords = listOf("steamcommunity", "steampowered", "steamgift"),
            officialDomains = setOf("steampowered.com", "steamcommunity.com", "store.steampowered.com")
        ),
        BrandSignature(
            displayName = "Binance / Crypto",
            keywords = listOf("binance", "metamask", "coinbase", "trustwallet", "tonkeeper"),
            officialDomains = setOf("binance.com", "metamask.io", "coinbase.com", "trustwallet.com", "tonkeeper.com")
        ),
        BrandSignature(
            displayName = "Google",
            keywords = listOf("google", "accounts-google"),
            officialDomains = setOf("google.com", "accounts.google.com", "play.google.com", "youtu.be", "youtube.com")
        ),
        BrandSignature(
            displayName = "Apple",
            keywords = listOf("icloud", "appleid"),
            officialDomains = setOf("apple.com", "icloud.com", "appleid.apple.com")
        ),
        BrandSignature(
            displayName = "PayPal",
            keywords = listOf("paypal"),
            officialDomains = setOf("paypal.com", "paypal.me")
        ),
        BrandSignature(
            displayName = "Roblox",
            keywords = listOf("roblox"),
            officialDomains = setOf("roblox.com", "rbxcdn.com")
        )
    )

    private val allOfficialDomains: Set<String> = protectedBrands.flatMap { it.officialDomains }.toSet()

    private val highRiskTlds = setOf(
        "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov",
        "cfd", "icu", "cam", "shop", "buzz", "pw", "club", "rest", "sbs", "cyou", "ru", "su"
    )

    private val dangerousExtensions = listOf(
        ".apk", ".xapk", ".apkm", ".exe", ".msi", ".bat", ".cmd", ".scr", ".vbs", ".ps1", ".sh", ".jar"
    )

    private val hijackKeywords = setOf(
        "login", "signin", "sign-in", "verify", "verification", "auth", "session", "token",
        "qr-login", "nitro", "airdrop", "claim", "gift", "wallet", "seed", "mnemonic",
        "2fa", "otp", "passcode", "suspend", "suspended", "appeal", "copyright", "support",
        "reward", "bonus", "giveaway", "security-check", "unlock", "restore"
    )

    private val urlShorteners = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rb.gy", "t.ly",
        "shorturl.at", "rebrand.ly", "ow.ly", "v.gd", "clck.ru", "short.io"
    )

    private val ipLoggerDomains = setOf(
        "iplogger.org", "iplogger.com", "iplogger.ru", "grabify.link", "blasze.com",
        "2no.co", "yip.su", "ezstat.ru", "maper.info", "lovebird.guru", "trulove.guru",
        "dateing.club", "otherhalf.life", "shrekis.life", "headshot.media",
        "gaming-at-my.best", "progaming.science", "screenshare.pics", "myprivate.pics",
        "gyazo.nl", "ps3cfw.com"
    )

    private val remoteTunnelDomains = setOf(
        "serveo.net", "localhost.run", "localtunnel.me", "pinggy.link",
        "ngrok-free.app", "ngrok.io"
    )

    private val suspiciousPorts = setOf(
        23, 445, 1337, 3389, 4444, 5555, 6667, 9001, 9050, 31337
    )

    private val urlRegex = Regex(
        pattern = """(?i)\b(?:https?|hxxps?)://[^\s<>"'\])]+|\b(?:[a-z0-9-]+\.)+(?:com|org|net|me|gg|io|ru|su|top|xyz|tk|ml|ga|cf|gq|click|icu|cfd|shop|buzz|info|co)(?:/[^\s<>"'\])]*)?""",
        option = RegexOption.IGNORE_CASE
    )

    private val scamPhrasePatterns = listOf(
        Regex("""(?i)(confirm|verify|validate).{0,24}(telegram|discord|whatsapp|instagram|account|session)"""),
        Regex("""(?i)(free|claim|gift).{0,20}(discord\s*nitro|telegram\s*premium|ton\s*airdrop|usdt)"""),
        Regex("""(?i)(account|profile).{0,24}(suspended|restricted|disabled|terminated|banned)"""),
        Regex("""(?i)(enter|share|send).{0,20}(2fa|otp|login\s*code|verification\s*code|seed\s*phrase)"""),
        Regex("""(?i)(qr\s*code|scan\s*to\s*claim|session\s*expired|security\s*alert\s*login)""")
    )

    fun analyzeUrl(rawUrl: String): ThreatAssessment {
        val cleaned = normalizeInputUrl(rawUrl)
        if (cleaned.isBlank()) {
            return ThreatAssessment(
                target = rawUrl,
                normalizedHost = "",
                defangedTarget = defang(rawUrl),
                verdict = ThreatVerdict.SAFE,
                category = ThreatCategory.CLEAN,
                riskScore = 0,
                reasons = emptyList(),
                recommendedAction = RecommendedAction.ALLOW
            )
        }

        val parsed = parseUriSafely(cleaned)
        val rawHost = parsed.host?.lowercase(Locale.ROOT)?.trimEnd('.') ?: ""
        val pathAndQuery = ((parsed.rawPath ?: "") + "?" + (parsed.rawQuery ?: "")).lowercase(Locale.ROOT)
        val reasons = mutableListOf<String>()
        var score = 0
        var primaryCategory = ThreatCategory.CLEAN
        var matchedBrand: String? = null

        fun escalate(points: Int, category: ThreatCategory, reason: String) {
            score = min(100, score + points)
            if (primaryCategory == ThreatCategory.CLEAN ||
                categoryPriority(category) > categoryPriority(primaryCategory)
            ) {
                primaryCategory = category
            }
            if (reason !in reasons) reasons.add(reason)
        }

        // 1. UserInfo credential masking e.g. https://t.me@evil.top/auth
        if (!parsed.rawUserInfo.isNullOrBlank()) {
            escalate(
                85,
                ThreatCategory.ACCOUNT_HIJACK,
                "Credential-spoofing '@' address masking the real destination host"
            )
        }

        // 2. Dangerous executable / APK drops (common Telegram malware lure)
        val cleanPath = (parsed.rawPath ?: "").lowercase(Locale.ROOT)
        val matchedExt = dangerousExtensions.firstOrNull { cleanPath.endsWith(it) || pathAndQuery.contains("$it?") || pathAndQuery.contains("$it&") }
        if (matchedExt != null) {
            val isDoubleExt = Regex("""\.(jpg|jpeg|png|pdf|mp4|doc|docx|txt)${Regex.escape(matchedExt)}$""").containsMatchIn(cleanPath)
            if (isDoubleExt) {
                escalate(95, ThreatCategory.MALWARE_DROP, "Disguised double-extension installer payload ($matchedExt)")
            } else {
                escalate(88, ThreatCategory.MALWARE_DROP, "Direct executable/installer download ($matchedExt) detected")
            }
        }

        // 3. Punycode or non-ASCII homograph spoofing
        if (rawHost.contains("xn--") || rawHost.any { it.code > 127 }) {
            escalate(80, ThreatCategory.HOMOGRAPH_SPOOF, "Internationalized/homograph domain characters may impersonate a trusted site")
        }

        // 4. Raw IP literal URL (including private LAN / ADB pivot attempts from websites)
        if (isIpAddressHost(rawHost)) {
            if (isPrivateOrLoopbackIp(rawHost)) {
                escalate(
                    78,
                    ThreatCategory.REMOTE_ACCESS_TUNNEL,
                    "External link targets local phone/LAN IP ($rawHost) — potential device or router pivot"
                )
            } else {
                escalate(62, ThreatCategory.PHISHING, "Direct IP-address URL instead of a verified domain")
            }
        }

        // 4a. High-risk C2 / remote-access port check (e.g. 4444 Metasploit, 5555 ADB, 31337 RAT)
        if (parsed.port in suspiciousPorts) {
            escalate(
                84,
                ThreatCategory.REMOTE_ACCESS_TUNNEL,
                "Targets high-risk remote shell / C2 port (:${parsed.port})"
            )
        }

        // 4b. IP-Grabber / device fingerprint tracker domains
        if (isHostMatchingAny(rawHost, ipLoggerDomains)) {
            escalate(
                86,
                ThreatCategory.IP_LOGGER,
                "Known IP-logger / phone fingerprint tracker domain ($rawHost)"
            )
        }

        // 4c. Exposed reverse tunnel / remote RAT endpoints
        if (isHostMatchingAny(rawHost, remoteTunnelDomains)) {
            escalate(
                76,
                ThreatCategory.REMOTE_ACCESS_TUNNEL,
                "Ephemeral reverse tunnel endpoint ($rawHost) commonly abused for remote device access or phishing"
            )
        }

        // 4d. Messenger Bot / Webhook C2 exfiltration endpoints
        if ((rawHost == "api.telegram.org" && cleanPath.startsWith("/bot")) ||
            ((rawHost.endsWith("discord.com") || rawHost.endsWith("discordapp.com")) &&
                cleanPath.contains("/api/webhooks"))
        ) {
            escalate(
                82,
                ThreatCategory.SCAM_LURE,
                "Messenger Bot/Webhook exfiltration or C2 command endpoint detected"
            )
        }

        // 5. Check whether the host is genuinely an official domain
        val isAuthenticOfficial = isHostMatchingAny(rawHost, allOfficialDomains)

        // 6. Brand lookalike, typosquatting, and deceptive subdomain detection
        if (!isAuthenticOfficial && rawHost.isNotBlank()) {
            val brandHit = detectBrandImpersonation(rawHost)
            if (brandHit != null) {
                matchedBrand = brandHit.first
                escalate(brandHit.second, ThreatCategory.ACCOUNT_HIJACK, brandHit.third)
            }
        }

        // 7. High-risk TLD + hijack keyword correlation
        val tld = rawHost.substringAfterLast('.', "")
        val matchedKeywords = hijackKeywords.filter { kw ->
            rawHost.contains(kw) || pathAndQuery.contains(kw)
        }

        if (tld in highRiskTlds && !isAuthenticOfficial) {
            escalate(28, ThreatCategory.PHISHING, "Hosted on high-abuse top-level domain (.$tld)")
            if (matchedKeywords.isNotEmpty()) {
                escalate(
                    45,
                    ThreatCategory.ACCOUNT_HIJACK,
                    "Suspicious auth/scam keywords (${matchedKeywords.take(3).joinToString(", ")}) on .$tld domain"
                )
            }
        } else if (!isAuthenticOfficial && matchedKeywords.size >= 2) {
            escalate(
                42,
                ThreatCategory.PHISHING,
                "Multiple credential-harvesting keywords in URL (${matchedKeywords.take(3).joinToString(", ")})"
            )
        } else if (!isAuthenticOfficial && matchedKeywords.isNotEmpty() && parsed.scheme.equals("http", ignoreCase = true)) {
            escalate(
                38,
                ThreatCategory.PHISHING,
                "Unencrypted HTTP link requesting sensitive verification (${matchedKeywords.first()})"
            )
        }

        // 8. Unverified URL shortener check
        if (isHostMatchingAny(rawHost, urlShorteners)) {
            escalate(42, ThreatCategory.UNSAFE_REDIRECT, "Shortened redirect link hides final destination")
        }

        // 9. Nested redirect parameter unwrapping (e.g. ?redirect=https://evil...)
        val nestedUrl = extractNestedRedirectUrl(parsed.rawQuery)
        if (nestedUrl != null && !nestedUrl.equals(cleaned, ignoreCase = true)) {
            val nestedAssessment = analyzeUrlInternalDepthSafe(nestedUrl)
            if (nestedAssessment.riskScore >= 40) {
                if (matchedBrand == null) matchedBrand = nestedAssessment.matchedBrand
                escalate(
                    nestedAssessment.riskScore,
                    nestedAssessment.category,
                    "Embedded redirect points to dangerous destination (${nestedAssessment.normalizedHost})"
                )
            }
        }

        // 10. Excessive subdomain obfuscation (e.g. login.telegram.security.verify.example.com)
        val subdomainCount = rawHost.count { it == '.' }
        if (!isAuthenticOfficial && subdomainCount >= 4) {
            escalate(26, ThreatCategory.PHISHING, "Deeply nested subdomains used to mask true domain")
        }

        val verdict = when {
            score >= 65 -> ThreatVerdict.MALICIOUS
            score >= 35 -> ThreatVerdict.SUSPICIOUS
            else -> ThreatVerdict.SAFE
        }

        val action = when (verdict) {
            ThreatVerdict.MALICIOUS -> RecommendedAction.BLOCK
            ThreatVerdict.SUSPICIOUS -> RecommendedAction.WARN
            ThreatVerdict.SAFE -> RecommendedAction.ALLOW
        }

        return ThreatAssessment(
            target = rawUrl.trim(),
            normalizedHost = rawHost,
            defangedTarget = defang(cleaned),
            verdict = verdict,
            category = if (verdict == ThreatVerdict.SAFE) ThreatCategory.CLEAN else primaryCategory,
            riskScore = score,
            reasons = reasons,
            matchedBrand = matchedBrand,
            recommendedAction = action
        )
    }

    private fun analyzeUrlInternalDepthSafe(rawUrl: String): ThreatAssessment {
        val cleaned = normalizeInputUrl(rawUrl)
        val parsed = parseUriSafely(cleaned)
        val rawHost = parsed.host?.lowercase(Locale.ROOT)?.trimEnd('.') ?: ""
        val reasons = mutableListOf<String>()
        var score = 0
        var cat = ThreatCategory.CLEAN
        var brand: String? = null

        if (!isHostMatchingAny(rawHost, allOfficialDomains)) {
            val hit = detectBrandImpersonation(rawHost)
            if (hit != null) {
                brand = hit.first
                score += hit.second
                cat = ThreatCategory.ACCOUNT_HIJACK
                reasons.add(hit.third)
            }
            val tld = rawHost.substringAfterLast('.', "")
            if (tld in highRiskTlds) {
                score += 30
                if (cat == ThreatCategory.CLEAN) cat = ThreatCategory.PHISHING
            }
        }
        val cleanPath = (parsed.rawPath ?: "").lowercase(Locale.ROOT)
        if (dangerousExtensions.any { cleanPath.endsWith(it) }) {
            score += 90
            cat = ThreatCategory.MALWARE_DROP
        }

        val clamped = min(100, score)
        val verdict = when {
            clamped >= 65 -> ThreatVerdict.MALICIOUS
            clamped >= 35 -> ThreatVerdict.SUSPICIOUS
            else -> ThreatVerdict.SAFE
        }
        return ThreatAssessment(
            target = rawUrl,
            normalizedHost = rawHost,
            defangedTarget = defang(cleaned),
            verdict = verdict,
            category = cat,
            riskScore = clamped,
            reasons = reasons,
            matchedBrand = brand,
            recommendedAction = if (verdict == ThreatVerdict.MALICIOUS) RecommendedAction.BLOCK else RecommendedAction.WARN
        )
    }

    /**
     * Evaluates arbitrary message, notification, or on-screen window text by extracting
     * URLs and checking for social-engineering lures.
     */
    fun analyzeText(text: String): ThreatAssessment {
        if (text.isBlank()) {
            return analyzeUrl("")
        }

        val urls = extractUrls(text)
        val urlAssessments = urls.map { analyzeUrl(it) }
        val worstUrl = urlAssessments.maxByOrNull { it.riskScore }

        val lureHits = scamPhrasePatterns.count { it.containsMatchIn(text) }

        if (worstUrl != null && worstUrl.riskScore >= 35) {
            if (lureHits > 0 && worstUrl.verdict == ThreatVerdict.SUSPICIOUS) {
                val boosted = min(100, worstUrl.riskScore + 30)
                return worstUrl.copy(
                    riskScore = boosted,
                    verdict = if (boosted >= 65) ThreatVerdict.MALICIOUS else worstUrl.verdict,
                    recommendedAction = if (boosted >= 65) RecommendedAction.BLOCK else worstUrl.recommendedAction,
                    reasons = worstUrl.reasons + "Paired with urgent account-takeover social engineering lure"
                )
            }
            return worstUrl
        }

        if (lureHits >= 2 || (lureHits == 1 && urls.isNotEmpty())) {
            val preview = urls.firstOrNull() ?: text.trim().take(72)
            val score = if (lureHits >= 2) 72 else 48
            val verdict = if (score >= 65) ThreatVerdict.MALICIOUS else ThreatVerdict.SUSPICIOUS
            return ThreatAssessment(
                target = preview,
                normalizedHost = urls.firstOrNull()?.let { parseUriSafely(normalizeInputUrl(it)).host ?: "" } ?: "",
                defangedTarget = defang(preview),
                verdict = verdict,
                category = ThreatCategory.SCAM_LURE,
                riskScore = score,
                reasons = listOf("Account-hijack / verification lure detected in message text"),
                matchedBrand = null,
                recommendedAction = if (verdict == ThreatVerdict.MALICIOUS) RecommendedAction.BLOCK else RecommendedAction.WARN
            )
        }

        return worstUrl ?: analyzeUrl("")
    }

    fun extractUrls(text: String): List<String> {
        return urlRegex.findAll(text)
            .map { it.value.trimEnd('.', ',', ';', ')', ']', '!') }
            .distinct()
            .toList()
    }

    fun defang(input: String): String {
        return input
            .replace(Regex("(?i)^https://"), "hxxps://")
            .replace(Regex("(?i)^http://"), "hxxp://")
            .replace(".", "[.]")
    }

    private fun normalizeInputUrl(raw: String): String {
        var s = raw.trim()
        if (s.isBlank()) return ""
        s = s.replace("[.]", ".")
            .replace("(.)", ".")
            .replace(Regex("(?i)^hxxps://"), "https://")
            .replace(Regex("(?i)^hxxp://"), "http://")
        if (!s.contains("://")) {
            s = "https://$s"
        }
        return s
    }

    private fun parseUriSafely(url: String): URI {
        return try {
            URI(url)
        } catch (_: Exception) {
            val safe = url.replace(" ", "%20")
            try {
                URI(safe)
            } catch (_: Exception) {
                URI("")
            }
        }
    }

    private fun isHostMatchingAny(host: String, domains: Set<String>): Boolean {
        if (host.isBlank()) return false
        return domains.any { domain -> host == domain || host.endsWith(".$domain") }
    }

    private fun isIpAddressHost(host: String): Boolean {
        if (host.isBlank()) return false
        val ipv4 = Regex("""^\d{1,3}(?:\.\d{1,3}){3}$""")
        return ipv4.matches(host) || (host.startsWith("[") && host.endsWith("]"))
    }

    private fun detectBrandImpersonation(host: String): Triple<String, Int, String>? {
        val labels = host.split('.').filter { it.isNotBlank() }
        val domainCore = if (labels.size >= 2) labels.dropLast(1).joinToString(".") else host
        val normalizedCore = normalizeHomoglyphs(domainCore)

        // Special check for t.me lookalike compounds like t-me-verify.top or tme-auth.ru
        if (Regex("""(^|[.-])(t-me|tme)([.-]|$)""").containsMatchIn(domainCore) ||
            host.contains("t.me.")
        ) {
            return Triple(
                "Telegram",
                88,
                "Deceptive lookalike domain impersonating Telegram (t.me)"
            )
        }

        for (brand in protectedBrands) {
            // 1. Direct keyword or homoglyph-normalized brand embedded in domain
            for (keyword in brand.keywords) {
                if (domainCore.contains(keyword) || normalizedCore.contains(keyword)) {
                    return Triple(
                        brand.displayName,
                        86,
                        "Impersonates ${brand.displayName} outside official domains"
                    )
                }
            }

            // 2. Typosquatting via Levenshtein distance on each host label
            for (label in labels.dropLast(1)) {
                if (label.length < 5) continue
                val cleanLabel = normalizeHomoglyphs(label)
                for (keyword in brand.keywords) {
                    if (keyword.length < 6) continue
                    val dist = levenshtein(cleanLabel, keyword)
                    if (dist in 1..2) {
                        return Triple(
                            brand.displayName,
                            84,
                            "Typosquatted domain ('$label') closely mimics ${brand.displayName}"
                        )
                    }
                }
            }
        }
        return null
    }

    private fun normalizeHomoglyphs(input: String): String {
        return input
            .replace("rn", "m")
            .replace("vv", "w")
            .replace("cl", "d")
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('4', 'a')
            .replace('5', 's')
            .replace('7', 't')
            .replace('$', 's')
    }

    private fun extractNestedRedirectUrl(rawQuery: String?): String? {
        if (rawQuery.isNullOrBlank()) return null
        val redirectKeys = setOf("url", "u", "redirect", "redirect_uri", "next", "target", "dest", "to", "link")
        for (pair in rawQuery.split('&')) {
            val eqIdx = pair.indexOf('=')
            if (eqIdx <= 0) continue
            val key = pair.substring(0, eqIdx).lowercase(Locale.ROOT)
            if (key in redirectKeys) {
                val rawVal = pair.substring(eqIdx + 1)
                val decoded = try {
                    URLDecoder.decode(rawVal, StandardCharsets.UTF_8.name())
                } catch (_: Exception) {
                    rawVal
                }
                if (decoded.startsWith("http://", ignoreCase = true) ||
                    decoded.startsWith("https://", ignoreCase = true)
                ) {
                    return decoded
                }
            }
        }
        return null
    }

    private fun isPrivateOrLoopbackIp(host: String): Boolean {
        return host.startsWith("127.") ||
            host.startsWith("10.") ||
            host.startsWith("192.168.") ||
            Regex("""^172\.(?:1[6-9]|2\d|3[01])\.""").containsMatchIn(host) ||
            host == "localhost"
    }

    private fun categoryPriority(category: ThreatCategory): Int = when (category) {
        ThreatCategory.MALWARE_DROP -> 8
        ThreatCategory.REMOTE_ACCESS_TUNNEL -> 7
        ThreatCategory.IP_LOGGER -> 6
        ThreatCategory.ACCOUNT_HIJACK -> 5
        ThreatCategory.HOMOGRAPH_SPOOF -> 4
        ThreatCategory.PHISHING -> 3
        ThreatCategory.SCAM_LURE -> 2
        ThreatCategory.UNSAFE_REDIRECT -> 1
        ThreatCategory.CLEAN -> 0
    }

    private fun levenshtein(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length

        var prev = IntArray(b.length + 1) { it }
        var curr = IntArray(b.length + 1)

        for (i in 1..a.length) {
            curr[0] = i
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                curr[j] = min(
                    min(curr[j - 1] + 1, prev[j] + 1),
                    prev[j - 1] + cost
                )
            }
            val tmp = prev
            prev = curr
            curr = tmp
        }
        return prev[b.length]
    }
}
