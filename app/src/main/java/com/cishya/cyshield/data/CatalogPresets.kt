package com.cishya.cyshield.data

import com.cishya.cyshield.data.model.AppCategory

data class AppPreset(
    val packageName: String,
    val displayName: String,
    val category: AppCategory,
    val threatFocus: String,
    val defaultProtected: Boolean = true
)

object CatalogPresets {

    val curatedApps: List<AppPreset> = listOf(
        AppPreset(
            packageName = "org.telegram.messenger",
            displayName = "Telegram",
            category = AppCategory.MESSENGER,
            threatFocus = "t.me spoofs, session hijack bots, malicious .apk drops"
        ),
        AppPreset(
            packageName = "org.telegram.messenger.web",
            displayName = "Telegram (Direct APK)",
            category = AppCategory.MESSENGER,
            threatFocus = "Phishing logins, fake Fragment & TON airdrop traps"
        ),
        AppPreset(
            packageName = "org.thunderdog.challegram",
            displayName = "Telegram X",
            category = AppCategory.MESSENGER,
            threatFocus = "Account takeover links & suspicious file drops"
        ),
        AppPreset(
            packageName = "com.discord",
            displayName = "Discord",
            category = AppCategory.MESSENGER,
            threatFocus = "Fake Nitro gifts, QR token grabbers, Steam scam links"
        ),
        AppPreset(
            packageName = "com.whatsapp",
            displayName = "WhatsApp",
            category = AppCategory.MESSENGER,
            threatFocus = "6-digit hijack baits, forwarded scam links"
        ),
        AppPreset(
            packageName = "com.whatsapp.w4b",
            displayName = "WhatsApp Business",
            category = AppCategory.MESSENGER,
            threatFocus = "Invoice .apk payloads & fake verification links"
        ),
        AppPreset(
            packageName = "com.instagram.android",
            displayName = "Instagram",
            category = AppCategory.SOCIAL,
            threatFocus = "Verified badge & copyright appeal phishing DMs"
        ),
        AppPreset(
            packageName = "com.facebook.orca",
            displayName = "Messenger",
            category = AppCategory.MESSENGER,
            threatFocus = "Lookalike login prompts & shortened malware links"
        ),
        AppPreset(
            packageName = "org.thoughtcrime.securesms",
            displayName = "Signal",
            category = AppCategory.MESSENGER,
            threatFocus = "Suspicious external link previews & redirects"
        ),
        AppPreset(
            packageName = "com.snapchat.android",
            displayName = "Snapchat",
            category = AppCategory.SOCIAL,
            threatFocus = "Account-lock phishing & credential capture sites"
        ),
        AppPreset(
            packageName = "com.viber.voip",
            displayName = "Viber",
            category = AppCategory.MESSENGER,
            threatFocus = "OTP phishing & deceptive delivery link scams"
        ),
        AppPreset(
            packageName = "com.zhiliaoapp.musically",
            displayName = "TikTok",
            category = AppCategory.SOCIAL,
            threatFocus = "Creator payout phishing & malicious bio links"
        ),
        AppPreset(
            packageName = "com.twitter.android",
            displayName = "X (Twitter)",
            category = AppCategory.SOCIAL,
            threatFocus = "Crypto drainer replies & impersonation links"
        ),
        AppPreset(
            packageName = "com.google.android.apps.messaging",
            displayName = "Google Messages (SMS)",
            category = AppCategory.MESSENGER,
            threatFocus = "Smishing bank alerts, fake parcel links, .apk drops"
        ),
        AppPreset(
            packageName = "com.android.chrome",
            displayName = "Google Chrome",
            category = AppCategory.BROWSER,
            threatFocus = "Drive-by downloads & lookalike login pages"
        ),
        AppPreset(
            packageName = "com.sec.android.app.sbrowser",
            displayName = "Samsung Internet",
            category = AppCategory.BROWSER,
            threatFocus = "Phishing redirects & homograph domains"
        )
    )

    val byPackage: Map<String, AppPreset> = curatedApps.associateBy { it.packageName }

    fun inferCategory(packageName: String, label: String): AppCategory {
        byPackage[packageName]?.let { return it.category }
        val lower = "$packageName $label".lowercase()
        return when {
            listOf("telegram", "whatsapp", "discord", "signal", "viber", "slack", "teams", "skype", "sms", "messag", "chat", "kik", "line", "wechat").any { lower.contains(it) } -> AppCategory.MESSENGER
            listOf("instagram", "facebook", "reddit", "tiktok", "snap", "twitter", "threads", "vkontakte").any { lower.contains(it) } -> AppCategory.SOCIAL
            listOf("browser", "chrome", "firefox", "opera", "brave", "edge", "duckduckgo", "vivaldi").any { lower.contains(it) } -> AppCategory.BROWSER
            listOf("bank", "pay", "wallet", "binance", "coinbase", "tonkeeper", "metamask", "revolut", "wise").any { lower.contains(it) } -> AppCategory.FINANCE
            else -> AppCategory.UTILITY
        }
    }
}
