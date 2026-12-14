package com.cishya.cyshield.core.threat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatAnalyzerTest {

    @Test
    fun officialMessengerAndDeveloperLinksAreSafe() {
        val safeLinks = listOf(
            "https://t.me/telegram",
            "https://telegram.org/faq",
            "https://discord.com/channels/@me",
            "https://discord.gg/developers",
            "https://whatsapp.com/download",
            "https://github.com/cishya/cyshield"
        )
        for (url in safeLinks) {
            val result = ThreatAnalyzer.analyzeUrl(url)
            assertEquals("Expected SAFE for $url", ThreatVerdict.SAFE, result.verdict)
            assertEquals(RecommendedAction.ALLOW, result.recommendedAction)
        }
    }

    @Test
    fun blocksTelegramLookalikeAndAccountHijackUrls() {
        val result = ThreatAnalyzer.analyzeUrl("https://te1egram-auth-verify.top/login?session=2fa")
        assertEquals(ThreatVerdict.MALICIOUS, result.verdict)
        assertEquals(ThreatCategory.ACCOUNT_HIJACK, result.category)
        assertEquals(RecommendedAction.BLOCK, result.recommendedAction)
        assertTrue(result.riskScore >= 65)
        assertTrue(result.defangedTarget.contains("[.]"))
    }

    @Test
    fun blocksDiscordNitroTyposquattingScams() {
        val result = ThreatAnalyzer.analyzeUrl("https://dlscord-nitro-gift.xyz/claim")
        assertEquals(ThreatVerdict.MALICIOUS, result.verdict)
        assertEquals(RecommendedAction.BLOCK, result.recommendedAction)
        assertEquals("Discord", result.matchedBrand)
    }

    @Test
    fun blocksDisguisedDoubleExtensionApkDrop() {
        val result = ThreatAnalyzer.analyzeUrl("https://cdn-files-fast.ru/drop/photo_album.jpg.apk")
        assertEquals(ThreatVerdict.MALICIOUS, result.verdict)
        assertEquals(ThreatCategory.MALWARE_DROP, result.category)
        assertEquals(RecommendedAction.BLOCK, result.recommendedAction)
    }

    @Test
    fun blocksCredentialSpoofingAtSignUrl() {
        val result = ThreatAnalyzer.analyzeUrl("https://t.me@evil-domain.top/verify")
        assertEquals(ThreatVerdict.MALICIOUS, result.verdict)
        assertEquals(RecommendedAction.BLOCK, result.recommendedAction)
    }

    @Test
    fun blocksPunycodeHomographDomain() {
        val result = ThreatAnalyzer.analyzeUrl("https://xn--tme-auth-p1a.com/login")
        assertEquals(ThreatVerdict.MALICIOUS, result.verdict)
        assertEquals(RecommendedAction.BLOCK, result.recommendedAction)
    }

    @Test
    fun unwrapsNestedDangerousRedirectParameter() {
        val result = ThreatAnalyzer.analyzeUrl(
            "https://helper-gate.info/out?redirect=https%3A%2F%2Fte1egram-verify.top%2Fauth"
        )
        assertEquals(ThreatVerdict.MALICIOUS, result.verdict)
        assertEquals(RecommendedAction.BLOCK, result.recommendedAction)
    }

    @Test
    fun escalatesShortenerPairedWithAccountTakeoverLureInMessageText() {
        val message = "Security Alert: confirm your Telegram session immediately or account suspended: https://bit.ly/3xFakeCheck"
        val result = ThreatAnalyzer.analyzeText(message)
        assertEquals(ThreatVerdict.MALICIOUS, result.verdict)
        assertEquals(RecommendedAction.BLOCK, result.recommendedAction)
    }

    @Test
    fun detectsTelegramBotAndDiscordWebhookExfiltrationEndpoints() {
        val tgBot = ThreatAnalyzer.analyzeUrl("https://api.telegram.org/bot123456:ABC/sendMessage")
        val discordHook = ThreatAnalyzer.analyzeUrl("https://discord.com/api/webhooks/12345/secret")
        assertEquals(ThreatVerdict.MALICIOUS, tgBot.verdict)
        assertEquals(RecommendedAction.BLOCK, tgBot.recommendedAction)
        assertEquals(ThreatVerdict.MALICIOUS, discordHook.verdict)
        assertEquals(RecommendedAction.BLOCK, discordHook.recommendedAction)
    }

    @Test
    fun blocksIpGrabbersRemoteTunnelsAndHighRiskPorts() {
        val ipGrabber = ThreatAnalyzer.analyzeUrl("https://grabify.link/track/X92A1")
        assertEquals(ThreatVerdict.MALICIOUS, ipGrabber.verdict)
        assertEquals(ThreatCategory.IP_LOGGER, ipGrabber.category)
        assertEquals(RecommendedAction.BLOCK, ipGrabber.recommendedAction)

        val remotePort = ThreatAnalyzer.analyzeUrl("http://185.220.101.5:4444/shell")
        assertEquals(ThreatVerdict.MALICIOUS, remotePort.verdict)
        assertEquals(ThreatCategory.REMOTE_ACCESS_TUNNEL, remotePort.category)
        assertEquals(RecommendedAction.BLOCK, remotePort.recommendedAction)

        val lanPivot = ThreatAnalyzer.analyzeUrl("http://192.168.1.1:5555/adb")
        assertEquals(ThreatVerdict.MALICIOUS, lanPivot.verdict)
        assertEquals(ThreatCategory.REMOTE_ACCESS_TUNNEL, lanPivot.category)
        assertEquals(RecommendedAction.BLOCK, lanPivot.recommendedAction)

        val reverseTunnel = ThreatAnalyzer.analyzeUrl("https://evil-host.serveo.net/login")
        assertEquals(ThreatVerdict.MALICIOUS, reverseTunnel.verdict)
        assertEquals(RecommendedAction.BLOCK, reverseTunnel.recommendedAction)
    }
}
