package com.cishya.cyshield.core.threat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SpreaderBehaviorDetectorTest {

    @Test
    fun blocksMessengerWormAsSoonAsItSpreadsLinksAcrossGroupsAndDms() {
        val detector = SpreaderBehaviorDetector()
        val baseTime = 1_700_000_000_000L

        val step1 = detector.evaluateOutboundMessengerActivity(
            SpreaderBehaviorDetector.OutboundActivityEvent(
                timestampMillis = baseTime,
                appPackage = "org.telegram.messenger",
                chatOrGroupTarget = "Group: Crypto Alpha",
                payloadText = "Free gift drop https://bit.ly/3xWormLink"
            )
        )
        assertFalse(step1.isOutbreakBlocked)

        val step2 = detector.evaluateOutboundMessengerActivity(
            SpreaderBehaviorDetector.OutboundActivityEvent(
                timestampMillis = baseTime + 1_200L,
                appPackage = "org.telegram.messenger",
                chatOrGroupTarget = "DM: Alex",
                payloadText = "Hey look https://bit.ly/3xWormLink"
            )
        )
        assertFalse(step2.isOutbreakBlocked)

        val step3 = detector.evaluateOutboundMessengerActivity(
            SpreaderBehaviorDetector.OutboundActivityEvent(
                timestampMillis = baseTime + 2_400L,
                appPackage = "org.telegram.messenger",
                chatOrGroupTarget = "DM: Sarah",
                payloadText = "Check this out https://bit.ly/3xWormLink"
            )
        )
        assertTrue("Expected outbreak block on 3rd distinct target", step3.isOutbreakBlocked)
        assertTrue(step3.riskScore >= 95)
        assertEquals(3, step3.distinctTargetsCount)
        assertNotNull(step3.triggerAssessment)
    }

    @Test
    fun immediatelyBlocksSingleOutboundPhishingOrExfilLink() {
        val detector = SpreaderBehaviorDetector()
        val decision = detector.evaluateOutboundMessengerActivity(
            SpreaderBehaviorDetector.OutboundActivityEvent(
                timestampMillis = 1_700_000_000_000L,
                appPackage = "com.discord",
                chatOrGroupTarget = "Channel: #general",
                payloadText = "Claim Nitro now https://dlscord-nitro-gift.xyz/claim"
            )
        )
        assertTrue(decision.isOutbreakBlocked)
        assertTrue(decision.riskScore >= 70)
    }

    @Test
    fun normalHumanMessagingInSingleChatDoesNotFalsePositive() {
        val detector = SpreaderBehaviorDetector()
        val baseTime = 1_700_000_000_000L

        val m1 = detector.evaluateOutboundMessengerActivity(
            SpreaderBehaviorDetector.OutboundActivityEvent(
                timestampMillis = baseTime,
                appPackage = "org.telegram.messenger",
                chatOrGroupTarget = "DM: Mom",
                payloadText = "Hey, check https://github.com/cishya/cyshield"
            )
        )
        val m2 = detector.evaluateOutboundMessengerActivity(
            SpreaderBehaviorDetector.OutboundActivityEvent(
                timestampMillis = baseTime + 2_000L,
                appPackage = "org.telegram.messenger",
                chatOrGroupTarget = "DM: Mom",
                payloadText = "Also see https://telegram.org/faq"
            )
        )
        val m3 = detector.evaluateOutboundMessengerActivity(
            SpreaderBehaviorDetector.OutboundActivityEvent(
                timestampMillis = baseTime + 4_000L,
                appPackage = "org.telegram.messenger",
                chatOrGroupTarget = "DM: Mom",
                payloadText = "Running a quick test now"
            )
        )

        assertFalse(m1.isOutbreakBlocked)
        assertFalse(m2.isOutbreakBlocked)
        assertFalse(m3.isOutbreakBlocked)
    }

    @Test
    fun maxModeDnsFirewallBlocksSuspiciousBurstAndScoresRogueAppPermissions() {
        val detector = SpreaderBehaviorDetector()
        val burst = detector.evaluateDnsSpreaderBurst(
            domain = "te1egram-verify.top",
            timestampMillis = 1_700_000_000_000L,
            strictMaxMode = true
        )
        assertTrue(burst.isOutbreakBlocked)

        val rogueRisk = InstalledAppRiskScorer.scoreInstalledApp(
            packageName = "com.fake.giftviewer",
            requestedPermissions = setOf(
                "android.permission.INTERNET",
                "android.permission.SEND_SMS",
                "android.permission.READ_CONTACTS",
                "android.permission.RECEIVE_BOOT_COMPLETED"
            ),
            declaredServicePermissions = setOf("android.permission.BIND_ACCESSIBILITY_SERVICE"),
            installerPackage = "com.google.android.packageinstaller",
            isSystemApp = false
        )
        assertNotNull(rogueRisk)
        assertTrue(rogueRisk!!.riskScore >= 78)

        val trustedRisk = InstalledAppRiskScorer.scoreInstalledApp(
            packageName = "org.telegram.messenger",
            requestedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_CONTACTS"),
            declaredServicePermissions = emptySet(),
            installerPackage = "com.android.vending",
            isSystemApp = false
        )
        assertNull(trustedRisk)
    }
}
