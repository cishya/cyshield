package com.cishya.cyshield.core

import com.cishya.cyshield.core.scanner.FileSecurityScanner
import com.cishya.cyshield.core.threat.InstalledAppRiskScorer
import com.cishya.cyshield.data.model.CyShieldSnapshot
import com.cishya.cyshield.data.model.ProtectionConfig
import com.cishya.cyshield.data.model.SystemShieldStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Verifies zero false positives across legitimate everyday apps (banking apps,
 * Play Games, YouTube Studio, Grok, Yandex, and mobile games) even when their DEX
 * contains AndroidX/Share/WebView strings, while ensuring real sideloaded worms
 * and trojanized APKs are caught accurately.
 */
class NormalVsMaliciousAppSecurityTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun legitimateAppsNeverTriggerFalsePositivesEvenWithRealisticDexStrings() {
        // 1. Banking App (Play Store AND sideloaded test)
        assertNull(
            InstalledAppRiskScorer.scoreInstalledApp(
                packageName = "com.example.mybank",
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.READ_SMS",
                    "android.permission.USE_BIOMETRIC",
                    "android.permission.CAMERA",
                    "android.permission.POST_NOTIFICATIONS"
                ),
                declaredServicePermissions = emptySet(),
                installerPackage = "com.android.vending",
                isSystemApp = false
            )
        )
        assertNull(
            InstalledAppRiskScorer.scoreInstalledApp(
                packageName = "com.example.mybank",
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.READ_SMS",
                    "android.permission.SYSTEM_ALERT_WINDOW"
                ),
                declaredServicePermissions = emptySet(),
                installerPackage = null, // even if installer unknown
                isSystemApp = false
            )
        )

        // 2. Google Play Games (overlay + boot + internet)
        assertNull(
            InstalledAppRiskScorer.scoreInstalledApp(
                packageName = "com.google.android.play.games",
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.RECEIVE_BOOT_COMPLETED"
                ),
                declaredServicePermissions = emptySet(),
                installerPackage = "com.android.vending",
                isSystemApp = false
            )
        )

        // 3. YouTube Studio
        assertNull(
            InstalledAppRiskScorer.scoreInstalledApp(
                packageName = "com.google.android.apps.youtube.creator",
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.POST_NOTIFICATIONS"
                ),
                declaredServicePermissions = emptySet(),
                installerPackage = "com.android.vending",
                isSystemApp = false
            )
        )

        // 4. Grok AI
        assertNull(
            InstalledAppRiskScorer.scoreInstalledApp(
                packageName = "ai.x.grok",
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.POST_NOTIFICATIONS"
                ),
                declaredServicePermissions = emptySet(),
                installerPackage = "com.android.vending",
                isSystemApp = false
            )
        )

        // 5. Yandex Browser (with REQUEST_INSTALL_PACKAGES for normal browser APK downloads)
        assertNull(
            InstalledAppRiskScorer.scoreInstalledApp(
                packageName = "com.yandex.browser",
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.RECEIVE_BOOT_COMPLETED"
                ),
                declaredServicePermissions = emptySet(),
                installerPackage = null,
                isSystemApp = false
            )
        )

        // 6. Normal 3D Mobile Game (even if sideloaded without store metadata)
        assertNull(
            InstalledAppRiskScorer.scoreInstalledApp(
                packageName = "com.indie.superracinggame",
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.VIBRATE",
                    "android.permission.ACCESS_NETWORK_STATE",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.SYSTEM_ALERT_WINDOW"
                ),
                declaredServicePermissions = emptySet(),
                installerPackage = "com.google.android.packageinstaller",
                isSystemApp = false
            )
        )
    }

    @Test
    fun realisticNormalApkWithAndroidXShareSdkAndAuthStringsScoresClean() {
        val baseApk = tempFolder.newFile("normal_bank_or_game.apk")
        ZipOutputStream(FileOutputStream(baseApk)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(
                (
                    "android.permission.INTERNET " +
                        "android.permission.RECEIVE_BOOT_COMPLETED " +
                        "android.permission.READ_SMS " +
                        "android.permission.USE_BIOMETRIC"
                    ).toByteArray(Charsets.UTF_8)
            )
            zos.closeEntry()

            // Simulate real-world AndroidX / Firebase / WebView / Share-sheet strings inside classes.dex
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(
                (
                    "dex\n035\u0000" +
                        "android.permission.BIND_ACCESSIBILITY_SERVICE " + // AndroidX ViewCompat constant
                        "org.telegram.messenger com.whatsapp com.instagram.android " + // Share button
                        "auth_key localStorage session_string " + // OAuth/WebView SDK identifiers
                        "http://schemas.android.com/apk/res/android " +
                        "https://github.com/square/okhttp " +
                        "https://bit.ly/oss-license-notice " +
                        "https://x.com/grok"
                    ).toByteArray(Charsets.UTF_8)
            )
            zos.closeEntry()
        }

        // Must score clean even when scanned without store trust
        val result = FileSecurityScanner.scanStorageFile(baseApk, isTrustedInstalledPackage = false)
        assertNull("Normal APK with AndroidX/Share/OAuth strings must not be flagged", result)
    }

    @Test
    fun sideloadedMessengerWormAndSmsHijackAppsAreCaught() {
        // Sideloaded Accessibility + Install + Telegram-targeting worm
        val wormApp = InstalledAppRiskScorer.scoreInstalledApp(
            packageName = "com.free.tgpremium.dropper",
            requestedPermissions = setOf(
                "android.permission.INTERNET",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.READ_CONTACTS"
            ),
            declaredServicePermissions = setOf("android.permission.BIND_ACCESSIBILITY_SERVICE"),
            installerPackage = "com.google.android.packageinstaller",
            isSystemApp = false
        )
        assertNotNull(wormApp)
        assertTrue(wormApp!!.riskScore >= 78)

        // Sideloaded SMS + Contacts worm
        val smsWorm = InstalledAppRiskScorer.scoreInstalledApp(
            packageName = "com.gift.smsbot",
            requestedPermissions = setOf(
                "android.permission.INTERNET",
                "android.permission.SEND_SMS",
                "android.permission.READ_CONTACTS",
                "android.permission.READ_SMS"
            ),
            declaredServicePermissions = emptySet(),
            installerPackage = null,
            isSystemApp = false
        )
        assertNotNull(smsWorm)
        assertTrue(smsWorm!!.riskScore >= 75)
    }

    @Test
    fun overallSecurityScoreReflectsActiveShieldAndControls() {
        val standby = CyShieldSnapshot(
            config = ProtectionConfig(
                isProtectionActive = false,
                godTierMode = false,
                hardwareIntrusionGuard = false,
                blockApkDrops = false,
                scanShorteners = false
            ),
            systemStatus = SystemShieldStatus()
        )
        assertEquals(20, standby.securityScore)
        assertEquals("STANDBY", standby.securityGradeLabel)

        val maxProtected = CyShieldSnapshot(
            config = ProtectionConfig(
                isProtectionActive = true,
                godTierMode = true,
                hardwareIntrusionGuard = true,
                dnsFirewallEnabled = true,
                blockApkDrops = true,
                scanShorteners = true
            ),
            systemStatus = SystemShieldStatus(
                notificationsGranted = true,
                defaultLinkHandlerActive = true,
                vpnPermissionPrepared = true
            )
        )
        assertEquals(100, maxProtected.securityScore)
        assertEquals("MAX SHIELD", maxProtected.securityGradeLabel)
    }
}
