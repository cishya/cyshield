package com.cishya.cyshield.data.model

import com.cishya.cyshield.core.security.NetworkSocketAuditReport
import com.cishya.cyshield.core.threat.ThreatEvent
import com.cishya.cyshield.ui.theme.GlassThemeMode

data class ProtectionConfig(
    val isProtectionActive: Boolean = false,
    val shieldStartedAtMillis: Long = 0L,
    val totalInspectedCount: Long = 0L,
    val totalBlockedCount: Long = 0L,
    val strictMode: Boolean = true,
    val godTierMode: Boolean = true,
    val hardwareIntrusionGuard: Boolean = true,
    val dnsFirewallEnabled: Boolean = false,
    val allAppsDnsShield: Boolean = true,
    val blockApkDrops: Boolean = true,
    val scanShorteners: Boolean = true,
    val themeMode: GlassThemeMode = GlassThemeMode.FROST,
    val totalFilesScannedCount: Long = 0L,
    val lastScanTimestampMillis: Long = 0L,
    val blockedHostRules: Set<String> = emptySet(),
    val quarantinedSignatures: Set<String> = emptySet()
)

data class SystemShieldStatus(
    val notificationsGranted: Boolean = false,
    val batteryOptimizationIgnored: Boolean = false,
    val accessibilityGuardEnabled: Boolean = false,
    val notificationListenerEnabled: Boolean = false,
    val hasAccessibilityCapability: Boolean = false,
    val hasNotificationListenerCapability: Boolean = false,
    val hasAllFilesAccess: Boolean = false,
    val vpnPermissionPrepared: Boolean = false,
    val defaultLinkHandlerActive: Boolean = false
)

data class HardwareSensorState(
    val cameraInUse: Boolean = false,
    val micInUse: Boolean = false,
    val lastCameraEventMillis: Long = 0L,
    val lastMicEventMillis: Long = 0L
)

data class CameraMicAppHolder(
    val packageName: String,
    val appName: String,
    val hasCamera: Boolean,
    val hasMic: Boolean,
    val hasBackgroundLocation: Boolean,
    val installerLabel: String,
    val isSideloaded: Boolean
)

data class DeviceIntrusionAudit(
    val auditedAtMillis: Long = 0L,
    val usbAdbEnabled: Boolean = false,
    val wirelessAdbEnabled: Boolean = false,
    val httpProxySummary: String = "None",
    val privateDnsMode: String = "Default",
    val userCaCertificates: List<String> = emptyList(),
    val socketAudit: NetworkSocketAuditReport = NetworkSocketAuditReport(
        procAccessible = false,
        totalActiveSockets = 0,
        listeningSockets = 0,
        findings = emptyList()
    ),
    val cameraMicHolders: List<CameraMicAppHolder> = emptyList()
)

data class CyShieldSnapshot(
    val config: ProtectionConfig = ProtectionConfig(),
    val apps: List<ProtectedApp> = emptyList(),
    val threatEvents: List<ThreatEvent> = emptyList(),
    val systemStatus: SystemShieldStatus = SystemShieldStatus(),
    val hardwareSensor: HardwareSensorState = HardwareSensorState()
) {
    val protectedAppCount: Int
        get() = apps.count { it.isProtected }

    val installedProtectedPackages: Set<String>
        get() = apps.filter { it.isProtected && it.isInstalled }.map { it.packageName }.toSet()

    val securityGradeLabel: String
        get() = when {
            config.isProtectionActive && config.godTierMode -> "MAX SHIELD"
            config.isProtectionActive -> "ACTIVE"
            else -> "STANDBY"
        }

    val securityScore: Int
        get() {
            var score = 20
            if (config.isProtectionActive) score += 24
            if (config.godTierMode) score += 14
            if (config.hardwareIntrusionGuard) score += 6
            if (config.blockApkDrops) score += 6
            if (config.scanShorteners) score += 6
            if (systemStatus.notificationsGranted) score += 6
            if (systemStatus.defaultLinkHandlerActive) score += 8
            if (config.dnsFirewallEnabled && systemStatus.vpnPermissionPrepared) score += 10
            return score.coerceIn(0, 100)
        }
}
