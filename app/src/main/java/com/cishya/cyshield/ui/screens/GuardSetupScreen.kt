package com.cishya.cyshield.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.PrivacyTip
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VpnLock
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cishya.cyshield.data.model.CyShieldSnapshot
import com.cishya.cyshield.data.model.DeviceIntrusionAudit
import com.cishya.cyshield.ui.components.LiquidGlassButton
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidGlassPill
import com.cishya.cyshield.ui.theme.LocalGlassPalette

@Composable
fun GuardSetupScreen(
    snapshot: CyShieldSnapshot,
    deviceAudit: DeviceIntrusionAudit?,
    onBack: () -> Unit,
    onRunDeviceAudit: () -> Unit,
    onOpenPrivacyDashboard: () -> Unit,
    onOpenAppDetails: (String) -> Unit,
    onToggleHardwareIntrusionGuard: (Boolean) -> Unit,
    onRequestNotifications: () -> Unit,
    onRequestAllFilesAccess: () -> Unit,
    onRequestBatteryUnrestricted: () -> Unit,
    onOpenDefaultLinkSettings: () -> Unit,
    onOpenAccessibilitySettings: () -> Unit,
    onOpenNotificationListenerSettings: () -> Unit,
    onToggleDnsFirewall: (Boolean) -> Unit,
    onToggleStrictMode: (Boolean) -> Unit,
    onToggleBlockApkDrops: (Boolean) -> Unit,
    onToggleScanShorteners: (Boolean) -> Unit
) {
    val palette = LocalGlassPalette.current
    val st = snapshot.systemStatus
    val hw = snapshot.hardwareSensor

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp)
            .padding(bottom = 114.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .clip(RoundedCornerShape(14.dp))
                .clickable(onClick = onBack)
                .padding(vertical = 4.dp, horizontal = 2.dp)
        ) {
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                contentDescription = "Back",
                tint = palette.accentCyan,
                modifier = Modifier.size(18.dp)
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = "Back",
                style = MaterialTheme.typography.labelMedium,
                color = palette.accentCyan
            )
        }

        Spacer(Modifier.height(6.dp))

        Text(
            text = "Security Tools & OS Guards",
            style = MaterialTheme.typography.headlineMedium,
            color = palette.textPrimary
        )
        Text(
            text = "Camera/Mic intrusion monitoring, Phone IP & MITM connection audit, Internet DNS firewall, and OS protection hooks.",
            style = MaterialTheme.typography.bodySmall,
            color = palette.textSecondary
        )

        Spacer(Modifier.height(14.dp))

        // 1. Live Hardware Camera & Microphone Intrusion Guard
        LiquidGlassCard(
            cornerRadius = 26.dp,
            highlighted = snapshot.config.hardwareIntrusionGuard,
            accentColor = if (hw.cameraInUse || hw.micInUse) palette.accentAmber else palette.accentEmerald,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = Icons.Rounded.CameraAlt,
                        contentDescription = null,
                        tint = palette.accentCyan,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Camera & Mic Intrusion Guard",
                            style = MaterialTheme.typography.titleMedium,
                            color = palette.textPrimary
                        )
                        Text(
                            text = "Real-time OS sensor observer alerts and locks screen if camera/mic triggers while phone is locked.",
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textSecondary
                        )
                    }
                    Switch(
                        checked = snapshot.config.hardwareIntrusionGuard,
                        onCheckedChange = onToggleHardwareIntrusionGuard,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = palette.accentCyan,
                            uncheckedThumbColor = palette.textSecondary,
                            uncheckedTrackColor = palette.inputFill
                        )
                    )
                }

                Spacer(Modifier.height(10.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    LiquidGlassPill(
                        text = if (hw.cameraInUse) "Camera: ACTIVE" else "Camera: Idle",
                        accentColor = if (hw.cameraInUse) palette.accentAmber else palette.accentEmerald,
                        leadingIcon = Icons.Rounded.CameraAlt,
                        modifier = Modifier.weight(1f)
                    )
                    LiquidGlassPill(
                        text = if (hw.micInUse) "Mic: RECORDING" else "Mic: Idle",
                        accentColor = if (hw.micInUse) palette.accentAmber else palette.accentEmerald,
                        leadingIcon = Icons.Rounded.Mic,
                        modifier = Modifier.weight(1f)
                    )
                }

                Spacer(Modifier.height(10.dp))
                LiquidGlassPill(
                    text = "Open Android Privacy Dashboard / Sensor Kill Switch",
                    accentColor = palette.accentCyan,
                    leadingIcon = Icons.Rounded.PrivacyTip,
                    onClick = onOpenPrivacyDashboard,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        // 2. Phone IP, Open Port, Proxy, ADB & MITM Certificate Intrusion Audit
        LiquidGlassCard(
            cornerRadius = 26.dp,
            highlighted = deviceAudit != null,
            accentColor = palette.accentIndigo,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = Icons.Rounded.VpnLock,
                        contentDescription = null,
                        tint = palette.accentIndigo,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "IP, Connection & MITM Inspector",
                            style = MaterialTheme.typography.titleMedium,
                            color = palette.textPrimary
                        )
                        Text(
                            text = "Audits remote ADB exposure, rogue HTTP proxies, user-installed SSL MITM certificates, active sockets & camera/mic holders.",
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textSecondary
                        )
                    }
                }

                Spacer(Modifier.height(12.dp))

                LiquidGlassButton(
                    text = if (deviceAudit == null) "Run IP & Connection Audit" else "Re-run IP & Connection Audit",
                    onClick = onRunDeviceAudit,
                    accentColor = palette.accentIndigo,
                    leadingIcon = Icons.Rounded.VerifiedUser,
                    modifier = Modifier.fillMaxWidth()
                )

                if (deviceAudit != null) {
                    Spacer(Modifier.height(12.dp))
                    Column(
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(palette.inputFill)
                            .border(1.dp, palette.inputBorder, RoundedCornerShape(16.dp))
                            .padding(12.dp)
                    ) {
                        AuditStatusRow(
                            label = "USB / Wireless ADB Debugging",
                            value = when {
                                deviceAudit.wirelessAdbEnabled -> "WIRELESS ADB ON (Risk)"
                                deviceAudit.usbAdbEnabled -> "USB ADB ON"
                                else -> "Disabled (Safe)"
                            },
                            isRisk = deviceAudit.wirelessAdbEnabled || deviceAudit.usbAdbEnabled
                        )
                        AuditStatusRow(
                            label = "HTTP Proxy MITM Check",
                            value = if (deviceAudit.httpProxySummary == "None") "None (Clean)" else deviceAudit.httpProxySummary,
                            isRisk = deviceAudit.httpProxySummary != "None"
                        )
                        AuditStatusRow(
                            label = "User-Installed Root CA Certs",
                            value = if (deviceAudit.userCaCertificates.isEmpty()) {
                                "0 user CAs (No MITM)"
                            } else {
                                "${deviceAudit.userCaCertificates.size} custom CA(s) installed!"
                            },
                            isRisk = deviceAudit.userCaCertificates.isNotEmpty()
                        )
                        AuditStatusRow(
                            label = "Private DNS (DoT)",
                            value = deviceAudit.privateDnsMode,
                            isRisk = false
                        )
                        AuditStatusRow(
                            label = "Kernel Socket Inspection",
                            value = if (deviceAudit.socketAudit.procAccessible) {
                                "${deviceAudit.socketAudit.totalActiveSockets} sockets • ${deviceAudit.socketAudit.listeningSockets} listening • ${deviceAudit.socketAudit.findings.size} alerts"
                            } else {
                                "Protected by Android SELinux sandbox"
                            },
                            isRisk = deviceAudit.socketAudit.findings.isNotEmpty()
                        )

                        deviceAudit.socketAudit.findings.take(4).forEach { sock ->
                            Text(
                                text = "• ${sock.protocol} ${sock.localEndpoint} -> ${sock.remoteEndpoint}: ${sock.reason}",
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.accentCrimson
                            )
                        }

                        if (deviceAudit.cameraMicHolders.isNotEmpty()) {
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = "APPS WITH GRANTED CAMERA / MIC (${deviceAudit.cameraMicHolders.size})",
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                color = palette.accentCyan
                            )
                            deviceAudit.cameraMicHolders.take(8).forEach { holder ->
                                val perms = buildList {
                                    if (holder.hasCamera) add("Camera")
                                    if (holder.hasMic) add("Mic")
                                    if (holder.hasBackgroundLocation) add("BgLocation")
                                }.joinToString(" + ")
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable { onOpenAppDetails(holder.packageName) }
                                        .padding(vertical = 4.dp)
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "${holder.appName} (${holder.installerLabel})",
                                            style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                                            color = if (holder.isSideloaded) palette.accentAmber else palette.textPrimary
                                        )
                                        Text(
                                            text = perms,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = palette.textSecondary
                                        )
                                    }
                                    Text(
                                        text = "Review →",
                                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                        color = palette.accentCyan
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))

        // 3. Internet Protection: On-Device DNS Firewall
        LiquidGlassCard(
            cornerRadius = 24.dp,
            highlighted = snapshot.config.dnsFirewallEnabled,
            accentColor = palette.accentAqua,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(
                    imageVector = Icons.Rounded.Dns,
                    contentDescription = null,
                    tint = if (snapshot.config.dnsFirewallEnabled) palette.accentAqua else palette.textSecondary,
                    modifier = Modifier.size(26.dp)
                )
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Internet & DNS Worm Firewall",
                        style = MaterialTheme.typography.titleMedium,
                        color = palette.textPrimary
                    )
                    Text(
                        text = "Blocks IP-grabbers, reverse tunnels, phishing, and C2 domains across apps and browsers locally via split-DNS VPN.",
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.textSecondary
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(
                    checked = snapshot.config.dnsFirewallEnabled,
                    onCheckedChange = onToggleDnsFirewall,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = palette.accentCyan,
                        uncheckedThumbColor = palette.textSecondary,
                        uncheckedTrackColor = palette.inputFill
                    )
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        SystemPermissionCard(
            icon = Icons.Rounded.NotificationsActive,
            title = "Persistent Shield Notification",
            description = "Keeps real-time link, hardware, and background protection active even after closing the app.",
            isEnabled = st.notificationsGranted,
            actionLabel = if (st.notificationsGranted) "Granted" else "Allow",
            onClick = onRequestNotifications
        )

        Spacer(Modifier.height(10.dp))

        SystemPermissionCard(
            icon = Icons.Rounded.FolderOpen,
            title = "All Files Storage Scan Access",
            description = "Lets Deep Scan inspect every file on phone storage (Downloads, Telegram, WhatsApp) and delete threats.",
            isEnabled = st.hasAllFilesAccess,
            actionLabel = if (st.hasAllFilesAccess) "Granted" else "Allow",
            onClick = onRequestAllFilesAccess
        )

        Spacer(Modifier.height(10.dp))

        SystemPermissionCard(
            icon = Icons.Rounded.BatteryChargingFull,
            title = "Unrestricted Background Battery",
            description = "Prevents phone battery savers from stopping cySHield while your screen is off or app is closed.",
            isEnabled = st.batteryOptimizationIgnored,
            actionLabel = if (st.batteryOptimizationIgnored) "Unrestricted" else "Optimize",
            onClick = onRequestBatteryUnrestricted
        )

        Spacer(Modifier.height(10.dp))

        SystemPermissionCard(
            icon = Icons.Rounded.Link,
            title = "Link Guard (Default Link Handler)",
            description = "Set cySHield as your link handler so random website, IP-grabber, and chat URLs are scanned before opening.",
            isEnabled = st.defaultLinkHandlerActive,
            actionLabel = if (st.defaultLinkHandlerActive) "Active" else "Set Default",
            onClick = onOpenDefaultLinkSettings
        )

        if (st.hasAccessibilityCapability) {
            Spacer(Modifier.height(10.dp))

            SystemPermissionCard(
                icon = Icons.Rounded.Visibility,
                title = "In-App Screen & Worm Spreader Guard",
                description = "On-device Accessibility Guard stops mass link-broadcast worms & malicious APKs in real time.",
                isEnabled = st.accessibilityGuardEnabled,
                actionLabel = if (st.accessibilityGuardEnabled) "Running" else "Enable",
                onClick = onOpenAccessibilitySettings
            )
        }

        if (st.hasNotificationListenerCapability) {
            Spacer(Modifier.height(10.dp))

            SystemPermissionCard(
                icon = Icons.Rounded.Security,
                title = "Notification Link Scanner",
                description = "Scans incoming message alerts from Telegram, Discord, and SMS before you tap them.",
                isEnabled = st.notificationListenerEnabled,
                actionLabel = if (st.notificationListenerEnabled) "Listening" else "Enable",
                onClick = onOpenNotificationListenerSettings
            )
        }

        Spacer(Modifier.height(14.dp))

        LiquidGlassCard(
            cornerRadius = 24.dp,
            accentColor = palette.accentIndigo,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Threat Engine Rules",
                    style = MaterialTheme.typography.titleMedium,
                    color = palette.textPrimary
                )
                Spacer(Modifier.height(8.dp))
                EngineToggleRow(
                    title = "Strict Anti-Hijack Mode",
                    subtitle = "Immediately block medium-risk warnings & unverified redirects",
                    checked = snapshot.config.strictMode,
                    onCheckedChange = onToggleStrictMode
                )
                EngineToggleRow(
                    title = "Block Disguised APK Sideloads",
                    subtitle = "Stop .apk / .xapk drops disguised as photos or media",
                    checked = snapshot.config.blockApkDrops,
                    onCheckedChange = onToggleBlockApkDrops
                )
                EngineToggleRow(
                    title = "Inspect URL Shorteners",
                    subtitle = "Flag bit.ly / tinyurl masked redirects before opening browser",
                    checked = snapshot.config.scanShorteners,
                    onCheckedChange = onToggleScanShorteners
                )
            }
        }
    }
}

@Composable
private fun AuditStatusRow(
    label: String,
    value: String,
    isRisk: Boolean
) {
    val palette = LocalGlassPalette.current
    Row(
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = palette.textSecondary,
            modifier = Modifier.weight(1f)
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
            color = if (isRisk) palette.accentCrimson else palette.accentEmerald
        )
    }
}

@Composable
private fun SystemPermissionCard(
    icon: ImageVector,
    title: String,
    description: String,
    isEnabled: Boolean,
    actionLabel: String,
    onClick: () -> Unit
) {
    val palette = LocalGlassPalette.current
    LiquidGlassCard(
        cornerRadius = 22.dp,
        highlighted = isEnabled,
        accentColor = if (isEnabled) palette.accentEmerald else palette.accentCyan,
        contentPadding = PaddingValues(15.dp),
        onClick = onClick,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (isEnabled) palette.accentEmerald else palette.accentCyan,
                modifier = Modifier.size(24.dp)
            )
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = palette.textPrimary
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textSecondary
                )
            }
            Spacer(Modifier.width(10.dp))
            LiquidGlassPill(
                text = actionLabel,
                accentColor = if (isEnabled) palette.accentEmerald else palette.accentAmber,
                onClick = onClick
            )
        }
    }
}

@Composable
private fun EngineToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val palette = LocalGlassPalette.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                color = palette.textPrimary
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = palette.textSecondary
            )
        }
        Spacer(Modifier.width(8.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = palette.accentCyan,
                uncheckedThumbColor = palette.textSecondary,
                uncheckedTrackColor = palette.inputFill
            )
        )
    }
}
