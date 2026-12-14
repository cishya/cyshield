package com.cishya.cyshield.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CameraAlt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.cishya.cyshield.core.threat.ThreatAssessment
import com.cishya.cyshield.core.threat.ThreatVerdict
import com.cishya.cyshield.data.model.CyShieldSnapshot
import com.cishya.cyshield.ui.components.CyShieldEmblem
import com.cishya.cyshield.ui.components.CyShieldWordmark
import com.cishya.cyshield.ui.components.EmblemState
import com.cishya.cyshield.ui.components.LiquidGlassButton
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidGlassPill
import com.cishya.cyshield.ui.theme.LocalGlassPalette

@Composable
fun DashboardScreen(
    snapshot: CyShieldSnapshot,
    uptimeLabel: String,
    manualInput: String,
    lastManualAssessment: ThreatAssessment?,
    onManualInputChange: (String) -> Unit,
    onToggleProtection: () -> Unit,
    onNavigateToApps: () -> Unit,
    onNavigateToScan: () -> Unit,
    onNavigateToGuard: () -> Unit,
    onRunManualScan: () -> Unit,
    onSimulateAttack: (url: String, appName: String, pkg: String) -> Unit,
    onSimulateWormOutbreak: () -> Unit
) {
    val palette = LocalGlassPalette.current
    val isActive = snapshot.config.isProtectionActive
    val statusAccent = if (isActive) palette.accentEmerald else palette.accentCyan

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp)
            .padding(bottom = 104.dp)
    ) {
        Row(
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            CyShieldWordmark(
                fontSize = 24.sp,
                showMakerBadge = true,
                horizontalAlignment = Alignment.Start
            )

            LiquidGlassPill(
                text = if (isActive) "${snapshot.securityGradeLabel} • $uptimeLabel" else "STANDBY",
                accentColor = if (isActive) palette.accentEmerald else palette.textSecondary,
                leadingIcon = if (isActive) Icons.Rounded.Shield else Icons.Rounded.PowerSettingsNew
            )
        }

        Spacer(Modifier.height(14.dp))

        // Main Liquid Glass Protection Hub Card
        LiquidGlassCard(
            cornerRadius = 30.dp,
            highlighted = isActive,
            accentColor = statusAccent,
            contentPadding = PaddingValues(20.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxWidth()
            ) {
                CyShieldEmblem(
                    state = if (isActive) EmblemState.PROTECTED else EmblemState.STANDBY,
                    size = 118.dp
                )

                Spacer(Modifier.height(10.dp))

                Text(
                    text = if (isActive) {
                        if (snapshot.config.godTierMode) "Maximum Shield Active" else "Background Shield Running"
                    } else {
                        "Ready to Protect Phone"
                    },
                    style = MaterialTheme.typography.headlineMedium,
                    color = palette.textPrimary
                )

                Spacer(Modifier.height(6.dp))

                Text(
                    text = if (isActive) {
                        "Continuously guarding selected apps, DNS lookups & links even after you close the app."
                    } else {
                        "Tap Start Protecting to block phishing links, messenger spreader worms, and Trojan APKs 24/7."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textSecondary
                )

                Spacer(Modifier.height(16.dp))

                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    LiquidGlassButton(
                        text = if (isActive) "Pause Shield" else "Start Protecting",
                        onClick = onToggleProtection,
                        accentColor = if (isActive) palette.accentCrimson else palette.accentCyan,
                        leadingIcon = Icons.Rounded.PowerSettingsNew,
                        filled = !isActive,
                        modifier = Modifier.weight(1.4f)
                    )
                    LiquidGlassButton(
                        text = "Scan",
                        onClick = onNavigateToScan,
                        accentColor = palette.accentIndigo,
                        leadingIcon = Icons.Rounded.Radar,
                        filled = false,
                        modifier = Modifier.weight(1f)
                    )
                }

                Spacer(Modifier.height(16.dp))

                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    MetricMiniGlass(
                        label = "Apps Armed",
                        value = snapshot.protectedAppCount.toString(),
                        accent = palette.accentCyan,
                        modifier = Modifier.weight(1f)
                    )
                    MetricMiniGlass(
                        label = "Checked",
                        value = snapshot.config.totalInspectedCount.toString(),
                        accent = palette.accentIndigo,
                        modifier = Modifier.weight(1f)
                    )
                    MetricMiniGlass(
                        label = "Blocked",
                        value = snapshot.config.totalBlockedCount.toString(),
                        accent = if (snapshot.config.totalBlockedCount > 0) palette.accentCrimson else palette.accentEmerald,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        Spacer(Modifier.height(12.dp))

        // Selected Protected Apps Preview Strip
        LiquidGlassCard(
            cornerRadius = 26.dp,
            accentColor = palette.accentCyan,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Apps,
                            contentDescription = null,
                            tint = palette.accentAqua,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Protected Messengers & Apps",
                            style = MaterialTheme.typography.titleMedium,
                            color = palette.textPrimary
                        )
                    }
                    Text(
                        text = "Select Apps →",
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                        color = palette.accentCyan,
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .clickable(onClick = onNavigateToApps)
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }

                Spacer(Modifier.height(10.dp))

                val armedApps = snapshot.apps.filter { it.isProtected }.take(8)
                if (armedApps.isEmpty()) {
                    Text(
                        text = "No apps selected yet. Tap Select Apps to arm Telegram, Discord, or browsers.",
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.textSecondary
                    )
                } else {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                    ) {
                        for (app in armedApps) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .background(palette.inputFill)
                                    .border(
                                        1.dp,
                                        if (isActive) palette.accentAqua.copy(alpha = 0.55f) else palette.inputBorder,
                                        RoundedCornerShape(50)
                                    )
                                    .clickable(onClick = onNavigateToApps)
                                    .padding(horizontal = 12.dp, vertical = 7.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(if (isActive) palette.accentEmerald else palette.textMuted)
                                )
                                Spacer(Modifier.width(7.dp))
                                Text(
                                    text = app.appName,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = palette.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))

        // Active Defense Layers Card
        LiquidGlassCard(
            cornerRadius = 26.dp,
            accentColor = palette.accentIndigo,
            contentPadding = PaddingValues(16.dp),
            onClick = onNavigateToGuard,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Security Tools & Defense Layers",
                        style = MaterialTheme.typography.titleMedium,
                        color = palette.textPrimary
                    )
                    Text(
                        text = "Open Tools →",
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                        color = palette.accentCyan
                    )
                }

                Spacer(Modifier.height(10.dp))

                val st = snapshot.systemStatus
                ShieldLayerMiniRow(
                    icon = Icons.Rounded.Shield,
                    title = "Background Foreground Service",
                    active = isActive && st.notificationsGranted
                )
                ShieldLayerMiniRow(
                    icon = Icons.Rounded.Link,
                    title = "Instant Link & Share Guard",
                    active = st.defaultLinkHandlerActive
                )
                if (st.hasAccessibilityCapability) {
                    ShieldLayerMiniRow(
                        icon = Icons.Rounded.Visibility,
                        title = "In-App Screen & Worm Spreader Watch",
                        active = st.accessibilityGuardEnabled
                    )
                }
                if (st.hasNotificationListenerCapability) {
                    ShieldLayerMiniRow(
                        icon = Icons.Rounded.NotificationsActive,
                        title = "Messenger Notification Scanner",
                        active = st.notificationListenerEnabled
                    )
                }
                ShieldLayerMiniRow(
                    icon = Icons.Rounded.CameraAlt,
                    title = "Camera & Mic Intrusion Guard",
                    active = isActive && snapshot.config.hardwareIntrusionGuard
                )
                ShieldLayerMiniRow(
                    icon = Icons.Rounded.Dns,
                    title = if (snapshot.config.godTierMode && snapshot.config.allAppsDnsShield) {
                        "Full-Device DNS Firewall"
                    } else {
                        "On-Device Per-App DNS Firewall"
                    },
                    active = snapshot.config.dnsFirewallEnabled && st.vpnPermissionPrepared
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        // Quick Link Scanner & Attack Vector Simulator
        LiquidGlassCard(
            cornerRadius = 26.dp,
            accentColor = palette.accentAqua,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Bolt,
                        contentDescription = null,
                        tint = palette.accentAqua,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Instant Link Scanner & Worm Test",
                        style = MaterialTheme.typography.titleMedium,
                        color = palette.textPrimary
                    )
                }

                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Paste a suspicious link before opening, or test how cySHield stops Telegram/Discord hijacks and spreader worms.",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textSecondary
                )

                Spacer(Modifier.height(12.dp))

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(18.dp))
                        .background(palette.inputFill)
                        .border(1.dp, palette.inputBorder, RoundedCornerShape(18.dp))
                        .padding(horizontal = 12.dp, vertical = 10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        tint = palette.textSecondary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Box(modifier = Modifier.weight(1f)) {
                        if (manualInput.isEmpty()) {
                            Text(
                                text = "Paste link (e.g. te1egram-verify.top)...",
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.textMuted
                            )
                        }
                        BasicTextField(
                            value = manualInput,
                            onValueChange = onManualInputChange,
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall.copy(color = palette.textPrimary),
                            cursorBrush = SolidColor(palette.accentCyan),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Scan",
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                        color = Color.White,
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .background(palette.accentCyan)
                            .clickable(onClick = onRunManualScan)
                            .padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }

                if (lastManualAssessment != null) {
                    Spacer(Modifier.height(10.dp))
                    val verdictColor = when (lastManualAssessment.verdict) {
                        ThreatVerdict.MALICIOUS -> palette.accentCrimson
                        ThreatVerdict.SUSPICIOUS -> palette.accentAmber
                        ThreatVerdict.SAFE -> palette.accentEmerald
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(verdictColor.copy(alpha = 0.14f))
                            .border(1.dp, verdictColor.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                            .padding(10.dp)
                    ) {
                        Icon(
                            imageVector = if (lastManualAssessment.isDangerous) Icons.Rounded.WarningAmber else Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = verdictColor,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "${lastManualAssessment.verdict.name} • ${lastManualAssessment.category.label} (${lastManualAssessment.riskScore}/100)",
                                style = MaterialTheme.typography.labelMedium,
                                color = verdictColor
                            )
                            val detail = lastManualAssessment.reasons.firstOrNull() ?: "No phishing or malware indicators found."
                            Text(
                                text = detail,
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.textPrimary
                            )
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                ) {
                    LiquidGlassPill(
                        text = "Test IP-Grabber Link",
                        accentColor = palette.accentCrimson,
                        onClick = {
                            onSimulateAttack(
                                "https://grabify.link/track/X92A1",
                                "Web Browser",
                                "com.android.chrome"
                            )
                        }
                    )
                    LiquidGlassPill(
                        text = "Test Remote C2 Port",
                        accentColor = palette.accentCrimson,
                        onClick = {
                            onSimulateAttack(
                                "http://185.220.101.5:4444/connect",
                                "Web Browser",
                                "com.android.chrome"
                            )
                        }
                    )
                    LiquidGlassPill(
                        text = "Test Worm Spreader",
                        accentColor = palette.accentCrimson,
                        onClick = onSimulateWormOutbreak
                    )
                    LiquidGlassPill(
                        text = "Test Telegram Hijack",
                        accentColor = palette.accentCrimson,
                        onClick = {
                            onSimulateAttack(
                                "https://te1egram-auth-verify.top/login?session=2fa",
                                "Telegram",
                                "org.telegram.messenger"
                            )
                        }
                    )
                    LiquidGlassPill(
                        text = "Test Discord Nitro Scam",
                        accentColor = palette.accentAmber,
                        onClick = {
                            onSimulateAttack(
                                "https://dlscord-nitro-gift.xyz/claim",
                                "Discord",
                                "com.discord"
                            )
                        }
                    )
                    LiquidGlassPill(
                        text = "Test Malicious APK Drop",
                        accentColor = palette.accentCrimson,
                        onClick = {
                            onSimulateAttack(
                                "https://cdn-files-fast.ru/drop/photo_album.jpg.apk",
                                "Telegram",
                                "org.telegram.messenger"
                            )
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun MetricMiniGlass(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    val palette = LocalGlassPalette.current
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = modifier
            .clip(RoundedCornerShape(18.dp))
            .background(palette.inputFill)
            .border(1.dp, accent.copy(alpha = 0.35f), RoundedCornerShape(18.dp))
            .padding(vertical = 10.dp, horizontal = 8.dp)
    ) {
        Text(
            text = value,
            style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
            color = accent
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = palette.textSecondary,
            maxLines = 1
        )
    }
}

@Composable
private fun ShieldLayerMiniRow(
    icon: ImageVector,
    title: String,
    active: Boolean
) {
    val palette = LocalGlassPalette.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 5.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (active) palette.accentEmerald else palette.textMuted,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(9.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.bodySmall,
                color = if (active) palette.textPrimary else palette.textSecondary
            )
        }
        Text(
            text = if (active) "ARMED" else "SETUP",
            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
            color = if (active) palette.accentEmerald else palette.accentAmber
        )
    }
}
