package com.cishya.cyshield.ui.screens

import android.os.Build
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
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cishya.cyshield.data.model.CyShieldSnapshot
import com.cishya.cyshield.ui.components.CyShieldEmblem
import com.cishya.cyshield.ui.components.EmblemState
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidGlassPill
import com.cishya.cyshield.ui.theme.GlassThemeMode
import com.cishya.cyshield.ui.theme.LocalGlassPalette

@Composable
fun ProfileScreen(
    snapshot: CyShieldSnapshot,
    onSelectThemeMode: (GlassThemeMode) -> Unit,
    onToggleGodTier: (Boolean) -> Unit,
    onToggleAllAppsDns: (Boolean) -> Unit,
    onToggleStrictMode: (Boolean) -> Unit,
    onToggleBlockApkDrops: (Boolean) -> Unit,
    onOpenGuardSetup: () -> Unit
) {
    val palette = LocalGlassPalette.current
    val cfg = snapshot.config

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp)
            .padding(bottom = 108.dp)
    ) {
        Row(
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column {
                Text(
                    text = "Profile & Defense Tier",
                    style = MaterialTheme.typography.headlineMedium,
                    color = palette.textPrimary
                )
                Text(
                    text = "cishya cySHield identity, glass style & shield controls",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textSecondary
                )
            }
            LiquidGlassPill(
                text = snapshot.securityGradeLabel,
                accentColor = if (cfg.isProtectionActive) palette.accentEmerald else palette.accentCyan,
                leadingIcon = Icons.Rounded.Person
            )
        }

        Spacer(Modifier.height(14.dp))

        // Profile Identity & Live Protection Score Card
        LiquidGlassCard(
            cornerRadius = 28.dp,
            highlighted = true,
            accentColor = if (cfg.isProtectionActive) palette.accentEmerald else palette.accentCyan,
            contentPadding = PaddingValues(18.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    CyShieldEmblem(
                        state = if (cfg.isProtectionActive) EmblemState.PROTECTED else EmblemState.STANDBY,
                        size = 64.dp,
                        animatePulse = cfg.isProtectionActive
                    )
                    Spacer(Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Cishya Guard Profile",
                            style = MaterialTheme.typography.titleLarge,
                            color = palette.textPrimary
                        )
                        Text(
                            text = "${Build.MANUFACTURER.replaceFirstChar { it.uppercase() }} ${Build.MODEL} • Android ${Build.VERSION.RELEASE}",
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textSecondary
                        )
                    }
                }

                Spacer(Modifier.height(16.dp))

                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Device Security Score",
                        style = MaterialTheme.typography.labelMedium,
                        color = palette.textSecondary
                    )
                    Text(
                        text = "${snapshot.securityScore} / 100",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = if (snapshot.securityScore >= 75) palette.accentEmerald else palette.accentAmber
                    )
                }

                Spacer(Modifier.height(8.dp))

                LinearProgressIndicator(
                    progress = { snapshot.securityScore / 100f },
                    color = if (snapshot.securityScore >= 75) palette.accentEmerald else palette.accentCyan,
                    trackColor = palette.inputFill,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(RoundedCornerShape(50))
                )

                Spacer(Modifier.height(14.dp))

                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ProfileStatBox(
                        label = "Files Scanned",
                        value = cfg.totalFilesScannedCount.toString(),
                        modifier = Modifier.weight(1f)
                    )
                    ProfileStatBox(
                        label = "Blocked",
                        value = cfg.totalBlockedCount.toString(),
                        modifier = Modifier.weight(1f)
                    )
                    ProfileStatBox(
                        label = "C2 Rules",
                        value = cfg.blockedHostRules.size.toString(),
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        // Liquid Glass Appearance Switcher
        LiquidGlassCard(
            cornerRadius = 24.dp,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Liquid Glass Appearance",
                    style = MaterialTheme.typography.titleMedium,
                    color = palette.textPrimary
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Switch between optical Frost Liquid Glass and Obsidian Dark Glass.",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textSecondary
                )
                Spacer(Modifier.height(12.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ThemeOptionPill(
                        label = GlassThemeMode.FROST.label,
                        icon = Icons.Rounded.LightMode,
                        selected = cfg.themeMode == GlassThemeMode.FROST,
                        onClick = { onSelectThemeMode(GlassThemeMode.FROST) },
                        modifier = Modifier.weight(1f)
                    )
                    ThemeOptionPill(
                        label = GlassThemeMode.OBSIDIAN.label,
                        icon = Icons.Rounded.DarkMode,
                        selected = cfg.themeMode == GlassThemeMode.OBSIDIAN,
                        onClick = { onSelectThemeMode(GlassThemeMode.OBSIDIAN) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        // God-Tier Security Strength Settings
        LiquidGlassCard(
            cornerRadius = 24.dp,
            highlighted = cfg.godTierMode,
            accentColor = palette.accentIndigo,
            contentPadding = PaddingValues(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.AutoAwesome,
                        contentDescription = null,
                        tint = palette.accentIndigo,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Maximum Protection Controls",
                        style = MaterialTheme.typography.titleMedium,
                        color = palette.textPrimary
                    )
                }
                Spacer(Modifier.height(8.dp))

                ProfileToggleRow(
                    title = "Maximum Protection Mode",
                    subtitle = "Zero-tolerance lock against messenger worms, rapid link broadcasts, C2 bursts, and masked redirects",
                    checked = cfg.godTierMode,
                    onCheckedChange = onToggleGodTier
                )
                ProfileToggleRow(
                    title = "All-App DNS Worm Lockdown",
                    subtitle = "Routes DNS for all third-party apps through local firewall so hidden trojans cannot bypass protection",
                    checked = cfg.allAppsDnsShield,
                    onCheckedChange = onToggleAllAppsDns
                )
                ProfileToggleRow(
                    title = "Strict Link & Shortener Block",
                    subtitle = "Block medium-risk warnings and shortened links until verified",
                    checked = cfg.strictMode,
                    onCheckedChange = onToggleStrictMode
                )
                ProfileToggleRow(
                    title = "Block Disguised APK Sideloads",
                    subtitle = "Block double-extension .apk drops and spoofed binary installers",
                    checked = cfg.blockApkDrops,
                    onCheckedChange = onToggleBlockApkDrops
                )
            }
        }

        Spacer(Modifier.height(14.dp))

        // Open System OS Hooks Setup
        LiquidGlassCard(
            cornerRadius = 24.dp,
            contentPadding = PaddingValues(16.dp),
            onClick = onOpenGuardSetup,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Security,
                        contentDescription = null,
                        tint = palette.accentCyan,
                        modifier = Modifier.size(24.dp)
                    )
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text(
                            text = "Security Tools, IP & Camera Guard",
                            style = MaterialTheme.typography.titleMedium,
                            color = palette.textPrimary
                        )
                        Text(
                            text = "Camera/Mic Guard, IP & MITM Audit, Link Handler & DNS Firewall",
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textSecondary
                        )
                    }
                }
                Spacer(Modifier.width(8.dp))
                LiquidGlassPill(
                    text = "Open",
                    accentColor = palette.accentCyan,
                    leadingIcon = Icons.Rounded.Shield,
                    onClick = onOpenGuardSetup
                )
            }
        }
    }
}

@Composable
private fun ProfileStatBox(
    label: String,
    value: String,
    modifier: Modifier = Modifier
) {
    val palette = LocalGlassPalette.current
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = modifier
            .clip(RoundedCornerShape(18.dp))
            .background(palette.inputFill)
            .border(1.dp, palette.inputBorder, RoundedCornerShape(18.dp))
            .padding(vertical = 10.dp, horizontal = 6.dp)
    ) {
        Text(
            text = value,
            style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
            color = palette.textPrimary
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = palette.textSecondary
        )
    }
}

@Composable
private fun ThemeOptionPill(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val palette = LocalGlassPalette.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
        modifier = modifier
            .clip(RoundedCornerShape(20.dp))
            .background(
                if (selected) palette.accentCyan.copy(alpha = 0.18f)
                else palette.inputFill
            )
            .border(
                width = if (selected) 1.4.dp else 1.dp,
                color = if (selected) palette.accentCyan else palette.inputBorder,
                shape = RoundedCornerShape(20.dp)
            )
            .clickable(onClick = onClick)
            .padding(vertical = 12.dp, horizontal = 10.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (selected) palette.accentCyan else palette.textSecondary,
            modifier = Modifier.size(18.dp)
        )
        Spacer(Modifier.width(6.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
            color = palette.textPrimary
        )
    }
}

@Composable
private fun ProfileToggleRow(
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
                style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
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
