package com.cishya.cyshield.ui.screens

import android.text.format.Formatter
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Launch
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.cishya.cyshield.core.scanner.FileFindingOrigin
import com.cishya.cyshield.core.scanner.FileRiskLevel
import com.cishya.cyshield.core.scanner.FullScanProgress
import com.cishya.cyshield.core.scanner.ScannedThreatItem
import com.cishya.cyshield.data.model.CyShieldSnapshot
import com.cishya.cyshield.ui.components.LiquidGlassButton
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidGlassPill
import com.cishya.cyshield.ui.theme.LocalGlassPalette

@Composable
fun ScanScreen(
    snapshot: CyShieldSnapshot,
    progress: FullScanProgress,
    findings: List<ScannedThreatItem>,
    actionBanner: String?,
    onStartScan: () -> Unit,
    onStopScan: () -> Unit,
    onGrantAllFilesAccess: () -> Unit,
    onOpenLocation: (ScannedThreatItem) -> Unit,
    onBlockItem: (ScannedThreatItem) -> Unit,
    onDeleteItem: (ScannedThreatItem) -> Unit,
    onDismissBanner: () -> Unit,
    onSimulateWormAttack: () -> Unit
) {
    val palette = LocalGlassPalette.current
    val context = LocalContext.current
    var pendingDeleteItem by remember { mutableStateOf<ScannedThreatItem?>(null) }

    if (pendingDeleteItem != null) {
        val target = pendingDeleteItem!!
        AlertDialog(
            onDismissRequest = { pendingDeleteItem = null },
            title = {
                Text(
                    text = if (target.origin == FileFindingOrigin.INSTALLED_APP) {
                        "Uninstall Risky App?"
                    } else {
                        "Delete Suspicious File?"
                    }
                )
            },
            text = {
                Text(
                    text = if (target.origin == FileFindingOrigin.INSTALLED_APP) {
                        "cySHield will block ${target.displayName}'s known endpoints and open Android's uninstall prompt."
                    } else {
                        "Permanently delete ${target.displayName} (${target.apkFileLocation}) from device storage?"
                    }
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDeleteItem(target)
                        pendingDeleteItem = null
                    }
                ) {
                    Text(
                        text = if (target.origin == FileFindingOrigin.INSTALLED_APP) "Uninstall" else "Delete",
                        color = palette.accentCrimson,
                        fontWeight = FontWeight.Bold
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteItem = null }) {
                    Text("Cancel")
                }
            }
        )
    }

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(start = 18.dp, end = 18.dp, top = 14.dp, bottom = 114.dp),
        modifier = Modifier.fillMaxSize()
    ) {
        item {
            Row(
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Deep Device Scan",
                        style = MaterialTheme.typography.headlineMedium,
                        color = palette.textPrimary
                    )
                    Text(
                        text = "Audits all phone files, APKs, headers & installed apps",
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.textSecondary
                    )
                }
                Spacer(Modifier.width(8.dp))
                LiquidGlassPill(
                    text = if (snapshot.config.godTierMode) "MAX SHIELD" else "STANDARD",
                    accentColor = palette.accentCyan,
                    leadingIcon = Icons.Rounded.Shield
                )
            }
        }

        if (!snapshot.systemStatus.hasAllFilesAccess) {
            item {
                LiquidGlassCard(
                    cornerRadius = 24.dp,
                    highlighted = true,
                    accentColor = palette.accentAmber,
                    contentPadding = PaddingValues(16.dp),
                    onClick = onGrantAllFilesAccess,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FolderOpen,
                            contentDescription = null,
                            tint = palette.accentAmber,
                            modifier = Modifier.size(26.dp)
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Grant All Files Access for Full Storage Scan",
                                style = MaterialTheme.typography.titleMedium,
                                color = palette.textPrimary
                            )
                            Text(
                                text = "Needed on Android to scan every folder (Downloads, Telegram, WhatsApp) and delete detected threats.",
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.textSecondary
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        LiquidGlassPill(
                            text = "Allow",
                            accentColor = palette.accentAmber,
                            onClick = onGrantAllFilesAccess
                        )
                    }
                }
            }
        }

        item {
            LiquidGlassCard(
                cornerRadius = 28.dp,
                highlighted = progress.isScanning || findings.isNotEmpty(),
                accentColor = if (findings.isNotEmpty()) palette.accentCrimson else palette.accentCyan,
                contentPadding = PaddingValues(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (progress.isScanning) {
                                    "Scanning Device..."
                                } else if (progress.completedAtMillis > 0L) {
                                    "Last Scan Complete"
                                } else {
                                    "Full Storage & APK Audit"
                                },
                                style = MaterialTheme.typography.titleLarge,
                                color = palette.textPrimary
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "${progress.filesScanned} files • ${progress.installedAppsAudited} apps • ${findings.size} risks",
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.textSecondary
                            )
                        }
                        Icon(
                            imageVector = Icons.Rounded.Radar,
                            contentDescription = null,
                            tint = if (progress.isScanning) palette.accentCyan else palette.textSecondary,
                            modifier = Modifier.size(34.dp)
                        )
                    }

                    if (progress.isScanning) {
                        Spacer(Modifier.height(12.dp))
                        LinearProgressIndicator(
                            color = palette.accentCyan,
                            trackColor = palette.inputFill,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(RoundedCornerShape(50))
                        )
                    }

                    if (progress.currentTarget.isNotBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = progress.currentTarget,
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                            color = palette.textSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    // Live stream of recently scanned files & apps
                    if (progress.recentScannedItems.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(palette.inputFill)
                                .border(1.dp, palette.inputBorder, RoundedCornerShape(14.dp))
                                .padding(10.dp)
                        ) {
                            Text(
                                text = "LIVE SCANNED ITEMS",
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                color = palette.accentCyan
                            )
                            Spacer(Modifier.height(4.dp))
                            progress.recentScannedItems.forEach { entry ->
                                Text(
                                    text = entry,
                                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                    color = if (entry.startsWith("!")) palette.accentCrimson else palette.textSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(16.dp))

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        LiquidGlassButton(
                            text = if (progress.isScanning) "Stop Scan" else "Scan Every File",
                            onClick = if (progress.isScanning) onStopScan else onStartScan,
                            accentColor = if (progress.isScanning) palette.accentCrimson else palette.accentCyan,
                            leadingIcon = if (progress.isScanning) Icons.Rounded.Stop else Icons.Rounded.Radar,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    Spacer(Modifier.height(10.dp))
                    LiquidGlassPill(
                        text = "Test Messenger Worm Spreader Attack",
                        accentColor = palette.accentCrimson,
                        leadingIcon = Icons.Rounded.BugReport,
                        onClick = onSimulateWormAttack,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }

        if (!actionBanner.isNullOrBlank()) {
            item {
                LiquidGlassCard(
                    cornerRadius = 20.dp,
                    highlighted = true,
                    accentColor = palette.accentEmerald,
                    contentPadding = PaddingValues(14.dp),
                    onClick = onDismissBanner,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = palette.accentEmerald,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = actionBanner,
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textPrimary
                        )
                    }
                }
            }
        }

        if (findings.isEmpty() && progress.completedAtMillis > 0L && !progress.isScanning) {
            item {
                LiquidGlassCard(
                    cornerRadius = 24.dp,
                    highlighted = true,
                    accentColor = palette.accentEmerald,
                    contentPadding = PaddingValues(20.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = palette.accentEmerald,
                            modifier = Modifier.size(32.dp)
                        )
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text(
                                text = "Device Verified Clean",
                                style = MaterialTheme.typography.titleMedium,
                                color = palette.textPrimary
                            )
                            Text(
                                text = "No disguised executables, messenger spreader APKs, or high-risk sideloaded packages were detected.",
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.textSecondary
                            )
                        }
                    }
                }
            }
        }

        items(findings, key = { it.id }) { item ->
            val accent = when (item.riskLevel) {
                FileRiskLevel.CRITICAL -> palette.accentCrimson
                FileRiskLevel.SUSPICIOUS -> palette.accentAmber
                else -> palette.accentCyan
            }
            val sizeLabel = if (item.sizeBytes > 0L) {
                Formatter.formatShortFileSize(context, item.sizeBytes)
            } else {
                "Package"
            }

            LiquidGlassCard(
                cornerRadius = 24.dp,
                highlighted = true,
                accentColor = accent,
                contentPadding = PaddingValues(16.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        LiquidGlassPill(
                            text = "${item.riskLevel.label} • ${item.riskScore}/100",
                            accentColor = accent,
                            leadingIcon = Icons.Rounded.WarningAmber
                        )
                        Text(
                            text = "${item.origin.label} • $sizeLabel",
                            style = MaterialTheme.typography.labelSmall,
                            color = palette.textSecondary
                        )
                    }

                    Spacer(Modifier.height(10.dp))

                    Text(
                        text = item.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        color = palette.textPrimary
                    )
                    Text(
                        text = item.classification,
                        style = MaterialTheme.typography.labelMedium,
                        color = accent
                    )
                    if (item.installerLabel.isNotBlank()) {
                        Text(
                            text = "Source: ${item.installerLabel} • ${item.filePathOrPackage}",
                            style = MaterialTheme.typography.labelSmall,
                            color = palette.textSecondary
                        )
                    }

                    Spacer(Modifier.height(6.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(palette.inputFill)
                            .border(1.dp, palette.inputBorder, RoundedCornerShape(12.dp))
                            .clickable { onOpenLocation(item) }
                            .padding(9.dp)
                    ) {
                        Column {
                            Text(
                                text = "FILE LOCATION (TAP TO OPEN)",
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                color = palette.accentCyan
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = item.apkFileLocation,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                color = palette.textSecondary,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    if (item.reasons.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        item.reasons.take(4).forEach { reason ->
                            Text(
                                text = "• $reason",
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.textPrimary.copy(alpha = 0.90f)
                            )
                        }
                    }

                    Spacer(Modifier.height(12.dp))

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(50))
                                .background(palette.accentCyan.copy(alpha = 0.14f))
                                .border(1.dp, palette.accentCyan, RoundedCornerShape(50))
                                .clickable { onOpenLocation(item) }
                                .padding(vertical = 10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.Launch,
                                contentDescription = null,
                                tint = palette.accentCyan,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = if (item.origin == FileFindingOrigin.INSTALLED_APP) "App Info" else "Locate",
                                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                                color = palette.textPrimary
                            )
                        }

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(50))
                                .background(
                                    if (item.isBlocked) palette.accentEmerald.copy(alpha = 0.16f)
                                    else palette.accentAmber.copy(alpha = 0.16f)
                                )
                                .border(
                                    1.dp,
                                    if (item.isBlocked) palette.accentEmerald else palette.accentAmber,
                                    RoundedCornerShape(50)
                                )
                                .clickable(enabled = !item.isBlocked) { onBlockItem(item) }
                                .padding(vertical = 10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Block,
                                contentDescription = null,
                                tint = if (item.isBlocked) palette.accentEmerald else palette.accentAmber,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = if (item.isBlocked) "Blocked ✓" else "Block",
                                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                                color = palette.textPrimary
                            )
                        }

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(50))
                                .background(palette.accentCrimson.copy(alpha = 0.16f))
                                .border(1.dp, palette.accentCrimson, RoundedCornerShape(50))
                                .clickable { pendingDeleteItem = item }
                                .padding(vertical = 10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.DeleteForever,
                                contentDescription = null,
                                tint = palette.accentCrimson,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = if (item.origin == FileFindingOrigin.INSTALLED_APP) "Uninstall" else "Delete",
                                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                                color = palette.textPrimary
                            )
                        }
                    }
                }
            }
        }
    }
}
