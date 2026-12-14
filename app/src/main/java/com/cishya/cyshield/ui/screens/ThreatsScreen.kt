package com.cishya.cyshield.ui.screens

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
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.cishya.cyshield.core.threat.ThreatEvent
import com.cishya.cyshield.core.threat.ThreatVerdict
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidGlassPill
import com.cishya.cyshield.ui.theme.LocalGlassPalette
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ThreatsScreen(
    events: List<ThreatEvent>,
    onClearHistory: () -> Unit,
    onTestTelegramHijack: () -> Unit
) {
    val palette = LocalGlassPalette.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 18.dp, vertical = 14.dp)
    ) {
        Row(
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column {
                Text(
                    text = "Quarantine & Threat Log",
                    style = MaterialTheme.typography.headlineMedium,
                    color = palette.textPrimary
                )
                Text(
                    text = "${events.size} suspicious events recorded on-device",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textSecondary
                )
            }
            if (events.isNotEmpty()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(palette.inputFill)
                        .border(1.dp, palette.inputBorder, RoundedCornerShape(50))
                        .clickable(onClick = onClearHistory)
                        .padding(horizontal = 12.dp, vertical = 7.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteSweep,
                        contentDescription = null,
                        tint = palette.textSecondary,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = "Clear",
                        style = MaterialTheme.typography.labelMedium,
                        color = palette.textPrimary
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        if (events.isEmpty()) {
            LiquidGlassCard(
                cornerRadius = 26.dp,
                accentColor = palette.accentEmerald,
                highlighted = true,
                contentPadding = PaddingValues(22.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = palette.accentEmerald,
                        modifier = Modifier.size(44.dp)
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "No Threats Intercepted Yet",
                        style = MaterialTheme.typography.titleLarge,
                        color = palette.textPrimary
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Whenever cySHield blocks a phishing link, messenger spreader worm, fake Telegram login, or Trojan APK, forensic details appear here.",
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.textSecondary
                    )
                    Spacer(Modifier.height(16.dp))
                    LiquidGlassPill(
                        text = "Simulate Telegram Spreader Block",
                        accentColor = palette.accentCrimson,
                        leadingIcon = Icons.Rounded.WarningAmber,
                        onClick = onTestTelegramHijack
                    )
                }
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 104.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(events, key = { it.id }) { event ->
                    ThreatEventCard(event = event)
                }
            }
        }
    }
}

@Composable
private fun ThreatEventCard(event: ThreatEvent) {
    val palette = LocalGlassPalette.current
    val accent = if (event.assessment.verdict == ThreatVerdict.MALICIOUS) {
        palette.accentCrimson
    } else {
        palette.accentAmber
    }
    val formatter = SimpleDateFormat("MMM d, HH:mm:ss", Locale.getDefault())

    LiquidGlassCard(
        cornerRadius = 24.dp,
        accentColor = accent,
        highlighted = event.wasBlocked,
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
                    text = if (event.wasBlocked) "BLOCKED" else "FLAGGED",
                    accentColor = accent,
                    leadingIcon = Icons.Rounded.WarningAmber
                )
                Text(
                    text = formatter.format(Date(event.timestampMillis)),
                    style = MaterialTheme.typography.labelSmall,
                    color = palette.textSecondary
                )
            }

            Spacer(Modifier.height(10.dp))

            Text(
                text = event.assessment.category.label,
                style = MaterialTheme.typography.titleMedium,
                color = palette.textPrimary
            )
            Text(
                text = "${event.sourceAppName} • ${event.channel} • Risk ${event.assessment.riskScore}/100",
                style = MaterialTheme.typography.bodySmall,
                color = palette.textSecondary
            )

            Spacer(Modifier.height(8.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(palette.inputFill)
                    .border(1.dp, accent.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                    .padding(10.dp)
            ) {
                Text(
                    text = event.defangedTarget,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = accent
                )
            }

            if (event.assessment.reasons.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                event.assessment.reasons.take(3).forEach { reason ->
                    Text(
                        text = "• $reason",
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.textPrimary.copy(alpha = 0.90f)
                    )
                }
            }
        }
    }
}
