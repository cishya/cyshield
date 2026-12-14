package com.cishya.cyshield.ui.screens

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.cishya.cyshield.ui.components.CyShieldEmblem
import com.cishya.cyshield.ui.components.CyShieldWordmark
import com.cishya.cyshield.ui.components.EmblemState
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidMeshBackground
import com.cishya.cyshield.ui.theme.LocalGlassPalette
import kotlinx.coroutines.delay

@Composable
fun SplashScreen(
    onBootComplete: () -> Unit
) {
    val palette = LocalGlassPalette.current
    val emblemScale = remember { Animatable(0.76f) }
    val contentAlpha = remember { Animatable(0f) }
    var progress by remember { mutableFloatStateOf(0.06f) }

    LaunchedEffect(Unit) {
        emblemScale.animateTo(1f, tween(650, easing = FastOutSlowInEasing))
    }
    LaunchedEffect(Unit) {
        contentAlpha.animateTo(1f, tween(550))
        val steps = listOf(0.18f, 0.38f, 0.62f, 0.84f, 0.96f, 1.0f)
        for (target in steps) {
            delay(250L)
            progress = target
        }
        delay(200L)
        onBootComplete()
    }

    val stageLabel = when {
        progress < 0.30f -> "Booting on-device threat & APK engine..."
        progress < 0.60f -> "Arming Telegram & Discord anti-spreader..."
        progress < 0.90f -> "Syncing optical Liquid Glass shield..."
        else -> "cySHield Maximum Shield ready"
    }

    LiquidMeshBackground(isProtected = true) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 28.dp)
                .alpha(contentAlpha.value)
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                CyShieldEmblem(
                    state = EmblemState.PROTECTED,
                    size = 148.dp,
                    modifier = Modifier.scale(emblemScale.value)
                )

                Spacer(Modifier.height(18.dp))

                CyShieldWordmark(
                    fontSize = 36.sp,
                    showMakerBadge = true
                )

                Spacer(Modifier.height(8.dp))

                Text(
                    text = "Maximum Mobile Phishing & Worm Defense",
                    style = MaterialTheme.typography.bodyMedium,
                    color = palette.textSecondary
                )

                Spacer(Modifier.height(34.dp))

                LiquidGlassCard(
                    cornerRadius = 24.dp,
                    highlighted = true,
                    accentColor = palette.accentCyan,
                    modifier = Modifier.width(292.dp)
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(8.dp)
                                .clip(RoundedCornerShape(50))
                                .background(palette.inputFill)
                                .border(0.8.dp, palette.glassRimBright, RoundedCornerShape(50))
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxHeight()
                                    .fillMaxWidth(progress)
                                    .clip(RoundedCornerShape(50))
                                    .background(
                                        Brush.horizontalGradient(
                                            listOf(palette.accentAqua, palette.accentCyan, palette.accentIndigo)
                                        )
                                    )
                            )
                        }

                        Spacer(Modifier.height(12.dp))

                        Text(
                            text = stageLabel,
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textPrimary
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "${(progress * 100).toInt()}%",
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                            color = palette.accentCyan
                        )
                    }
                }
            }

            Text(
                text = "100% On-Device Security • Zero Telemetry",
                style = MaterialTheme.typography.labelSmall,
                color = palette.textSecondary.copy(alpha = 0.80f),
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 32.dp)
            )
        }
    }
}
