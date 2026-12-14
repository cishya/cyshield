package com.cishya.cyshield.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.cishya.cyshield.ui.theme.LocalGlassPalette
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

enum class EmblemState {
    STANDBY,
    PROTECTED,
    DANGER
}

@Composable
fun LiquidMeshBackground(
    isProtected: Boolean,
    isDanger: Boolean = false,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit
) {
    val palette = LocalGlassPalette.current
    val infinite = rememberInfiniteTransition(label = "liquid_mesh")
    val phase by infinite.animateFloat(
        initialValue = 0f,
        targetValue = (2f * PI).toFloat(),
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 15000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "mesh_phase"
    )

    val primaryOrb by animateColorAsState(
        targetValue = when {
            isDanger -> palette.accentCrimson.copy(alpha = if (palette.isLight) 0.24f else 0.34f)
            isProtected -> palette.orbPrimary
            else -> palette.orbPrimary.copy(alpha = 0.5f)
        },
        animationSpec = tween(700),
        label = "orb_primary"
    )

    val secondaryOrb by animateColorAsState(
        targetValue = when {
            isDanger -> palette.accentAmber.copy(alpha = 0.22f)
            isProtected -> palette.orbSecondary
            else -> palette.orbSecondary.copy(alpha = 0.5f)
        },
        animationSpec = tween(700),
        label = "orb_secondary"
    )

    val tertiaryOrb by animateColorAsState(
        targetValue = when {
            isDanger -> palette.accentCrimson.copy(alpha = 0.16f)
            isProtected -> palette.orbTertiary
            else -> palette.orbTertiary.copy(alpha = 0.4f)
        },
        animationSpec = tween(700),
        label = "orb_tertiary"
    )

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(
                Brush.linearGradient(
                    colors = listOf(palette.bgTop, palette.bgMid, palette.bgBottom),
                    start = Offset(0f, 0f),
                    end = Offset(1100f, 2200f)
                )
            )
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height

            val orb1 = Offset(w * (0.24f + 0.12f * cos(phase)), h * (0.16f + 0.05f * sin(phase)))
            val orb2 = Offset(w * (0.82f + 0.10f * sin(phase * 0.8f)), h * (0.44f + 0.08f * cos(phase * 0.8f)))
            val orb3 = Offset(w * (0.36f + 0.14f * sin(phase * 0.6f + 1.1f)), h * (0.82f + 0.05f * cos(phase * 0.6f)))

            drawCircle(
                brush = Brush.radialGradient(listOf(primaryOrb, Color.Transparent), orb1, w * 0.78f),
                center = orb1,
                radius = w * 0.78f
            )
            drawCircle(
                brush = Brush.radialGradient(listOf(secondaryOrb, Color.Transparent), orb2, w * 0.72f),
                center = orb2,
                radius = w * 0.72f
            )
            drawCircle(
                brush = Brush.radialGradient(listOf(tertiaryOrb, Color.Transparent), orb3, w * 0.72f),
                center = orb3,
                radius = w * 0.72f
            )
        }
        content()
    }
}

/**
 * Optical Liquid Glass panel modeled with clear translucent fill,
 * inner molded depth bevel, crisp specular outer rim, and diffused shadow.
 */
@Composable
fun LiquidGlassCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = 28.dp,
    accentColor: Color? = null,
    highlighted: Boolean = false,
    contentPadding: PaddingValues = PaddingValues(18.dp),
    onClick: (() -> Unit)? = null,
    content: @Composable BoxScope.() -> Unit
) {
    val palette = LocalGlassPalette.current
    val resolvedAccent = accentColor ?: palette.accentCyan
    val shape = RoundedCornerShape(cornerRadius)

    val topFill = if (highlighted) {
        if (palette.isLight) resolvedAccent.copy(alpha = 0.13f) else resolvedAccent.copy(alpha = 0.20f)
    } else {
        palette.glassFillTop
    }
    val bottomFill = if (highlighted) {
        if (palette.isLight) resolvedAccent.copy(alpha = 0.06f) else resolvedAccent.copy(alpha = 0.08f)
    } else {
        palette.glassFillBottom
    }

    val clickableModifier = if (onClick != null) {
        Modifier.clickable(onClick = onClick)
    } else {
        Modifier
    }

    Box(
        modifier = modifier
            .shadow(
                elevation = if (palette.isLight) 16.dp else 14.dp,
                shape = shape,
                ambientColor = palette.glassOuterShadow,
                spotColor = if (highlighted) resolvedAccent.copy(alpha = 0.28f) else palette.glassOuterShadow
            )
            .clip(shape)
            .background(
                brush = Brush.linearGradient(
                    colors = listOf(topFill, palette.glassFillMid, bottomFill),
                    start = Offset(0f, 0f),
                    end = Offset(900f, 1100f)
                )
            )
            .drawBehind {
                val r = cornerRadius.toPx()
                // Molded optical inner bevel depth (characteristic Liquid Glass droplet lip)
                drawRoundRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(
                            Color.White.copy(alpha = if (palette.isLight) 0.55f else 0.16f),
                            Color.Transparent,
                            palette.glassInnerDepth
                        )
                    ),
                    cornerRadius = CornerRadius(r, r),
                    style = Stroke(width = 4.dp.toPx())
                )
                // Inner soft side wall reflection
                drawRoundRect(
                    brush = Brush.horizontalGradient(
                        colors = listOf(
                            Color.White.copy(alpha = if (palette.isLight) 0.42f else 0.12f),
                            Color.Transparent,
                            palette.glassInnerDepth.copy(alpha = 0.12f)
                        )
                    ),
                    cornerRadius = CornerRadius(r, r),
                    style = Stroke(width = 2.5.dp.toPx())
                )
            }
            .border(
                width = 1.2.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        if (highlighted && !palette.isLight) resolvedAccent.copy(alpha = 0.72f) else palette.glassRimBright,
                        palette.glassRimMid,
                        if (highlighted) resolvedAccent.copy(alpha = 0.55f) else palette.glassRimBounce
                    ),
                    start = Offset(0f, 0f),
                    end = Offset(800f, 900f)
                ),
                shape = shape
            )
            .then(clickableModifier)
    ) {
        // Curved optical top specular glare
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(22.dp)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(
                            Color.White.copy(alpha = if (palette.isLight) 0.36f else 0.12f),
                            Color.Transparent
                        )
                    )
                )
        )
        Box(
            modifier = Modifier.padding(contentPadding),
            content = content
        )
    }
}

@Composable
fun LiquidGlassPill(
    text: String,
    accentColor: Color,
    modifier: Modifier = Modifier,
    leadingIcon: ImageVector? = null,
    onClick: (() -> Unit)? = null
) {
    val palette = LocalGlassPalette.current
    val shape = RoundedCornerShape(50)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
        modifier = modifier
            .shadow(
                elevation = if (palette.isLight) 6.dp else 4.dp,
                shape = shape,
                ambientColor = palette.glassOuterShadow,
                spotColor = palette.glassOuterShadow
            )
            .clip(shape)
            .background(
                Brush.linearGradient(
                    colors = listOf(
                        accentColor.copy(alpha = if (palette.isLight) 0.16f else 0.22f),
                        if (palette.isLight) Color.White.copy(alpha = 0.45f) else accentColor.copy(alpha = 0.08f)
                    )
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        palette.glassRimBright,
                        accentColor.copy(alpha = 0.48f)
                    )
                ),
                shape = shape
            )
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        if (leadingIcon != null) {
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = accentColor,
                modifier = Modifier.size(14.dp)
            )
            Spacer(Modifier.width(6.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            color = if (palette.isLight) palette.textPrimary else palette.textPrimary
        )
    }
}

@Composable
fun LiquidGlassButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accentColor: Color? = null,
    leadingIcon: ImageVector? = null,
    filled: Boolean = true
) {
    val palette = LocalGlassPalette.current
    val resolvedAccent = accentColor ?: palette.accentCyan
    val shape = RoundedCornerShape(50)
    val contentColor = if (filled) Color.White else palette.textPrimary

    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
        modifier = modifier
            .shadow(
                elevation = if (filled) 16.dp else 8.dp,
                shape = shape,
                ambientColor = resolvedAccent.copy(alpha = 0.30f),
                spotColor = resolvedAccent.copy(alpha = 0.35f)
            )
            .clip(shape)
            .background(
                brush = if (filled) {
                    Brush.linearGradient(
                        colors = listOf(
                            resolvedAccent.copy(alpha = 0.94f),
                            palette.accentIndigo.copy(alpha = 0.86f)
                        )
                    )
                } else {
                    Brush.linearGradient(
                        colors = listOf(
                            palette.glassFillTop,
                            palette.glassFillBottom
                        )
                    )
                }
            )
            .border(
                width = 1.2.dp,
                brush = Brush.linearGradient(
                    colors = listOf(
                        Color.White.copy(alpha = if (filled) 0.72f else 0.85f),
                        resolvedAccent.copy(alpha = 0.42f)
                    )
                ),
                shape = shape
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 20.dp, vertical = 14.dp)
    ) {
        if (leadingIcon != null) {
            Icon(
                imageVector = leadingIcon,
                contentDescription = null,
                tint = contentColor,
                modifier = Modifier.size(18.dp)
            )
            Spacer(Modifier.width(8.dp))
        }
        Text(
            text = text,
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = contentColor
        )
    }
}

@Composable
fun CyShieldWordmark(
    fontSize: TextUnit = 26.sp,
    showMakerBadge: Boolean = true,
    horizontalAlignment: Alignment.Horizontal = Alignment.CenterHorizontally
) {
    val palette = LocalGlassPalette.current
    Column(horizontalAlignment = horizontalAlignment) {
        if (showMakerBadge) {
            Text(
                text = "CISHYA",
                style = MaterialTheme.typography.labelSmall.copy(
                    letterSpacing = 3.2.sp,
                    fontWeight = FontWeight.Bold
                ),
                color = palette.accentAqua
            )
            Spacer(Modifier.height(2.dp))
        }
        Text(
            text = buildAnnotatedString {
                withStyle(SpanStyle(color = palette.textPrimary, fontWeight = FontWeight.SemiBold)) {
                    append("cy")
                }
                withStyle(
                    SpanStyle(
                        brush = Brush.linearGradient(
                            listOf(palette.accentAqua, palette.accentCyan, palette.accentIndigo)
                        ),
                        fontWeight = FontWeight.ExtraBold
                    )
                ) {
                    append("SH")
                }
                withStyle(SpanStyle(color = palette.textPrimary.copy(alpha = 0.88f), fontWeight = FontWeight.SemiBold)) {
                    append("ield")
                }
            },
            fontSize = fontSize,
            letterSpacing = (-0.4).sp
        )
    }
}

@Composable
fun CyShieldEmblem(
    state: EmblemState,
    size: Dp = 116.dp,
    animatePulse: Boolean = true,
    modifier: Modifier = Modifier
) {
    val palette = LocalGlassPalette.current
    val infinite = rememberInfiniteTransition(label = "emblem_pulse")
    val pulse by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "pulse_wave"
    )

    val coreColor by animateColorAsState(
        targetValue = when (state) {
            EmblemState.PROTECTED -> palette.accentCyan
            EmblemState.DANGER -> palette.accentCrimson
            EmblemState.STANDBY -> palette.textMuted
        },
        animationSpec = tween(500),
        label = "emblem_core"
    )

    val secondaryColor by animateColorAsState(
        targetValue = when (state) {
            EmblemState.PROTECTED -> palette.accentIndigo
            EmblemState.DANGER -> palette.accentAmber
            EmblemState.STANDBY -> palette.textSecondary
        },
        animationSpec = tween(500),
        label = "emblem_secondary"
    )

    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier.size(size)
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = this.size.width
            val h = this.size.height
            val cx = w / 2f
            val cy = h / 2f

            if (animatePulse && state != EmblemState.STANDBY) {
                val r1 = (w * 0.34f) + (w * 0.16f * pulse)
                drawCircle(
                    color = coreColor.copy(alpha = (1f - pulse) * 0.34f),
                    radius = r1,
                    center = Offset(cx, cy),
                    style = Stroke(width = 2.6f)
                )
            }

            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(coreColor.copy(alpha = 0.24f), Color.Transparent),
                    center = Offset(cx, cy),
                    radius = w * 0.48f
                ),
                radius = w * 0.48f,
                center = Offset(cx, cy)
            )

            val outer = Path().apply {
                moveTo(cx, h * 0.12f)
                lineTo(w * 0.82f, h * 0.25f)
                lineTo(w * 0.82f, h * 0.50f)
                cubicTo(w * 0.82f, h * 0.71f, w * 0.68f, h * 0.84f, cx, h * 0.90f)
                cubicTo(w * 0.32f, h * 0.84f, w * 0.18f, h * 0.71f, w * 0.18f, h * 0.50f)
                lineTo(w * 0.18f, h * 0.25f)
                close()
            }

            drawPath(
                path = outer,
                brush = Brush.linearGradient(
                    colors = listOf(
                        Color.White.copy(alpha = if (palette.isLight) 0.72f else 0.22f),
                        coreColor.copy(alpha = 0.22f),
                        secondaryColor.copy(alpha = 0.26f)
                    ),
                    start = Offset(w * 0.18f, h * 0.12f),
                    end = Offset(w * 0.82f, h * 0.90f)
                )
            )

            drawPath(
                path = outer,
                brush = Brush.linearGradient(
                    colors = listOf(
                        Color.White.copy(alpha = 0.92f),
                        coreColor.copy(alpha = 0.88f),
                        secondaryColor.copy(alpha = 0.72f)
                    ),
                    start = Offset(w * 0.18f, h * 0.12f),
                    end = Offset(w * 0.82f, h * 0.90f)
                ),
                style = Stroke(width = w * 0.032f, join = StrokeJoin.Round)
            )

            val facet = Path().apply {
                moveTo(cx, h * 0.16f)
                lineTo(w * 0.76f, h * 0.27f)
                lineTo(w * 0.76f, h * 0.44f)
                lineTo(w * 0.24f, h * 0.52f)
                lineTo(w * 0.24f, h * 0.27f)
                close()
            }
            drawPath(
                path = facet,
                brush = Brush.verticalGradient(
                    colors = listOf(
                        Color.White.copy(alpha = if (palette.isLight) 0.42f else 0.22f),
                        Color.Transparent
                    )
                )
            )

            val inner = Path().apply {
                moveTo(cx, h * 0.25f)
                lineTo(w * 0.70f, h * 0.34f)
                lineTo(w * 0.70f, h * 0.51f)
                cubicTo(w * 0.70f, h * 0.65f, w * 0.61f, h * 0.74f, cx, h * 0.79f)
                cubicTo(w * 0.39f, h * 0.74f, w * 0.30f, h * 0.65f, w * 0.30f, h * 0.51f)
                lineTo(w * 0.30f, h * 0.34f)
                close()
            }
            drawPath(path = inner, color = coreColor.copy(alpha = 0.18f))
            drawPath(
                path = inner,
                color = coreColor.copy(alpha = 0.55f),
                style = Stroke(width = w * 0.016f, join = StrokeJoin.Round)
            )

            val glyphColor = when {
                state == EmblemState.DANGER -> Color.White
                palette.isLight && state == EmblemState.PROTECTED -> coreColor
                state == EmblemState.PROTECTED -> Color(0xFFA5F3FC)
                else -> palette.textSecondary
            }

            if (state == EmblemState.DANGER) {
                drawLine(
                    color = glyphColor,
                    start = Offset(cx, h * 0.40f),
                    end = Offset(cx, h * 0.56f),
                    strokeWidth = w * 0.055f,
                    cap = StrokeCap.Round
                )
                drawCircle(
                    color = glyphColor,
                    radius = w * 0.032f,
                    center = Offset(cx, h * 0.65f)
                )
            } else {
                val glyph = Path().apply {
                    moveTo(w * 0.39f, h * 0.52f)
                    lineTo(w * 0.47f, h * 0.60f)
                    lineTo(w * 0.63f, h * 0.43f)
                }
                drawPath(
                    path = glyph,
                    color = glyphColor,
                    style = Stroke(
                        width = w * 0.055f,
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round
                    )
                )
            }
        }
    }
}

data class DockNavItem(
    val route: String,
    val label: String,
    val icon: ImageVector,
    val badgeCount: Int = 0
)

@Composable
fun LiquidGlassFloatingDock(
    items: List<DockNavItem>,
    selectedRoute: String,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val palette = LocalGlassPalette.current
    val shape = RoundedCornerShape(34.dp)

    Box(
        modifier = modifier
            .fillMaxWidth()
            .background(
                Brush.verticalGradient(
                    colors = listOf(
                        Color.Transparent,
                        palette.bgMid.copy(alpha = 0.78f),
                        palette.bgBottom.copy(alpha = 0.96f)
                    )
                )
            )
            .padding(horizontal = 14.dp, vertical = 10.dp)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .shadow(22.dp, shape, ambientColor = palette.glassOuterShadow, spotColor = palette.glassOuterShadow)
                .clip(shape)
        ) {
            // Frosted blur backing layer inside the dock capsule
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .blur(22.dp)
                    .background(
                        Brush.linearGradient(
                            colors = listOf(
                                palette.dockFillTop,
                                palette.bgMid.copy(alpha = 0.92f),
                                palette.dockFillBottom
                            )
                        )
                    )
            )
            // Optical beveled rim + specular sheen
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .drawBehind {
                        val r = 34.dp.toPx()
                        drawRoundRect(
                            brush = Brush.verticalGradient(
                                colors = listOf(
                                    Color.White.copy(alpha = if (palette.isLight) 0.65f else 0.22f),
                                    Color.Transparent,
                                    palette.glassInnerDepth
                                )
                            ),
                            cornerRadius = CornerRadius(r, r),
                            style = Stroke(width = 3.5.dp.toPx())
                        )
                    }
                    .border(
                        width = 1.2.dp,
                        brush = Brush.linearGradient(
                            colors = listOf(palette.glassRimBright, palette.glassRimMid, palette.glassRimBounce)
                        ),
                        shape = shape
                    )
            )

            Row(
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 6.dp)
            ) {
                for (item in items) {
                    val selected = item.route == selectedRoute
                    val interactionSource = remember { MutableInteractionSource() }
                    val pillShape = RoundedCornerShape(26.dp)

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center,
                        modifier = Modifier
                            .weight(if (selected) 1.35f else 0.9f)
                            .clip(pillShape)
                            .then(
                                if (selected) {
                                    Modifier
                                        .background(
                                            Brush.linearGradient(
                                                colors = listOf(
                                                    palette.accentCyan.copy(alpha = if (palette.isLight) 0.24f else 0.34f),
                                                    Color.White.copy(alpha = if (palette.isLight) 0.65f else 0.14f)
                                                )
                                            )
                                        )
                                        .border(
                                            width = 1.dp,
                                            color = palette.glassRimBright,
                                            shape = pillShape
                                        )
                                } else {
                                    Modifier
                                }
                            )
                            .clickable(
                                interactionSource = interactionSource,
                                indication = null,
                                onClick = { onSelect(item.route) }
                            )
                            .padding(vertical = 10.dp, horizontal = 6.dp)
                    ) {
                        Box {
                            Icon(
                                imageVector = item.icon,
                                contentDescription = item.label,
                                tint = if (selected) palette.accentCyan else palette.textSecondary,
                                modifier = Modifier.size(19.dp)
                            )
                            if (item.badgeCount > 0) {
                                Box(
                                    modifier = Modifier
                                        .align(Alignment.TopEnd)
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(palette.accentCrimson)
                                )
                            }
                        }
                        if (selected) {
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = item.label,
                                style = MaterialTheme.typography.labelMedium,
                                color = palette.textPrimary,
                                maxLines = 1
                            )
                        }
                    }
                }
            }
        }
    }
}
