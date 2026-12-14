package com.cishya.cyshield.ui.theme

import androidx.compose.ui.graphics.Color

enum class GlassThemeMode(val label: String) {
    FROST("Frost Glass"),
    OBSIDIAN("Obsidian Glass")
}

data class CyGlassPalette(
    val isLight: Boolean,
    val bgTop: Color,
    val bgMid: Color,
    val bgBottom: Color,
    val orbPrimary: Color,
    val orbSecondary: Color,
    val orbTertiary: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val accentCyan: Color,
    val accentAqua: Color,
    val accentIndigo: Color,
    val accentEmerald: Color,
    val accentAmber: Color,
    val accentCrimson: Color,
    val glassFillTop: Color,
    val glassFillMid: Color,
    val glassFillBottom: Color,
    val glassRimBright: Color,
    val glassRimMid: Color,
    val glassRimBounce: Color,
    val glassInnerDepth: Color,
    val glassOuterShadow: Color,
    val dockFillTop: Color,
    val dockFillBottom: Color,
    val inputFill: Color,
    val inputBorder: Color
)

val FrostGlassPalette = CyGlassPalette(
    isLight = true,
    bgTop = Color(0xFFDCE4EE),
    bgMid = Color(0xFFBAC6D7),
    bgBottom = Color(0xFF9AA9BF),
    orbPrimary = Color(0x55FFFFFF),
    orbSecondary = Color(0x407DD3FC),
    orbTertiary = Color(0x3693C5FD),
    textPrimary = Color(0xFF0F172A),
    textSecondary = Color(0xFF334155),
    textMuted = Color(0xFF52627A),
    accentCyan = Color(0xFF0284C7),
    accentAqua = Color(0xFF0891B2),
    accentIndigo = Color(0xFF4F46E5),
    accentEmerald = Color(0xFF059669),
    accentAmber = Color(0xFFD97706),
    accentCrimson = Color(0xFFE11D48),
    glassFillTop = Color(0x66FFFFFF),
    glassFillMid = Color(0x28F8FAFC),
    glassFillBottom = Color(0x4AFFFFFF),
    glassRimBright = Color(0xE6FFFFFF),
    glassRimMid = Color(0x38FFFFFF),
    glassRimBounce = Color(0xB8FFFFFF),
    glassInnerDepth = Color(0x22263854),
    glassOuterShadow = Color(0x2E1A2A42),
    dockFillTop = Color(0xEDF4F7FC),
    dockFillBottom = Color(0xDCE4ECF7),
    inputFill = Color(0x52FFFFFF),
    inputBorder = Color(0x88FFFFFF)
)

val ObsidianGlassPalette = CyGlassPalette(
    isLight = false,
    bgTop = Color(0xFF050914),
    bgMid = Color(0xFF0A1428),
    bgBottom = Color(0xFF0E1B36),
    orbPrimary = Color(0x4522D3EE),
    orbSecondary = Color(0x3E6366F1),
    orbTertiary = Color(0x3034D399),
    textPrimary = Color(0xFFF8FAFC),
    textSecondary = Color(0xFF94A3B8),
    textMuted = Color(0xFF64748B),
    accentCyan = Color(0xFF38BDF8),
    accentAqua = Color(0xFF22D3EE),
    accentIndigo = Color(0xFF818CF8),
    accentEmerald = Color(0xFF34D399),
    accentAmber = Color(0xFFFBBF24),
    accentCrimson = Color(0xFFFB7185),
    glassFillTop = Color(0x2CFFFFFF),
    glassFillMid = Color(0x140E1C36),
    glassFillBottom = Color(0x1EFFFFFF),
    glassRimBright = Color(0x7AFFFFFF),
    glassRimMid = Color(0x1AFFFFFF),
    glassRimBounce = Color(0x48FFFFFF),
    glassInnerDepth = Color(0x38000000),
    glassOuterShadow = Color(0x55000000),
    dockFillTop = Color(0xF00E1A30),
    dockFillBottom = Color(0xE4071021),
    inputFill = Color(0x40000000),
    inputBorder = Color(0x32FFFFFF)
)

// Static compatibility aliases
val CyAbyss = Color(0xFF050914)
val CyCyan = Color(0xFF0284C7)
val CyAqua = Color(0xFF0891B2)
val CyIndigo = Color(0xFF4F46E5)
val CyEmerald = Color(0xFF059669)
val CyAmber = Color(0xFFD97706)
val CyCrimson = Color(0xFFE11D48)
