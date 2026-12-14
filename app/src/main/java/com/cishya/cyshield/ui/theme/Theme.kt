package com.cishya.cyshield.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

val LocalGlassPalette = staticCompositionLocalOf { FrostGlassPalette }

@Composable
fun CyShieldTheme(
    themeMode: GlassThemeMode = GlassThemeMode.FROST,
    content: @Composable () -> Unit
) {
    val palette = when (themeMode) {
        GlassThemeMode.FROST -> FrostGlassPalette
        GlassThemeMode.OBSIDIAN -> ObsidianGlassPalette
    }

    val colorScheme = if (palette.isLight) {
        lightColorScheme(
            primary = palette.accentCyan,
            onPrimary = Color.White,
            secondary = palette.accentIndigo,
            onSecondary = Color.White,
            tertiary = palette.accentEmerald,
            background = palette.bgMid,
            onBackground = palette.textPrimary,
            surface = palette.bgTop,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgBottom,
            onSurfaceVariant = palette.textSecondary,
            error = palette.accentCrimson,
            onError = Color.White
        )
    } else {
        darkColorScheme(
            primary = palette.accentCyan,
            onPrimary = CyAbyss,
            secondary = palette.accentIndigo,
            onSecondary = palette.textPrimary,
            tertiary = palette.accentEmerald,
            background = palette.bgTop,
            onBackground = palette.textPrimary,
            surface = palette.bgMid,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgBottom,
            onSurfaceVariant = palette.textSecondary,
            error = palette.accentCrimson,
            onError = CyAbyss
        )
    }

    CompositionLocalProvider(LocalGlassPalette provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = CyShieldTypography,
            content = content
        )
    }
}
