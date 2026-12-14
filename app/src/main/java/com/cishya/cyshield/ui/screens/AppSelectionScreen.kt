package com.cishya.cyshield.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DoneAll
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.cishya.cyshield.data.model.AppGuardFlags
import com.cishya.cyshield.data.model.ProtectedApp
import com.cishya.cyshield.ui.AppFilterTab
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidGlassPill
import com.cishya.cyshield.ui.theme.LocalGlassPalette

@Composable
fun AppSelectionScreen(
    apps: List<ProtectedApp>,
    protectedCount: Int,
    searchQuery: String,
    selectedFilter: AppFilterTab,
    onSearchQueryChange: (String) -> Unit,
    onFilterSelect: (AppFilterTab) -> Unit,
    onProtectAllMessengers: () -> Unit,
    onToggleApp: (packageName: String, enabled: Boolean) -> Unit,
    onUpdateFlags: (packageName: String, flags: AppGuardFlags) -> Unit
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
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "App Shield Selection",
                    style = MaterialTheme.typography.headlineMedium,
                    color = palette.textPrimary
                )
                Text(
                    text = "$protectedCount apps guarded against hijack & sus links",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textSecondary
                )
            }
            Spacer(Modifier.width(8.dp))
            LiquidGlassPill(
                text = "Arm Messengers",
                accentColor = palette.accentCyan,
                leadingIcon = Icons.Rounded.DoneAll,
                onClick = onProtectAllMessengers
            )
        }

        Spacer(Modifier.height(12.dp))

        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(palette.inputFill)
                .border(1.dp, palette.inputBorder, RoundedCornerShape(20.dp))
                .padding(horizontal = 14.dp, vertical = 11.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Search,
                contentDescription = null,
                tint = palette.textSecondary,
                modifier = Modifier.size(18.dp)
            )
            Spacer(Modifier.width(10.dp))
            Box(modifier = Modifier.weight(1f)) {
                if (searchQuery.isEmpty()) {
                    Text(
                        text = "Search Telegram, Discord, Chrome, or package...",
                        style = MaterialTheme.typography.bodyMedium,
                        color = palette.textMuted
                    )
                }
                BasicTextField(
                    value = searchQuery,
                    onValueChange = onSearchQueryChange,
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(color = palette.textPrimary),
                    cursorBrush = SolidColor(palette.accentCyan),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        Spacer(Modifier.height(10.dp))

        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
        ) {
            for (tab in AppFilterTab.entries) {
                val selected = tab == selectedFilter
                Text(
                    text = tab.label,
                    style = MaterialTheme.typography.labelMedium,
                    color = if (selected) Color.White else palette.textPrimary,
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(
                            if (selected) {
                                Brush.horizontalGradient(listOf(palette.accentAqua, palette.accentCyan))
                            } else {
                                Brush.horizontalGradient(listOf(palette.inputFill, palette.inputFill))
                            }
                        )
                        .border(
                            1.dp,
                            if (selected) palette.accentCyan else palette.inputBorder,
                            RoundedCornerShape(50)
                        )
                        .clickable { onFilterSelect(tab) }
                        .padding(horizontal = 14.dp, vertical = 7.dp)
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        LazyColumn(
            verticalArrangement = Arrangement.spacedBy(10.dp),
            contentPadding = PaddingValues(bottom = 104.dp),
            modifier = Modifier.fillMaxSize()
        ) {
            items(apps, key = { it.packageName }) { app ->
                AppGuardCard(
                    app = app,
                    onToggle = { enabled -> onToggleApp(app.packageName, enabled) },
                    onUpdateFlags = { flags -> onUpdateFlags(app.packageName, flags) }
                )
            }
        }
    }
}

@Composable
private fun AppGuardCard(
    app: ProtectedApp,
    onToggle: (Boolean) -> Unit,
    onUpdateFlags: (AppGuardFlags) -> Unit
) {
    val palette = LocalGlassPalette.current
    var expanded by remember { mutableStateOf(false) }

    LiquidGlassCard(
        cornerRadius = 24.dp,
        highlighted = app.isProtected,
        accentColor = if (app.isProtected) palette.accentCyan else palette.accentIndigo,
        contentPadding = PaddingValues(14.dp),
        onClick = { expanded = !expanded },
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                AppIconBadge(
                    packageName = app.packageName,
                    appName = app.appName,
                    isInstalled = app.isInstalled,
                    isProtected = app.isProtected
                )

                Spacer(Modifier.width(12.dp))

                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = app.appName,
                            style = MaterialTheme.typography.titleMedium,
                            color = palette.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = if (app.isInstalled) "Installed" else "Profile",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (app.isInstalled) palette.accentEmerald else palette.textMuted,
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(
                                    if (app.isInstalled) palette.accentEmerald.copy(alpha = 0.14f)
                                    else palette.inputFill
                                )
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }

                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = app.threatFocus,
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.textSecondary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                Spacer(Modifier.width(8.dp))

                Column(horizontalAlignment = Alignment.End) {
                    Switch(
                        checked = app.isProtected,
                        onCheckedChange = onToggle,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = palette.accentCyan,
                            uncheckedThumbColor = palette.textSecondary,
                            uncheckedTrackColor = palette.inputFill
                        )
                    )
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null,
                        tint = palette.textMuted,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 10.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(palette.inputFill)
                        .border(1.dp, palette.inputBorder, RoundedCornerShape(16.dp))
                        .padding(10.dp)
                ) {
                    Text(
                        text = "PER-APP GUARD MODULES (${app.packageName})",
                        style = MaterialTheme.typography.labelSmall,
                        color = palette.accentCyan
                    )
                    Spacer(Modifier.height(6.dp))
                    GuardFlagRow(
                        label = "Block suspicious outbound links",
                        checked = app.guardFlags.linkGuard,
                        onCheckedChange = {
                            onUpdateFlags(app.guardFlags.copy(linkGuard = it))
                        }
                    )
                    GuardFlagRow(
                        label = "In-app screen & hijack prompt watch",
                        checked = app.guardFlags.screenWatch,
                        onCheckedChange = {
                            onUpdateFlags(app.guardFlags.copy(screenWatch = it))
                        }
                    )
                    GuardFlagRow(
                        label = "Scan incoming notification links",
                        checked = app.guardFlags.notificationScan,
                        onCheckedChange = {
                            onUpdateFlags(app.guardFlags.copy(notificationScan = it))
                        }
                    )
                    GuardFlagRow(
                        label = "Route app DNS through local firewall",
                        checked = app.guardFlags.dnsFilter,
                        onCheckedChange = {
                            onUpdateFlags(app.guardFlags.copy(dnsFilter = it))
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun GuardFlagRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val palette = LocalGlassPalette.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 2.dp)
    ) {
        Checkbox(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = CheckboxDefaults.colors(
                checkedColor = palette.accentCyan,
                uncheckedColor = palette.textMuted,
                checkmarkColor = Color.White
            )
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = palette.textPrimary
        )
    }
}

@Composable
private fun AppIconBadge(
    packageName: String,
    appName: String,
    isInstalled: Boolean,
    isProtected: Boolean
) {
    val palette = LocalGlassPalette.current
    val context = LocalContext.current
    val bitmap: ImageBitmap? = remember(packageName, isInstalled) {
        if (!isInstalled) null
        else runCatching {
            val drawable = context.packageManager.getApplicationIcon(packageName)
            drawableToBitmap(drawable).asImageBitmap()
        }.getOrNull()
    }

    if (bitmap != null) {
        Image(
            bitmap = bitmap,
            contentDescription = appName,
            modifier = Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(14.dp))
                .border(
                    1.dp,
                    if (isProtected) palette.accentCyan.copy(alpha = 0.65f) else palette.inputBorder,
                    RoundedCornerShape(14.dp)
                )
        )
    } else {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(44.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(
                    Brush.linearGradient(
                        listOf(
                            if (isProtected) palette.accentCyan.copy(alpha = 0.24f) else palette.inputFill,
                            palette.accentIndigo.copy(alpha = 0.20f)
                        )
                    )
                )
                .border(
                    1.dp,
                    if (isProtected) palette.accentCyan.copy(alpha = 0.65f) else palette.inputBorder,
                    RoundedCornerShape(14.dp)
                )
        ) {
            val initials = appName.trim().take(2).uppercase()
            if (initials.isNotEmpty()) {
                Text(
                    text = initials,
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = palette.textPrimary
                )
            } else {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = palette.accentCyan,
                    modifier = Modifier.size(20.dp)
                )
            }
        }
    }
}

private fun drawableToBitmap(drawable: Drawable): Bitmap {
    if (drawable is BitmapDrawable && drawable.bitmap != null) {
        return drawable.bitmap
    }
    val w = drawable.intrinsicWidth.coerceAtLeast(96)
    val h = drawable.intrinsicHeight.coerceAtLeast(96)
    val bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)
    drawable.setBounds(0, 0, canvas.width, canvas.height)
    drawable.draw(canvas)
    return bitmap
}
