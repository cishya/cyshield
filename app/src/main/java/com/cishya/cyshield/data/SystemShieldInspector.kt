package com.cishya.cyshield.data

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.cishya.cyshield.data.model.SystemShieldStatus

object SystemShieldInspector {

    private const val ACCESSIBILITY_CLASS = "com.cishya.cyshield.service.CyShieldAccessibilityService"
    private const val NOTIFICATION_LISTENER_CLASS = "com.cishya.cyshield.service.CyShieldNotificationListenerService"

    fun inspect(context: Context): SystemShieldStatus {
        val notificationsGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            NotificationManagerCompat.from(context).areNotificationsEnabled()
        }

        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val batteryIgnored = pm?.isIgnoringBatteryOptimizations(context.packageName) == true

        val hasA11yComponent = hasServiceComponent(context, ACCESSIBILITY_CLASS)
        val hasNotifComponent = hasServiceComponent(context, NOTIFICATION_LISTENER_CLASS)

        val accessibilityEnabled = hasA11yComponent && isAccessibilityServiceEnabled(context)
        val notificationListenerEnabled = hasNotifComponent &&
            NotificationManagerCompat.getEnabledListenerPackages(context).contains(context.packageName)

        val allFilesGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.READ_EXTERNAL_STORAGE
            ) == PackageManager.PERMISSION_GRANTED
        }

        val vpnPrepared = runCatching { VpnService.prepare(context) == null }.getOrDefault(false)

        val probeIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        val resolvedDefault = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.resolveActivity(
                probeIntent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.resolveActivity(probeIntent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        val defaultLinkActive = resolvedDefault?.activityInfo?.packageName == context.packageName

        return SystemShieldStatus(
            notificationsGranted = notificationsGranted,
            batteryOptimizationIgnored = batteryIgnored,
            accessibilityGuardEnabled = accessibilityEnabled,
            notificationListenerEnabled = notificationListenerEnabled,
            hasAccessibilityCapability = hasA11yComponent,
            hasNotificationListenerCapability = hasNotifComponent,
            hasAllFilesAccess = allFilesGranted,
            vpnPermissionPrepared = vpnPrepared,
            defaultLinkHandlerActive = defaultLinkActive
        )
    }

    private fun hasServiceComponent(context: Context, className: String): Boolean {
        return try {
            val component = ComponentName(context.packageName, className)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getServiceInfo(component, PackageManager.ComponentInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getServiceInfo(component, 0)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun isAccessibilityServiceEnabled(context: Context): Boolean {
        val enabledServices = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return false

        val expectedComponent = ComponentName(context.packageName, ACCESSIBILITY_CLASS).flattenToString()
        val shortComponent = "${context.packageName}/CyShieldAccessibilityService"
        return enabledServices.split(':').any {
            it.equals(expectedComponent, ignoreCase = true) ||
                it.equals(shortComponent, ignoreCase = true) ||
                it.contains(ACCESSIBILITY_CLASS, ignoreCase = true)
        }
    }
}
