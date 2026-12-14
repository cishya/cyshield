package com.cishya.cyshield.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.cishya.cyshield.MainActivity
import com.cishya.cyshield.R
import com.cishya.cyshield.core.threat.ThreatEvent
import com.cishya.cyshield.ui.guard.ThreatBlockedActivity

object CyShieldNotificationHelper {

    const val PROTECTION_CHANNEL_ID = "cyshield_protection_channel"
    const val THREAT_ALERT_CHANNEL_ID = "cyshield_threat_channel"
    const val PROTECTION_NOTIFICATION_ID = 7001

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val protectionChannel = NotificationChannel(
            PROTECTION_CHANNEL_ID,
            context.getString(R.string.fgs_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = context.getString(R.string.fgs_channel_desc)
            setShowBadge(false)
        }

        val threatChannel = NotificationChannel(
            THREAT_ALERT_CHANNEL_ID,
            context.getString(R.string.alert_channel_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.alert_channel_desc)
            enableVibration(true)
        }

        manager.createNotificationChannel(protectionChannel)
        manager.createNotificationChannel(threatChannel)
    }

    fun buildProtectionNotification(
        context: Context,
        dnsActive: Boolean
    ): Notification {
        ensureChannels(context)

        val openAppIntent = PendingIntent.getActivity(
            context,
            101,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val pauseIntent = PendingIntent.getService(
            context,
            102,
            Intent(context, CyShieldProtectionService::class.java).apply {
                action = CyShieldProtectionService.ACTION_STOP_SHIELD
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val body = if (dnsActive) {
            "Real-time link, hardware & DNS protection is active"
        } else {
            "Real-time protection is active"
        }

        return NotificationCompat.Builder(context, PROTECTION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle("cishya cySHield")
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openAppIntent)
            .addAction(0, "Pause", pauseIntent)
            .build()
    }

    fun postThreatBlockedNotification(context: Context, event: ThreatEvent) {
        ensureChannels(context)
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val detailIntent = ThreatBlockedActivity.createIntent(
            context = context,
            sourceAppName = event.sourceAppName,
            sourcePackage = event.sourceAppPackage,
            channel = event.channel,
            targetUrl = event.target,
            assessment = event.assessment
        )
        val pendingIntent = PendingIntent.getActivity(
            context,
            event.id.hashCode(),
            detailIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val title = "Blocked ${event.assessment.category.label}"
        val text = "Intercepted in ${event.sourceAppName}: ${event.defangedTarget}"

        val notification = NotificationCompat.Builder(context, THREAT_ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(pendingIntent)
            .build()

        manager.notify((System.currentTimeMillis() and 0x7FFFFFFF).toInt(), notification)
    }
}
