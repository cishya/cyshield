package com.cishya.cyshield.service

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.cishya.cyshield.core.threat.RecommendedAction
import com.cishya.cyshield.core.threat.ThreatAnalyzer
import com.cishya.cyshield.data.ProtectionRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Scans incoming notifications from selected messaging & social apps strictly
 * on-device so phishing links and account-takeover lures are flagged before a tap.
 */
class CyShieldNotificationListenerService : NotificationListenerService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val item = sbn ?: return
        val pkg = item.packageName ?: return
        if (pkg == packageName || item.isOngoing) return

        val repo = ProtectionRepository.getInstance(applicationContext)
        val snap = repo.snapshot.value
        if (!snap.config.isProtectionActive) return

        val flags = repo.isPackageProtected(pkg) ?: return
        if (!flags.notificationScan) return

        val extras = item.notification?.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        val combined = "$title\n$text\n$bigText".trim()
        if (combined.isBlank()) return

        val assessment = ThreatAnalyzer.analyzeText(combined)
        val isThreat = assessment.recommendedAction == RecommendedAction.BLOCK ||
            (snap.config.strictMode && assessment.recommendedAction == RecommendedAction.WARN)

        if (isThreat || assessment.isDangerous) {
            scope.launch {
                val appName = repo.resolveAppName(pkg)
                val event = repo.recordInspection(
                    assessment = assessment,
                    sourcePackage = pkg,
                    sourceAppName = appName,
                    channel = "Notification Scan",
                    wasBlocked = isThreat
                )
                if (event != null) {
                    CyShieldNotificationHelper.postThreatBlockedNotification(applicationContext, event)
                }
            }
        }
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
