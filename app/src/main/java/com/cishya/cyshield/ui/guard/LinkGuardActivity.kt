package com.cishya.cyshield.ui.guard

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import com.cishya.cyshield.core.threat.RecommendedAction
import com.cishya.cyshield.core.threat.ThreatAnalyzer
import com.cishya.cyshield.data.ProtectionRepository
import com.cishya.cyshield.service.CyShieldNotificationHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Intercepts ACTION_VIEW (http/https) and ACTION_SEND (shared text/links) intents
 * even when CyShield's main UI is closed. Evaluates links immediately; blocks
 * phishing/hijack URLs or forwards clean ones to the user's preferred browser.
 */
class LinkGuardActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val action = intent?.action
        val sourcePkg = resolveCallingAppPackage()
        val repo = ProtectionRepository.getInstance(applicationContext)

        if (action == Intent.ACTION_SEND) {
            val sharedText = intent?.getStringExtra(Intent.EXTRA_TEXT).orEmpty().trim()
            if (sharedText.isBlank()) {
                finish()
                return
            }
            handleSharedMessageScan(repo, sourcePkg, sharedText)
            return
        }

        val uri = intent?.data
        val rawUrl = uri?.toString().orEmpty()
        if (rawUrl.isBlank()) {
            finish()
            return
        }

        CoroutineScope(Dispatchers.Main).launch {
            val snap = repo.currentSnapshotSync()
            val sourceName = if (sourcePkg.isNotBlank()) repo.resolveAppName(sourcePkg) else "External App"

            if (!snap.config.isProtectionActive) {
                forwardToExternalBrowser(uri!!)
                finish()
                return@launch
            }

            val assessment = ThreatAnalyzer.analyzeUrl(rawUrl)
            val customHostBlocked = repo.isHostCustomBlocked(assessment.normalizedHost)
            val shouldBlock = customHostBlocked ||
                assessment.recommendedAction == RecommendedAction.BLOCK ||
                ((snap.config.strictMode || snap.config.godTierMode) && assessment.recommendedAction == RecommendedAction.WARN) ||
                (snap.config.scanShorteners && assessment.recommendedAction == RecommendedAction.WARN)

            if (shouldBlock) {
                val event = repo.recordInspection(
                    assessment = assessment,
                    sourcePackage = sourcePkg.ifBlank { "external.link" },
                    sourceAppName = sourceName,
                    channel = "Link Guard",
                    wasBlocked = true
                )
                if (event != null) {
                    CyShieldNotificationHelper.postThreatBlockedNotification(applicationContext, event)
                }
                startActivity(
                    ThreatBlockedActivity.createIntent(
                        context = this@LinkGuardActivity,
                        sourceAppName = sourceName,
                        sourcePackage = sourcePkg,
                        channel = "Link Guard",
                        targetUrl = rawUrl,
                        assessment = assessment,
                        allowBypass = true
                    )
                )
            } else {
                repo.recordInspection(
                    assessment = assessment,
                    sourcePackage = sourcePkg.ifBlank { "external.link" },
                    sourceAppName = sourceName,
                    channel = "Link Guard",
                    wasBlocked = false
                )
                forwardToExternalBrowser(uri!!)
            }
            finish()
        }
    }

    private fun handleSharedMessageScan(
        repo: ProtectionRepository,
        sourcePkg: String,
        sharedText: String
    ) {
        CoroutineScope(Dispatchers.Main).launch {
            val snap = repo.currentSnapshotSync()
            val sourceName = if (sourcePkg.isNotBlank()) repo.resolveAppName(sourcePkg) else "Shared Message"
            val assessment = ThreatAnalyzer.analyzeText(sharedText)
            val isThreat = assessment.recommendedAction == RecommendedAction.BLOCK ||
                (snap.config.strictMode && assessment.recommendedAction == RecommendedAction.WARN) ||
                assessment.isDangerous

            val event = repo.recordInspection(
                assessment = assessment,
                sourcePackage = sourcePkg.ifBlank { "shared.text" },
                sourceAppName = sourceName,
                channel = "Share Guard",
                wasBlocked = isThreat
            )

            if (isThreat) {
                if (event != null) {
                    CyShieldNotificationHelper.postThreatBlockedNotification(applicationContext, event)
                }
                startActivity(
                    ThreatBlockedActivity.createIntent(
                        context = this@LinkGuardActivity,
                        sourceAppName = sourceName,
                        sourcePackage = sourcePkg,
                        channel = "Share Guard",
                        targetUrl = assessment.target,
                        assessment = assessment,
                        allowBypass = assessment.target.startsWith("http", ignoreCase = true)
                    )
                )
            } else {
                val firstUrl = ThreatAnalyzer.extractUrls(sharedText).firstOrNull()
                if (firstUrl != null) {
                    val normalized = if (firstUrl.contains("://")) firstUrl else "https://$firstUrl"
                    Toast.makeText(
                        applicationContext,
                        "cySHield verified safe — opening link",
                        Toast.LENGTH_SHORT
                    ).show()
                    forwardToExternalBrowser(Uri.parse(normalized))
                } else {
                    Toast.makeText(
                        applicationContext,
                        "cySHield: No phishing or malware indicators found",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
            finish()
        }
    }

    private fun resolveCallingAppPackage(): String {
        callingPackage?.let { return it }
        val ref = referrer
        if (ref != null && ref.scheme == "android-app") {
            return ref.host.orEmpty()
        }
        return ""
    }

    private fun forwardToExternalBrowser(uri: Uri) {
        val baseIntent = Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE)
        val candidates = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.queryIntentActivities(baseIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            packageManager.queryIntentActivities(baseIntent, 0)
        }

        val preferredOrder = listOf(
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.sec.android.app.sbrowser",
            "com.brave.browser",
            "com.microsoft.emmx",
            "com.opera.browser"
        )
        val nonSelf = candidates.filter { it.activityInfo.packageName != packageName }
        val chosen = nonSelf.firstOrNull { it.activityInfo.packageName in preferredOrder }
            ?: nonSelf.firstOrNull()

        if (chosen != null) {
            baseIntent.setClassName(chosen.activityInfo.packageName, chosen.activityInfo.name)
            baseIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            runCatching { startActivity(baseIntent) }
        }
    }
}
