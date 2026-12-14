package com.cishya.cyshield.ui.guard

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.cishya.cyshield.core.threat.ThreatAssessment
import com.cishya.cyshield.core.threat.ThreatCategory
import com.cishya.cyshield.core.threat.ThreatVerdict
import com.cishya.cyshield.data.ProtectionRepository
import com.cishya.cyshield.ui.components.CyShieldEmblem
import com.cishya.cyshield.ui.components.EmblemState
import com.cishya.cyshield.ui.components.LiquidGlassButton
import com.cishya.cyshield.ui.components.LiquidGlassCard
import com.cishya.cyshield.ui.components.LiquidGlassPill
import com.cishya.cyshield.ui.components.LiquidMeshBackground
import com.cishya.cyshield.ui.theme.CyShieldTheme
import com.cishya.cyshield.ui.theme.LocalGlassPalette

class ThreatBlockedActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        val themeMode = ProtectionRepository.getInstance(applicationContext).snapshot.value.config.themeMode
        val sourceApp = intent.getStringExtra(EXTRA_SOURCE_APP) ?: "Protected App"
        val channel = intent.getStringExtra(EXTRA_CHANNEL) ?: "Real-Time Guard"
        val targetUrl = intent.getStringExtra(EXTRA_TARGET_URL).orEmpty()
        val defangedUrl = intent.getStringExtra(EXTRA_DEFANGED_URL) ?: targetUrl
        val categoryLabel = intent.getStringExtra(EXTRA_CATEGORY_LABEL) ?: ThreatCategory.PHISHING.label
        val verdictName = intent.getStringExtra(EXTRA_VERDICT) ?: ThreatVerdict.MALICIOUS.name
        val riskScore = intent.getIntExtra(EXTRA_RISK_SCORE, 85)
        val reasons = intent.getStringArrayListExtra(EXTRA_REASONS)?.toList() ?: emptyList()
        val allowBypass = intent.getBooleanExtra(EXTRA_ALLOW_BYPASS, false)

        setContent {
            CyShieldTheme(themeMode = themeMode) {
                ThreatQuarantineScreen(
                    sourceApp = sourceApp,
                    channel = channel,
                    defangedUrl = defangedUrl,
                    categoryLabel = categoryLabel,
                    isCritical = verdictName == ThreatVerdict.MALICIOUS.name,
                    riskScore = riskScore,
                    reasons = reasons,
                    allowBypass = allowBypass && targetUrl.startsWith("http", ignoreCase = true),
                    onBlockAndExit = { finishAndRemoveSafely() },
                    onBypassOnce = {
                        openInExternalBrowser(targetUrl)
                        finishAndRemoveSafely()
                    }
                )
            }
        }
    }

    private fun openInExternalBrowser(url: String) {
        val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val candidates = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.queryIntentActivities(viewIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            packageManager.queryIntentActivities(viewIntent, 0)
        }
        val targetBrowser = candidates.firstOrNull { it.activityInfo.packageName != packageName }
        if (targetBrowser != null) {
            viewIntent.setClassName(
                targetBrowser.activityInfo.packageName,
                targetBrowser.activityInfo.name
            )
            viewIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            runCatching { startActivity(viewIntent) }
        }
    }

    private fun finishAndRemoveSafely() {
        finishAndRemoveTask()
    }

    companion object {
        private const val EXTRA_SOURCE_APP = "extra_source_app"
        private const val EXTRA_SOURCE_PKG = "extra_source_pkg"
        private const val EXTRA_CHANNEL = "extra_channel"
        private const val EXTRA_TARGET_URL = "extra_target_url"
        private const val EXTRA_DEFANGED_URL = "extra_defanged_url"
        private const val EXTRA_CATEGORY_LABEL = "extra_category_label"
        private const val EXTRA_VERDICT = "extra_verdict"
        private const val EXTRA_RISK_SCORE = "extra_risk_score"
        private const val EXTRA_REASONS = "extra_reasons"
        private const val EXTRA_ALLOW_BYPASS = "extra_allow_bypass"

        fun createIntent(
            context: Context,
            sourceAppName: String,
            sourcePackage: String,
            channel: String,
            targetUrl: String,
            assessment: ThreatAssessment,
            allowBypass: Boolean = false
        ): Intent {
            return Intent(context, ThreatBlockedActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(EXTRA_SOURCE_APP, sourceAppName)
                putExtra(EXTRA_SOURCE_PKG, sourcePackage)
                putExtra(EXTRA_CHANNEL, channel)
                putExtra(EXTRA_TARGET_URL, targetUrl)
                putExtra(EXTRA_DEFANGED_URL, assessment.defangedTarget)
                putExtra(EXTRA_CATEGORY_LABEL, assessment.category.label)
                putExtra(EXTRA_VERDICT, assessment.verdict.name)
                putExtra(EXTRA_RISK_SCORE, assessment.riskScore)
                putStringArrayListExtra(EXTRA_REASONS, ArrayList(assessment.reasons))
                putExtra(EXTRA_ALLOW_BYPASS, allowBypass)
            }
        }
    }
}

@Composable
private fun ThreatQuarantineScreen(
    sourceApp: String,
    channel: String,
    defangedUrl: String,
    categoryLabel: String,
    isCritical: Boolean,
    riskScore: Int,
    reasons: List<String>,
    allowBypass: Boolean,
    onBlockAndExit: () -> Unit,
    onBypassOnce: () -> Unit
) {
    val palette = LocalGlassPalette.current
    val accent = if (isCritical) palette.accentCrimson else palette.accentAmber

    LiquidMeshBackground(isProtected = false, isDanger = true) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 22.dp)
        ) {
            LiquidGlassPill(
                text = "BLOCKED BY CISHYA CYSHIELD",
                accentColor = accent,
                leadingIcon = Icons.Rounded.WarningAmber
            )

            Spacer(Modifier.height(14.dp))

            CyShieldEmblem(
                state = EmblemState.DANGER,
                size = 108.dp
            )

            Spacer(Modifier.height(10.dp))

            Text(
                text = if (isCritical) "Suspicious Activity Blocked" else "Potentially Unsafe Link",
                style = MaterialTheme.typography.headlineMedium,
                color = palette.textPrimary
            )

            Spacer(Modifier.height(6.dp))

            Text(
                text = "Intercepted inside $sourceApp via $channel before your account or device could be compromised.",
                style = MaterialTheme.typography.bodyMedium,
                color = palette.textSecondary
            )

            Spacer(Modifier.height(18.dp))

            LiquidGlassCard(
                highlighted = true,
                accentColor = accent,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "THREAT CLASSIFICATION",
                                style = MaterialTheme.typography.labelSmall,
                                color = accent
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = categoryLabel,
                                style = MaterialTheme.typography.titleMedium,
                                color = palette.textPrimary
                            )
                        }
                        LiquidGlassPill(
                            text = "Risk $riskScore/100",
                            accentColor = accent
                        )
                    }

                    Spacer(Modifier.height(14.dp))

                    Text(
                        text = "QUARANTINED TARGET (DEFANGED)",
                        style = MaterialTheme.typography.labelSmall,
                        color = palette.textSecondary
                    )
                    Spacer(Modifier.height(6.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(palette.inputFill)
                            .border(1.dp, accent.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                            .padding(12.dp)
                    ) {
                        Text(
                            text = defangedUrl.ifBlank { "Suspicious local payload" },
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            color = accent
                        )
                    }

                    if (reasons.isNotEmpty()) {
                        Spacer(Modifier.height(16.dp))
                        Text(
                            text = "DETECTION SIGNALS",
                            style = MaterialTheme.typography.labelSmall,
                            color = palette.textSecondary
                        )
                        Spacer(Modifier.height(8.dp))
                        reasons.forEach { reason ->
                            Row(
                                verticalAlignment = Alignment.Top,
                                modifier = Modifier.padding(vertical = 3.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = null,
                                    tint = accent,
                                    modifier = Modifier
                                        .padding(top = 2.dp)
                                        .size(15.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = reason,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = palette.textPrimary
                                )
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(24.dp))

            LiquidGlassButton(
                text = "Keep Me Safe & Close",
                onClick = onBlockAndExit,
                accentColor = palette.accentEmerald,
                leadingIcon = Icons.Rounded.Shield,
                modifier = Modifier.fillMaxWidth()
            )

            if (allowBypass) {
                Spacer(Modifier.height(10.dp))
                TextButton(onClick = onBypassOnce) {
                    Text(
                        text = "Ignore warning and open in browser anyway",
                        style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                        color = palette.textSecondary
                    )
                }
            }
        }
    }
}
