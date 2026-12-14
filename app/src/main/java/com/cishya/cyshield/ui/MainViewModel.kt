package com.cishya.cyshield.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Environment
import android.provider.Settings
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.cishya.cyshield.core.scanner.FileFindingOrigin
import com.cishya.cyshield.core.scanner.FileSecurityScanner
import com.cishya.cyshield.core.scanner.FullScanProgress
import com.cishya.cyshield.core.scanner.ScannedThreatItem
import com.cishya.cyshield.core.threat.RecommendedAction
import com.cishya.cyshield.core.threat.SpreaderBehaviorDetector
import com.cishya.cyshield.core.threat.ThreatAnalyzer
import com.cishya.cyshield.core.threat.ThreatAssessment
import com.cishya.cyshield.data.ProtectionRepository
import com.cishya.cyshield.data.model.AppCategory
import com.cishya.cyshield.data.model.AppGuardFlags
import com.cishya.cyshield.data.model.CyShieldSnapshot
import com.cishya.cyshield.data.model.DeviceIntrusionAudit
import com.cishya.cyshield.service.CyShieldNotificationHelper
import com.cishya.cyshield.service.CyShieldProtectionService
import com.cishya.cyshield.service.CyShieldVpnService
import com.cishya.cyshield.ui.guard.ThreatBlockedActivity
import com.cishya.cyshield.ui.theme.GlassThemeMode
import com.cishya.cyshield.ui.util.FileLocatorHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale

enum class AppFilterTab(val label: String) {
    ALL("All"),
    MESSENGERS("Messengers"),
    SOCIAL("Social"),
    BROWSERS("Browsers"),
    INSTALLED("Installed")
}

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = ProtectionRepository.getInstance(application)
    val snapshot: StateFlow<CyShieldSnapshot> = repository.snapshot

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    private val _appFilter = MutableStateFlow(AppFilterTab.ALL)
    val appFilter: StateFlow<AppFilterTab> = _appFilter.asStateFlow()

    private val _manualUrlInput = MutableStateFlow("")
    val manualUrlInput: StateFlow<String> = _manualUrlInput.asStateFlow()

    private val _lastManualAssessment = MutableStateFlow<ThreatAssessment?>(null)
    val lastManualAssessment: StateFlow<ThreatAssessment?> = _lastManualAssessment.asStateFlow()

    private val _uptimeLabel = MutableStateFlow("00:00:00")
    val uptimeLabel: StateFlow<String> = _uptimeLabel.asStateFlow()

    private val _scanProgress = MutableStateFlow(FullScanProgress())
    val scanProgress: StateFlow<FullScanProgress> = _scanProgress.asStateFlow()

    private val _scanFindings = MutableStateFlow<List<ScannedThreatItem>>(emptyList())
    val scanFindings: StateFlow<List<ScannedThreatItem>> = _scanFindings.asStateFlow()

    private val _scanActionBanner = MutableStateFlow<String?>(null)
    val scanActionBanner: StateFlow<String?> = _scanActionBanner.asStateFlow()

    private val _deviceAudit = MutableStateFlow<DeviceIntrusionAudit?>(null)
    val deviceAudit: StateFlow<DeviceIntrusionAudit?> = _deviceAudit.asStateFlow()

    private var activeScanJob: Job? = null

    init {
        viewModelScope.launch {
            while (true) {
                val cfg = snapshot.value.config
                if (cfg.isProtectionActive && cfg.shieldStartedAtMillis > 0L) {
                    val elapsedSec = ((System.currentTimeMillis() - cfg.shieldStartedAtMillis).coerceAtLeast(0L)) / 1000L
                    val h = elapsedSec / 3600L
                    val m = (elapsedSec % 3600L) / 60L
                    val s = elapsedSec % 60L
                    _uptimeLabel.value = String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
                } else {
                    _uptimeLabel.value = "00:00:00"
                }
                delay(1000L)
            }
        }
    }

    fun toggleProtection(context: Context) {
        val currentlyActive = snapshot.value.config.isProtectionActive
        viewModelScope.launch {
            if (currentlyActive) {
                repository.setProtectionActive(false)
                repository.setDnsFirewallEnabled(false)
                CyShieldVpnService.stop(context)
                CyShieldProtectionService.stop(context)
            } else {
                repository.setProtectionActive(true)
                CyShieldProtectionService.start(context)
                if (snapshot.value.config.dnsFirewallEnabled && VpnService.prepare(context) == null) {
                    CyShieldVpnService.start(context)
                }
            }
            repository.refreshSystemStatus()
        }
    }

    fun startFullDeviceScan(context: Context) {
        if (activeScanJob?.isActive == true) return
        repository.refreshSystemStatus()
        val hasAllFiles = snapshot.value.systemStatus.hasAllFilesAccess

        activeScanJob = viewModelScope.launch(Dispatchers.IO) {
            val collected = mutableListOf<ScannedThreatItem>()
            val recentFeed = ArrayDeque<String>()
            var lastUiUpdateMs = 0L

            fun pushFeed(entry: String) {
                if (recentFeed.size >= 6) recentFeed.removeFirst()
                recentFeed.addLast(entry)
            }

            _scanFindings.value = emptyList()
            _scanActionBanner.value = null
            _scanProgress.value = FullScanProgress(
                isScanning = true,
                filesScanned = 0,
                installedAppsAudited = 0,
                threatsFound = 0,
                currentTarget = "Starting installed app audit...",
                recentScannedItems = emptyList(),
                hasAllFilesAccess = hasAllFiles
            )

            // 1. Stream installed app audits one by one so progress & scanned items appear immediately
            repository.auditInstalledPackages { appName, apkPath, auditedCount, totalCount, finding ->
                if (!isActive) return@auditInstalledPackages
                val marker = if (finding != null) "!" else "✓"
                val shortPath = apkPath.ifBlank { "Package check" }
                pushFeed("$marker App ($auditedCount/$totalCount): $appName — $shortPath")
                if (finding != null) {
                    collected.add(finding)
                    _scanFindings.value = collected.sortedByDescending { it.riskScore }
                }

                val now = System.currentTimeMillis()
                if (auditedCount <= 3 || auditedCount == totalCount || finding != null || now - lastUiUpdateMs >= 65L) {
                    lastUiUpdateMs = now
                    _scanProgress.value = _scanProgress.value.copy(
                        installedAppsAudited = auditedCount,
                        threatsFound = collected.size,
                        currentTarget = "$appName ($shortPath)",
                        recentScannedItems = recentFeed.toList().reversed()
                    )
                }
            }

            // 2. Walk storage roots (all files when All Files Access granted, plus accessible dirs)
            val roots = buildList<File> {
                runCatching { Environment.getExternalStorageDirectory() }.getOrNull()?.let { add(it) }
                context.getExternalFilesDirs(null).filterNotNull().forEach { add(it) }
            }.distinctBy { it.absolutePath }

            val quarantined = snapshot.value.config.quarantinedSignatures
            var scannedCount = 0

            FileSecurityScanner.walkAllFiles(roots) { file ->
                if (!isActive) return@walkAllFiles
                scannedCount++
                val finding = FileSecurityScanner.scanStorageFile(file)
                val marker = if (finding != null) "!" else "✓"
                pushFeed("$marker ${file.name} — ${file.parentFile?.name ?: ""}/${file.name}")

                if (finding != null) {
                    val marked = finding.copy(
                        isBlocked = finding.filePathOrPackage in quarantined || finding.sha256 in quarantined
                    )
                    collected.add(marked)
                    _scanFindings.value = collected.sortedByDescending { it.riskScore }
                }

                val now = System.currentTimeMillis()
                if (scannedCount <= 5 || finding != null || now - lastUiUpdateMs >= 75L) {
                    lastUiUpdateMs = now
                    _scanProgress.value = _scanProgress.value.copy(
                        filesScanned = scannedCount,
                        threatsFound = collected.size,
                        currentTarget = file.absolutePath,
                        recentScannedItems = recentFeed.toList().reversed()
                    )
                }
            }

            repository.recordFullScanCompleted(scannedCount)
            _scanProgress.value = _scanProgress.value.copy(
                isScanning = false,
                filesScanned = scannedCount,
                threatsFound = collected.size,
                currentTarget = if (collected.isEmpty()) "All scanned files & apps are clean" else "Scan finished — review findings below",
                recentScannedItems = recentFeed.toList().reversed(),
                completedAtMillis = System.currentTimeMillis()
            )
        }
    }

    fun stopFullDeviceScan() {
        activeScanJob?.cancel()
        activeScanJob = null
        _scanProgress.value = _scanProgress.value.copy(
            isScanning = false,
            currentTarget = "Scan stopped"
        )
    }

    fun blockScannedThreat(item: ScannedThreatItem) {
        viewModelScope.launch {
            repository.blockScannedThreat(item)
            _scanFindings.value = _scanFindings.value.map {
                if (it.id == item.id) it.copy(isBlocked = true) else it
            }
            _scanActionBanner.value = "Blocked ${item.displayName} and quarantined extracted C2 rules."
        }
    }

    fun deleteScannedThreat(context: Context, item: ScannedThreatItem) {
        viewModelScope.launch(Dispatchers.IO) {
            if (item.origin == FileFindingOrigin.INSTALLED_APP) {
                repository.blockScannedThreat(item)
                val uninstallIntent = Intent(Intent.ACTION_DELETE, Uri.parse("package:${item.filePathOrPackage}")).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                runCatching { context.startActivity(uninstallIntent) }
                _scanFindings.value = _scanFindings.value.map {
                    if (it.id == item.id) it.copy(isBlocked = true) else it
                }
                _scanActionBanner.value = "Opened Android uninstall prompt for ${item.displayName}."
                return@launch
            }

            val file = File(item.filePathOrPackage)
            val deleted = runCatching {
                !file.exists() || file.delete()
            }.getOrDefault(false)

            if (deleted) {
                repository.blockScannedThreat(item)
                _scanFindings.value = _scanFindings.value.filterNot { it.id == item.id }
                _scanActionBanner.value = "Deleted malicious file ${item.displayName}."
            } else {
                _scanActionBanner.value = "Could not delete ${item.displayName} — grant All Files Access in Scan setup."
            }
        }
    }

    fun openThreatLocation(context: Context, item: ScannedThreatItem) {
        val res = FileLocatorHelper.locateThreatItem(context, item)
        _scanActionBanner.value = res.message
    }

    fun runDeviceIntrusionAudit() {
        viewModelScope.launch(Dispatchers.IO) {
            _deviceAudit.value = repository.runDeviceIntrusionAudit()
        }
    }

    fun setHardwareIntrusionGuard(enabled: Boolean) {
        viewModelScope.launch { repository.setHardwareIntrusionGuard(enabled) }
    }

    fun openAppDetailsSettings(context: Context, packageName: String) {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:$packageName")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(intent) }
    }

    fun clearScanBanner() {
        _scanActionBanner.value = null
    }

    fun setThemeMode(mode: GlassThemeMode) {
        viewModelScope.launch { repository.setThemeMode(mode) }
    }

    fun setGodTierMode(enabled: Boolean) {
        viewModelScope.launch {
            repository.setGodTierMode(enabled)
            if (snapshot.value.config.isProtectionActive && snapshot.value.config.dnsFirewallEnabled) {
                CyShieldVpnService.start(getApplication())
            }
        }
    }

    fun setAllAppsDnsShield(enabled: Boolean) {
        viewModelScope.launch {
            repository.setAllAppsDnsShield(enabled)
            if (snapshot.value.config.isProtectionActive && snapshot.value.config.dnsFirewallEnabled) {
                CyShieldVpnService.start(getApplication())
            }
        }
    }

    fun setSearchQuery(query: String) {
        _searchQuery.value = query
    }

    fun setAppFilter(filter: AppFilterTab) {
        _appFilter.value = filter
    }

    fun setManualUrlInput(value: String) {
        _manualUrlInput.value = value
    }

    fun toggleAppProtection(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.toggleAppProtection(packageName, enabled)
            if (snapshot.value.config.isProtectionActive && snapshot.value.config.dnsFirewallEnabled) {
                CyShieldVpnService.start(getApplication())
            }
        }
    }

    fun updateAppGuardFlags(packageName: String, flags: AppGuardFlags) {
        viewModelScope.launch {
            repository.updateAppGuardFlags(packageName, flags)
        }
    }

    fun protectAllMessengersAndBrowsers() {
        viewModelScope.launch {
            repository.protectAllMessengersAndBrowsers()
        }
    }

    fun setStrictMode(enabled: Boolean) {
        viewModelScope.launch { repository.setStrictMode(enabled) }
    }

    fun setBlockApkDrops(enabled: Boolean) {
        viewModelScope.launch { repository.setBlockApkDrops(enabled) }
    }

    fun setScanShorteners(enabled: Boolean) {
        viewModelScope.launch { repository.setScanShorteners(enabled) }
    }

    fun enableDnsFirewall(context: Context, enabled: Boolean) {
        viewModelScope.launch {
            repository.setDnsFirewallEnabled(enabled)
            if (enabled) {
                if (!snapshot.value.config.isProtectionActive) {
                    repository.setProtectionActive(true)
                    CyShieldProtectionService.start(context)
                }
                CyShieldVpnService.start(context)
            } else {
                CyShieldVpnService.stop(context)
            }
            repository.refreshSystemStatus()
        }
    }

    fun simulateMessengerWormOutbreak(context: Context) {
        val detector = SpreaderBehaviorDetector()
        val now = System.currentTimeMillis()
        val targets = listOf(
            "Group: Crypto Signals VIP" to "Hey check this out https://bit.ly/free-gift-2026",
            "DM: Alex" to "Bro open this photo https://bit.ly/free-gift-2026",
            "DM: Sarah" to "Look at this https://te1egram-gift-claim.top/bonus"
        )
        var finalDecision: SpreaderBehaviorDetector.OutbreakDecision? = null
        for ((idx, pair) in targets.withIndex()) {
            val decision = detector.evaluateOutboundMessengerActivity(
                SpreaderBehaviorDetector.OutboundActivityEvent(
                    timestampMillis = now + idx * 900L,
                    appPackage = "org.telegram.messenger",
                    chatOrGroupTarget = pair.first,
                    payloadText = pair.second
                )
            )
            if (decision.isOutbreakBlocked) {
                finalDecision = decision
                break
            }
        }

        val assessment = finalDecision?.triggerAssessment
            ?: ThreatAnalyzer.analyzeUrl("https://te1egram-gift-claim.top/bonus")

        viewModelScope.launch {
            val event = repository.recordInspection(
                assessment = assessment,
                sourcePackage = "org.telegram.messenger",
                sourceAppName = "Telegram",
                channel = "Anti-Spreader Shield",
                wasBlocked = true
            )
            if (event != null) {
                CyShieldNotificationHelper.postThreatBlockedNotification(context, event)
            }
            context.startActivity(
                ThreatBlockedActivity.createIntent(
                    context = context,
                    sourceAppName = "Telegram",
                    sourcePackage = "org.telegram.messenger",
                    channel = "Anti-Spreader Shield",
                    targetUrl = assessment.target,
                    assessment = assessment,
                    allowBypass = false
                )
            )
        }
    }

    fun inspectLinkOrAttack(
        context: Context,
        rawInput: String,
        sourceAppName: String = "Manual Check",
        sourcePackage: String = context.packageName,
        channel: String = "Manual Scan",
        launchQuarantineIfDangerous: Boolean = false
    ) {
        val trimmed = rawInput.trim()
        if (trimmed.isBlank()) return

        val assessment = if (trimmed.contains(' ')) {
            ThreatAnalyzer.analyzeText(trimmed)
        } else {
            ThreatAnalyzer.analyzeUrl(trimmed)
        }
        _lastManualAssessment.value = assessment

        val shouldBlock = assessment.recommendedAction == RecommendedAction.BLOCK ||
            ((snapshot.value.config.strictMode || snapshot.value.config.godTierMode) &&
                assessment.recommendedAction == RecommendedAction.WARN) ||
            (launchQuarantineIfDangerous && assessment.isDangerous)

        viewModelScope.launch {
            val event = repository.recordInspection(
                assessment = assessment,
                sourcePackage = sourcePackage,
                sourceAppName = sourceAppName,
                channel = channel,
                wasBlocked = shouldBlock
            )
            if (shouldBlock && event != null) {
                CyShieldNotificationHelper.postThreatBlockedNotification(context, event)
                if (launchQuarantineIfDangerous) {
                    context.startActivity(
                        ThreatBlockedActivity.createIntent(
                            context = context,
                            sourceAppName = sourceNameOrFallback(sourceAppName),
                            sourcePackage = sourcePackage,
                            channel = channel,
                            targetUrl = assessment.target,
                            assessment = assessment,
                            allowBypass = false
                        )
                    )
                }
            }
        }
    }

    private fun sourceNameOrFallback(name: String): String = name.ifBlank { "Protected App" }

    fun clearThreatHistory() {
        viewModelScope.launch {
            repository.clearThreatHistory()
        }
    }

    fun refreshSystemAndApps() {
        repository.refreshInstalledApps()
        repository.refreshSystemStatus()
    }

    fun filteredApps(): List<com.cishya.cyshield.data.model.ProtectedApp> {
        val query = _searchQuery.value.trim().lowercase(Locale.ROOT)
        val tab = _appFilter.value
        return snapshot.value.apps.filter { app ->
            val matchesTab = when (tab) {
                AppFilterTab.ALL -> true
                AppFilterTab.MESSENGERS -> app.category == AppCategory.MESSENGER
                AppFilterTab.SOCIAL -> app.category == AppCategory.SOCIAL
                AppFilterTab.BROWSERS -> app.category == AppCategory.BROWSER
                AppFilterTab.INSTALLED -> app.isInstalled
            }
            val matchesQuery = query.isBlank() ||
                app.appName.lowercase(Locale.ROOT).contains(query) ||
                app.packageName.lowercase(Locale.ROOT).contains(query) ||
                app.threatFocus.lowercase(Locale.ROOT).contains(query)
            matchesTab && matchesQuery
        }
    }
}
