package com.cishya.cyshield.data

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import android.net.ConnectivityManager
import android.provider.Settings
import com.cishya.cyshield.core.scanner.FileFindingOrigin
import com.cishya.cyshield.core.scanner.FileRiskLevel
import com.cishya.cyshield.core.scanner.FileSecurityScanner
import com.cishya.cyshield.core.scanner.ScannedThreatItem
import com.cishya.cyshield.core.security.DeviceIntrusionInspector
import com.cishya.cyshield.core.threat.InstalledAppRiskScorer
import com.cishya.cyshield.core.threat.RecommendedAction
import com.cishya.cyshield.core.threat.ThreatAnalyzer
import com.cishya.cyshield.core.threat.ThreatAssessment
import com.cishya.cyshield.core.threat.ThreatCategory
import com.cishya.cyshield.core.threat.ThreatEvent
import com.cishya.cyshield.core.threat.ThreatVerdict
import com.cishya.cyshield.data.model.AppCategory
import com.cishya.cyshield.data.model.AppGuardFlags
import com.cishya.cyshield.data.model.CameraMicAppHolder
import com.cishya.cyshield.data.model.CyShieldSnapshot
import com.cishya.cyshield.data.model.DeviceIntrusionAudit
import com.cishya.cyshield.data.model.HardwareSensorState
import com.cishya.cyshield.data.model.ProtectedApp
import com.cishya.cyshield.data.model.ProtectionConfig
import com.cishya.cyshield.ui.theme.GlassThemeMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.util.Locale
import java.util.UUID

private val Context.cyShieldDataStore: DataStore<Preferences> by preferencesDataStore(name = "cyshield_prefs")

class ProtectionRepository private constructor(private val appContext: Context) {

    private object Keys {
        val PROTECTION_ACTIVE = booleanPreferencesKey("protection_active")
        val SHIELD_STARTED_AT = longPreferencesKey("shield_started_at")
        val TOTAL_INSPECTED = longPreferencesKey("total_inspected")
        val TOTAL_BLOCKED = longPreferencesKey("total_blocked")
        val STRICT_MODE = booleanPreferencesKey("strict_mode")
        val GOD_TIER_MODE = booleanPreferencesKey("god_tier_mode")
        val HARDWARE_INTRUSION_GUARD = booleanPreferencesKey("hardware_intrusion_guard")
        val DNS_FIREWALL = booleanPreferencesKey("dns_firewall")
        val ALL_APPS_DNS = booleanPreferencesKey("all_apps_dns")
        val BLOCK_APK_DROPS = booleanPreferencesKey("block_apk_drops")
        val SCAN_SHORTENERS = booleanPreferencesKey("scan_shorteners")
        val THEME_MODE = stringPreferencesKey("glass_theme_mode")
        val TOTAL_FILES_SCANNED = longPreferencesKey("total_files_scanned")
        val LAST_SCAN_AT = longPreferencesKey("last_scan_at")
        val BLOCKED_HOSTS = stringSetPreferencesKey("blocked_host_rules")
        val QUARANTINED_SIGS = stringSetPreferencesKey("quarantined_signatures")
        val INITIALIZED_DEFAULTS = booleanPreferencesKey("initialized_defaults")
        val PROTECTED_PACKAGES = stringSetPreferencesKey("protected_packages")
        val APP_GUARD_FLAGS = stringPreferencesKey("app_guard_flags_json")
        val APP_BLOCK_COUNTS = stringPreferencesKey("app_block_counts_json")
        val THREAT_HISTORY = stringPreferencesKey("threat_history_json")
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _snapshot = MutableStateFlow(CyShieldSnapshot())
    val snapshot: StateFlow<CyShieldSnapshot> = _snapshot.asStateFlow()

    @Volatile
    private var liveHardwareSensor = HardwareSensorState()

    @Volatile
    private var cachedInstalledApps: List<InstalledAppInfo> = emptyList()

    private data class InstalledAppInfo(
        val packageName: String,
        val label: String
    )

    init {
        scope.launch {
            initializeIfNeeded()
            refreshInstalledApps()
            appContext.cyShieldDataStore.data.collect { prefs ->
                rebuildSnapshot(prefs)
            }
        }
    }

    private suspend fun initializeIfNeeded() {
        val current = appContext.cyShieldDataStore.data.first()
        if (current[Keys.INITIALIZED_DEFAULTS] != true) {
            val defaultPkgs = CatalogPresets.curatedApps
                .filter { it.defaultProtected }
                .map { it.packageName }
                .toSet()
            appContext.cyShieldDataStore.edit { prefs ->
                prefs[Keys.INITIALIZED_DEFAULTS] = true
                prefs[Keys.PROTECTED_PACKAGES] = defaultPkgs
                prefs[Keys.STRICT_MODE] = true
                prefs[Keys.GOD_TIER_MODE] = true
                prefs[Keys.HARDWARE_INTRUSION_GUARD] = true
                prefs[Keys.ALL_APPS_DNS] = true
                prefs[Keys.BLOCK_APK_DROPS] = true
                prefs[Keys.SCAN_SHORTENERS] = true
                prefs[Keys.THEME_MODE] = GlassThemeMode.FROST.name
            }
        }
    }

    fun refreshInstalledApps() {
        refreshInstalledAppsSync()
        scope.launch {
            val prefs = appContext.cyShieldDataStore.data.first()
            rebuildSnapshot(prefs)
        }
    }

    suspend fun currentSnapshotSync(): CyShieldSnapshot {
        val prefs = appContext.cyShieldDataStore.data.first()
        if (cachedInstalledApps.isEmpty()) {
            refreshInstalledAppsSync()
        }
        return buildSnapshotFromPrefs(prefs)
    }

    private fun refreshInstalledAppsSync() {
        val pm = appContext.packageManager
        val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(launchIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(launchIntent, 0)
        }

        val discovered = LinkedHashMap<String, InstalledAppInfo>()
        for (info in resolved) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (pkg == appContext.packageName) continue
            if (!discovered.containsKey(pkg)) {
                val label = info.loadLabel(pm)?.toString()?.trim().takeUnless { it.isNullOrBlank() } ?: pkg
                discovered[pkg] = InstalledAppInfo(pkg, label)
            }
        }

        for (preset in CatalogPresets.curatedApps) {
            if (!discovered.containsKey(preset.packageName)) {
                try {
                    val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getApplicationInfo(preset.packageName, PackageManager.ApplicationInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getApplicationInfo(preset.packageName, 0)
                    }
                    val label = pm.getApplicationLabel(appInfo).toString()
                    discovered[preset.packageName] = InstalledAppInfo(preset.packageName, label)
                } catch (_: PackageManager.NameNotFoundException) {
                    // Profile stays available even when app isn't installed
                }
            }
        }

        cachedInstalledApps = discovered.values.toList()
    }

    private fun rebuildSnapshot(prefs: Preferences) {
        _snapshot.value = buildSnapshotFromPrefs(prefs)
    }

    private fun buildSnapshotFromPrefs(prefs: Preferences): CyShieldSnapshot {
        val protectedSet = prefs[Keys.PROTECTED_PACKAGES] ?: emptySet()
        val flagsMap = decodeFlagsMap(prefs[Keys.APP_GUARD_FLAGS])
        val blockCounts = decodeBlockCounts(prefs[Keys.APP_BLOCK_COUNTS])
        val installedByPkg = cachedInstalledApps.associateBy { it.packageName }

        val mergedApps = mutableListOf<ProtectedApp>()
        val seen = HashSet<String>()

        for (preset in CatalogPresets.curatedApps) {
            seen.add(preset.packageName)
            val installed = installedByPkg[preset.packageName]
            mergedApps.add(
                ProtectedApp(
                    packageName = preset.packageName,
                    appName = installed?.label ?: preset.displayName,
                    category = preset.category,
                    isInstalled = installed != null,
                    isProtected = preset.packageName in protectedSet,
                    threatFocus = preset.threatFocus,
                    guardFlags = flagsMap[preset.packageName] ?: AppGuardFlags(),
                    threatsBlocked = blockCounts[preset.packageName] ?: 0
                )
            )
        }

        for (installed in cachedInstalledApps) {
            if (installed.packageName in seen) continue
            val cat = CatalogPresets.inferCategory(installed.packageName, installed.label)
            val focus = when (cat) {
                AppCategory.MESSENGER -> "Phishing links & session-hijack guard"
                AppCategory.SOCIAL -> "Suspicious DM & bio link guard"
                AppCategory.BROWSER -> "Malicious domain & APK drop guard"
                AppCategory.FINANCE -> "Credential & lookalike site protection"
                AppCategory.UTILITY -> "Outbound link & activity protection"
            }
            mergedApps.add(
                ProtectedApp(
                    packageName = installed.packageName,
                    appName = installed.label,
                    category = cat,
                    isInstalled = true,
                    isProtected = installed.packageName in protectedSet,
                    threatFocus = focus,
                    guardFlags = flagsMap[installed.packageName] ?: AppGuardFlags(),
                    threatsBlocked = blockCounts[installed.packageName] ?: 0
                )
            )
        }

        val sorted = mergedApps.sortedWith(
            compareByDescending<ProtectedApp> { it.isInstalled }
                .thenByDescending { it.isProtected }
                .thenBy { it.category.ordinal }
                .thenBy { it.appName.lowercase(Locale.ROOT) }
        )

        val themeMode = runCatching {
            GlassThemeMode.valueOf(prefs[Keys.THEME_MODE] ?: GlassThemeMode.FROST.name)
        }.getOrDefault(GlassThemeMode.FROST)

        val config = ProtectionConfig(
            isProtectionActive = prefs[Keys.PROTECTION_ACTIVE] ?: false,
            shieldStartedAtMillis = prefs[Keys.SHIELD_STARTED_AT] ?: 0L,
            totalInspectedCount = prefs[Keys.TOTAL_INSPECTED] ?: 0L,
            totalBlockedCount = prefs[Keys.TOTAL_BLOCKED] ?: 0L,
            strictMode = prefs[Keys.STRICT_MODE] ?: true,
            godTierMode = prefs[Keys.GOD_TIER_MODE] ?: true,
            hardwareIntrusionGuard = prefs[Keys.HARDWARE_INTRUSION_GUARD] ?: true,
            dnsFirewallEnabled = prefs[Keys.DNS_FIREWALL] ?: false,
            allAppsDnsShield = prefs[Keys.ALL_APPS_DNS] ?: true,
            blockApkDrops = prefs[Keys.BLOCK_APK_DROPS] ?: true,
            scanShorteners = prefs[Keys.SCAN_SHORTENERS] ?: true,
            themeMode = themeMode,
            totalFilesScannedCount = prefs[Keys.TOTAL_FILES_SCANNED] ?: 0L,
            lastScanTimestampMillis = prefs[Keys.LAST_SCAN_AT] ?: 0L,
            blockedHostRules = prefs[Keys.BLOCKED_HOSTS] ?: emptySet(),
            quarantinedSignatures = prefs[Keys.QUARANTINED_SIGS] ?: emptySet()
        )

        return CyShieldSnapshot(
            config = config,
            apps = sorted,
            threatEvents = decodeThreatHistory(prefs[Keys.THREAT_HISTORY]),
            systemStatus = SystemShieldInspector.inspect(appContext),
            hardwareSensor = liveHardwareSensor
        )
    }

    /**
     * Streams installed package audits one-by-one so the UI displays live scan progress,
     * checks installer provenance (Play Store / OEM Store vs sideloaded), declared services,
     * and permission combinations, and captures the exact on-disk base.apk location.
     */
    suspend fun auditInstalledPackages(
        onAppAudited: (
            appName: String,
            apkPath: String,
            auditedCount: Int,
            totalCount: Int,
            finding: ScannedThreatItem?
        ) -> Unit
    ): List<ScannedThreatItem> {
        if (cachedInstalledApps.isEmpty()) refreshInstalledAppsSync()
        val pm = appContext.packageManager
        val findings = mutableListOf<ScannedThreatItem>()
        val quarantined = _snapshot.value.config.quarantinedSignatures
        val total = cachedInstalledApps.size

        for ((index, installed) in cachedInstalledApps.withIndex()) {
            var apkPath = ""
            var finding: ScannedThreatItem? = null
            try {
                val flagsMask = (PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES).toLong()
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(
                        installed.packageName,
                        PackageManager.PackageInfoFlags.of(flagsMask)
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(
                        installed.packageName,
                        PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
                    )
                }
                val appInfo = pkgInfo.applicationInfo
                if (appInfo != null) {
                    apkPath = appInfo.sourceDir.orEmpty()
                    val isSystem = (appInfo.flags and
                        (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
                    val installerPkg = resolveInstallerPackage(pm, installed.packageName)
                    val isTrusted = InstalledAppRiskScorer.isTrustedOrigin(
                        packageName = installed.packageName,
                        installerPackage = installerPkg,
                        isSystemApp = isSystem
                    )

                    val reqPerms = pkgInfo.requestedPermissions?.toSet() ?: emptySet()
                    val svcPerms = pkgInfo.services?.mapNotNull { it.permission }?.toSet() ?: emptySet()

                    val permRisk = InstalledAppRiskScorer.scoreInstalledApp(
                        packageName = installed.packageName,
                        requestedPermissions = reqPerms,
                        declaredServicePermissions = svcPerms,
                        installerPackage = installerPkg,
                        isSystemApp = isSystem
                    )

                    val apkFile = if (apkPath.isNotBlank()) File(apkPath) else null
                    val fileAudit = if (!isTrusted && apkFile != null && apkFile.canRead()) {
                        FileSecurityScanner.scanStorageFile(apkFile, isTrustedInstalledPackage = false)
                    } else null

                    val combinedScore = maxOf(permRisk?.riskScore ?: 0, fileAudit?.riskScore ?: 0)
                    if (combinedScore >= 60) {
                        val combinedReasons = ((permRisk?.reasons ?: emptyList()) + (fileAudit?.reasons ?: emptyList())).distinct()
                        val classification = permRisk?.classification ?: fileAudit?.classification ?: "Suspicious Sideloaded App"
                        val level = if (combinedScore >= 75) FileRiskLevel.CRITICAL else FileRiskLevel.SUSPICIOUS
                        val sig = installed.packageName
                        finding = ScannedThreatItem(
                            id = "app:${installed.packageName}",
                            displayName = installed.label,
                            filePathOrPackage = installed.packageName,
                            apkFileLocation = apkPath.ifBlank { installed.packageName },
                            installerLabel = InstalledAppRiskScorer.formatInstallerLabel(installerPkg, isSystem),
                            origin = FileFindingOrigin.INSTALLED_APP,
                            sizeBytes = apkFile?.length() ?: 0L,
                            sha256 = fileAudit?.sha256 ?: "",
                            riskScore = combinedScore,
                            riskLevel = level,
                            classification = classification,
                            reasons = combinedReasons,
                            extractedUrls = fileAudit?.extractedUrls ?: emptyList(),
                            isBlocked = sig in quarantined
                        )
                        findings.add(finding)
                    }
                }
            } catch (_: Exception) {
                // Skip inaccessible package
            }

            onAppAudited(installed.label, apkPath, index + 1, total, finding)
        }
        return findings
    }

    private fun resolveInstallerPackage(pm: PackageManager, packageName: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull()
    }

    suspend fun recordFullScanCompleted(filesScanned: Int) {
        appContext.cyShieldDataStore.edit { prefs ->
            prefs[Keys.TOTAL_FILES_SCANNED] = (prefs[Keys.TOTAL_FILES_SCANNED] ?: 0L) + filesScanned.toLong()
            prefs[Keys.LAST_SCAN_AT] = System.currentTimeMillis()
        }
    }

    suspend fun blockScannedThreat(item: ScannedThreatItem) {
        val extractedHosts = item.extractedUrls.mapNotNull { raw ->
            val cleaned = raw.replace("[.]", ".")
                .replace("hxxps://", "https://")
                .replace("hxxp://", "http://")
            runCatching { URI(cleaned).host?.lowercase(Locale.ROOT) }.getOrNull()
        }.filter { it.isNotBlank() }

        appContext.cyShieldDataStore.edit { prefs ->
            val sigs = prefs[Keys.QUARANTINED_SIGS]?.toMutableSet() ?: mutableSetOf()
            sigs.add(item.filePathOrPackage)
            if (item.sha256.isNotBlank()) sigs.add(item.sha256)
            prefs[Keys.QUARANTINED_SIGS] = sigs

            if (extractedHosts.isNotEmpty()) {
                val hosts = prefs[Keys.BLOCKED_HOSTS]?.toMutableSet() ?: mutableSetOf()
                hosts.addAll(extractedHosts)
                prefs[Keys.BLOCKED_HOSTS] = hosts
            }

            prefs[Keys.TOTAL_BLOCKED] = (prefs[Keys.TOTAL_BLOCKED] ?: 0L) + 1L
        }

        val assessment = ThreatAssessment(
            target = item.filePathOrPackage,
            normalizedHost = extractedHosts.firstOrNull() ?: item.displayName,
            defangedTarget = item.displayName,
            verdict = if (item.riskScore >= 70) ThreatVerdict.MALICIOUS else ThreatVerdict.SUSPICIOUS,
            category = ThreatCategory.MALWARE_DROP,
            riskScore = item.riskScore,
            reasons = item.reasons,
            recommendedAction = RecommendedAction.BLOCK
        )
        recordInspection(
            assessment = assessment,
            sourcePackage = if (item.origin == FileFindingOrigin.INSTALLED_APP) item.filePathOrPackage else "storage.scanner",
            sourceAppName = item.displayName,
            channel = "File & APK Scanner",
            wasBlocked = true
        )
    }

    fun isHostCustomBlocked(host: String): Boolean {
        if (host.isBlank()) return false
        val normalized = host.lowercase(Locale.ROOT).trimEnd('.')
        return _snapshot.value.config.blockedHostRules.any { rule ->
            normalized == rule || normalized.endsWith(".$rule")
        }
    }

    suspend fun setProtectionActive(active: Boolean) {
        appContext.cyShieldDataStore.edit { prefs ->
            prefs[Keys.PROTECTION_ACTIVE] = active
            prefs[Keys.SHIELD_STARTED_AT] = if (active) System.currentTimeMillis() else 0L
        }
    }

    suspend fun setThemeMode(mode: GlassThemeMode) {
        appContext.cyShieldDataStore.edit { it[Keys.THEME_MODE] = mode.name }
    }

    fun updateHardwareSensorState(
        cameraInUse: Boolean? = null,
        micInUse: Boolean? = null,
        lastCameraEventMillis: Long? = null,
        lastMicEventMillis: Long? = null
    ) {
        liveHardwareSensor = liveHardwareSensor.copy(
            cameraInUse = cameraInUse ?: liveHardwareSensor.cameraInUse,
            micInUse = micInUse ?: liveHardwareSensor.micInUse,
            lastCameraEventMillis = lastCameraEventMillis ?: liveHardwareSensor.lastCameraEventMillis,
            lastMicEventMillis = lastMicEventMillis ?: liveHardwareSensor.lastMicEventMillis
        )
        _snapshot.value = _snapshot.value.copy(hardwareSensor = liveHardwareSensor)
    }

    fun runDeviceIntrusionAudit(): DeviceIntrusionAudit {
        if (cachedInstalledApps.isEmpty()) refreshInstalledAppsSync()
        val pm = appContext.packageManager
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

        val usbAdb = runCatching {
            Settings.Global.getInt(appContext.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        val wifiAdb = runCatching {
            Settings.Global.getInt(appContext.contentResolver, "adb_wifi_enabled", 0) == 1
        }.getOrDefault(false)

        val globalProxy = runCatching {
            Settings.Global.getString(appContext.contentResolver, Settings.Global.HTTP_PROXY)
        }.getOrNull().orEmpty()
        val cmProxy = runCatching { cm?.defaultProxy?.let { "${it.host}:${it.port}" } }.getOrNull().orEmpty()
        val proxySummary = when {
            cmProxy.isNotBlank() -> cmProxy
            globalProxy.isNotBlank() && globalProxy != ":0" -> globalProxy
            else -> "None"
        }

        val privateDns = runCatching {
            Settings.Global.getString(appContext.contentResolver, "private_dns_mode")
        }.getOrNull().orEmpty().ifBlank { "automatic / off" }

        val userCas = DeviceIntrusionInspector.inspectUserInstalledRootCertificates()
        val socketAudit = DeviceIntrusionInspector.inspectProcNetSockets()

        val holders = mutableListOf<CameraMicAppHolder>()
        for (installed in cachedInstalledApps) {
            try {
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(
                        installed.packageName,
                        PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(installed.packageName, PackageManager.GET_PERMISSIONS)
                }
                val appInfo = pkgInfo.applicationInfo ?: continue
                val isSystem = (appInfo.flags and
                    (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
                if (isSystem) continue

                val perms = pkgInfo.requestedPermissions ?: emptyArray()
                val statuses = pkgInfo.requestedPermissionsFlags ?: IntArray(0)
                fun isGranted(permName: String): Boolean {
                    val idx = perms.indexOf(permName)
                    if (idx < 0 || idx >= statuses.size) return false
                    return (statuses[idx] and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                }

                val hasCam = isGranted(android.Manifest.permission.CAMERA)
                val hasMic = isGranted(android.Manifest.permission.RECORD_AUDIO)
                val hasBgLoc = isGranted(android.Manifest.permission.ACCESS_BACKGROUND_LOCATION)
                if (hasCam || hasMic || hasBgLoc) {
                    val installer = resolveInstallerPackage(pm, installed.packageName)
                    val isTrusted = InstalledAppRiskScorer.isTrustedOrigin(installed.packageName, installer, false)
                    holders.add(
                        CameraMicAppHolder(
                            packageName = installed.packageName,
                            appName = installed.label,
                            hasCamera = hasCam,
                            hasMic = hasMic,
                            hasBackgroundLocation = hasBgLoc,
                            installerLabel = InstalledAppRiskScorer.formatInstallerLabel(installer, false),
                            isSideloaded = !isTrusted && installer !in InstalledAppRiskScorer.trustedStoreInstallers
                        )
                    )
                }
            } catch (_: Exception) {
                // Skip inaccessible
            }
        }

        val sortedHolders = holders.sortedWith(
            compareByDescending<CameraMicAppHolder> { it.isSideloaded }
                .thenByDescending { it.hasCamera && it.hasMic }
                .thenBy { it.appName.lowercase(Locale.ROOT) }
        )

        return DeviceIntrusionAudit(
            auditedAtMillis = System.currentTimeMillis(),
            usbAdbEnabled = usbAdb,
            wirelessAdbEnabled = wifiAdb,
            httpProxySummary = proxySummary,
            privateDnsMode = privateDns,
            userCaCertificates = userCas,
            socketAudit = socketAudit,
            cameraMicHolders = sortedHolders
        )
    }

    suspend fun setHardwareIntrusionGuard(enabled: Boolean) {
        appContext.cyShieldDataStore.edit { it[Keys.HARDWARE_INTRUSION_GUARD] = enabled }
    }

    suspend fun setGodTierMode(enabled: Boolean) {
        appContext.cyShieldDataStore.edit { prefs ->
            prefs[Keys.GOD_TIER_MODE] = enabled
            if (enabled) {
                prefs[Keys.STRICT_MODE] = true
                prefs[Keys.BLOCK_APK_DROPS] = true
                prefs[Keys.SCAN_SHORTENERS] = true
                prefs[Keys.ALL_APPS_DNS] = true
            }
        }
    }

    suspend fun setAllAppsDnsShield(enabled: Boolean) {
        appContext.cyShieldDataStore.edit { it[Keys.ALL_APPS_DNS] = enabled }
    }

    suspend fun setStrictMode(enabled: Boolean) {
        appContext.cyShieldDataStore.edit { it[Keys.STRICT_MODE] = enabled }
    }

    suspend fun setDnsFirewallEnabled(enabled: Boolean) {
        appContext.cyShieldDataStore.edit { it[Keys.DNS_FIREWALL] = enabled }
    }

    suspend fun setBlockApkDrops(enabled: Boolean) {
        appContext.cyShieldDataStore.edit { it[Keys.BLOCK_APK_DROPS] = enabled }
    }

    suspend fun setScanShorteners(enabled: Boolean) {
        appContext.cyShieldDataStore.edit { it[Keys.SCAN_SHORTENERS] = enabled }
    }

    suspend fun toggleAppProtection(packageName: String, enabled: Boolean) {
        appContext.cyShieldDataStore.edit { prefs ->
            val current = prefs[Keys.PROTECTED_PACKAGES]?.toMutableSet() ?: mutableSetOf()
            if (enabled) current.add(packageName) else current.remove(packageName)
            prefs[Keys.PROTECTED_PACKAGES] = current
        }
    }

    suspend fun updateAppGuardFlags(packageName: String, flags: AppGuardFlags) {
        appContext.cyShieldDataStore.edit { prefs ->
            val map = decodeFlagsMap(prefs[Keys.APP_GUARD_FLAGS]).toMutableMap()
            map[packageName] = flags
            prefs[Keys.APP_GUARD_FLAGS] = encodeFlagsMap(map)
        }
    }

    suspend fun protectAllMessengersAndBrowsers() {
        val candidates = _snapshot.value.apps
            .filter { it.category == AppCategory.MESSENGER || it.category == AppCategory.SOCIAL || it.category == AppCategory.BROWSER }
            .map { it.packageName }
        appContext.cyShieldDataStore.edit { prefs ->
            val current = prefs[Keys.PROTECTED_PACKAGES]?.toMutableSet() ?: mutableSetOf()
            current.addAll(candidates)
            prefs[Keys.PROTECTED_PACKAGES] = current
        }
    }

    suspend fun recordInspection(
        assessment: ThreatAssessment,
        sourcePackage: String,
        sourceAppName: String,
        channel: String,
        wasBlocked: Boolean
    ): ThreatEvent? {
        var createdEvent: ThreatEvent? = null
        appContext.cyShieldDataStore.edit { prefs ->
            val inspected = (prefs[Keys.TOTAL_INSPECTED] ?: 0L) + 1L
            prefs[Keys.TOTAL_INSPECTED] = inspected

            if (assessment.isDangerous || wasBlocked) {
                if (wasBlocked) {
                    prefs[Keys.TOTAL_BLOCKED] = (prefs[Keys.TOTAL_BLOCKED] ?: 0L) + 1L
                    val counts = decodeBlockCounts(prefs[Keys.APP_BLOCK_COUNTS]).toMutableMap()
                    counts[sourcePackage] = (counts[sourcePackage] ?: 0) + 1
                    prefs[Keys.APP_BLOCK_COUNTS] = encodeBlockCounts(counts)
                }

                val event = ThreatEvent(
                    id = UUID.randomUUID().toString(),
                    timestampMillis = System.currentTimeMillis(),
                    sourceAppPackage = sourcePackage,
                    sourceAppName = sourceAppName,
                    channel = channel,
                    target = assessment.target,
                    defangedTarget = assessment.defangedTarget,
                    assessment = assessment,
                    wasBlocked = wasBlocked
                )
                createdEvent = event

                val existing = decodeThreatHistory(prefs[Keys.THREAT_HISTORY]).toMutableList()
                existing.add(0, event)
                prefs[Keys.THREAT_HISTORY] = encodeThreatHistory(existing.take(80))
            }
        }
        return createdEvent
    }

    suspend fun clearThreatHistory() {
        appContext.cyShieldDataStore.edit { prefs ->
            prefs.remove(Keys.THREAT_HISTORY)
        }
    }

    fun refreshSystemStatus() {
        val current = _snapshot.value
        _snapshot.value = current.copy(systemStatus = SystemShieldInspector.inspect(appContext))
    }

    fun resolveAppName(packageName: String): String {
        _snapshot.value.apps.firstOrNull { it.packageName == packageName }?.let { return it.appName }
        CatalogPresets.byPackage[packageName]?.let { return it.displayName }
        return try {
            val pm = appContext.packageManager
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            pm.getApplicationLabel(info).toString()
        } catch (_: Exception) {
            packageName.substringAfterLast('.')
        }
    }

    fun isPackageProtected(packageName: String): AppGuardFlags? {
        val app = _snapshot.value.apps.firstOrNull { it.packageName == packageName }
        return if (app != null && app.isProtected) app.guardFlags else null
    }

    private fun decodeFlagsMap(raw: String?): Map<String, AppGuardFlags> {
        if (raw.isNullOrBlank()) return emptyMap()
        return try {
            val obj = JSONObject(raw)
            val result = mutableMapOf<String, AppGuardFlags>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val pkg = keys.next()
                val item = obj.optJSONObject(pkg) ?: continue
                result[pkg] = AppGuardFlags(
                    linkGuard = item.optBoolean("link", true),
                    screenWatch = item.optBoolean("screen", true),
                    notificationScan = item.optBoolean("notif", true),
                    dnsFilter = item.optBoolean("dns", true)
                )
            }
            result
        } catch (_: Exception) {
            emptyMap()
        }
    }

    private fun encodeFlagsMap(map: Map<String, AppGuardFlags>): String {
        val root = JSONObject()
        for ((pkg, flags) in map) {
            root.put(
                pkg,
                JSONObject().apply {
                    put("link", flags.linkGuard)
                    put("screen", flags.screenWatch)
                    put("notif", flags.notificationScan)
                    put("dns", flags.dnsFilter)
                }
            )
        }
        return root.toString()
    }

    private fun decodeBlockCounts(raw: String?): Map<String, Int> {
        if (raw.isNullOrBlank()) return emptyMap()
        return try {
            val obj = JSONObject(raw)
            val out = mutableMapOf<String, Int>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                out[k] = obj.optInt(k, 0)
            }
            out
        } catch (_: Exception) {
            emptyMap()
        }
    }

    private fun encodeBlockCounts(map: Map<String, Int>): String {
        val obj = JSONObject()
        for ((k, v) in map) obj.put(k, v)
        return obj.toString()
    }

    private fun decodeThreatHistory(raw: String?): List<ThreatEvent> {
        if (raw.isNullOrBlank()) return emptyList()
        return try {
            val arr = JSONArray(raw)
            val list = mutableListOf<ThreatEvent>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val reasonsArr = o.optJSONArray("reasons") ?: JSONArray()
                val reasons = List(reasonsArr.length()) { idx -> reasonsArr.optString(idx) }.filter { it.isNotBlank() }
                val verdict = runCatching { ThreatVerdict.valueOf(o.optString("verdict")) }
                    .getOrDefault(ThreatVerdict.SUSPICIOUS)
                val category = runCatching { ThreatCategory.valueOf(o.optString("category")) }
                    .getOrDefault(ThreatCategory.PHISHING)
                val action = runCatching { RecommendedAction.valueOf(o.optString("action")) }
                    .getOrDefault(RecommendedAction.BLOCK)

                val assessment = ThreatAssessment(
                    target = o.optString("target"),
                    normalizedHost = o.optString("host"),
                    defangedTarget = o.optString("defanged"),
                    verdict = verdict,
                    category = category,
                    riskScore = o.optInt("score", 50),
                    reasons = reasons,
                    matchedBrand = o.optString("brand").takeIf { it.isNotBlank() },
                    recommendedAction = action
                )

                list.add(
                    ThreatEvent(
                        id = o.optString("id"),
                        timestampMillis = o.optLong("ts"),
                        sourceAppPackage = o.optString("pkg"),
                        sourceAppName = o.optString("appName"),
                        channel = o.optString("channel"),
                        target = assessment.target,
                        defangedTarget = assessment.defangedTarget,
                        assessment = assessment,
                        wasBlocked = o.optBoolean("blocked", true)
                    )
                )
            }
            list
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun encodeThreatHistory(events: List<ThreatEvent>): String {
        val arr = JSONArray()
        for (e in events) {
            val reasons = JSONArray()
            e.assessment.reasons.forEach { reasons.put(it) }
            arr.put(
                JSONObject().apply {
                    put("id", e.id)
                    put("ts", e.timestampMillis)
                    put("pkg", e.sourceAppPackage)
                    put("appName", e.sourceAppName)
                    put("channel", e.channel)
                    put("target", e.target)
                    put("defanged", e.defangedTarget)
                    put("host", e.assessment.normalizedHost)
                    put("verdict", e.assessment.verdict.name)
                    put("category", e.assessment.category.name)
                    put("score", e.assessment.riskScore)
                    put("brand", e.assessment.matchedBrand ?: "")
                    put("action", e.assessment.recommendedAction.name)
                    put("reasons", reasons)
                    put("blocked", e.wasBlocked)
                }
            )
        }
        return arr.toString()
    }

    companion object {
        @Volatile
        private var instance: ProtectionRepository? = null

        fun getInstance(context: Context): ProtectionRepository {
            return instance ?: synchronized(this) {
                instance ?: ProtectionRepository(context.applicationContext).also { instance = it }
            }
        }
    }
}
