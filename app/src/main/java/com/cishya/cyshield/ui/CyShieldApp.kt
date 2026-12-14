package com.cishya.cyshield.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.Crossfade
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.cishya.cyshield.ui.components.DockNavItem
import com.cishya.cyshield.ui.components.LiquidGlassFloatingDock
import com.cishya.cyshield.ui.components.LiquidMeshBackground
import com.cishya.cyshield.ui.screens.AppSelectionScreen
import com.cishya.cyshield.ui.screens.DashboardScreen
import com.cishya.cyshield.ui.screens.GuardSetupScreen
import com.cishya.cyshield.ui.screens.ProfileScreen
import com.cishya.cyshield.ui.screens.ScanScreen
import com.cishya.cyshield.ui.screens.SplashScreen
import com.cishya.cyshield.ui.screens.ThreatsScreen
import com.cishya.cyshield.ui.theme.CyShieldTheme

private object CyShieldRoute {
    const val SHIELD = "shield"
    const val SCAN = "scan"
    const val APPS = "apps"
    const val THREATS = "threats"
    const val PROFILE = "profile"
    const val GUARD = "guard"
}

@SuppressLint("BatteryLife")
@Composable
fun CyShieldApp(
    viewModel: MainViewModel = viewModel()
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    var showSplash by rememberSaveable { mutableStateOf(true) }
    var currentRoute by rememberSaveable { mutableStateOf(CyShieldRoute.SHIELD) }
    var guardReturnRoute by rememberSaveable { mutableStateOf(CyShieldRoute.PROFILE) }

    val snapshot by viewModel.snapshot.collectAsStateWithLifecycle()
    val searchQuery by viewModel.searchQuery.collectAsStateWithLifecycle()
    val appFilter by viewModel.appFilter.collectAsStateWithLifecycle()
    val manualInput by viewModel.manualUrlInput.collectAsStateWithLifecycle()
    val lastManualAssessment by viewModel.lastManualAssessment.collectAsStateWithLifecycle()
    val uptimeLabel by viewModel.uptimeLabel.collectAsStateWithLifecycle()
    val scanProgress by viewModel.scanProgress.collectAsStateWithLifecycle()
    val scanFindings by viewModel.scanFindings.collectAsStateWithLifecycle()
    val scanActionBanner by viewModel.scanActionBanner.collectAsStateWithLifecycle()
    val deviceAudit by viewModel.deviceAudit.collectAsStateWithLifecycle()

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                viewModel.refreshSystemAndApps()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) {
        viewModel.refreshSystemAndApps()
    }

    val storagePermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) {
        viewModel.refreshSystemAndApps()
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            viewModel.enableDnsFirewall(context, true)
        } else {
            viewModel.enableDnsFirewall(context, false)
        }
    }

    fun startProtectionFlow() {
        val turningOn = !snapshot.config.isProtectionActive
        if (turningOn && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !snapshot.systemStatus.notificationsGranted) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        viewModel.toggleProtection(context)
    }

    fun requestAllFilesAccessFlow() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val specific = runCatching {
                context.startActivity(
                    Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                        data = Uri.parse("package:${context.packageName}")
                    }
                )
            }.isSuccess
            if (!specific) {
                runCatching {
                    context.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                }
            }
        } else {
            storagePermissionLauncher.launch(Manifest.permission.READ_EXTERNAL_STORAGE)
        }
    }

    CyShieldTheme(themeMode = snapshot.config.themeMode) {
        if (showSplash) {
            SplashScreen(
                onBootComplete = { showSplash = false }
            )
            return@CyShieldTheme
        }

        val dockItems = listOf(
            DockNavItem(CyShieldRoute.SHIELD, "Shield", Icons.Rounded.Shield),
            DockNavItem(CyShieldRoute.SCAN, "Scan", Icons.Rounded.Radar, badgeCount = scanFindings.size),
            DockNavItem(CyShieldRoute.APPS, "Apps", Icons.Rounded.Apps),
            DockNavItem(
                CyShieldRoute.THREATS,
                "Threats",
                Icons.Rounded.WarningAmber,
                badgeCount = snapshot.threatEvents.size
            ),
            DockNavItem(CyShieldRoute.PROFILE, "Profile", Icons.Rounded.Person)
        )

        val selectedDockRoute = if (currentRoute == CyShieldRoute.GUARD) guardReturnRoute else currentRoute

        LiquidMeshBackground(isProtected = snapshot.config.isProtectionActive) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
            ) {
                Crossfade(
                    targetState = currentRoute,
                    label = "tab_crossfade",
                    modifier = Modifier.fillMaxSize()
                ) { route ->
                    when (route) {
                        CyShieldRoute.SHIELD -> DashboardScreen(
                            snapshot = snapshot,
                            uptimeLabel = uptimeLabel,
                            manualInput = manualInput,
                            lastManualAssessment = lastManualAssessment,
                            onManualInputChange = viewModel::setManualUrlInput,
                            onToggleProtection = ::startProtectionFlow,
                            onNavigateToApps = { currentRoute = CyShieldRoute.APPS },
                            onNavigateToScan = { currentRoute = CyShieldRoute.SCAN },
                            onNavigateToGuard = {
                                guardReturnRoute = CyShieldRoute.SHIELD
                                currentRoute = CyShieldRoute.GUARD
                            },
                            onRunManualScan = {
                                viewModel.inspectLinkOrAttack(
                                    context = context,
                                    rawInput = manualInput,
                                    launchQuarantineIfDangerous = false
                                )
                            },
                            onSimulateAttack = { url, appName, pkg ->
                                viewModel.inspectLinkOrAttack(
                                    context = context,
                                    rawInput = url,
                                    sourceAppName = appName,
                                    sourcePackage = pkg,
                                    channel = "Live Simulation",
                                    launchQuarantineIfDangerous = true
                                )
                            },
                            onSimulateWormOutbreak = {
                                viewModel.simulateMessengerWormOutbreak(context)
                            }
                        )

                        CyShieldRoute.SCAN -> ScanScreen(
                            snapshot = snapshot,
                            progress = scanProgress,
                            findings = scanFindings,
                            actionBanner = scanActionBanner,
                            onStartScan = { viewModel.startFullDeviceScan(context) },
                            onStopScan = viewModel::stopFullDeviceScan,
                            onGrantAllFilesAccess = ::requestAllFilesAccessFlow,
                            onOpenLocation = { item -> viewModel.openThreatLocation(context, item) },
                            onBlockItem = viewModel::blockScannedThreat,
                            onDeleteItem = { item -> viewModel.deleteScannedThreat(context, item) },
                            onDismissBanner = viewModel::clearScanBanner,
                            onSimulateWormAttack = { viewModel.simulateMessengerWormOutbreak(context) }
                        )

                        CyShieldRoute.APPS -> AppSelectionScreen(
                            apps = viewModel.filteredApps(),
                            protectedCount = snapshot.protectedAppCount,
                            searchQuery = searchQuery,
                            selectedFilter = appFilter,
                            onSearchQueryChange = viewModel::setSearchQuery,
                            onFilterSelect = viewModel::setAppFilter,
                            onProtectAllMessengers = viewModel::protectAllMessengersAndBrowsers,
                            onToggleApp = viewModel::toggleAppProtection,
                            onUpdateFlags = viewModel::updateAppGuardFlags
                        )

                        CyShieldRoute.THREATS -> ThreatsScreen(
                            events = snapshot.threatEvents,
                            onClearHistory = viewModel::clearThreatHistory,
                            onTestTelegramHijack = {
                                viewModel.simulateMessengerWormOutbreak(context)
                            }
                        )

                        CyShieldRoute.PROFILE -> ProfileScreen(
                            snapshot = snapshot,
                            onSelectThemeMode = viewModel::setThemeMode,
                            onToggleGodTier = viewModel::setGodTierMode,
                            onToggleAllAppsDns = viewModel::setAllAppsDnsShield,
                            onToggleStrictMode = viewModel::setStrictMode,
                            onToggleBlockApkDrops = viewModel::setBlockApkDrops,
                            onOpenGuardSetup = {
                                guardReturnRoute = CyShieldRoute.PROFILE
                                currentRoute = CyShieldRoute.GUARD
                            }
                        )

                        CyShieldRoute.GUARD -> GuardSetupScreen(
                            snapshot = snapshot,
                            deviceAudit = deviceAudit,
                            onBack = { currentRoute = guardReturnRoute },
                            onRunDeviceAudit = viewModel::runDeviceIntrusionAudit,
                            onOpenPrivacyDashboard = {
                                val openedPrivacy = runCatching {
                                    context.startActivity(Intent(Settings.ACTION_PRIVACY_SETTINGS))
                                }.isSuccess
                                if (!openedPrivacy) {
                                    runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                                }
                            },
                            onOpenAppDetails = { pkg -> viewModel.openAppDetailsSettings(context, pkg) },
                            onToggleHardwareIntrusionGuard = viewModel::setHardwareIntrusionGuard,
                            onRequestNotifications = {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                } else {
                                    openAppNotificationSettings(context)
                                }
                            },
                            onRequestAllFilesAccess = ::requestAllFilesAccessFlow,
                            onRequestBatteryUnrestricted = {
                                val openedDirect = runCatching {
                                    context.startActivity(
                                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                            data = Uri.parse("package:${context.packageName}")
                                        }
                                    )
                                }.isSuccess
                                if (!openedDirect) {
                                    runCatching {
                                        context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                                    }
                                }
                            },
                            onOpenDefaultLinkSettings = {
                                val opened = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                    runCatching {
                                        context.startActivity(
                                            Intent(Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS).apply {
                                                data = Uri.parse("package:${context.packageName}")
                                            }
                                        )
                                    }.isSuccess
                                } else false

                                if (!opened) {
                                    runCatching {
                                        context.startActivity(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                                    }
                                }
                            },
                            onOpenAccessibilitySettings = {
                                runCatching {
                                    context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                                }
                            },
                            onOpenNotificationListenerSettings = {
                                runCatching {
                                    context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                                }
                            },
                            onToggleDnsFirewall = { enable ->
                                if (!enable) {
                                    viewModel.enableDnsFirewall(context, false)
                                } else {
                                    val prepareIntent = VpnService.prepare(context)
                                    if (prepareIntent != null) {
                                        vpnPermissionLauncher.launch(prepareIntent)
                                    } else {
                                        viewModel.enableDnsFirewall(context, true)
                                    }
                                }
                            },
                            onToggleStrictMode = viewModel::setStrictMode,
                            onToggleBlockApkDrops = viewModel::setBlockApkDrops,
                            onToggleScanShorteners = viewModel::setScanShorteners
                        )
                    }
                }

                LiquidGlassFloatingDock(
                    items = dockItems,
                    selectedRoute = selectedDockRoute,
                    onSelect = { currentRoute = it },
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .navigationBarsPadding()
                )
            }
        }
    }
}

private fun openAppNotificationSettings(context: Context) {
    val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
        putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
    }
    runCatching { context.startActivity(intent) }
}
