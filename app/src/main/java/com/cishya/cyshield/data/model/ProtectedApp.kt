package com.cishya.cyshield.data.model

enum class AppCategory(val label: String) {
    MESSENGER("Messengers"),
    SOCIAL("Social"),
    BROWSER("Browsers"),
    FINANCE("Finance"),
    UTILITY("Other Apps")
}

data class AppGuardFlags(
    val linkGuard: Boolean = true,
    val screenWatch: Boolean = true,
    val notificationScan: Boolean = true,
    val dnsFilter: Boolean = true
)

data class ProtectedApp(
    val packageName: String,
    val appName: String,
    val category: AppCategory,
    val isInstalled: Boolean,
    val isProtected: Boolean,
    val threatFocus: String,
    val guardFlags: AppGuardFlags = AppGuardFlags(),
    val threatsBlocked: Int = 0
)
