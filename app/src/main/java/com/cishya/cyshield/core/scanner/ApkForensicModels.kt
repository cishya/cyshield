package com.cishya.cyshield.core.scanner

enum class FileRiskLevel(val label: String) {
    SAFE("Safe"),
    LOW("Low Risk"),
    SUSPICIOUS("Suspicious"),
    CRITICAL("Critical Threat")
}

enum class FileFindingOrigin(val label: String) {
    STORAGE_FILE("Storage File"),
    INSTALLED_APP("Installed App")
}

data class ScannedThreatItem(
    val id: String,
    val displayName: String,
    val filePathOrPackage: String,
    val apkFileLocation: String = filePathOrPackage,
    val installerLabel: String = "",
    val origin: FileFindingOrigin,
    val sizeBytes: Long,
    val sha256: String,
    val riskScore: Int,
    val riskLevel: FileRiskLevel,
    val classification: String,
    val reasons: List<String>,
    val extractedUrls: List<String> = emptyList(),
    val isBlocked: Boolean = false,
    val isDeleted: Boolean = false
)

data class FullScanProgress(
    val isScanning: Boolean = false,
    val filesScanned: Int = 0,
    val installedAppsAudited: Int = 0,
    val threatsFound: Int = 0,
    val currentTarget: String = "",
    val recentScannedItems: List<String> = emptyList(),
    val completedAtMillis: Long = 0L,
    val hasAllFilesAccess: Boolean = false
)
