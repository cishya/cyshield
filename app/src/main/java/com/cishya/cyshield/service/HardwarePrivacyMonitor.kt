package com.cishya.cyshield.service

import android.content.Context
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import com.cishya.cyshield.core.threat.RecommendedAction
import com.cishya.cyshield.core.threat.ThreatAssessment
import com.cishya.cyshield.core.threat.ThreatCategory
import com.cishya.cyshield.core.threat.ThreatVerdict
import com.cishya.cyshield.data.ProtectionRepository
import com.cishya.cyshield.ui.guard.ThreatBlockedActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Hardware-level Camera & Microphone intrusion observer using Android's official
 * CameraManager.AvailabilityCallback and AudioManager.AudioRecordingCallback.
 * Requires ZERO CAMERA or RECORD_AUDIO permissions. Alerts immediately if a
 * camera or microphone activates while the phone screen is locked/off.
 */
class HardwarePrivacyMonitor(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val cameraManager = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
    private val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
    private val repository = ProtectionRepository.getInstance(context.applicationContext)

    private var registered = false
    private var lastCameraAlertMs = 0L
    private var lastMicAlertMs = 0L

    private val cameraCallback = object : CameraManager.AvailabilityCallback() {
        override fun onCameraUnavailable(cameraId: String) {
            super.onCameraUnavailable(cameraId)
            val screenInteractive = powerManager?.isInteractive ?: true
            val isActive = repository.snapshot.value.config.isProtectionActive
            val guardEnabled = repository.snapshot.value.config.hardwareIntrusionGuard

            repository.updateHardwareSensorState(
                cameraInUse = true,
                lastCameraEventMillis = System.currentTimeMillis()
            )

            if (isActive && guardEnabled && !screenInteractive) {
                val now = System.currentTimeMillis()
                if (now - lastCameraAlertMs > 12_000L) {
                    lastCameraAlertMs = now
                    raiseSensorIntrusionAlert(
                        sensorName = "Camera (ID $cameraId)",
                        reason = "Camera hardware activated while phone screen was locked/off — possible silent remote spyware access"
                    )
                }
            }
        }

        override fun onCameraAvailable(cameraId: String) {
            super.onCameraAvailable(cameraId)
            repository.updateHardwareSensorState(cameraInUse = false)
        }
    }

    private val audioCallback = object : AudioManager.AudioRecordingCallback() {
        override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>?) {
            super.onRecordingConfigChanged(configs)
            val activeCount = configs?.size ?: 0
            val micActive = activeCount > 0
            repository.updateHardwareSensorState(
                micInUse = micActive,
                lastMicEventMillis = if (micActive) System.currentTimeMillis() else null
            )

            val screenInteractive = powerManager?.isInteractive ?: true
            val isActive = repository.snapshot.value.config.isProtectionActive
            val guardEnabled = repository.snapshot.value.config.hardwareIntrusionGuard

            if (micActive && isActive && guardEnabled && !screenInteractive) {
                val now = System.currentTimeMillis()
                if (now - lastMicAlertMs > 12_000L) {
                    lastMicAlertMs = now
                    raiseSensorIntrusionAlert(
                        sensorName = "Microphone ($activeCount active stream)",
                        reason = "Microphone recording started while phone screen was locked/off — inspect recent Camera/Mic apps immediately"
                    )
                }
            }
        }
    }

    fun start() {
        if (registered) return
        registered = true
        runCatching { cameraManager?.registerAvailabilityCallback(cameraCallback, mainHandler) }
        runCatching { audioManager?.registerAudioRecordingCallback(audioCallback, mainHandler) }
    }

    fun stop() {
        if (!registered) return
        registered = false
        runCatching { cameraManager?.unregisterAvailabilityCallback(cameraCallback) }
        runCatching { audioManager?.unregisterAudioRecordingCallback(audioCallback) }
        scope.cancel()
    }

    private fun raiseSensorIntrusionAlert(sensorName: String, reason: String) {
        val assessment = ThreatAssessment(
            target = "hardware://$sensorName",
            normalizedHost = sensorName,
            defangedTarget = "Hardware Intrusion: $sensorName",
            verdict = ThreatVerdict.MALICIOUS,
            category = ThreatCategory.REMOTE_ACCESS_TUNNEL,
            riskScore = 96,
            reasons = listOf(
                reason,
                "Open Security Tools → Hardware Privacy Audit to revoke Camera/Mic permissions or turn off OS sensors"
            ),
            recommendedAction = RecommendedAction.BLOCK
        )

        scope.launch {
            val event = repository.recordInspection(
                assessment = assessment,
                sourcePackage = "hardware.sensor",
                sourceAppName = "Camera & Mic Intrusion Guard",
                channel = "Hardware Sensor Guard",
                wasBlocked = true
            )
            if (event != null) {
                CyShieldNotificationHelper.postThreatBlockedNotification(context, event)
            }
        }

        context.startActivity(
            ThreatBlockedActivity.createIntent(
                context = context,
                sourceAppName = "Camera & Mic Guard",
                sourcePackage = "hardware.sensor",
                channel = "Hardware Sensor Guard",
                targetUrl = "",
                assessment = assessment,
                allowBypass = false
            )
        )
    }
}
