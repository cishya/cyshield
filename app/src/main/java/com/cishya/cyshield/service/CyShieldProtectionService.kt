package com.cishya.cyshield.service

import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.cishya.cyshield.data.ProtectionRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Persistent foreground service keeping CyShield protection and Camera/Mic
 * hardware intrusion observation active even after the user closes the UI.
 */
class CyShieldProtectionService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var repository: ProtectionRepository
    private var hardwareMonitor: HardwarePrivacyMonitor? = null

    override fun onCreate() {
        super.onCreate()
        repository = ProtectionRepository.getInstance(applicationContext)
        CyShieldNotificationHelper.ensureChannels(this)
        hardwareMonitor = HardwarePrivacyMonitor(applicationContext).also { it.start() }

        promoteToForeground(dnsActive = repository.snapshot.value.config.dnsFirewallEnabled)

        var lastDnsState: Boolean? = null
        serviceScope.launch {
            repository.snapshot.collect { snap ->
                if (!snap.config.isProtectionActive) {
                    stopSelfSafely()
                    return@collect
                }
                if (lastDnsState != snap.config.dnsFirewallEnabled) {
                    lastDnsState = snap.config.dnsFirewallEnabled
                    val notification = CyShieldNotificationHelper.buildProtectionNotification(
                        context = this@CyShieldProtectionService,
                        dnsActive = snap.config.dnsFirewallEnabled
                    )
                    val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                    nm.notify(CyShieldNotificationHelper.PROTECTION_NOTIFICATION_ID, notification)
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_SHIELD -> {
                serviceScope.launch {
                    repository.setProtectionActive(false)
                    repository.setDnsFirewallEnabled(false)
                    CyShieldVpnService.stop(this@CyShieldProtectionService)
                    stopSelfSafely()
                }
                return START_NOT_STICKY
            }
            ACTION_START_SHIELD, null -> {
                serviceScope.launch {
                    if (!repository.snapshot.value.config.isProtectionActive) {
                        repository.setProtectionActive(true)
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        hardwareMonitor?.stop()
        hardwareMonitor = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun promoteToForeground(dnsActive: Boolean) {
        val notification = CyShieldNotificationHelper.buildProtectionNotification(
            context = this,
            dnsActive = dnsActive
        )
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            CyShieldNotificationHelper.PROTECTION_NOTIFICATION_ID,
            notification,
            fgsType
        )
    }

    private fun stopSelfSafely() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    companion object {
        const val ACTION_START_SHIELD = "com.cishya.cyshield.action.START_SHIELD"
        const val ACTION_STOP_SHIELD = "com.cishya.cyshield.action.STOP_SHIELD"

        fun start(context: Context) {
            val intent = Intent(context, CyShieldProtectionService::class.java).apply {
                action = ACTION_START_SHIELD
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, CyShieldProtectionService::class.java).apply {
                action = ACTION_STOP_SHIELD
            }
            context.startService(intent)
        }
    }
}
