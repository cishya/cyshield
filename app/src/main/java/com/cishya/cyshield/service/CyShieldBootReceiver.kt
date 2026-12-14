package com.cishya.cyshield.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.cishya.cyshield.data.ProtectionRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Automatically resumes CyShield's background foreground shield after device reboot
 * or app update if the user had protection enabled.
 */
class CyShieldBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val repo = ProtectionRepository.getInstance(context.applicationContext)
                val snap = repo.currentSnapshotSync()
                if (snap.config.isProtectionActive) {
                    CyShieldProtectionService.start(context.applicationContext)
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}
