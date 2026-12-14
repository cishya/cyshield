package com.cishya.cyshield

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import com.cishya.cyshield.service.CyShieldNotificationHelper
import com.cishya.cyshield.ui.CyShieldApp

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        CyShieldNotificationHelper.ensureChannels(this)

        setContent {
            CyShieldApp()
        }
    }
}
