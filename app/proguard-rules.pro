# Keep CyShield service entrypoints, activities, and threat models intact under R8
-keep class com.cishya.cyshield.service.** { *; }
-keep class com.cishya.cyshield.core.threat.** { *; }
-keep class com.cishya.cyshield.core.dns.** { *; }
-keep class com.cishya.cyshield.data.model.** { *; }
-keep class com.cishya.cyshield.ui.guard.** { *; }
