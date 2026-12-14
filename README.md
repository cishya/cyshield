# CyShield (`cishya cySHield`)

![CyShield Repository Banner](./docs/previews/cyshield-cover.svg)

**cishya cySHield** is an Android mobile security, deep storage scanner, anti-worm, and hardware/IP intrusion shield built with Kotlin, Jetpack Compose, and an optical **Liquid Glass** interface (**Frost Glass** & **Obsidian Glass** themes). It protects against phishing links, IP-grabbers, messenger worm spreaders, Telegram/Discord account-takeover hijacks, secret camera/mic activation, and disguised `.apk` drops — **100% on-device** and running persistently in the background even after closing the app.

---

## UI Preview

![CyShield Frost Liquid Glass UI Preview](./docs/previews/cyshield-ui-preview.svg)

---

## Key Features

- **Optical Liquid Glass UI (`Frost Glass` & `Obsidian Glass`)**
  - Animated `cishya cySHield` splash screen with crystalline shield emblem and staged boot sequence.
  - Refractive optical glass panels with inner molded depth bevels, bright specular edges, and a blurred frosted 5-tab floating dock (`Shield`, `Scan`, `Apps`, `Threats`, `Profile`).
- **Deep Phone File & APK Scanner (`Scan` Tab / `FileSecurityScanner.kt`)**
  - Streams live audited apps and device storage files (`MANAGE_EXTERNAL_STORAGE` when granted) to detect magic-byte mismatches (e.g., an APK disguised as `.jpg`), double extensions (`photo.jpg.apk`), manifest hijack permissions, and hardcoded Telegram Bot / Discord Webhook C2 endpoints—with zero false positives on legitimate banking, gaming, browser, and creator apps.
  - Every finding includes its exact on-disk path with **`Locate` / `App Info`** (`DocumentsContract` + `FileProvider`), **`Block`**, and **`Delete` / `Uninstall`** actions.
- **Camera, Mic, IP & MITM Intrusion Tools (`Security Tools & OS Guards`)**
  - **Camera & Mic Intrusion Guard (`HardwarePrivacyMonitor.kt`)**: Observes `CameraManager.AvailabilityCallback` and `AudioManager.AudioRecordingCallback` without extra sensor permissions, triggering an immediate intrusion alert if the camera or microphone activates while the phone screen is locked/off, plus a 1-tap Camera/Mic app permission audit.
  - **Phone IP, Connection & MITM Inspector (`DeviceIntrusionInspector.kt`)**: Audits Wireless/USB ADB debugging, HTTP proxies, user-installed SSL MITM root certificates (`AndroidCAStore`), Private DNS, and accessible `/proc/net/tcp*` listening/C2 sockets.
- **Internet Web, IP-Grabber & Anti-Spreader Defense**
  - Blocks IP-grabbers (`grabify.link`, `iplogger.org`, `2no.co`), reverse-access tunnels (`serveo.net`, `ngrok.io`), LAN/ADB pivot URLs, high-risk C2 ports (`4444`, `5555`, `31337`), and multi-chat messenger worm broadcasts (`SpreaderBehaviorDetector.kt`).
- **Persistent Background Protection & Per-App Guard**
  - Sticky `specialUse` foreground service (`CyShieldProtectionService`), reboot restore (`CyShieldBootReceiver`), instant link & Share-to-Scan interceptor (`LinkGuardActivity`), and split-DNS firewall (`CyShieldVpnService`).

---

## Build Flavors

| Flavor | Purpose | Notes |
|---|---|---|
| `sideload` *(default)* | Direct APK installation on phones | Excludes `BIND_ACCESSIBILITY_SERVICE`, `BIND_NOTIFICATION_LISTENER_SERVICE`, and `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` for clean sideload compatibility with Play Protect Enhanced Fraud Protection. |
| `fullGuard` | ADB / Developer / Play distribution | Adds `CyShieldAccessibilityService` (in-app screen & multi-chat anti-spreader lock) and `CyShieldNotificationListenerService`. |

---

## Build & Verify (Android)

Requires JDK 17+ (or Android Studio JBR) and Android SDK Platform 35.

```powershell
# Run all 23 unit tests
.\gradlew.bat testSideloadDebugUnitTest

# Build signed sideload Release APK
.\gradlew.bat assembleSideloadRelease

# Build fullGuard Debug APK
.\gradlew.bat assembleFullGuardDebug
```
