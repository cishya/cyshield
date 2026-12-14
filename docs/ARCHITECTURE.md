# CyShield — Architecture & Security Model

## Overview
**cishya cySHield** is a native Android (Kotlin + Jetpack Compose) mobile antivirus, deep device file scanner, anti-worm, and hardware/IP intrusion protection application built with an optical **Liquid Glass** UI (`Frost Glass` & `Obsidian Glass`) and **100% on-device threat evaluation**.

## Protection Layers

1. **Deterministic On-Device Threat Engine (`core/threat/ThreatAnalyzer.kt`)**
   - Evaluates URLs, message text, and notification payloads locally with zero remote telemetry.
   - Detects brand typosquatting & homoglyph impersonation (`t.me`/Telegram, Discord, WhatsApp, Instagram, Meta, Google, Apple, Steam, Binance, PayPal, Roblox), `@` credential spoofing, punycode `xn--`, raw IP URLs & local/LAN pivot links (`192.168.x.x`), IP-grabber/tracker domains (`grabify.link`, `iplogger.org`, `2no.co`), reverse-tunnel hosts (`serveo.net`, `ngrok.io`, `localtunnel.me`), high-risk C2 ports (`4444`, `5555`, `31337`), disguised double-extension `.apk` payloads, Telegram Bot / Discord Webhook exfiltration URLs, and social-engineering lures.
   - Outputs defanged URLs (`hxxps://...[.]...`) for safe forensic inspection.

2. **Evidence-Only File & Package Forensics (`core/scanner/FileSecurityScanner.kt`, `InstalledAppRiskScorer`)**
   - Separates `AndroidManifest.xml` inspection from `classes*.dex` inspection so standard AndroidX, OAuth, and Share-sheet SDK strings in legitimate banking, gaming, browser, and creator apps do not trigger false positives.
   - Audits installer provenance (`getInstallSourceInfo` / Play Store & OEM stores) and declared service components (`PackageManager.GET_SERVICES`).
   - Detects real magic-byte header mismatches, double-extension `.apk` droppers, hardcoded Telegram Bot / Discord Webhook tokens, and sideloaded Accessibility/SMS worm combinations.
   - Supports direct folder/App Info location (`ui/util/FileLocatorHelper.kt` via `DocumentsContract` & `FileProvider`), C2/hash blocking, and user-confirmed deletion/uninstallation.

3. **Hardware Privacy & Network Intrusion Tools (`HardwarePrivacyMonitor.kt`, `core/security/DeviceIntrusionInspector.kt`)**
   - **`HardwarePrivacyMonitor`**: Uses `CameraManager.AvailabilityCallback` and `AudioManager.AudioRecordingCallback` inside `CyShieldProtectionService` (requiring zero camera/microphone permissions) to detect unexpected camera or microphone activation while the screen is locked/off.
   - **`DeviceIntrusionInspector`**: Audits USB/Wireless ADB debugging, HTTP proxies, user-installed MITM Root CA certificates (`AndroidCAStore`), Private DNS mode, `/proc/net/tcp*` listening/remote sockets (when accessible under SELinux), and third-party/sideloaded apps holding Camera/Mic/Background-Location permissions.

4. **Persistent Background Execution & Interceptors**
   - **`CyShieldProtectionService`**: `specialUse` Android Foreground Service (`stopWithTask="false"`, `START_STICKY`) keeping link, hardware, and background protection active after closing the app.
   - **`CyShieldBootReceiver`**: Auto-resumes active protection on `BOOT_COMPLETED` / `MY_PACKAGE_REPLACED`.
   - **`LinkGuardActivity`**: Intercepts `http`/`https` `ACTION_VIEW` intents and `ACTION_SEND` shared messages; blocks threats with `ThreatBlockedActivity` or forwards clean links to the user's browser.
   - **`CyShieldVpnService` + `DnsPacketParser.kt`**: Split-DNS local VPN (`10.88.0.2/32`) sinkholing malicious, IP-grabber, and C2 domains locally with `NXDOMAIN` while forwarding clean DNS queries to `1.1.1.1`.
   - **Optional `fullGuard` Flavor (`app/src/fullGuard/`)**: Adds `CyShieldAccessibilityService` (in-app screen & multi-chat anti-spreader velocity lock) and `CyShieldNotificationListenerService`, isolated from the default `sideload` flavor for clean sideloading on Android 13–16.

## Security & Privacy Boundaries
- No credentials, keys, or personal data leave the device.
- Signing keys, `local.properties`, `.env`, and compiled `.apk` outputs are excluded in `.gitignore`.
- Verified across 23 deterministic JUnit tests under `app/src/test/`.
