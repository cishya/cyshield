package com.cishya.cyshield.core.scanner

import com.cishya.cyshield.core.threat.ThreatAnalyzer
import com.cishya.cyshield.core.threat.ThreatVerdict
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipInputStream
import kotlin.math.min

/**
 * High-precision on-device file, archive, APK, and binary-header security scanner.
 * Separates AndroidManifest.xml inspection from DEX bytecode inspection to avoid
 * false positives from normal AndroidX, Firebase, Share-sheet, or SDK strings.
 */
object FileSecurityScanner {

    private val strictBinaryMismatchExtensions = setOf(
        "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic",
        "mp4", "mkv", "mov", "avi", "mp3", "wav", "ogg", "m4a",
        "pdf", "txt"
    )

    private val scriptOrWebExtensions = setOf(
        "sh", "bat", "cmd", "ps1", "vbs", "js", "html", "htm"
    )

    private val messengerPackageMarkers = listOf(
        "org.telegram.messenger",
        "org.thunderdog.challegram",
        "com.discord",
        "com.whatsapp",
        "com.instagram.android",
        "com.facebook.orca"
    )

    // Real credentialed exfiltration endpoints (with actual bot/webhook tokens)
    private val telegramBotExfilRegex = Regex(
        """(?i)https?://api\.telegram\.org/bot\d{5,}:[A-Za-z0-9_-]{12,}"""
    )
    private val discordWebhookExfilRegex = Regex(
        """(?i)https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{10,}/[A-Za-z0-9_-]{12,}"""
    )

    private val benignSdkHosts = setOf(
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "www.apache.org",
        "apache.org",
        "opensource.org",
        "creativecommons.org",
        "github.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "android.com",
        "x.com",
        "twitter.com",
        "yandex.ru",
        "yandex.com",
        "youtube.com",
        "youtu.be",
        "example.com",
        "example.org",
        "localhost"
    )

    fun scanStorageFile(
        file: File,
        isTrustedInstalledPackage: Boolean = false
    ): ScannedThreatItem? {
        if (!file.exists() || !file.isFile || !file.canRead()) return null
        val name = file.name
        val lowerName = name.lowercase(Locale.ROOT)
        val ext = lowerName.substringAfterLast('.', "")

        val header = readHeaderBytes(file, 16)
        val isZipHeader = header.size >= 4 &&
            header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
            header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
        val isDexHeader = header.size >= 4 &&
            header[0] == 'd'.code.toByte() && header[1] == 'e'.code.toByte() &&
            header[2] == 'x'.code.toByte() && header[3] == '\n'.code.toByte()
        val isPeExeHeader = header.size >= 2 &&
            header[0] == 'M'.code.toByte() && header[1] == 'Z'.code.toByte()
        val isElfHeader = header.size >= 4 &&
            header[0] == 0x7F.toByte() && header[1] == 'E'.code.toByte() &&
            header[2] == 'L'.code.toByte() && header[3] == 'F'.code.toByte()

        val reasons = mutableListOf<String>()
        val extractedUrls = mutableListOf<String>()
        var score = 0
        var classification = "Clean File"

        fun bump(points: Int, label: String, reason: String) {
            score = min(100, score + points)
            if (classification == "Clean File" || points >= 40) {
                classification = label
            }
            if (reason !in reasons) reasons.add(reason)
        }

        // 1. Magic-byte mismatch on non-ZIP media/text files (never false-positive on .docx/.xlsx)
        if (!isTrustedInstalledPackage && ext in strictBinaryMismatchExtensions &&
            (isZipHeader || isDexHeader || isPeExeHeader || isElfHeader)
        ) {
            val detectedType = when {
                isZipHeader -> "ZIP/APK archive"
                isDexHeader -> "Android DEX bytecode"
                isPeExeHeader -> "Windows PE executable"
                else -> "Native ELF binary"
            }
            bump(
                90,
                "Disguised Executable / Trojan",
                "Extension .$ext does not match real binary header ($detectedType)"
            )
        }

        // 2. Double extension trick (e.g. photo_album.jpg.apk)
        if (Regex("""\.(jpg|jpeg|png|pdf|mp4|doc|docx|txt)\.(apk|xapk|apkm|exe|bat|scr)$""").containsMatchIn(lowerName)) {
            bump(
                92,
                "Disguised Installer Payload",
                "Double-extension filename masks an executable installer"
            )
        }

        // 3. Raw Windows/script executables on phone storage
        if (ext in setOf("exe", "msi", "bat", "cmd", "scr", "vbs", "ps1")) {
            bump(68, "Executable Drop Payload", "Raw executable/script file (.$ext) stored on device")
        }

        // 4. Deep APK / ZIP inspection (skip for verified Play/OEM Store apps to avoid noise & huge game latency)
        val shouldInspectArchive = !isTrustedInstalledPackage && (
            ext in setOf("apk", "xapk", "apkm", "apks") ||
                (isZipHeader && ext in strictBinaryMismatchExtensions)
            )
        if (shouldInspectArchive) {
            inspectArchiveFile(file, ext, reasons, extractedUrls) { pts, cls ->
                score = min(100, score + pts)
                if (pts >= 35 || classification == "Clean File") {
                    classification = cls
                }
            }
        }

        // 5. Script or HTML phishing lure inspection
        if (ext in scriptOrWebExtensions && file.length() in 1L..262_144L) {
            inspectTextPayload(file, reasons, extractedUrls) { pts, cls ->
                score = min(100, score + pts)
                if (pts >= 35 || classification == "Clean File") {
                    classification = cls
                }
            }
        }

        if (score < 35) return null

        val level = when {
            score >= 70 -> FileRiskLevel.CRITICAL
            score >= 40 -> FileRiskLevel.SUSPICIOUS
            else -> FileRiskLevel.LOW
        }

        return ScannedThreatItem(
            id = "file:${file.absolutePath.hashCode()}:${file.length()}",
            displayName = name,
            filePathOrPackage = file.absolutePath,
            apkFileLocation = file.absolutePath,
            installerLabel = "Device Storage",
            origin = FileFindingOrigin.STORAGE_FILE,
            sizeBytes = file.length(),
            sha256 = computeSha256(file),
            riskScore = score,
            riskLevel = level,
            classification = classification,
            reasons = reasons,
            extractedUrls = extractedUrls.distinct().take(8)
        )
    }

    private fun inspectArchiveFile(
        file: File,
        ext: String,
        reasons: MutableList<String>,
        extractedUrls: MutableList<String>,
        onScore: (points: Int, classification: String) -> Unit
    ) {
        var hasManifest = false
        var hasDex = false
        val manifestText = StringBuilder()
        val dexText = StringBuilder()

        runCatching {
            ZipInputStream(FileInputStream(file).buffered()).use { zis ->
                var entriesScanned = 0
                while (entriesScanned < 160) {
                    val entry = zis.nextEntry ?: break
                    entriesScanned++
                    val entryName = entry.name.lowercase(Locale.ROOT)
                    if (entryName == "androidmanifest.xml") {
                        hasManifest = true
                        val bytes = readCappedEntryBytes(zis, maxBytes = 512_000)
                        extractPrintableStrings(bytes, manifestText)
                    } else if (entryName.startsWith("classes") && entryName.endsWith(".dex") && dexText.length < 750_000) {
                        hasDex = true
                        val bytes = readCappedEntryBytes(zis, maxBytes = 512_000)
                        extractPrintableStrings(bytes, dexText)
                    } else if (entryName.endsWith(".apk") && ext !in setOf("xapk", "apkm", "apks")) {
                        reasons.add("Contains nested APK drop inside archive (${entry.name})")
                        onScore(50, "Nested APK Dropper")
                    }
                    zis.closeEntry()
                }
            }
        }

        if (!hasManifest && !hasDex) return

        val manifestStr = manifestText.toString()
        val dexStr = dexText.toString()
        val dexLower = dexStr.lowercase(Locale.ROOT)

        // Check actual Manifest permission & service entries (NOT DEX library constants!)
        val hasManifestAccessibility = manifestStr.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")
        val hasManifestSendSms = manifestStr.contains("android.permission.SEND_SMS")
        val hasManifestReadSms = manifestStr.contains("android.permission.READ_SMS") ||
            manifestStr.contains("android.permission.RECEIVE_SMS")
        val hasManifestContacts = manifestStr.contains("android.permission.READ_CONTACTS")
        val hasManifestInstall = manifestStr.contains("android.permission.REQUEST_INSTALL_PACKAGES")

        val manifestTargetsMessengers = messengerPackageMarkers.filter {
            manifestStr.contains(it, ignoreCase = true)
        }
        val dexTargetsMessengers = messengerPackageMarkers.filter { dexLower.contains(it) }

        val botMatches = telegramBotExfilRegex.findAll(dexStr).map { it.value }.toList()
        val webhookMatches = discordWebhookExfilRegex.findAll(dexStr).map { it.value }.toList()
        val allC2Matches = (botMatches + webhookMatches).distinct()

        allC2Matches.forEach { extractedUrls.add(ThreatAnalyzer.defang(it)) }

        // Only evaluate high-confidence MALICIOUS URLs in DEX (excluding benign OSS/docs/SDK domains)
        val highConfidenceBadUrls = ThreatAnalyzer.extractUrls(dexStr)
            .asSequence()
            .filter { url ->
                val host = runCatching { URI(url).host?.lowercase(Locale.ROOT) }.getOrNull().orEmpty()
                host.isNotBlank() && !isBenignHost(host)
            }
            .map { ThreatAnalyzer.analyzeUrl(it) }
            .filter { it.verdict == ThreatVerdict.MALICIOUS && it.riskScore >= 72 }
            .distinctBy { it.normalizedHost }
            .take(5)
            .toList()

        highConfidenceBadUrls.forEach { extractedUrls.add(it.defangedTarget) }

        // High-precision Worm / Trojan classification
        if (allC2Matches.isNotEmpty()) {
            reasons.add("Contains hardcoded Telegram Bot / Discord Webhook exfiltration URL")
            onScore(78, "Messenger Exfiltration Trojan")
        }

        if (hasManifestAccessibility && (hasManifestSendSms || hasManifestInstall || hasManifestContacts || manifestTargetsMessengers.isNotEmpty() || allC2Matches.isNotEmpty())) {
            val targets = (manifestTargetsMessengers + dexTargetsMessengers).distinct().take(3)
            val suffix = if (targets.isNotEmpty()) " targeting ${targets.joinToString(", ")}" else ""
            reasons.add("Manifest declares Accessibility automation + high-risk hijack permissions$suffix")
            onScore(76, "Messenger Worm / UI Hijack APK")
        }

        if (hasManifestSendSms && hasManifestContacts && hasManifestReadSms) {
            reasons.add("Manifest declares SMS + Contacts worm broadcast combination (SEND_SMS, READ_CONTACTS, READ_SMS)")
            onScore(75, "SMS & Contact Worm APK")
        }

        val hasWormBehaviorStrings = (dexLower.contains("forwardmessages") || dexLower.contains("getdialogs")) &&
            (dexLower.contains("session_string") || dexLower.contains("tdata"))
        if (hasWormBehaviorStrings && (hasManifestAccessibility || allC2Matches.isNotEmpty() || highConfidenceBadUrls.isNotEmpty())) {
            reasons.add("Contains automated messenger session-harvest & mass-forward worm routines")
            onScore(65, "Messenger Spreader Worm APK")
        }

        if (highConfidenceBadUrls.isNotEmpty()) {
            reasons.add(
                "Embedded phishing/C2 domain(s): ${highConfidenceBadUrls.take(2).joinToString { it.defangedTarget }}"
            )
            onScore(68, "Trojanized APK with Malicious C2")
        }
    }

    private fun isBenignHost(host: String): Boolean {
        return benignSdkHosts.any { host == it || host.endsWith(".$it") }
    }

    private fun inspectTextPayload(
        file: File,
        reasons: MutableList<String>,
        extractedUrls: MutableList<String>,
        onScore: (points: Int, classification: String) -> Unit
    ) {
        val text = runCatching { file.readText(Charsets.UTF_8) }.getOrNull().orEmpty()
        if (text.isBlank()) return
        val lower = text.lowercase(Locale.ROOT)

        val assessment = ThreatAnalyzer.analyzeText(text)
        if (assessment.verdict == ThreatVerdict.MALICIOUS) {
            extractedUrls.add(assessment.defangedTarget)
            reasons.add("Embedded malicious URL/lure: ${assessment.defangedTarget}")
            onScore(assessment.riskScore, assessment.category.label)
        }

        if (telegramBotExfilRegex.containsMatchIn(text) || discordWebhookExfilRegex.containsMatchIn(text)) {
            reasons.add("Script exfiltrates data to hardcoded Telegram Bot or Discord Webhook")
            onScore(78, "Exfiltration Script")
        }
        if (lower.contains("frombase64string") || (lower.contains("eval(") && lower.contains("atob("))) {
            reasons.add("Obfuscated Base64/eval execution pattern")
            onScore(52, "Obfuscated Script Payload")
        }
    }

    private fun readHeaderBytes(file: File, maxLen: Int): ByteArray {
        return runCatching {
            FileInputStream(file).use { fis ->
                val buf = ByteArray(maxLen)
                val read = fis.read(buf)
                if (read <= 0) ByteArray(0) else buf.copyOf(read)
            }
        }.getOrDefault(ByteArray(0))
    }

    private fun readCappedEntryBytes(zis: ZipInputStream, maxBytes: Int): ByteArray {
        val buf = ByteArray(8192)
        val out = ByteArrayOutputStream()
        var total = 0
        while (total < maxBytes) {
            val n = zis.read(buf, 0, min(buf.size, maxBytes - total))
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private fun extractPrintableStrings(bytes: ByteArray, out: StringBuilder) {
        val run = StringBuilder()
        for (b in bytes) {
            val c = b.toInt() and 0xFF
            if (c in 32..126) {
                run.append(c.toChar())
            } else {
                if (run.length >= 6) {
                    out.append(run).append('\n')
                }
                run.setLength(0)
            }
        }
        if (run.length >= 6) out.append(run).append('\n')

        run.setLength(0)
        var i = 0
        while (i + 1 < bytes.size) {
            val lo = bytes[i].toInt() and 0xFF
            val hi = bytes[i + 1].toInt() and 0xFF
            if (hi == 0 && lo in 32..126) {
                run.append(lo.toChar())
                i += 2
            } else {
                if (run.length >= 6) {
                    out.append(run).append('\n')
                }
                run.setLength(0)
                i += 2
            }
        }
        if (run.length >= 6) out.append(run).append('\n')
    }

    fun computeSha256(file: File): String {
        return runCatching {
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { fis ->
                val buf = ByteArray(16384)
                while (true) {
                    val read = fis.read(buf)
                    if (read <= 0) break
                    digest.update(buf, 0, read)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        }.getOrDefault("")
    }

    fun walkAllFiles(
        roots: List<File>,
        onVisitFile: (File) -> Unit
    ) {
        val stack = ArrayDeque<File>()
        roots.forEach { if (it.exists()) stack.add(it) }
        val visitedDirs = HashSet<String>()

        while (stack.isNotEmpty()) {
            val current = stack.removeLast()
            val canonical = runCatching { current.canonicalPath }.getOrDefault(current.absolutePath)
            if (current.isDirectory) {
                if (!visitedDirs.add(canonical)) continue
                val children = current.listFiles() ?: continue
                for (child in children) {
                    stack.add(child)
                }
            } else if (current.isFile) {
                onVisitFile(current)
            }
        }
    }
}
