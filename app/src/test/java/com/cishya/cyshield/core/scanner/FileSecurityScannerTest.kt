package com.cishya.cyshield.core.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class FileSecurityScannerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun detectsMessengerSpreaderWormApkAndSupportsDeletion() {
        val downloadsDir = tempFolder.newFolder("Download")
        val wormApk = File(downloadsDir, "gift_photo.jpg.apk")

        ZipOutputStream(FileOutputStream(wormApk)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(
                (
                    "android.permission.BIND_ACCESSIBILITY_SERVICE " +
                        "android.permission.SEND_SMS " +
                        "org.telegram.messenger com.discord"
                    ).toByteArray(Charsets.UTF_8)
            )
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(
                (
                    "dex\n035\u0000" +
                        "https://api.telegram.org/bot99887766:AAFakeSecretBotToken12345/sendMessage " +
                        "https://te1egram-gift-claim.top/bonus " +
                        "forwardMessages getDialogs session_string"
                    ).toByteArray(Charsets.UTF_8)
            )
            zos.closeEntry()
        }

        val finding = FileSecurityScanner.scanStorageFile(wormApk)
        assertNotNull("Expected worm APK to be flagged", finding)
        assertEquals(FileRiskLevel.CRITICAL, finding!!.riskLevel)
        assertTrue(finding.riskScore >= 85)
        assertTrue(finding.extractedUrls.isNotEmpty())
        assertEquals(wormApk.absolutePath, finding.apkFileLocation)

        assertTrue(wormApk.delete())
        assertFalse(wormApk.exists())
    }

    @Test
    fun detectsDisguisedApkWithImageExtensionViaMagicBytes() {
        val telegramDir = tempFolder.newFolder("Telegram")
        val fakeJpg = File(telegramDir, "vacation_pic.jpg")

        ZipOutputStream(FileOutputStream(fakeJpg)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("android.permission.BIND_ACCESSIBILITY_SERVICE com.whatsapp".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("https://discord.com/api/webhooks/123456789012/FakeSecretWebhookToken99".toByteArray())
            zos.closeEntry()
        }

        val finding = FileSecurityScanner.scanStorageFile(fakeJpg)
        assertNotNull(finding)
        assertEquals(FileRiskLevel.CRITICAL, finding!!.riskLevel)
        assertTrue(finding.reasons.any { it.contains("does not match real binary header", ignoreCase = true) })
    }

    @Test
    fun walksAllFilesAndIgnoresCleanMediaDocxAndNotes() {
        val root = tempFolder.newFolder("PhoneStorage")
        val dcim = File(root, "DCIM").apply { mkdirs() }
        val cleanPng = File(dcim, "avatar.png")
        cleanPng.writeBytes(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))

        val cleanTxt = File(root, "shopping.txt")
        cleanTxt.writeText("Milk, bread, coffee")

        val cleanDocx = File(root, "report.docx")
        ZipOutputStream(FileOutputStream(cleanDocx)).use { zos ->
            zos.putNextEntry(ZipEntry("[Content_Types].xml"))
            zos.write("<Types></Types>".toByteArray())
            zos.closeEntry()
        }

        val downloadsDir = File(root, "Download").apply { mkdirs() }
        val cleanApk = File(downloadsDir, "clean_calculator.apk")
        ZipOutputStream(FileOutputStream(cleanApk)).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("android.permission.VIBRATE".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("dex\n035\u0000com.example.calculator".toByteArray())
            zos.closeEntry()
        }

        val visited = mutableListOf<File>()
        val findings = mutableListOf<ScannedThreatItem>()
        FileSecurityScanner.walkAllFiles(listOf(root)) { file ->
            visited.add(file)
            FileSecurityScanner.scanStorageFile(file)?.let { findings.add(it) }
        }

        assertEquals(4, visited.size)
        assertTrue("Expected zero false positives on PNG, TXT, DOCX, clean APK", findings.isEmpty())
        assertNull(FileSecurityScanner.scanStorageFile(cleanPng))
        assertNull(FileSecurityScanner.scanStorageFile(cleanDocx))
        assertNull(FileSecurityScanner.scanStorageFile(cleanApk))
    }
}
