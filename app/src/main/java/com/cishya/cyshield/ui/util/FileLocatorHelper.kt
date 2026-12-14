package com.cishya.cyshield.ui.util

import android.app.DownloadManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.Settings
import androidx.core.content.FileProvider
import com.cishya.cyshield.core.scanner.FileFindingOrigin
import com.cishya.cyshield.core.scanner.ScannedThreatItem
import java.io.File

object FileLocatorHelper {

    data class LocateResult(
        val openedExternal: Boolean,
        val message: String
    )

    fun locateThreatItem(context: Context, item: ScannedThreatItem): LocateResult {
        copyToClipboard(context, item.apkFileLocation)

        if (item.origin == FileFindingOrigin.INSTALLED_APP) {
            val appInfoIntent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:${item.filePathOrPackage}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            val opened = runCatching { context.startActivity(appInfoIntent) }.isSuccess
            return if (opened) {
                LocateResult(true, "Opened App Info (APK path copied): ${item.apkFileLocation}")
            } else {
                LocateResult(false, "Path copied to clipboard: ${item.apkFileLocation}")
            }
        }

        val targetFile = File(item.apkFileLocation)
        val parentDir = targetFile.parentFile ?: targetFile
        val extRoot = runCatching { Environment.getExternalStorageDirectory().canonicalPath }.getOrNull()
        val parentCanon = runCatching { parentDir.canonicalPath }.getOrNull()

        // 1. Try opening exact folder in Android's built-in DocumentsUI / Files app
        if (extRoot != null && parentCanon != null && parentCanon.startsWith(extRoot)) {
            val relPath = parentCanon.removePrefix(extRoot).trimStart(File.separatorChar)
            val docId = if (relPath.isBlank()) "primary:" else "primary:$relPath"
            val docUri = DocumentsContract.buildDocumentUri("com.android.externalstorage.documents", docId)

            val filesIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(docUri, "vnd.android.document/directory")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            if (runCatching { context.startActivity(filesIntent) }.isSuccess) {
                return LocateResult(true, "Opened folder in Files (path copied): ${parentDir.absolutePath}")
            }

            // 2. Fallback: ACTION_OPEN_DOCUMENT with EXTRA_INITIAL_URI on API 26+
            val treeIntent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    putExtra(DocumentsContract.EXTRA_INITIAL_URI, docUri)
                }
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (runCatching { context.startActivity(treeIntent) }.isSuccess) {
                return LocateResult(true, "Opened file picker at folder (path copied): ${parentDir.absolutePath}")
            }
        }

        // 3. Fallback: Downloads app if inside Downloads
        if (item.apkFileLocation.contains("/Download", ignoreCase = true)) {
            val dlIntent = Intent(DownloadManager.ACTION_VIEW_DOWNLOADS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (runCatching { context.startActivity(dlIntent) }.isSuccess) {
                return LocateResult(true, "Opened Downloads (path copied): ${item.apkFileLocation}")
            }
        }

        // 4. Fallback: FileProvider parent or file view
        if (targetFile.exists()) {
            val fpOpened = runCatching {
                val uri = FileProvider.getUriForFile(
                    context,
                    "${context.packageName}.fileprovider",
                    targetFile
                )
                val view = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, "*/*")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(view)
            }.isSuccess
            if (fpOpened) {
                return LocateResult(true, "Opened file inspector (path copied): ${item.apkFileLocation}")
            }
        }

        return LocateResult(false, "File path copied to clipboard: ${item.apkFileLocation}")
    }

    private fun copyToClipboard(context: Context, text: String) {
        runCatching {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            cm.setPrimaryClip(ClipData.newPlainText("cySHield path", text))
        }
    }
}
