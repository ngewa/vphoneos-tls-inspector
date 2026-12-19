package com.vphoneos.tlsinspector.update

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class AppUpdateInfo(
    val version: String,
    val tagName: String,
    val downloadUrl: String,
    val assetName: String,
    val sizeBytes: Long,
    val expectedSha256: String?,
    val releaseNotes: String,
    val htmlUrl: String,
    val publishedAt: String = ""
)

object AppUpdater {
    private const val RELEASES_API_URL =
        "https://api.github.com/repos/ngewa/vphoneos-tls-inspector/releases/latest"
    private const val RELEASES_LIST_API_URL =
        "https://api.github.com/repos/ngewa/vphoneos-tls-inspector/releases"
    private const val ALLOWED_DOWNLOAD_PREFIX =
        "https://github.com/ngewa/vphoneos-tls-inspector/releases/download/"

    fun getCurrentVersionName(context: Context): String {
        return runCatching {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            info.versionName ?: "0.0.0"
        }.getOrDefault("0.0.0")
    }

    fun compareSemVer(a: String, b: String): Int {
        val pa = a.removePrefix("v").substringBefore("-").split(".").map { it.toIntOrNull() ?: 0 }
        val pb = b.removePrefix("v").substringBefore("-").split(".").map { it.toIntOrNull() ?: 0 }
        val maxLen = maxOf(pa.size, pb.size)
        for (i in 0 until maxLen) {
            val va = pa.getOrElse(i) { 0 }
            val vb = pb.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }

    fun checkForUpdate(currentVersion: String): AppUpdateInfo? {
        val candidates = runCatching { fetchLatestCandidates(limit = 10) }.getOrNull()
        val bestFromList = candidates
            ?.filter { compareSemVer(it.version, currentVersion) > 0 }
            ?.maxWithOrNull { a, b -> compareSemVer(a.version, b.version) }
        if (bestFromList != null) {
            return bestFromList
        }

        val conn = (URL(RELEASES_API_URL).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            useCaches = false
            setRequestProperty("Cache-Control", "no-cache")
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 10000
            readTimeout = 15000
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("GitHub API mengembalikan HTTP $code")
        }
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        val json = JSONObject(body)
        val info = parseReleaseJson(json) ?: return null
        if (compareSemVer(info.version, currentVersion) <= 0) {
            return null
        }
        return info
    }

    private fun fetchLatestCandidates(limit: Int = 10): List<AppUpdateInfo> {
        val conn = (URL("$RELEASES_LIST_API_URL?per_page=$limit").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            useCaches = false
            setRequestProperty("Cache-Control", "no-cache")
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 10000
            readTimeout = 15000
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("GitHub API mengembalikan HTTP $code")
        }
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        val arr = JSONArray(body)
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                if (obj.optBoolean("draft", false) || obj.optBoolean("prerelease", false)) continue
                parseReleaseJson(obj)?.let { add(it) }
            }
        }
    }

    fun fetchReleaseHistory(limit: Int = 15): List<AppUpdateInfo> {
        val conn = (URL("$RELEASES_LIST_API_URL?per_page=$limit").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            useCaches = false
            setRequestProperty("Cache-Control", "no-cache")
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 10000
            readTimeout = 15000
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("GitHub API mengembalikan HTTP $code")
        }
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        val arr = JSONArray(body)
        return buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                parseReleaseJson(obj)?.let { add(it) }
            }
        }
    }

    private fun parseReleaseJson(json: JSONObject): AppUpdateInfo? {
        val tagName = json.optString("tag_name", "").trim()
        val remoteVersion = tagName.removePrefix("v").trim()
        if (remoteVersion.isEmpty()) return null

        val assets = json.optJSONArray("assets") ?: return null
        var selectedAsset: JSONObject? = null
        for (i in 0 until assets.length()) {
            val item = assets.optJSONObject(i) ?: continue
            val name = item.optString("name", "")
            if (name.endsWith(".apk", ignoreCase = true)) {
                selectedAsset = item
                if (name == "vti-inspector-debug.apk") break
            }
        }
        val asset = selectedAsset ?: return null
        val dlUrl = asset.optString("browser_download_url", "").trim()
        if (!dlUrl.startsWith(ALLOWED_DOWNLOAD_PREFIX)) {
            return null
        }
        val rawDigest = if (!asset.isNull("digest")) asset.optString("digest", "").trim() else ""
        val sha256 = rawDigest
            .removePrefix("sha256:")
            .trim()
            .lowercase()
            .takeIf { it.length == 64 && it.all { ch -> ch in '0'..'9' || ch in 'a'..'f' } }

        return AppUpdateInfo(
            version = remoteVersion,
            tagName = tagName,
            downloadUrl = dlUrl,
            assetName = asset.optString("name", "vti-update.apk"),
            sizeBytes = asset.optLong("size", 0L),
            expectedSha256 = sha256,
            releaseNotes = json.optString("body", "").trim(),
            htmlUrl = json.optString("html_url", ""),
            publishedAt = json.optString("published_at", "").trim()
        )
    }

    fun downloadUpdateApk(
        context: Context,
        update: AppUpdateInfo,
        onProgress: (Float) -> Unit
    ): File {
        require(update.downloadUrl.startsWith(ALLOWED_DOWNLOAD_PREFIX)) {
            "URL unduhan APK tidak berasal dari rilis resmi repositori"
        }
        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        // Bersihkan APK update lama agar cache tidak menumpuk
        updatesDir.listFiles()?.forEach { old ->
            if (old.name.endsWith(".apk") && old.name != "vti-${update.version}.apk") {
                old.delete()
            }
        }

        val destFile = File(updatesDir, "vti-${update.version}.apk")
        val tempFile = File(updatesDir, "vti-${update.version}.apk.part")

        val conn = (URL(update.downloadUrl).openConnection() as HttpURLConnection).apply {
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 15000
            readTimeout = 120000
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("Unduhan APK gagal (HTTP $code)")
        }

        val totalBytes = conn.contentLengthLong.takeIf { it > 0 } ?: update.sizeBytes
        val digest = MessageDigest.getInstance("SHA-256")
        var downloaded = 0L

        conn.inputStream.use { input ->
            tempFile.outputStream().use { output ->
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    output.write(buf, 0, read)
                    digest.update(buf, 0, read)
                    downloaded += read
                    if (totalBytes > 0) {
                        onProgress((downloaded.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f))
                    }
                }
            }
        }

        val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
        if (update.expectedSha256 != null && actualSha != update.expectedSha256) {
            tempFile.delete()
            throw SecurityException("Verifikasi SHA-256 APK gagal (diharapkan=${update.expectedSha256}, aktual=$actualSha)")
        }

        if (destFile.exists()) destFile.delete()
        if (!tempFile.renameTo(destFile)) {
            tempFile.copyTo(destFile, overwrite = true)
            tempFile.delete()
        }
        onProgress(1f)
        return destFile
    }

    /**
     * Memeriksa izin pasang APK sumber tak dikenal (Android 8.0+) lalu meluncurkan installer sistem.
     * Mengembalikan `true` jika installer diluncurkan, atau `false` jika pengguna diarahkan ke layar izin.
     */
    fun installApk(context: Context, apkFile: File): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(settingsIntent)
            return false
        }

        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
        return true
    }
}
