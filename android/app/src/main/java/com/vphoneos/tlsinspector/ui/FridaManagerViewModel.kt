package com.vphoneos.tlsinspector.ui

import android.app.Application
import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.vphoneos.tlsinspector.jni.FridaBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class FridaManagerViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = application.getSharedPreferences("vti_frida_prefs", Context.MODE_PRIVATE)

    private val appPrivateInstallDir =
        java.io.File(application.filesDir, "vti-frida").absolutePath

    var installDir by mutableStateOf(appPrivateInstallDir)
        private set
    var checkRootExplicitly by mutableStateOf(false)
        private set
    var userConfirmedAction by mutableStateOf(false)
        private set
    var detectedVersionTag by mutableStateOf<String?>(null)
        private set
    var verifiedSha256 by mutableStateOf(prefs.getString("verified_sha256", "") ?: "")
        private set
    var localDownloadPath by mutableStateOf(
        java.io.File(application.cacheDir, "frida-server-arm64").absolutePath
    )
        private set

    var isBusy by mutableStateOf(false)
        private set
    var statusBanner by mutableStateOf("Siap — cek lingkungan atau unduh rilis resmi Frida ARM64")
        private set
    var lastError by mutableStateOf<String?>(null)
        private set
    var envDiagnosticsJson by mutableStateOf<String?>(null)
        private set
    var releaseMetadataJson by mutableStateOf<String?>(null)
        private set
    var lifecycleStatusJson by mutableStateOf<String?>(null)
        private set
    var logsJson by mutableStateOf<String?>(null)
        private set
    var devkitMetadataJson by mutableStateOf<String?>(null)
        private set

    fun updateInstallDir(v: String) { installDir = v }
    fun updateCheckRootExplicitly(v: Boolean) {
        checkRootExplicitly = v
        if (v && installDir == appPrivateInstallDir) {
            installDir = "/data/local/tmp/vti-frida"
        } else if (!v && installDir == "/data/local/tmp/vti-frida") {
            installDir = appPrivateInstallDir
        }
    }
    fun updateUserConfirmedAction(v: Boolean) { userConfirmedAction = v }

    private fun runIo(busyLabel: String, block: () -> Unit) {
        if (isBusy) return
        isBusy = true
        lastError = null
        statusBanner = busyLabel
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { block() }
            } catch (t: Throwable) {
                lastError = t.message ?: "Kesalahan tidak diketahui"
                statusBanner = "Operasi gagal"
            } finally {
                isBusy = false
            }
        }
    }

    private fun handleErrorIfAny(json: String): Boolean {
        val obj = runCatching { JSONObject(json) }.getOrNull() ?: return false
        if (obj.optBoolean("error", false)) {
            lastError = "${obj.optString("code")}: ${obj.optString("message")}"
            statusBanner = "Ditolak / gagal"
            return true
        }
        return false
    }

    fun checkEnvironment() = runIo("Memeriksa lingkungan VPhoneOS...") {
        val res = FridaBridge.nativeCheckEnvironment(installDir.trim(), checkRootExplicitly)
        if (!handleErrorIfAny(res)) {
            envDiagnosticsJson = res
            runCatching {
                val obj = JSONObject(res)
                val sha = obj.optString("installed_binary_sha256", "")
                if (sha.length == 64 && verifiedSha256.isBlank()) {
                    verifiedSha256 = sha
                    prefs.edit().putString("verified_sha256", sha).apply()
                }
            }
            statusBanner = "Diagnostik lingkungan selesai"
        }
    }

    fun downloadLatestOfficial() = runIo("Mengunduh & memverifikasi rilis resmi Frida ARM64...") {
        val apiUrl = java.net.URL("https://api.github.com/repos/frida/frida/releases/latest")
        val conn = (apiUrl.openConnection() as java.net.HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 15000
            readTimeout = 30000
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            lastError = "HTTP_ERROR: GitHub API mengembalikan status $code"
            statusBanner = "Gagal mengambil rilis resmi"
            return@runIo
        }
        val releaseJson = conn.inputStream.bufferedReader().use { it.readText() }
        val parsedMeta = FridaBridge.nativeParseReleaseJson(releaseJson)
        if (handleErrorIfAny(parsedMeta)) return@runIo

        val metaObj = JSONObject(parsedMeta)
        val tagName = metaObj.optString("tag_name", "")
        val assetObj = metaObj.optJSONObject("asset")
        val dlUrl = assetObj?.optString("download_url", "") ?: ""
        val expectedSha = assetObj
            ?.takeIf { !it.isNull("sha256_expected") }
            ?.optString("sha256_expected", "")
            ?.trim()
            ?: ""

        if (!dlUrl.startsWith("https://github.com/frida/frida/releases/download/")) {
            lastError = "POLICY_VIOLATION: URL aset bukan rilis resmi GitHub frida/frida"
            statusBanner = "URL ditolak"
            return@runIo
        }

        val destBin = java.io.File(localDownloadPath.trim())
        destBin.parentFile?.mkdirs()
        val dlTemp = if (dlUrl.endsWith(".xz")) {
            java.io.File("${destBin.absolutePath}.xz")
        } else {
            destBin
        }

        statusBanner = "Mengunduh Frida $tagName..."
        val dlConn = (java.net.URL(dlUrl).openConnection() as java.net.HttpURLConnection).apply {
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 15000
            readTimeout = 120000
        }
        val dlCode = dlConn.responseCode
        if (dlCode !in 200..299) {
            lastError = "HTTP_ERROR: Unduhan aset gagal (HTTP $dlCode)"
            statusBanner = "Unduhan gagal"
            return@runIo
        }
        dlConn.inputStream.use { input ->
            dlTemp.outputStream().use { output ->
                input.copyTo(output)
            }
        }

        statusBanner = "Mengekstrak XZ & memvalidasi ELF64 ARM64..."
        val prepRes = FridaBridge.nativePrepareDownloadedArtifact(
            dlTemp.absolutePath,
            destBin.absolutePath,
            expectedSha
        )
        if (!handleErrorIfAny(prepRes)) {
            val prepObj = JSONObject(prepRes)
            detectedVersionTag = tagName
            val sha = prepObj.optString("sha256_actual", "")
            if (sha.length == 64) {
                verifiedSha256 = sha
                prefs.edit().putString("verified_sha256", sha).apply()
            }
            releaseMetadataJson = JSONObject().apply {
                put("tag_name", tagName)
                put("asset_name", assetObj?.optString("name", ""))
                put("downloaded_path", prepObj.optString("downloaded_path"))
                put("sha256_actual", sha)
                put("size_bytes", prepObj.optLong("size_bytes"))
                put("verified", prepObj.optBoolean("verified"))
            }.toString(2)
            statusBanner = "Rilis resmi $tagName terunduh & terverifikasi ELF64"
        }
    }

    fun installBinary() = runIo("Menginstal Frida Server terverifikasi...") {
        if (verifiedSha256.trim().length != 64) {
            lastError = "SHA-256 biner belum terverifikasi. Ketuk 'Unduh Otomatis' terlebih dahulu."
            statusBanner = "Menunggu unduhan terverifikasi"
            return@runIo
        }
        val res = FridaBridge.nativeInstallBinary(
            localDownloadPath.trim(),
            verifiedSha256.trim(),
            installDir.trim(),
            userConfirmedAction,
            checkRootExplicitly
        )
        if (!handleErrorIfAny(res)) {
            lifecycleStatusJson = res
            statusBanner = "Frida Server terinstal (0700)"
        }
    }

    fun startServer() = runIo("Menjalankan Frida Server di 127.0.0.1:27042...") {
        if (verifiedSha256.trim().length != 64) {
            val envRes = FridaBridge.nativeCheckEnvironment(installDir.trim(), checkRootExplicitly)
            val envSha = runCatching { JSONObject(envRes).optString("installed_binary_sha256", "") }.getOrDefault("")
            if (envSha.length == 64) {
                verifiedSha256 = envSha
                prefs.edit().putString("verified_sha256", envSha).apply()
            }
        }
        if (verifiedSha256.trim().length != 64) {
            lastError = "SHA-256 biner belum tersedia. Ketuk 'Cek Env' atau 'Unduh Otomatis' terlebih dahulu."
            statusBanner = "Menunggu verifikasi SHA-256"
            return@runIo
        }
        val res = FridaBridge.nativeStartServer(
            installDir.trim(),
            verifiedSha256.trim(),
            userConfirmedAction,
            checkRootExplicitly
        )
        if (!handleErrorIfAny(res)) {
            lifecycleStatusJson = res
            statusBanner = "Frida Server berjalan di 127.0.0.1:27042"
        }
    }

    fun stopServer() = runIo("Menghentikan Frida Server...") {
        val res = FridaBridge.nativeStopServer(installDir.trim(), checkRootExplicitly)
        if (!handleErrorIfAny(res)) {
            lifecycleStatusJson = res
            statusBanner = "Frida Server dihentikan"
        }
    }

    fun refreshStatusAndLogs() = runIo("Memuat status & log...") {
        lifecycleStatusJson = FridaBridge.nativeGetStatus(installDir.trim())
        logsJson = FridaBridge.nativeReadLogs(installDir.trim(), 50)
        statusBanner = "Status & log diperbarui"
    }

    fun downloadOptionalDevkit(devkitKind: String) = runIo("Mengunduh devkit opsional ($devkitKind)...") {
        val apiUrl = java.net.URL("https://api.github.com/repos/frida/frida/releases/latest")
        val conn = (apiUrl.openConnection() as java.net.HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 15000
            readTimeout = 30000
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            lastError = "HTTP_ERROR: GitHub API mengembalikan status $code"
            statusBanner = "Gagal mengambil metadata devkit"
            return@runIo
        }
        val releaseJson = conn.inputStream.bufferedReader().use { it.readText() }
        val parsedMeta = FridaBridge.nativeParseOptionalDevkitJson(releaseJson, devkitKind)
        if (handleErrorIfAny(parsedMeta)) return@runIo

        val metaObj = JSONObject(parsedMeta)
        val tagName = metaObj.optString("tag_name", "")
        val assetObj = metaObj.optJSONObject("asset")
        val assetName = assetObj?.optString("name", "") ?: ""
        val dlUrl = assetObj?.optString("download_url", "") ?: ""
        val expectedSha = assetObj
            ?.takeIf { !it.isNull("sha256_expected") }
            ?.optString("sha256_expected", "")
            ?.trim()
            ?: ""

        if (!dlUrl.startsWith("https://github.com/frida/frida/releases/download/")) {
            lastError = "POLICY_VIOLATION: URL aset devkit bukan rilis resmi GitHub frida/frida"
            statusBanner = "URL ditolak"
            return@runIo
        }

        val devkitDir = java.io.File(getApplication<Application>().cacheDir, "frida-devkits").apply { mkdirs() }
        val destFile = java.io.File(devkitDir, assetName.ifBlank { "frida-$devkitKind-devkit-android-arm64.tar.xz" })
        val partFile = java.io.File("${destFile.absolutePath}.part")

        statusBanner = "Mengunduh $assetName..."
        val dlConn = (java.net.URL(dlUrl).openConnection() as java.net.HttpURLConnection).apply {
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "vphoneos-tls-inspector")
            connectTimeout = 15000
            readTimeout = 180000
        }
        val dlCode = dlConn.responseCode
        if (dlCode !in 200..299) {
            lastError = "HTTP_ERROR: Unduhan devkit gagal (HTTP $dlCode)"
            statusBanner = "Unduhan gagal"
            return@runIo
        }
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        dlConn.inputStream.use { input ->
            partFile.outputStream().use { output ->
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    output.write(buf, 0, read)
                    digest.update(buf, 0, read)
                }
            }
        }
        val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
        if (expectedSha.length == 64 && actualSha != expectedSha.lowercase()) {
            partFile.delete()
            lastError = "VALIDATION_FAILED: SHA-256 devkit tidak cocok (diharapkan=$expectedSha, aktual=$actualSha)"
            statusBanner = "Verifikasi SHA-256 gagal"
            return@runIo
        }
        if (destFile.exists()) destFile.delete()
        if (!partFile.renameTo(destFile)) {
            partFile.copyTo(destFile, overwrite = true)
            partFile.delete()
        }
        devkitMetadataJson = JSONObject().apply {
            put("tag_name", tagName)
            put("devkit_kind", devkitKind)
            put("asset_name", destFile.name)
            put("saved_path", destFile.absolutePath)
            put("size_bytes", destFile.length())
            put("sha256_actual", actualSha)
            put("optional", true)
        }.toString(2)
        statusBanner = "Devkit opsional $assetName terunduh ke cache"
    }

    fun clearDevkitCache() = runIo("Membersihkan cache devkit...") {
        val devkitDir = java.io.File(getApplication<Application>().cacheDir, "frida-devkits")
        if (devkitDir.exists()) {
            devkitDir.deleteRecursively()
        }
        devkitMetadataJson = null
        statusBanner = "Cache devkit opsional dibersihkan"
    }
}
