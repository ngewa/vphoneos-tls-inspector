package com.vphoneos.tlsinspector.ui

import android.app.Application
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
    var installDir by mutableStateOf("/data/local/tmp/vti-frida")
        private set
    var checkRootExplicitly by mutableStateOf(false)
        private set
    var userConfirmedAction by mutableStateOf(false)
        private set
    var releaseUrl by mutableStateOf("")
        private set
    var expectedSha256 by mutableStateOf("")
        private set
    var localDownloadPath by mutableStateOf(
        java.io.File(application.cacheDir, "frida-server-arm64").absolutePath
    )
        private set

    var isBusy by mutableStateOf(false)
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

    fun updateInstallDir(v: String) { installDir = v }
    fun updateCheckRootExplicitly(v: Boolean) { checkRootExplicitly = v }
    fun updateUserConfirmedAction(v: Boolean) { userConfirmedAction = v }
    fun updateReleaseUrl(v: String) { releaseUrl = v }
    fun updateExpectedSha256(v: String) { expectedSha256 = v }
    fun updateLocalDownloadPath(v: String) { localDownloadPath = v }

    private fun runIo(block: () -> Unit) {
        if (isBusy) return
        isBusy = true
        lastError = null
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { block() }
            } catch (t: Throwable) {
                lastError = t.message ?: "Kesalahan tidak diketahui"
            } finally {
                isBusy = false
            }
        }
    }

    private fun handleErrorIfAny(json: String): Boolean {
        val obj = runCatching { JSONObject(json) }.getOrNull() ?: return false
        if (obj.optBoolean("error", false)) {
            lastError = "${obj.optString("code")}: ${obj.optString("message")}"
            return true
        }
        return false
    }

    fun checkEnvironment() = runIo {
        val res = FridaBridge.nativeCheckEnvironment(installDir.trim(), checkRootExplicitly)
        if (!handleErrorIfAny(res)) envDiagnosticsJson = res
    }

    fun discoverLatestRelease() = runIo {
        val res = FridaBridge.nativeDiscoverLatestRelease()
        if (!handleErrorIfAny(res)) {
            releaseMetadataJson = res
            runCatching {
                val asset = JSONObject(res).optJSONObject("asset")
                if (asset != null) {
                    releaseUrl = asset.optString("download_url", releaseUrl)
                    val sha = asset.optString("sha256_expected", "")
                    if (sha.isNotBlank()) expectedSha256 = sha
                }
            }
        }
    }

    fun downloadArtifact() = runIo {
        val res = FridaBridge.nativeDownloadArtifact(
            releaseUrl.trim(),
            localDownloadPath.trim(),
            expectedSha256.trim()
        )
        if (!handleErrorIfAny(res)) lifecycleStatusJson = res
    }

    fun installBinary() = runIo {
        val res = FridaBridge.nativeInstallBinary(
            localDownloadPath.trim(),
            expectedSha256.trim(),
            installDir.trim(),
            userConfirmedAction,
            checkRootExplicitly
        )
        if (!handleErrorIfAny(res)) lifecycleStatusJson = res
    }

    fun startServer() = runIo {
        val res = FridaBridge.nativeStartServer(
            installDir.trim(),
            expectedSha256.trim(),
            userConfirmedAction,
            checkRootExplicitly
        )
        if (!handleErrorIfAny(res)) lifecycleStatusJson = res
    }

    fun stopServer() = runIo {
        val res = FridaBridge.nativeStopServer(installDir.trim(), checkRootExplicitly)
        if (!handleErrorIfAny(res)) lifecycleStatusJson = res
    }

    fun restartServer() = runIo {
        val res = FridaBridge.nativeRestartServer(
            installDir.trim(),
            expectedSha256.trim(),
            userConfirmedAction,
            checkRootExplicitly
        )
        if (!handleErrorIfAny(res)) lifecycleStatusJson = res
    }

    fun refreshStatusAndLogs() = runIo {
        lifecycleStatusJson = FridaBridge.nativeGetStatus(installDir.trim())
        logsJson = FridaBridge.nativeReadLogs(installDir.trim(), 50)
    }
}
