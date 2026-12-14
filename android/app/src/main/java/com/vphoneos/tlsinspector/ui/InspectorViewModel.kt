package com.vphoneos.tlsinspector.ui

import android.app.Application
import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.vphoneos.tlsinspector.jni.VtiBridge
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * ViewModel utama yang berkomunikasi dengan `vti-core` melalui JNI.
 * Tidak menyimpan atau menggunakan hasil pemindaian palsu/hardcoded.
 */
class InspectorViewModel(application: Application) : AndroidViewModel(application) {
    private companion object {
        const val PREFS_NAME = "vti_settings"
        const val KEY_ELEVATED_MODE = "elevated_mode"
        const val KEY_TARGET_PACKAGE_FILTER = "target_package_filter"
        const val KEY_DARK_THEME_OVERRIDE = "dark_theme_override"
    }

    private val prefs = application.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    var coreVersion by mutableStateOf("Memuat...")
        private set
    var isScanning by mutableStateOf(false)
        private set
    var scanProgressText by mutableStateOf("Siap")
        private set
    var lastError by mutableStateOf<String?>(null)
        private set
    var reportJson by mutableStateOf<String?>(null)
        private set
    var reportMarkdown by mutableStateOf<String?>(null)
        private set
    var parsedReport by mutableStateOf<JSONObject?>(null)
        private set

    // Pengaturan eksplisit pengguna (root selalu opsional & tidak diminta otomatis saat startup)
    var elevatedMode by mutableStateOf(prefs.getBoolean(KEY_ELEVATED_MODE, false))
        private set
    var targetPackageFilter by mutableStateOf(prefs.getString(KEY_TARGET_PACKAGE_FILTER, "") ?: "")
        private set
    var darkThemeOverride by mutableStateOf<Boolean?>(
        if (prefs.contains(KEY_DARK_THEME_OVERRIDE)) prefs.getBoolean(KEY_DARK_THEME_OVERRIDE, false) else null
    )
        private set

    private var activeJob: Job? = null

    init {
        loadVersionAndEnvironment()
    }

    private fun loadVersionAndEnvironment() {
        viewModelScope.launch {
            try {
                val ver = withContext(Dispatchers.IO) { VtiBridge.nativeGetVersion() }
                coreVersion = ver
            } catch (t: Throwable) {
                coreVersion = "JNI tidak tersedia: ${t.message}"
                lastError = t.message
            }
        }
    }

    fun startAuditScan() {
        if (isScanning) return
        isScanning = true
        lastError = null
        scanProgressText = "Menjalankan probe read-only vti-core..."

        activeJob = viewModelScope.launch {
            try {
                val jsonOut = withContext(Dispatchers.IO) {
                    VtiBridge.nativeRunAudit(elevatedMode, targetPackageFilter.trim())
                }
                val obj = JSONObject(jsonOut)
                if (obj.optBoolean("error", false)) {
                    lastError = "${obj.optString("code")}: ${obj.optString("message")}"
                    scanProgressText = "Pemindaian selesai dengan catatan error"
                } else {
                    reportJson = jsonOut
                    parsedReport = obj
                    reportMarkdown = withContext(Dispatchers.IO) {
                        VtiBridge.nativeExportMarkdown(elevatedMode, targetPackageFilter.trim())
                    }
                    scanProgressText = "Pemindaian selesai (${obj.optJSONObject("summary")?.optString("overall_verdict") ?: "-"})"
                }
            } catch (t: Throwable) {
                lastError = t.message ?: "Kesalahan tidak diketahui"
                scanProgressText = "Gagal menjalankan pemindaian"
            } finally {
                isScanning = false
            }
        }
    }

    fun setElevatedModeEnabled(enabled: Boolean) {
        elevatedMode = enabled
        prefs.edit().putBoolean(KEY_ELEVATED_MODE, enabled).apply()
    }

    fun updateTargetPackageFilter(filter: String) {
        targetPackageFilter = filter
        prefs.edit().putString(KEY_TARGET_PACKAGE_FILTER, filter).apply()
    }

    fun setDarkThemeEnabled(enabled: Boolean) {
        darkThemeOverride = enabled
        prefs.edit().putBoolean(KEY_DARK_THEME_OVERRIDE, enabled).apply()
    }

    fun cancelScan() {
        if (!isScanning) return
        scanProgressText = "Membatalkan pemindaian..."
        viewModelScope.launch(Dispatchers.IO) {
            VtiBridge.nativeCancelScan()
        }
    }
}
