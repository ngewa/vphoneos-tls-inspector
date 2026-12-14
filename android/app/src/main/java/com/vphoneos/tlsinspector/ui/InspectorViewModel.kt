package com.vphoneos.tlsinspector.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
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
class InspectorViewModel : ViewModel() {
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
    var elevatedMode by mutableStateOf(false)
    var targetPackageFilter by mutableStateOf("")
    var darkThemeOverride by mutableStateOf<Boolean?>(null)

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

    fun cancelScan() {
        if (!isScanning) return
        scanProgressText = "Membatalkan pemindaian..."
        viewModelScope.launch(Dispatchers.IO) {
            VtiBridge.nativeCancelScan()
        }
    }
}
