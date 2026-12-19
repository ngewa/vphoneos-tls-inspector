package com.vphoneos.tlsinspector.ui

import android.app.Application
import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.vphoneos.tlsinspector.jni.VtiBridge
import com.vphoneos.tlsinspector.update.AppUpdateInfo
import com.vphoneos.tlsinspector.update.AppUpdater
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

    val appVersionName: String = AppUpdater.getCurrentVersionName(application)

    var availableUpdate by mutableStateOf<AppUpdateInfo?>(null)
        private set
    var isCheckingUpdate by mutableStateOf(false)
        private set
    var isDownloadingUpdate by mutableStateOf(false)
        private set
    var updateProgress by mutableStateOf(0f)
        private set
    var downloadedApkFile by mutableStateOf<java.io.File?>(null)
        private set
    var updateStatusText by mutableStateOf<String?>(null)
        private set
    var updateBannerDismissed by mutableStateOf(false)
        private set
    var releaseChangelog by mutableStateOf<List<AppUpdateInfo>>(emptyList())
        private set
    var isLoadingChangelog by mutableStateOf(false)
        private set
    var changelogError by mutableStateOf<String?>(null)
        private set

    fun loadChangelogHistory() {
        if (isLoadingChangelog) return
        isLoadingChangelog = true
        changelogError = null
        viewModelScope.launch {
            try {
                releaseChangelog = withContext(Dispatchers.IO) {
                    AppUpdater.fetchReleaseHistory(15)
                }
            } catch (t: Throwable) {
                changelogError = t.message ?: "Gagal memuat riwayat rilis"
            } finally {
                isLoadingChangelog = false
            }
        }
    }

    init {
        loadVersionAndEnvironment()
        checkForAppUpdate(silent = true)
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

    // =========================================================================
    // PHASE 3: DUAL-MODE, CONTROLLED PATCH ENGINE & RUNTIME TLS OBSERVER
    // =========================================================================

    private val backupDirFile: java.io.File = java.io.File(application.filesDir, "vti_backups").apply { mkdirs() }
    private val auditDirFile: java.io.File = java.io.File(application.filesDir, "vti_audit").apply { mkdirs() }
    private val backupDirPath: String = backupDirFile.absolutePath
    private val auditLogFilePath: String = java.io.File(auditDirFile, "audit_log.jsonl").absolutePath

    // Mode default SELALU READ_ONLY dan tidak pernah mengaktifkan patch otomatis saat startup.
    var operationMode by mutableStateOf("READ_ONLY")
        private set
    var patchUserConfirmed by mutableStateOf(false)
        private set
    var patchConfirmedBy by mutableStateOf("local-operator")
        private set
    var patchAuthorizedScope by mutableStateOf("authorized-local-fixture")
        private set
    var patchOwnership by mutableStateOf("AUTHORIZED_TEST_FIXTURE")
        private set
    var patchTargetPath by mutableStateOf("")
        private set
    var patchKind by mutableStateOf("SET_CONFIG_KEY")
        private set
    var patchDescription by mutableStateOf("Controlled config update")
        private set
    var patchPattern by mutableStateOf("")
        private set
    var patchReplacement by mutableStateOf("")
        private set
    var patchConfigKey by mutableStateOf("")
        private set
    var patchConfigValue by mutableStateOf("")
        private set

    var isPhase3Busy by mutableStateOf(false)
        private set
    var phase3Error by mutableStateOf<String?>(null)
        private set
    var patchPlanJson by mutableStateOf<String?>(null)
        private set
    var patchValidationJson by mutableStateOf<String?>(null)
        private set
    var patchResultJson by mutableStateOf<String?>(null)
        private set
    var backupsJson by mutableStateOf<String?>(null)
        private set
    var rollbackResultJson by mutableStateOf<String?>(null)
        private set
    var auditHistoryJson by mutableStateOf<String?>(null)
        private set
    var runtimeObserveJson by mutableStateOf<String?>(null)
        private set

    fun selectOperationMode(mode: String) {
        if (mode == "READ_ONLY") {
            operationMode = "READ_ONLY"
            patchUserConfirmed = false
        } else {
            operationMode = "CONTROLLED_PATCH"
        }
        phase3Error = null
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                VtiBridge.nativeAppendAuditEntry(
                    auditLogFilePath,
                    "OPERATION_MODE_CHANGED",
                    operationMode,
                    "",
                    "",
                    "OK",
                    "Mode operasi diubah ke $operationMode"
                )
            }
        }
    }

    fun updatePatchAuthorization(
        confirmed: Boolean = patchUserConfirmed,
        confirmedBy: String = patchConfirmedBy,
        scope: String = patchAuthorizedScope,
        ownership: String = patchOwnership
    ) {
        patchUserConfirmed = confirmed
        patchConfirmedBy = confirmedBy
        patchAuthorizedScope = scope
        patchOwnership = ownership
    }

    fun updatePatchInputs(
        targetPath: String = patchTargetPath,
        kind: String = patchKind,
        description: String = patchDescription,
        pattern: String = patchPattern,
        replacement: String = patchReplacement,
        configKey: String = patchConfigKey,
        configValue: String = patchConfigValue
    ) {
        patchTargetPath = targetPath
        patchKind = kind
        patchDescription = description
        patchPattern = pattern
        patchReplacement = replacement
        patchConfigKey = configKey
        patchConfigValue = configValue
    }

    fun generatePatchPlan() {
        if (isPhase3Busy) return
        isPhase3Busy = true
        phase3Error = null
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    VtiBridge.nativeCreatePatchPlan(
                        patchTargetPath.trim(),
                        patchOwnership,
                        patchKind,
                        patchDescription,
                        patchPattern,
                        patchReplacement,
                        patchConfigKey,
                        patchConfigValue
                    )
                }
                val obj = JSONObject(res)
                if (obj.optBoolean("error", false)) {
                    phase3Error = "${obj.optString("code")}: ${obj.optString("message")}"
                } else {
                    patchPlanJson = res
                    patchValidationJson = null
                    patchResultJson = null
                }
            } catch (t: Throwable) {
                phase3Error = t.message
            } finally {
                isPhase3Busy = false
            }
        }
    }

    fun validateCurrentPatchPlan() {
        val plan = patchPlanJson ?: run {
            phase3Error = "Buat PatchPlan terlebih dahulu sebelum validasi."
            return
        }
        if (isPhase3Busy) return
        isPhase3Busy = true
        phase3Error = null
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    VtiBridge.nativeValidatePatchPlan(
                        plan,
                        operationMode,
                        patchUserConfirmed,
                        patchConfirmedBy,
                        patchAuthorizedScope
                    )
                }
                val obj = JSONObject(res)
                if (obj.optBoolean("error", false)) {
                    phase3Error = "${obj.optString("code")}: ${obj.optString("message")}"
                }
                patchValidationJson = res
            } catch (t: Throwable) {
                phase3Error = t.message
            } finally {
                isPhase3Busy = false
            }
        }
    }

    fun executePatchPlan() {
        val plan = patchPlanJson ?: run {
            phase3Error = "Buat PatchPlan terlebih dahulu sebelum eksekusi."
            return
        }
        if (isPhase3Busy) return
        isPhase3Busy = true
        phase3Error = null
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    VtiBridge.nativeApplyPatchPlan(
                        plan,
                        operationMode,
                        patchUserConfirmed,
                        patchConfirmedBy,
                        patchAuthorizedScope,
                        backupDirPath,
                        auditLogFilePath
                    )
                }
                val obj = JSONObject(res)
                if (obj.optBoolean("error", false)) {
                    phase3Error = "${obj.optString("code")}: ${obj.optString("message")}"
                } else {
                    patchResultJson = res
                    refreshBackups()
                    refreshAuditHistory()
                }
            } catch (t: Throwable) {
                phase3Error = t.message
            } finally {
                isPhase3Busy = false
            }
        }
    }

    fun refreshBackups() {
        viewModelScope.launch {
            try {
                backupsJson = withContext(Dispatchers.IO) {
                    VtiBridge.nativeListBackups(backupDirPath)
                }
            } catch (t: Throwable) {
                phase3Error = t.message
            }
        }
    }

    fun rollbackBackup(backupId: String) {
        if (isPhase3Busy) return
        isPhase3Busy = true
        phase3Error = null
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    VtiBridge.nativeRollbackPatch(backupDirPath, backupId, auditLogFilePath)
                }
                val obj = JSONObject(res)
                if (obj.optBoolean("error", false)) {
                    phase3Error = "${obj.optString("code")}: ${obj.optString("message")}"
                } else {
                    rollbackResultJson = res
                    refreshAuditHistory()
                }
            } catch (t: Throwable) {
                phase3Error = t.message
            } finally {
                isPhase3Busy = false
            }
        }
    }

    fun refreshAuditHistory() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    auditDirFile.mkdirs()
                }
                val res = withContext(Dispatchers.IO) {
                    VtiBridge.nativeReadAuditHistory(auditLogFilePath)
                }
                val trimmed = res.trim()
                if (trimmed.startsWith("{")) {
                    val obj = JSONObject(trimmed)
                    if (obj.optBoolean("error", false)) {
                        phase3Error = "${obj.optString("code")}: ${obj.optString("message")}"
                        return@launch
                    }
                }
                auditHistoryJson = res
            } catch (t: Throwable) {
                phase3Error = t.message
            }
        }
    }

    fun runRuntimeTlsObserver() {
        if (isPhase3Busy) return
        isPhase3Busy = true
        phase3Error = null
        viewModelScope.launch {
            try {
                val res = withContext(Dispatchers.IO) {
                    VtiBridge.nativeObserveRuntimeTls(targetPackageFilter.trim())
                }
                runtimeObserveJson = res
            } catch (t: Throwable) {
                phase3Error = t.message
            } finally {
                isPhase3Busy = false
            }
        }
    }

    // =========================================================================
    // IN-APP APK UPDATE CHECKER & INSTALLER
    // =========================================================================

    fun dismissUpdateBanner() {
        updateBannerDismissed = true
    }

    fun showUpdateBanner() {
        updateBannerDismissed = false
    }

    fun checkForAppUpdate(silent: Boolean = false) {
        if (isCheckingUpdate) return
        isCheckingUpdate = true
        if (!silent) {
            updateStatusText = "Memeriksa rilis terbaru di GitHub..."
        }
        viewModelScope.launch {
            try {
                val info = withContext(Dispatchers.IO) {
                    AppUpdater.checkForUpdate(appVersionName)
                }
                if (availableUpdate?.version != info?.version) {
                    downloadedApkFile = null
                    updateProgress = 0f
                }
                availableUpdate = info
                if (info != null) {
                    updateBannerDismissed = false
                    updateStatusText = "Tersedia versi baru v${info.version}"
                } else if (!silent) {
                    updateStatusText = "Aplikasi sudah versi terbaru (v$appVersionName)"
                }
            } catch (t: Throwable) {
                if (!silent) {
                    updateStatusText = "Gagal memeriksa update: ${t.message ?: "kesalahan jaringan"}"
                }
            } finally {
                isCheckingUpdate = false
            }
        }
    }

    fun downloadAndInstallUpdate() {
        val update = availableUpdate ?: return
        if (isDownloadingUpdate) return

        val readyFile = downloadedApkFile
        if (readyFile != null && readyFile.exists()) {
            launchApkInstaller(readyFile)
            return
        }

        isDownloadingUpdate = true
        updateProgress = 0f
        updateStatusText = "Mengunduh APK v${update.version}..."
        viewModelScope.launch {
            try {
                val apkFile = withContext(Dispatchers.IO) {
                    AppUpdater.downloadUpdateApk(getApplication(), update) { p ->
                        updateProgress = p
                    }
                }
                downloadedApkFile = apkFile
                launchApkInstaller(apkFile)
            } catch (t: Throwable) {
                updateStatusText = "Gagal mengunduh update: ${t.message ?: "kesalahan tidak diketahui"}"
            } finally {
                isDownloadingUpdate = false
            }
        }
    }

    private fun launchApkInstaller(apkFile: java.io.File) {
        runCatching {
            val launched = AppUpdater.installApk(getApplication(), apkFile)
            updateStatusText = if (launched) {
                "Installer APK dibuka — konfirmasi pemasangan di dialog sistem"
            } else {
                "Izinkan 'Pasang aplikasi tak dikenal' di Pengaturan, lalu ketuk Pasang lagi"
            }
        }.onFailure { err ->
            updateStatusText = "Gagal membuka installer APK: ${err.message}"
        }
    }

    // =========================================================================
    // PHASE 5-9: TLS DEEP ANALYSIS, CORRELATION, REMEDIATION & REPORT V2
    // =========================================================================

    var isPhase5Busy by mutableStateOf(false)
        private set
    var phase5Error by mutableStateOf<String?>(null)
        private set
    var deepAnalysisJson by mutableStateOf<String?>(null)
        private set
    var correlationJson by mutableStateOf<String?>(null)
        private set
    var remediationDryRunJson by mutableStateOf<String?>(null)
        private set
    var reportV2Json by mutableStateOf<String?>(null)
        private set
    var reportV2Markdown by mutableStateOf<String?>(null)
        private set
    var reportV3Json by mutableStateOf<String?>(null)
        private set
    var reportV3Markdown by mutableStateOf<String?>(null)
        private set

    fun runDeepAnalysis() {
        if (isPhase5Busy) return
        isPhase5Busy = true
        phase5Error = null
        viewModelScope.launch {
            try {
                deepAnalysisJson = withContext(Dispatchers.IO) {
                    VtiBridge.nativeDeepAnalyzeTarget(targetPackageFilter.trim())
                }
            } catch (t: Throwable) {
                phase5Error = t.message
            } finally {
                isPhase5Busy = false
            }
        }
    }

    fun runEvidenceCorrelation(reqableOutcome: String = "") {
        if (isPhase5Busy) return
        isPhase5Busy = true
        phase5Error = null
        viewModelScope.launch {
            try {
                correlationJson = withContext(Dispatchers.IO) {
                    VtiBridge.nativeCorrelateEvidence(targetPackageFilter.trim(), reqableOutcome)
                }
            } catch (t: Throwable) {
                phase5Error = t.message
            } finally {
                isPhase5Busy = false
            }
        }
    }

    fun runRemediationDryRun(
        targetPath: String,
        category: String,
        ownership: String,
        configKey: String,
        configValue: String
    ) {
        if (isPhase5Busy) return
        isPhase5Busy = true
        phase5Error = null
        viewModelScope.launch {
            try {
                remediationDryRunJson = withContext(Dispatchers.IO) {
                    VtiBridge.nativeDryRunRemediation(
                        targetPath.trim(),
                        category,
                        ownership,
                        configKey.trim(),
                        configValue.trim(),
                        auditLogFilePath
                    )
                }
            } catch (t: Throwable) {
                phase5Error = t.message
            } finally {
                isPhase5Busy = false
            }
        }
    }

    fun runDiagnosticReportV2(reqableOutcome: String = "") {
        if (isPhase5Busy) return
        isPhase5Busy = true
        phase5Error = null
        viewModelScope.launch {
            try {
                val pkg = targetPackageFilter.trim()
                val json = withContext(Dispatchers.IO) {
                    VtiBridge.nativeRunDiagnosticReportV2(pkg, reqableOutcome, false)
                }
                val md = withContext(Dispatchers.IO) {
                    VtiBridge.nativeRunDiagnosticReportV2(pkg, reqableOutcome, true)
                }
                reportV2Json = json
                reportV2Markdown = md
            } catch (t: Throwable) {
                phase5Error = t.message
            } finally {
                isPhase5Busy = false
            }
        }
    }

    fun runPhase10ReportV3(
        browserVisible: Int = -1,
        targetVisible: Int = -1,
        targetTlsOk: Int = -1,
        targetDecrypted: Int = -1
    ) {
        if (isPhase5Busy) return
        isPhase5Busy = true
        phase5Error = null
        viewModelScope.launch {
            try {
                val pkg = targetPackageFilter.trim()
                val json = withContext(Dispatchers.IO) {
                    VtiBridge.nativeRunPhase10ReportV3(pkg, browserVisible, targetVisible, targetTlsOk, targetDecrypted, false)
                }
                val md = withContext(Dispatchers.IO) {
                    VtiBridge.nativeRunPhase10ReportV3(pkg, browserVisible, targetVisible, targetTlsOk, targetDecrypted, true)
                }
                reportV3Json = json
                reportV3Markdown = md
            } catch (t: Throwable) {
                phase5Error = t.message
            } finally {
                isPhase5Busy = false
            }
        }
    }

    fun buildPhase3ReportJson(): String {
        val obj = JSONObject().apply {
            put("phase", "PHASE_3_CONTROLLED_PATCH_AND_AUDIT")
            put("operation_mode", operationMode)
            put("target_package_filter", targetPackageFilter.trim())
            put("patch_target_path", patchTargetPath)
            put("patch_ownership", patchOwnership)
            put("patch_plan", patchPlanJson?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject.NULL)
            put("patch_execution", patchResultJson?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject.NULL)
            put("rollback_result", rollbackResultJson?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject.NULL)
            put("runtime_tls_observer", runtimeObserveJson?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject.NULL)
            put("backups", backupsJson ?: "[]")
            put("audit_history", auditHistoryJson ?: "[]")
        }
        return obj.toString(2)
    }

    fun buildPhase3ReportMarkdown(): String = buildString {
        appendLine("# Laporan Phase 3 — Mode, Patch, Backup, Rollback & Audit Log")
        appendLine()
        appendLine("- **Mode Operasi**: `$operationMode`")
        appendLine("- **Filter Paket Target**: `${targetPackageFilter.trim().ifEmpty { "(semua)" }}`")
        appendLine("- **Target Path Patch**: `${patchTargetPath.ifBlank { "—" }}`")
        appendLine("- **Ownership**: `$patchOwnership`")
        appendLine()
        appendLine("## Patch Plan")
        appendLine("```json")
        appendLine(patchPlanJson ?: "{}")
        appendLine("```")
        appendLine()
        appendLine("## Eksekusi Patch")
        appendLine("```json")
        appendLine(patchResultJson ?: "{}")
        appendLine("```")
        appendLine()
        appendLine("## Backup & Rollback")
        appendLine("```json")
        appendLine(rollbackResultJson ?: backupsJson ?: "[]")
        appendLine("```")
        appendLine()
        appendLine("## Runtime TLS Observer")
        appendLine("```json")
        appendLine(runtimeObserveJson ?: "{}")
        appendLine("```")
        appendLine()
        appendLine("## Audit Log")
        appendLine("```json")
        appendLine(auditHistoryJson ?: "[]")
        appendLine("```")
    }

    // =========================================================================
    // NETWORK PROCESSES (IP/PORT) & CONTROLLED KILL
    // =========================================================================

    var netProcesses by mutableStateOf<List<NetProcessItem>>(emptyList())
        private set
    var isNetProcBusy by mutableStateOf(false)
        private set
    var netProcMessage by mutableStateOf<String?>(null)
        private set
    var targetRunningJson by mutableStateOf<String?>(null)
        private set

    fun checkTargetAppRunning(pkg: String, useRoot: Boolean) {
        if (isNetProcBusy) return
        isNetProcBusy = true
        viewModelScope.launch {
            try {
                targetRunningJson = kotlinx.coroutines.withTimeout(15_000L) {
                    withContext(Dispatchers.IO) {
                        VtiBridge.nativeCheckTargetAppRunning(pkg.trim(), useRoot)
                    }
                }
            } catch (t: Throwable) {
                netProcMessage = t.message
            } finally {
                isNetProcBusy = false
            }
        }
    }

    fun refreshNetProcesses(useRoot: Boolean) {
        if (isNetProcBusy) return
        isNetProcBusy = true
        netProcMessage = null
        viewModelScope.launch {
            try {
                val raw = kotlinx.coroutines.withTimeout(15_000L) {
                    withContext(Dispatchers.IO) {
                        VtiBridge.nativeListNetworkProcesses(useRoot)
                    }
                }
                val arr = runCatching { org.json.JSONArray(raw) }.getOrNull() ?: org.json.JSONArray()
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        add(
                            NetProcessItem(
                                pid = o.optInt("pid", 0),
                                uid = if (o.isNull("uid")) null else o.optInt("uid"),
                                processName = o.optString("process_name", "unknown"),
                                cmdline = o.optString("cmdline", ""),
                                protocol = o.optString("protocol", "TCP"),
                                localIp = o.optString("local_ip", "0.0.0.0"),
                                localPort = o.optInt("local_port", 0),
                                remoteIp = o.optString("remote_ip", "0.0.0.0"),
                                remotePort = o.optInt("remote_port", 0),
                                state = o.optString("state", "UNKNOWN"),
                                inode = o.optLong("inode", 0L),
                                fd = if (o.isNull("fd")) null else o.optInt("fd"),
                                observationSource = o.optString("observation_source", "/proc/net")
                            )
                        )
                    }
                }
                netProcesses = list
            } catch (t: Throwable) {
                netProcMessage = t.message ?: "Gagal memuat proses IP/port"
            } finally {
                isNetProcBusy = false
            }
        }
    }

    fun killNetProcess(pid: Int, expectedName: String, forceKill: Boolean, useRoot: Boolean) {
        if (isNetProcBusy) return
        isNetProcBusy = true
        viewModelScope.launch {
            try {
                val raw = kotlinx.coroutines.withTimeout(15_000L) {
                    withContext(Dispatchers.IO) {
                        VtiBridge.nativeKillNetworkProcess(pid, expectedName, forceKill, useRoot, true)
                    }
                }
                val obj = runCatching { JSONObject(raw) }.getOrNull()
                if (obj?.optBoolean("error", false) == true) {
                    netProcMessage = "${obj.optString("code")}: ${obj.optString("message")}"
                } else {
                    netProcMessage = obj?.optString("message") ?: "Proses PID $pid dihentikan"
                    isNetProcBusy = false
                    refreshNetProcesses(useRoot)
                    return@launch
                }
            } catch (t: Throwable) {
                netProcMessage = t.message ?: "Gagal menghentikan proses"
            } finally {
                isNetProcBusy = false
            }
        }
    }
}
