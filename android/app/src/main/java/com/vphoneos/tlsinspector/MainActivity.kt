package com.vphoneos.tlsinspector

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.vphoneos.tlsinspector.crash.CrashLogger
import com.vphoneos.tlsinspector.ui.*
import com.vphoneos.tlsinspector.ui.theme.VtiTheme
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

enum class ScreenTab(val label: String) {
    Dashboard("Dashboard"),
    Environment("Lingkungan"),
    Scan("Pemindaian"),
    Processes("Proses"),
    NetProcesses("Proses IP/Port"),
    TargetStatus("Cek APK Running"),
    Libraries("Library"),
    TlsStack("Cronet/SSL"),
    Reports("Laporan"),
    Settings("Pengaturan"),
    Changelog("Changelog Update"),
    About("Tentang"),
    OperationMode("Mode"),
    PatchAuth("Otorisasi"),
    PatchPlan("Patch Plan"),
    BackupMgr("Backup"),
    PatchExec("Eksekusi"),
    RollbackHist("Rollback"),
    RuntimeObs("Runtime TLS"),
    AuditLog("Audit Log"),
    FridaMgr("Frida"),
    FridaRuntime("Frida Runtime"),
    TlsDeep("TLS Deep Analysis"),
    EvidenceExp("Evidence Explorer"),
    RootCause("Root Cause"),
    Remediation("Remediation Center"),
    BeforeAfter("Before / After")
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val vm: InspectorViewModel = viewModel()
            val dark = vm.darkThemeOverride ?: isSystemInDarkTheme()
            VtiTheme(darkTheme = dark) {
                InspectorApp(vm)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InspectorApp(vm: InspectorViewModel) {
    var currentTabName by rememberSaveable { mutableStateOf(ScreenTab.Dashboard.name) }
    val currentTab = remember(currentTabName) {
        runCatching { ScreenTab.valueOf(currentTabName) }.getOrDefault(ScreenTab.Dashboard)
    }
    var expRingkasan by rememberSaveable { mutableStateOf(true) }
    var expDiagnostik by rememberSaveable { mutableStateOf(true) }
    var expFridaPatch by rememberSaveable { mutableStateOf(true) }
    var expDiagLanjut by rememberSaveable { mutableStateOf(true) }
    var expSistem by rememberSaveable { mutableStateOf(true) }
    val expandedGroups = mapOf(
        "ringkasan" to expRingkasan,
        "diagnostik" to expDiagnostik,
        "frida_patch" to expFridaPatch,
        "diagnostik_lanjutan" to expDiagLanjut,
        "sistem" to expSistem
    )

    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    var pendingExportContent by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    var pendingCrash by remember { mutableStateOf(CrashLogger.getPendingCrashReport(context)) }

    if (pendingCrash != null) {
        val (crashText, crashPath) = pendingCrash!!
        AlertDialog(
            onDismissRequest = {
                CrashLogger.clearPendingCrashReport(context)
                pendingCrash = null
            },
            title = { GlobalSelectableContainer { Text("Crash Terakhir Terdeteksi") } },
            text = {
                GlobalSelectableContainer {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "Log tersimpan di: ${crashPath ?: "/sdcard/logs-vti.md"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier.heightIn(max = 260.dp).fillMaxWidth()
                        ) {
                            Text(
                                text = crashText.take(2500),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.verticalScroll(rememberScrollState()).padding(8.dp)
                            )
                        }
                    }
                }
            },
            confirmButton = {
                GlobalSelectableContainer {
                    Button(onClick = {
                        copyToClipboard(context, "Crash Log", crashText)
                    }) { Text("Salin") }
                }
            },
            dismissButton = {
                GlobalSelectableContainer {
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(onClick = { shareText(context, "VTI Crash Log", crashText) }) { Text("Bagikan") }
                    TextButton(onClick = {
                        CrashLogger.clearPendingCrashReport(context)
                        pendingCrash = null
                    }) { Text("Tutup") }
                    }
                }
            }
        )
    }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { uri: Uri? ->
        val content = pendingExportContent
        if (uri != null && content != null) {
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(content.toByteArray(Charsets.UTF_8))
            }
        }
        pendingExportContent = null
    }

    ModalNavigationDrawer(
        drawerState = drawerState,
        gesturesEnabled = true,
        drawerContent = {
            GlobalSelectableContainer {
                VtiNavigationDrawerContent(
                currentTab = currentTab,
                expandedGroups = expandedGroups,
                appVersionName = vm.appVersionName,
                onToggleGroup = { key ->
                    when (key) {
                        "ringkasan" -> expRingkasan = !expRingkasan
                        "diagnostik" -> expDiagnostik = !expDiagnostik
                        "frida_patch" -> expFridaPatch = !expFridaPatch
                        "diagnostik_lanjutan" -> expDiagLanjut = !expDiagLanjut
                        "sistem" -> expSistem = !expSistem
                    }
                },
                onSelectTab = { tab ->
                    CrashLogger.breadcrumb("Tab -> ${tab.name}")
                    currentTabName = tab.name
                    scope.launch { drawerState.close() }
                }
            )
            }
        }
    ) {
        Scaffold(
            topBar = {
                GlobalSelectableContainer {
                    TopAppBar(
                    navigationIcon = {
                        IconButton(onClick = {
                            scope.launch {
                                if (drawerState.isClosed) drawerState.open() else drawerState.close()
                            }
                        }) {
                            Icon(Icons.Default.Menu, contentDescription = "Menu Navigasi")
                        }
                    },
                    title = {
                        Column {
                            Text(
                                "VPhoneOS TLS Inspector",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                currentTab.label,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f)
                            )
                        }
                    },
                    actions = {
                        val upd = vm.availableUpdate
                        if (upd != null) {
                            IconButton(onClick = { vm.showUpdateBanner() }) {
                                BadgedBox(badge = { Badge() }) {
                                    Icon(
                                        Icons.Default.SystemUpdate,
                                        contentDescription = "Update tersedia v${upd.version}"
                                    )
                                }
                            }
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        titleContentColor = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                )
                }
            }
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(16.dp)
            ) {
                val availUpd = vm.availableUpdate
                if (availUpd != null && !vm.updateBannerDismissed) {
                    GlobalSelectableContainer {
                        UpdateNotificationBanner(vm = vm, update = availUpd)
                    }
                    Spacer(Modifier.height(10.dp))
                }
                Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    key(currentTab) {
                        GlobalSelectableContainer(modifier = Modifier.fillMaxSize()) {
                            when (currentTab) {
                        ScreenTab.Dashboard -> DashboardScreen(vm)
                        ScreenTab.Environment -> EnvironmentScreen(vm)
                        ScreenTab.Scan -> ScanScreen(vm)
                        ScreenTab.Processes -> ProcessesScreen(vm)
                        ScreenTab.NetProcesses -> NetProcessesScreen(vm)
                        ScreenTab.TargetStatus -> TargetAppStatusScreen(vm)
                        ScreenTab.Libraries -> LibrariesScreen(vm)
                        ScreenTab.TlsStack -> TlsStackScreen(vm)
                        ScreenTab.Reports -> ReportsScreen(
                            vm = vm,
                            onExportJson = { fileName, content ->
                                pendingExportContent = content
                                exportLauncher.launch(fileName)
                            },
                            onExportMarkdown = { fileName, content ->
                                pendingExportContent = content
                                exportLauncher.launch(fileName)
                            },
                            onCopyText = { label, text ->
                                copyToClipboard(context, label, text)
                            },
                            onShareText = { subject, text ->
                                shareText(context, subject, text)
                            }
                        )
                        ScreenTab.Settings -> SettingsScreen(vm)
                        ScreenTab.Changelog -> ChangelogScreen(vm)
                        ScreenTab.About -> AboutScreen(vm)
                        ScreenTab.OperationMode -> OperationModeScreen(vm)
                        ScreenTab.PatchAuth -> PatchAuthorizationScreen(vm)
                        ScreenTab.PatchPlan -> PatchPlanPreviewScreen(vm)
                        ScreenTab.BackupMgr -> BackupManagerScreen(vm)
                        ScreenTab.PatchExec -> PatchExecutionScreen(vm)
                        ScreenTab.RollbackHist -> RollbackHistoryScreen(vm)
                        ScreenTab.RuntimeObs -> RuntimeObserverScreen(vm)
                        ScreenTab.AuditLog -> AuditLogViewerScreen(vm)
                        ScreenTab.FridaMgr -> FridaManagerScreen()
                        ScreenTab.FridaRuntime -> FridaRuntimeScreen(
                            onExportReportV4Json = { content ->
                                pendingExportContent = content
                                exportLauncher.launch("vti_report_v4.json")
                            },
                            onExportReportV4Md = { content ->
                                pendingExportContent = content
                                exportLauncher.launch("vti_report_v4.md")
                            }
                        )
                        ScreenTab.TlsDeep -> TlsDeepAnalysisScreen(vm)
                        ScreenTab.EvidenceExp -> EvidenceExplorerScreen(vm)
                        ScreenTab.RootCause -> RootCauseAnalysisScreen(vm)
                        ScreenTab.Remediation -> RemediationCenterScreen(vm)
                        ScreenTab.BeforeAfter -> BeforeAfterComparisonScreen(vm)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun DashboardScreen(vm: InspectorViewModel) {
    val report = vm.parsedReport
    val env = report?.optJSONObject("environment")
    val root = report?.optJSONObject("root")
    val summary = report?.optJSONObject("summary")

    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Text("Ringkasan Sistem", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text("Core: ${vm.coreVersion}", style = MaterialTheme.typography.bodySmall)
        }
        item {
            StatusCard("Status Pemindaian Terakhir", vm.scanProgressText)
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricCard("Android", env?.optNonNullString("android_release") ?: "Belum dipindai", Modifier.weight(1f))
                MetricCard("ABI", env?.optNonNullString("abi") ?: "—", Modifier.weight(1f))
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricCard("SELinux", report?.optNonNullString("selinux") ?: "—", Modifier.weight(1f))
                MetricCard(
                    "Mode Root",
                    if (root?.optBoolean("privileged_readonly_possible", false) == true) "TERSEDIA (RO)" else "STANDARD",
                    Modifier.weight(1f)
                )
            }
        }
        item {
            val verdict = summary?.optNonNullString("overall_verdict") ?: "Belum ada pemindaian"
            StatusCard(
                title = "Overall Verdict",
                value = verdict,
                verdictBadge = if (summary != null) verdict else null
            )
        }
        item {
            Button(
                onClick = { vm.startAuditScan() },
                enabled = !vm.isScanning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.PlayArrow, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (vm.isScanning) "Memindai..." else "Mulai Audit Read-Only Phase 1")
            }
        }
    }
}

@Composable
fun EnvironmentScreen(vm: InspectorViewModel) {
    val env = vm.parsedReport?.optJSONObject("environment")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text("Lingkungan Perangkat", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold) }
        if (env == null) {
            item { Text("Jalankan pemindaian untuk menampilkan data lingkungan nyata dari vti-core.") }
        } else {
            val fields = listOf(
                "Android Release" to (env.optNonNullString("android_release") ?: "Tidak tersedia"),
                "API Level" to (env.optNonNullString("android_api_level") ?: "Tidak tersedia"),
                "Manufaktur" to (env.optNonNullString("device_manufacturer") ?: "Tidak tersedia"),
                "Model" to (env.optNonNullString("device_model") ?: "Tidak tersedia"),
                "Kernel" to (env.optNonNullString("kernel_version") ?: "Tidak tersedia"),
                "CPU Arsitektur" to (env.optNonNullString("cpu_architecture") ?: "Tidak tersedia"),
                "ABI" to (env.optNonNullString("abi") ?: "Tidak tersedia"),
                "Core CPU" to if (env.isNull("cpu_core_count")) "Tidak tersedia" else env.opt("cpu_core_count")?.toString() ?: "Tidak tersedia",
                "RAM Total (KiB)" to if (env.isNull("mem_total_kib")) "Tidak tersedia" else env.opt("mem_total_kib")?.toString() ?: "Tidak tersedia",
                "RAM Tersedia (KiB)" to if (env.isNull("mem_available_kib")) "Tidak tersedia" else env.opt("mem_available_kib")?.toString() ?: "Tidak tersedia"
            )
            items(fields) { (k, v) ->
                StatusCard(k, v)
            }
        }
    }
}

@Composable
fun ScanScreen(vm: InspectorViewModel) {
    val checks: JSONArray? = vm.parsedReport?.optJSONArray("checks")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Pemindaian Diagnostik", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.startAuditScan() }, enabled = !vm.isScanning) {
                    Text("Mulai")
                }
                OutlinedButton(onClick = { vm.cancelScan() }, enabled = vm.isScanning) {
                    Text("Batalkan")
                }
            }
            if (vm.isScanning) {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            vm.lastError?.let {
                Spacer(Modifier.height(8.dp))
                Text("Error: $it", color = MaterialTheme.colorScheme.error)
            }
        }
        if (checks == null) {
            if (!vm.isScanning && vm.lastError == null) {
                item { Text("Belum ada hasil pemeriksaan. Tekan Mulai untuk menjalankan audit read-only.") }
            }
        } else if (checks.length() == 0) {
            item { Text("Tidak ada pemeriksaan diagnostik pada laporan ini.") }
        } else {
            items(checks.length()) { idx ->
                val c = checks.getJSONObject(idx)
                ExpandableCheckCard(c)
            }
        }
    }
}

@Composable
fun ProcessesScreen(vm: InspectorViewModel) {
    val procObj = vm.parsedReport?.optJSONObject("processes")
    val list = procObj?.optJSONArray("processes")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text("Pengamat Proses (/proc)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            if (vm.isScanning) {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            vm.lastError?.let {
                Spacer(Modifier.height(6.dp))
                Text("Error: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            if (procObj != null) {
                val disappeared = procObj.optInt("disappeared_count", 0)
                val errors = procObj.optInt("error_count", 0)
                Text(
                    "Terbaca: ${procObj.optInt("accessible_count")} | Ditolak Izin: ${procObj.optInt("permission_denied_count")} | Hilang: $disappeared | Error: $errors",
                    style = MaterialTheme.typography.bodyMedium
                )
                procObj.optNonNullString("discovery_status")?.let { discoveryStatus ->
                    Text(
                        "Status Penemuan: $discoveryStatus",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }
        }
        if (list == null) {
            if (!vm.isScanning) {
                item { Text("Belum ada data proses. Jalankan pemindaian terlebih dahulu.") }
            }
        } else if (list.length() == 0) {
            item { Text("Tidak ada proses yang terobservasi pada pemindaian ini.") }
        } else {
            items(list.length()) { idx ->
                val p = list.getJSONObject(idx)
                val uidText = if (p.isNull("uid")) "Tidak tersedia" else p.optInt("uid").toString()
                val procName = p.optNonNullString("name") ?: "—"
                val accessStatus = p.optNonNullString("access_status")
                val body = if (accessStatus != null) {
                    "$procName\nStatus Akses: $accessStatus"
                } else {
                    procName
                }
                StatusCard("PID ${p.optInt("pid")} (UID $uidText)", body)
            }
        }
    }
}

@Composable
fun LibrariesScreen(vm: InspectorViewModel) {
    val libs = vm.parsedReport?.optJSONArray("libraries")
    val meta = vm.parsedReport?.optJSONObject("maps_scan_metadata")
    var selectedFilter by remember { mutableStateOf("Semua") }
    val filterOptions = listOf("Semua", "LOADED", "Cronet/TLS", "Anti-Tamper")

    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text("Inventaris Library Native", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            if (vm.isScanning) {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            vm.lastError?.let {
                Spacer(Modifier.height(6.dp))
                Text("Error: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            if (meta != null) {
                val completion = meta.optNonNullString("completion") ?: "Tidak tersedia"
                val pidReused = if (meta.isNull("pid_reused")) null else meta.optBoolean("pid_reused")
                val reuseSuffix = when (pidReused) {
                    true -> " | PID Reused: Ya"
                    false -> " | PID Reused: Tidak"
                    null -> ""
                }
                Text(
                    "Kelengkapan: $completion | Baris: ${meta.optInt("scanned_lines")} | Batas: ${meta.optInt("scan_limit")}$reuseSuffix",
                    style = MaterialTheme.typography.bodySmall
                )
            } else if (vm.parsedReport != null) {
                Text(
                    "Metadata pemindaian maps: Tidak tersedia",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                filterOptions.forEach { option ->
                    FilterChip(
                        selected = selectedFilter == option,
                        onClick = { selectedFilter = option },
                        label = { Text(option) }
                    )
                }
            }
        }
        if (libs == null) {
            if (!vm.isScanning) {
                item { Text("Belum ada data inventaris library. Jalankan pemindaian terlebih dahulu.") }
            }
        } else {
            val filtered = mutableListOf<JSONObject>()
            for (idx in 0 until libs.length()) {
                val item = libs.getJSONObject(idx)
                val name = (item.optNonNullString("name") ?: "").lowercase()
                val cls = item.optNonNullString("classification") ?: ""
                val include = when (selectedFilter) {
                    "LOADED" -> cls == "LOADED"
                    "Cronet/TLS" -> name.contains("cronet") || name.contains("boringssl") || name.startsWith("libssl") || name.startsWith("libcrypto") || name.contains("ttcrypto")
                    "Anti-Tamper" -> name.contains("metasec") || name.contains("pglarmor") || name.contains("ttmverify") || name.contains("frida")
                    else -> true
                }
                if (include) filtered.add(item)
            }
            if (filtered.isEmpty()) {
                item { Text("Tidak ada library untuk filter \"$selectedFilter\".") }
            } else {
                items(filtered.size) { idx ->
                    val item = filtered[idx]
                val name = item.optNonNullString("name") ?: "Tidak diketahui"
                val cls = item.optNonNullString("classification")
                    ?: item.optNonNullString("load_status")
                    ?: "UNKNOWN"
                val clsLabel = when (cls) {
                    "LOADED" -> "LOADED (Teramati)"
                    "NOT_LOADED" -> "NOT_LOADED (Tidak ditemukan pada scan lengkap)"
                    "UNKNOWN" -> "UNKNOWN (Bukti tidak lengkap)"
                    else -> cls
                }
                val evidenceCat = item.optNonNullString("evidence_category")
                val pathText = item.optNonNullString("path") ?: "—"
                val noteText = item.optNonNullString("note")
                val abiText = item.optNonNullString("detected_abi")
                val native = item.optJSONObject("native_analysis")
                val stackHint = native?.optNonNullString("network_stack_hint")
                val detVer = native?.optNonNullString("detected_version")
                val tlsSyms = native?.optJSONArray("tls_symbols_detected")
                val details = buildString {
                    append("Path: $pathText")
                    if (evidenceCat != null) append("\nKategori Bukti: $evidenceCat")
                    if (abiText != null) append(" | ABI: $abiText")
                    if (stackHint != null) append("\nStack: $stackHint")
                    if (detVer != null) append(" | Versi: $detVer")
                    if (tlsSyms != null && tlsSyms.length() > 0) {
                        append("\nSimbol TLS: ${tlsSyms.length()} terdeteksi")
                    }
                    if (noteText != null) append("\nCatatan: $noteText")
                }
                    StatusCard("$name — $clsLabel", details)
                }
            }
        }
    }
}

@Composable
fun TlsStackScreen(vm: InspectorViewModel) {
    val report = vm.parsedReport
    val libs = report?.optJSONArray("libraries")
    val frida = report?.optJSONObject("frida")

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text(
                "Analisis Cronet, BoringSSL & Frida",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            if (vm.isScanning) {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            vm.lastError?.let {
                Spacer(Modifier.height(6.dp))
                Text("Error: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
        }

        if (report == null) {
            if (!vm.isScanning) {
                item { Text("Belum ada data pemindaian. Jalankan pemindaian pada tab Pemindaian.") }
            }
            return@LazyColumn
        }

        item {
            val detected = frida?.optBoolean("frida_detected", false) ?: false
            val procs = frida?.optJSONArray("suspicious_processes")
            val ports = frida?.optJSONArray("listening_ports")
            val fridaLibs = frida?.optJSONArray("observed_libraries")
            val tmpArtifacts = frida?.optJSONArray("tmp_artifacts")
            val limitations = frida?.optJSONArray("permission_limitations")

            fun joinArray(arr: JSONArray?): String {
                if (arr == null || arr.length() == 0) return "-"
                return (0 until arr.length()).joinToString(", ") { arr.optString(it) }
            }

            StatusCard(
                title = "Deteksi Lingkungan Frida — ${if (detected) "TERDETEKSI" else "BERSIH"}",
                value = buildString {
                    append("Proses: ${joinArray(procs)}")
                    append("\nPort Listening (27042/27043): ${joinArray(ports)}")
                    append("\nLibrary Frida: ${joinArray(fridaLibs)}")
                    append("\nArtefak /data/local/tmp: ${joinArray(tmpArtifacts)}")
                    if (limitations != null && limitations.length() > 0) {
                        append("\nBatasan Izin: ${joinArray(limitations)}")
                    }
                }
            )
        }

        val tlsItems = mutableListOf<JSONObject>()
        if (libs != null) {
            for (i in 0 until libs.length()) {
                val item = libs.getJSONObject(i)
                val name = item.optNonNullString("name")?.lowercase() ?: ""
                val native = item.optJSONObject("native_analysis")
                val hint = native?.optNonNullString("network_stack_hint")
                if (name.contains("cronet") || name.contains("boringssl") || name.startsWith("libssl") || name.startsWith("libcrypto") || hint != null) {
                    tlsItems.add(item)
                }
            }
        }

        if (tlsItems.isEmpty()) {
            item { Text("Tidak ada library Cronet / BoringSSL / OpenSSL pada hasil pemindaian ini.") }
        } else {
            items(tlsItems.size) { idx ->
                val item = tlsItems[idx]
                val name = item.optNonNullString("name") ?: "Tidak diketahui"
                val cls = item.optNonNullString("classification") ?: "UNKNOWN"
                val native = item.optJSONObject("native_analysis")
                val body = if (native == null) {
                    "Status: $cls\nPath: ${item.optNonNullString("path") ?: "—"}\nAnalisis ELF belum tersedia."
                } else {
                    val symsArr = native.optJSONArray("tls_symbols_detected")
                    val symsText = if (symsArr != null && symsArr.length() > 0) {
                        (0 until symsArr.length()).joinToString(", ") { symsArr.optString(it) }
                    } else {
                        "—"
                    }
                    val neededArr = native.optJSONArray("needed_libraries")
                    val neededCount = neededArr?.length() ?: 0
                    buildString {
                        append("Status: $cls | Stack: ${native.optNonNullString("network_stack_hint") ?: "—"}")
                        append("\nVersi: ${native.optNonNullString("detected_version") ?: "—"}")
                        append("\nBukti: ${native.optNonNullString("version_evidence") ?: "—"}")
                        append("\nELF: ${native.optNonNullString("elf_class") ?: "?"} / ${native.optNonNullString("machine") ?: "?"} | SONAME: ${native.optNonNullString("soname") ?: "—"}")
                        append("\nDT_NEEDED: $neededCount library | Simbol Dinamis: ${native.optInt("dynsym_count", 0)}")
                        append("\nSimbol TLS/Pinning: $symsText")
                    }
                }
                StatusCard("$name ($cls)", body)
            }
        }
    }
}

@Composable
fun ReportsScreen(
    vm: InspectorViewModel,
    onExportJson: (fileName: String, content: String) -> Unit,
    onExportMarkdown: (fileName: String, content: String) -> Unit,
    onCopyText: (label: String, text: String) -> Unit,
    onShareText: (subject: String, text: String) -> Unit
) {
    var selectedPhase by remember { mutableIntStateOf(0) } // 0=Phase 1-2, 1=Phase 3, 2=Phase 5-9, 3=Phase 10
    val jsonContent: String? = when (selectedPhase) {
        0 -> vm.reportJson
        1 -> vm.buildPhase3ReportJson()
        2 -> vm.reportV2Json
        else -> vm.reportV3Json
    }
    val mdContent: String? = when (selectedPhase) {
        0 -> vm.reportMarkdown
        1 -> vm.buildPhase3ReportMarkdown()
        2 -> vm.reportV2Markdown
        else -> vm.reportV3Markdown
    }
    val prefix = when (selectedPhase) {
        0 -> "vti_report_phase1_2"
        1 -> "vti_report_phase3"
        2 -> "vti_report_phase5_9"
        else -> "vti_report_phase10_v3"
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Laporan Diagnostik", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(
                selected = selectedPhase == 0,
                onClick = { selectedPhase = 0 },
                label = { Text("Phase 1–2") }
            )
            FilterChip(
                selected = selectedPhase == 1,
                onClick = { selectedPhase = 1 },
                label = { Text("Phase 3 (Patch & Audit)") }
            )
            FilterChip(
                selected = selectedPhase == 2,
                onClick = { selectedPhase = 2 },
                label = { Text("Phase 5–9 (Lanjutan)") }
            )
            FilterChip(
                selected = selectedPhase == 3,
                onClick = { selectedPhase = 3 },
                label = { Text("Phase 10 (Report V3)") }
            )
        }
        if (selectedPhase == 1) {
            OutlinedButton(
                onClick = {
                    vm.refreshBackups()
                    vm.refreshAuditHistory()
                },
                enabled = !vm.isPhase3Busy
            ) {
                Text("Segarkan Data Phase 3 (Backup & Audit)")
            }
        } else if (selectedPhase == 2) {
            Button(
                onClick = { vm.runDiagnosticReportV2() },
                enabled = !vm.isPhase5Busy
            ) {
                Text(if (vm.isPhase5Busy) "Menghasilkan Laporan V2..." else "Buat Laporan Phase 5–9")
            }
        } else if (selectedPhase == 3) {
            Button(
                onClick = { vm.runPhase10ReportV3() },
                enabled = !vm.isPhase5Busy
            ) {
                Text(if (vm.isPhase5Busy) "Menghasilkan Report V3..." else "Buat Laporan Phase 10 (V3)")
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { jsonContent?.let { onExportJson("$prefix.json", it) } },
                enabled = jsonContent != null
            ) { Text("Ekspor JSON") }
            OutlinedButton(
                onClick = { mdContent?.let { onExportMarkdown("$prefix.md", it) } },
                enabled = mdContent != null
            ) { Text("Ekspor Markdown") }
        }
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = { jsonContent?.let { onCopyText("Laporan JSON", it) } },
                enabled = jsonContent != null
            ) {
                Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Salin JSON")
            }
            OutlinedButton(
                onClick = { mdContent?.let { onCopyText("Laporan Markdown", it) } },
                enabled = mdContent != null
            ) {
                Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Salin Markdown")
            }
            OutlinedButton(
                onClick = { mdContent?.let { onShareText("Laporan VPhoneOS TLS Inspector (Markdown)", it) } },
                enabled = mdContent != null
            ) {
                Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Bagikan MD")
            }
            OutlinedButton(
                onClick = { jsonContent?.let { onShareText("Laporan VPhoneOS TLS Inspector (JSON)", it) } },
                enabled = jsonContent != null
            ) {
                Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Bagikan JSON")
            }
        }
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            color = MaterialTheme.colorScheme.surfaceVariant,
            shape = MaterialTheme.shapes.medium
        ) {
            SelectionContainer {
                Text(
                    text = mdContent ?: when (selectedPhase) {
                        0 -> "Belum ada laporan Phase 1–2. Jalankan pemindaian pada tab Dashboard atau Pemindaian."
                        1 -> "Data Phase 3 siap diekspor."
                        2 -> "Belum ada laporan Phase 5–9. Ketuk 'Buat Laporan Phase 5–9' di atas."
                        else -> "Belum ada laporan Phase 10 (V3). Ketuk 'Buat Laporan Phase 10 (V3)' di atas."
                    },
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(12.dp),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}

@Composable
fun SettingsScreen(vm: InspectorViewModel) {
    val context = LocalContext.current
    var showAppPicker by remember { mutableStateOf(false) }

    if (showAppPicker) {
        AppPickerDialog(
            selectedPackage = vm.targetPackageFilter,
            onSelectPackage = { pkg ->
                vm.updateTargetPackageFilter(pkg)
                showAppPicker = false
            },
            onReset = {
                vm.updateTargetPackageFilter("")
                showAppPicker = false
            },
            onDismiss = { showAppPicker = false }
        )
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Pengaturan", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f)) {
                Text("Mode Elevated (su read-only opsional)")
                Text("Hanya dijalankan jika diaktifkan manual oleh pengguna", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = vm.elevatedMode, onCheckedChange = { vm.setElevatedModeEnabled(it) })
        }
        SelectableInputScope {
            OutlinedTextField(
                value = vm.targetPackageFilter,
                onValueChange = { vm.updateTargetPackageFilter(it) },
                label = { Text("Filter Paket Target (opsional)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { showAppPicker = true }) {
                Icon(Icons.Default.Apps, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Pilih Aplikasi")
            }
            if (vm.targetPackageFilter.isNotBlank()) {
                TextButton(onClick = { vm.updateTargetPackageFilter("") }) {
                    Text("Kosongkan")
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("Tema Gelap")
            Switch(
                checked = vm.darkThemeOverride ?: false,
                onCheckedChange = { vm.setDarkThemeEnabled(it) }
            )
        }
        HorizontalDivider()
        val hasSdAccess = remember(context) { CrashLogger.hasExternalStorageWriteAccess(context) }
        StatusCard(
            title = "Auto Crash Logger (/sdcard/logs-vti.md)",
            value = if (hasSdAccess) {
                "Aktif — setiap crash otomatis menulis stacktrace, breadcrumbs, thread snapshot & logcat ke /sdcard/logs-vti.md."
            } else {
                "Izin 'Akses Semua File' belum aktif untuk menulis langsung ke /sdcard/logs-vti.md (fallback ke folder eksternal aplikasi)."
            },
            verdictBadge = if (hasSdAccess) "PASS" else "WARN"
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!hasSdAccess) {
                Button(onClick = { CrashLogger.openAllFilesAccessSettings(context) }) {
                    Text("Izinkan /sdcard")
                }
            }
            OutlinedButton(onClick = {
                val path = CrashLogger.recordHandledError(
                    context,
                    "MANUAL_TEST",
                    IllegalStateException("Uji tulis log diagnostik ke logs-vti.md")
                )
                Toast.makeText(
                    context,
                    "Log uji disimpan ke: ${path ?: "gagal"}",
                    Toast.LENGTH_LONG
                ).show()
            }) {
                Text("Uji Simpan Log")
            }
        }
    }
}

@Composable
fun UpdateNotificationBanner(
    vm: InspectorViewModel,
    update: com.vphoneos.tlsinspector.update.AppUpdateInfo
) {
    var showDetails by remember { mutableStateOf(false) }
    val sizeMb = if (update.sizeBytes > 0) "%.2f MB".format(update.sizeBytes / (1024.0 * 1024.0)) else "—"
    Card(
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.secondaryContainer
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    Icons.Default.SystemUpdate,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Text(
                    "Update Tersedia: v${update.version} (terpasang v${vm.appVersionName})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
            }
            SelectionContainer {
                Text(
                    "Aset: ${update.assetName} ($sizeMb) | SHA-256: ${update.expectedSha256?.take(16) ?: "—"}…",
                    style = MaterialTheme.typography.labelSmall
                )
            }
            vm.updateStatusText?.let { status ->
                SelectionContainer {
                    Text(status, style = MaterialTheme.typography.bodySmall)
                }
            }
            if (showDetails && update.releaseNotes.isNotBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.7f),
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth().heightIn(max = 160.dp)
                ) {
                    SelectionContainer {
                        Text(
                            text = update.releaseNotes,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.verticalScroll(rememberScrollState()).padding(8.dp)
                        )
                    }
                }
            }
            if (vm.isDownloadingUpdate) {
                if (vm.updateProgress > 0f) {
                    LinearProgressIndicator(
                        progress = { vm.updateProgress },
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                val apkReady = vm.downloadedApkFile?.exists() == true
                Button(
                    onClick = { vm.downloadAndInstallUpdate() },
                    enabled = !vm.isDownloadingUpdate
                ) {
                    Text(
                        when {
                            vm.isDownloadingUpdate -> "Mengunduh ${(vm.updateProgress * 100).toInt()}%..."
                            apkReady -> "Pasang Sekarang"
                            else -> "Unduh & Pasang"
                        }
                    )
                }
                OutlinedButton(
                    onClick = { showDetails = !showDetails },
                    enabled = !vm.isDownloadingUpdate
                ) {
                    Text(if (showDetails) "Tutup Info" else "Detail")
                }
                OutlinedButton(
                    onClick = { vm.dismissUpdateBanner() },
                    enabled = !vm.isDownloadingUpdate
                ) {
                    Text("Nanti")
                }
            }
        }
    }
}

@Composable
fun ChangelogScreen(vm: InspectorViewModel) {
    LaunchedEffect(Unit) {
        if (vm.releaseChangelog.isEmpty() && !vm.isLoadingChangelog) {
            vm.loadChangelogHistory()
        }
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Changelog & Info Update", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Versi terpasang: v${vm.appVersionName} | Core: ${vm.coreVersion}", style = MaterialTheme.typography.bodySmall)
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        vm.checkForAppUpdate(silent = false)
                        vm.loadChangelogHistory()
                    },
                    enabled = !vm.isCheckingUpdate && !vm.isLoadingChangelog
                ) {
                    Text(if (vm.isCheckingUpdate || vm.isLoadingChangelog) "Memuat..." else "Periksa Update & Muat Riwayat")
                }
                if (vm.availableUpdate != null) {
                    Button(
                        onClick = { vm.downloadAndInstallUpdate() },
                        enabled = !vm.isDownloadingUpdate
                    ) {
                        Text(if (vm.downloadedApkFile?.exists() == true) "Pasang" else "Unduh & Pasang")
                    }
                }
            }
        }
        vm.availableUpdate?.let { upd ->
            item {
                val sizeMb = if (upd.sizeBytes > 0) "%.2f MB".format(upd.sizeBytes / (1024.0 * 1024.0)) else "—"
                StatusCard(
                    title = "Detail Update Terbaru: ${upd.tagName}",
                    value = "Tanggal: ${upd.publishedAt.ifBlank { "—" }}\n" +
                        "Berkas: ${upd.assetName} ($sizeMb)\n" +
                        "SHA-256: ${upd.expectedSha256 ?: "—"}\n\n" +
                        upd.releaseNotes.ifBlank { "Tidak ada catatan rilis." },
                    verdictBadge = "PASS"
                )
            }
        }
        vm.changelogError?.let { err ->
            item { StatusCard("Gagal Memuat Changelog", err, verdictBadge = "WARN") }
        }
        if (vm.releaseChangelog.isNotEmpty()) {
            items(vm.releaseChangelog) { rel ->
                val sizeMb = if (rel.sizeBytes > 0) "%.2f MB".format(rel.sizeBytes / (1024.0 * 1024.0)) else "—"
                val isCurrent = rel.version == vm.appVersionName
                StatusCard(
                    title = "${rel.tagName}${if (isCurrent) " (Terpasang)" else ""}",
                    value = "Rilis: ${rel.publishedAt.ifBlank { "—" }} | $sizeMb | ${rel.assetName}\n" +
                        "SHA-256: ${rel.expectedSha256?.take(24) ?: "—"}…\n\n" +
                        rel.releaseNotes.ifBlank { "Tidak ada catatan rilis." },
                    verdictBadge = if (isCurrent) "PASS" else null
                )
            }
        }
    }
}

@Composable
fun AboutScreen(vm: InspectorViewModel) {
    Column(
        modifier = Modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text("Tentang Aplikasi", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        StatusCard("VPhoneOS TLS Inspector (v${vm.appVersionName})", vm.coreVersion)
        StatusCard(
            "Arsitektur & Kebijakan Phase 1",
            "100% Read-Only. Core diagnostik dijalankan di Rust (vti-core) melalui JNI (libvti_android.so). Tidak memodifikasi APK, library, maupun konfigurasi TLS."
        )
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    "Pembaruan Aplikasi (GitHub Releases)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                vm.updateStatusText?.let { status ->
                    Text(status, style = MaterialTheme.typography.bodySmall)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { vm.checkForAppUpdate(silent = false) },
                        enabled = !vm.isCheckingUpdate && !vm.isDownloadingUpdate
                    ) {
                        Text(if (vm.isCheckingUpdate) "Memeriksa..." else "Cek Update")
                    }
                    if (vm.availableUpdate != null) {
                        Button(
                            onClick = { vm.downloadAndInstallUpdate() },
                            enabled = !vm.isDownloadingUpdate
                        ) {
                            Text(if (vm.downloadedApkFile?.exists() == true) "Pasang" else "Unduh & Pasang")
                        }
                    }
                }
            }
        }
    }
}

/**
 * Menyalin teks laporan ke clipboard sistem dan menampilkan konfirmasi singkat.
 */
private fun copyToClipboard(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "$label disalin ke clipboard", Toast.LENGTH_SHORT).show()
}

private fun shareText(context: Context, subject: String, text: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, subject)
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, subject))
}

/**
 * Mengambil string JSON secara aman tanpa menghasilkan literal "null" saat nilai JSON adalah null.
 */
private fun JSONObject.optNonNullString(key: String): String? {
    if (isNull(key)) return null
    val value = optString(key, "").trim()
    return value.takeIf { it.isNotEmpty() && !it.equals("null", ignoreCase = true) }
}


