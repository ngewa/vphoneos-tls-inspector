package com.vphoneos.tlsinspector

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.vphoneos.tlsinspector.ui.InspectorViewModel
import com.vphoneos.tlsinspector.ui.theme.VtiTheme
import org.json.JSONArray
import org.json.JSONObject

enum class ScreenTab(val label: String) {
    Dashboard("Dashboard"),
    Environment("Lingkungan"),
    Scan("Pemindaian"),
    Processes("Proses"),
    Libraries("Library"),
    Reports("Laporan"),
    Settings("Pengaturan"),
    About("Tentang")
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
    var currentTab by remember { mutableStateOf(ScreenTab.Dashboard) }
    var pendingExportContent by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current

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

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("VPhoneOS TLS Inspector") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                    titleContentColor = MaterialTheme.colorScheme.onPrimaryContainer
                )
            )
        },
        bottomBar = {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 4.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                ScreenTab.entries.forEach { tab ->
                    FilterChip(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        label = { Text(tab.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(16.dp)
        ) {
            when (currentTab) {
                ScreenTab.Dashboard -> DashboardScreen(vm)
                ScreenTab.Environment -> EnvironmentScreen(vm)
                ScreenTab.Scan -> ScanScreen(vm)
                ScreenTab.Processes -> ProcessesScreen(vm)
                ScreenTab.Libraries -> LibrariesScreen(vm)
                ScreenTab.Reports -> ReportsScreen(
                    vm = vm,
                    onExportJson = {
                        pendingExportContent = vm.reportJson
                        exportLauncher.launch("vti_report.json")
                    },
                    onExportMarkdown = {
                        pendingExportContent = vm.reportMarkdown
                        exportLauncher.launch("vti_report.md")
                    }
                )
                ScreenTab.Settings -> SettingsScreen(vm)
                ScreenTab.About -> AboutScreen(vm)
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
                MetricCard("Android", env?.optString("android_release", "Belum dipindai") ?: "Belum dipindai", Modifier.weight(1f))
                MetricCard("ABI", env?.optString("abi", "-") ?: "-", Modifier.weight(1f))
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricCard("SELinux", report?.optString("selinux", "-") ?: "-", Modifier.weight(1f))
                MetricCard(
                    "Mode Root",
                    if (root?.optBoolean("privileged_readonly_possible", false) == true) "TERSEDIA (RO)" else "STANDARD",
                    Modifier.weight(1f)
                )
            }
        }
        item {
            StatusCard(
                "Overall Verdict",
                summary?.optString("overall_verdict", "Belum ada pemindaian") ?: "Belum ada pemindaian"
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
                "Android Release" to env.optString("android_release"),
                "API Level" to env.optString("android_api_level"),
                "Manufaktur" to env.optString("device_manufacturer"),
                "Model" to env.optString("device_model"),
                "Kernel" to env.optString("kernel_version"),
                "CPU Arsitektur" to env.optString("cpu_architecture"),
                "ABI" to env.optString("abi"),
                "Core CPU" to env.opt("cpu_core_count")?.toString().orEmpty(),
                "RAM Total (KiB)" to env.opt("mem_total_kib")?.toString().orEmpty(),
                "RAM Tersedia (KiB)" to env.opt("mem_available_kib")?.toString().orEmpty()
            )
            items(fields) { (k, v) ->
                StatusCard(k, v.ifBlank { "UNKNOWN" })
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
        if (checks != null) {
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
            if (procObj != null) {
                Text(
                    "Terbaca: ${procObj.optInt("accessible_count")} | Ditolak Izin: ${procObj.optInt("permission_denied_count")}",
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }
        if (list == null) {
            item { Text("Belum ada data proses. Jalankan pemindaian terlebih dahulu.") }
        } else {
            items(list.length()) { idx ->
                val p = list.getJSONObject(idx)
                StatusCard("PID ${p.optInt("pid")} (UID ${p.opt("uid") ?: "?"})", p.optString("name"))
            }
        }
    }
}

@Composable
fun LibrariesScreen(vm: InspectorViewModel) {
    val libs = vm.parsedReport?.optJSONArray("libraries")
    val meta = vm.parsedReport?.optJSONObject("maps_scan_metadata")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text("Inventaris Library Native", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            if (meta != null) {
                Text(
                    "Kelengkapan: ${meta.optString("completion")} | Baris: ${meta.optInt("scanned_lines")} | Batas: ${meta.optInt("scan_limit")}",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
        if (libs == null) {
            item { Text("Belum ada data inventaris library. Jalankan pemindaian terlebih dahulu.") }
        } else {
            items(libs.length()) { idx ->
                val item = libs.getJSONObject(idx)
                val cls = item.optString("classification", item.optString("load_status"))
                StatusCard(
                    "${item.optString("name")} — $cls",
                    item.optString("path", item.optString("note", "-"))
                )
            }
        }
    }
}

@Composable
fun ReportsScreen(
    vm: InspectorViewModel,
    onExportJson: () -> Unit,
    onExportMarkdown: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Laporan Diagnostik", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = onExportJson, enabled = vm.reportJson != null) { Text("Ekspor JSON") }
            OutlinedButton(onClick = onExportMarkdown, enabled = vm.reportMarkdown != null) { Text("Ekspor Markdown") }
        }
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.surfaceVariant,
            shape = MaterialTheme.shapes.medium
        ) {
            Text(
                text = vm.reportMarkdown ?: "Belum ada laporan. Jalankan pemindaian pada tab Dashboard atau Pemindaian.",
                modifier = Modifier.padding(12.dp),
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

@Composable
fun SettingsScreen(vm: InspectorViewModel) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Pengaturan", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f)) {
                Text("Mode Elevated (su read-only opsional)")
                Text("Hanya dijalankan jika diaktifkan manual oleh pengguna", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = vm.elevatedMode, onCheckedChange = { vm.elevatedMode = it })
        }
        OutlinedTextField(
            value = vm.targetPackageFilter,
            onValueChange = { vm.targetPackageFilter = it },
            label = { Text("Filter Paket Target (opsional)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("Tema Gelap")
            Switch(
                checked = vm.darkThemeOverride ?: false,
                onCheckedChange = { vm.darkThemeOverride = it }
            )
        }
    }
}

@Composable
fun AboutScreen(vm: InspectorViewModel) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Tentang Aplikasi", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        StatusCard("VPhoneOS TLS Inspector", vm.coreVersion)
        StatusCard(
            "Arsitektur & Kebijakan Phase 1",
            "100% Read-Only. Core diagnostik dijalankan di Rust (vti-core) melalui JNI (libvti_android.so). Tidak memodifikasi APK, library, maupun konfigurasi TLS."
        )
    }
}

@Composable
fun StatusCard(title: String, value: String) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(title, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.height(2.dp))
            Text(value, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
fun MetricCard(title: String, value: String, modifier: Modifier = Modifier) {
    Card(modifier = modifier) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(title, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
            Text(value, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
fun ExpandableCheckCard(check: JSONObject) {
    var expanded by remember { mutableStateOf(false) }
    Card(
        onClick = { expanded = !expanded },
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(check.optString("check_name"), fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                Text(check.optString("status"), color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(4.dp))
            Text(check.optString("summary"), style = MaterialTheme.typography.bodySmall)
            if (expanded) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "ID: ${check.optString("check_id")} | Keyakinan: ${check.optString("confidence")}\nBukti: ${check.optJSONObject("evidence")?.toString(2) ?: "{}"}",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall
                )
            }
        }
    }
}
