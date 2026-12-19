package com.vphoneos.tlsinspector.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject

@Composable
private fun Phase3WarningBanner(text: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        modifier = Modifier.fillMaxWidth()
    ) {
        SelectionContainer {
            Text(
                text = text,
                color = MaterialTheme.colorScheme.onErrorContainer,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.padding(12.dp)
            )
        }
    }
}

@Composable
private fun Phase3CodeCard(title: String, body: String) {
    val clipboard = LocalClipboardManager.current
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                IconButton(onClick = { clipboard.setText(AnnotatedString(body)) }, modifier = Modifier.size(28.dp)) {
                    Icon(Icons.Default.ContentCopy, contentDescription = "Salin", modifier = Modifier.size(16.dp))
                }
            }
            SelectionContainer {
                Text(
                    body,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

@Composable
fun OperationModeScreen(vm: InspectorViewModel) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Operation Mode", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Phase3CodeCard("Mode Aktif Saat Ini", vm.operationMode)
        Phase3WarningBanner(
            "Kebijakan Keamanan: READ_ONLY adalah mode default. CONTROLLED_PATCH tidak pernah aktif otomatis saat aplikasi dibuka, memerlukan konfirmasi eksplisit, dan melarang modifikasi binary/TLS pihak ketiga."
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { vm.selectOperationMode("READ_ONLY") },
                enabled = vm.operationMode != "READ_ONLY"
            ) { Text("Aktifkan READ_ONLY") }
            OutlinedButton(
                onClick = { vm.selectOperationMode("CONTROLLED_PATCH") },
                enabled = vm.operationMode != "CONTROLLED_PATCH"
            ) { Text("Pilih CONTROLLED_PATCH") }
        }
    }
}

@Composable
fun PatchAuthorizationScreen(vm: InspectorViewModel) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Patch Authorization", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Phase3WarningBanner(
            "PERINGATAN: Hanya otorisasikan berkas konfigurasi atau test fixture milik sendiri. Target pihak ketiga (APK/.so/pinning TLS) akan ditolak oleh engine."
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Konfirmasi Eksplisit Pengguna", modifier = Modifier.weight(1f))
            Switch(
                checked = vm.patchUserConfirmed,
                onCheckedChange = { vm.updatePatchAuthorization(confirmed = it) }
            )
        }
        SelectableInputScope {
            OutlinedTextField(
                value = vm.patchConfirmedBy,
                onValueChange = { vm.updatePatchAuthorization(confirmedBy = it) },
                label = { Text("Dikonfirmasi Oleh") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = vm.patchAuthorizedScope,
                onValueChange = { vm.updatePatchAuthorization(scope = it) },
                label = { Text("Scope Otorisasi") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = vm.patchOwnership == "USER_OWNED_CONFIG",
                onClick = { vm.updatePatchAuthorization(ownership = "USER_OWNED_CONFIG") },
                label = { Text("User Config") }
            )
            FilterChip(
                selected = vm.patchOwnership == "AUTHORIZED_TEST_FIXTURE",
                onClick = { vm.updatePatchAuthorization(ownership = "AUTHORIZED_TEST_FIXTURE") },
                label = { Text("Test Fixture") }
            )
        }
    }
}

@Composable
fun PatchPlanPreviewScreen(vm: InspectorViewModel) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Patch Plan Preview", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text(
            "Generate PatchPlan bersifat non-destruktif dan tidak mengubah berkas target.",
            style = MaterialTheme.typography.bodySmall
        )
        SelectableInputScope {
            OutlinedTextField(
                value = vm.patchTargetPath,
                onValueChange = { vm.updatePatchInputs(targetPath = it) },
                label = { Text("Path Target (Konfigurasi / Fixture)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("SET_CONFIG_KEY", "REPLACE_CONTENT", "APPEND_LINE").forEach { kind ->
                FilterChip(
                    selected = vm.patchKind == kind,
                    onClick = { vm.updatePatchInputs(kind = kind) },
                    label = { Text(kind) }
                )
            }
        }
        if (vm.patchKind == "SET_CONFIG_KEY") {
            SelectableInputScope {
                OutlinedTextField(
                    value = vm.patchConfigKey,
                    onValueChange = { vm.updatePatchInputs(configKey = it) },
                    label = { Text("Config Key") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                OutlinedTextField(
                    value = vm.patchConfigValue,
                    onValueChange = { vm.updatePatchInputs(configValue = it) },
                    label = { Text("Config Value") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
            }
        } else {
            SelectableInputScope {
                if (vm.patchKind == "REPLACE_CONTENT") {
                    OutlinedTextField(
                        value = vm.patchPattern,
                        onValueChange = { vm.updatePatchInputs(pattern = it) },
                        label = { Text("Pattern Target") },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                OutlinedTextField(
                    value = vm.patchReplacement,
                    onValueChange = { vm.updatePatchInputs(replacement = it) },
                    label = { Text("Replacement / Line") },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { vm.generatePatchPlan() }, enabled = !vm.isPhase3Busy) {
                Text("Buat Patch Plan")
            }
            OutlinedButton(onClick = { vm.validateCurrentPatchPlan() }, enabled = !vm.isPhase3Busy) {
                Text("Validasi Plan")
            }
        }
        vm.phase3Error?.let { Phase3WarningBanner(it) }
        vm.patchPlanJson?.let { Phase3CodeCard("PatchPlan JSON", it) }
        vm.patchValidationJson?.let { Phase3CodeCard("Hasil Validasi", it) }
    }
}

@Composable
fun BackupManagerScreen(vm: InspectorViewModel) {
    LaunchedEffect(Unit) { vm.refreshBackups() }
    val backups = remember(vm.backupsJson) {
        val list = mutableListOf<JSONObject>()
        vm.backupsJson?.let { raw ->
            runCatching {
                val arr = JSONArray(raw)
                for (i in 0 until arr.length()) list.add(arr.getJSONObject(i))
            }
        }
        list
    }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Backup Manager", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Button(onClick = { vm.refreshBackups() }) { Text("Muat Ulang Daftar Backup") }
        if (backups.isEmpty()) {
            Phase3CodeCard("Status Backup", "Belum ada backup tersimpan.")
        } else {
            backups.forEach { b ->
                val bId = b.optString("backup_id")
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        SelectionContainer {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(bId, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                Text("Target: ${b.optString("original_path")}", style = MaterialTheme.typography.bodySmall)
                                Text("SHA-256: ${b.optString("sha256_original")}", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                            }
                        }
                        OutlinedButton(onClick = { vm.rollbackBackup(bId) }, enabled = !vm.isPhase3Busy) {
                            Text("Rollback dari Backup Ini")
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun PatchExecutionScreen(vm: InspectorViewModel) {
    var showConfirmDialog by remember { mutableStateOf(false) }

    if (showConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showConfirmDialog = false },
            title = { GlobalSelectableContainer { Text("Konfirmasi Eksekusi Patch") } },
            text = {
                GlobalSelectableContainer {
                    Text("Operasi ini akan membuat backup SHA-256 lalu menulis perubahan secara atomik ke target yang diotorisasi. Lanjutkan?")
                }
            },
            confirmButton = {
                GlobalSelectableContainer {
                    Button(onClick = {
                        showConfirmDialog = false
                        vm.executePatchPlan()
                    }) { Text("Ya, Terapkan") }
                }
            },
            dismissButton = {
                GlobalSelectableContainer {
                    TextButton(onClick = { showConfirmDialog = false }) { Text("Batal") }
                }
            }
        )
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Patch Execution", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Phase3WarningBanner(
            "PERINGATAN MODIFIKASI: Mode harus CONTROLLED_PATCH dan otorisasi pengguna harus aktif. Perubahan diverifikasi SHA-256 sebelum & sesudah penulisan atomik."
        )
        Phase3CodeCard(
            "Ringkasan Status",
            "Mode: ${vm.operationMode} | Confirmed: ${vm.patchUserConfirmed} | Plan Siap: ${vm.patchPlanJson != null}"
        )
        Button(
            onClick = { showConfirmDialog = true },
            enabled = !vm.isPhase3Busy && vm.patchPlanJson != null
        ) { Text("Terapkan Patch Plan") }
        vm.phase3Error?.let { Phase3WarningBanner(it) }
        vm.patchResultJson?.let { Phase3CodeCard("Hasil Eksekusi Patch", it) }
    }
}

@Composable
fun RollbackHistoryScreen(vm: InspectorViewModel) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Rollback History", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        vm.rollbackResultJson?.let {
            Phase3CodeCard("Hasil Rollback Terakhir", it)
        } ?: Phase3CodeCard("Rollback", "Belum ada rollback yang dijalankan pada sesi ini. Gunakan Backup Manager untuk memilih backup.")
    }
}

@Composable
fun RuntimeObserverScreen(vm: InspectorViewModel) {
    val parsedObs = remember(vm.runtimeObserveJson) {
        vm.runtimeObserveJson?.let { runCatching { JSONObject(it) }.getOrNull() }
    }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Runtime TLS Observer (Phase 4)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text(
            "100% Read-Only (Metadata-Only): Mengamati mapping modul (/proc/PID/maps), base address, ukuran mapping, arsitektur ELF, simbol TLS/QUIC (statis vs runtime), korelasi soket TCP/UDP, dan status Frida.",
            style = MaterialTheme.typography.bodySmall
        )
        Button(onClick = { vm.runRuntimeTlsObserver() }, enabled = !vm.isPhase3Busy) {
            Text(if (vm.isPhase3Busy) "Mengamati..." else "Jalankan Observasi Runtime")
        }
        vm.phase3Error?.let { Phase3WarningBanner(it) }
        parsedObs?.let { obs ->
            val fridaDiag = obs.optJSONObject("frida_diagnostic")
            Phase3CodeCard(
                "Status Observasi & Sumber Bukti",
                buildString {
                    appendLine("PID Target: ${if (obs.isNull("target_pid")) "-" else obs.optInt("target_pid")}")
                    appendLine("Timestamp: ${obs.optLong("timestamp_epoch_secs")}")
                    appendLine("Evidence Source: ${obs.optString("evidence_source", "-")}")
                    if (fridaDiag != null) {
                        appendLine("Frida Server: ${fridaDiag.optString("frida_server_status")}")
                        appendLine("Module Enumeration: ${fridaDiag.optString("module_enumeration_status")}")
                        append("Function Invocation: ${fridaDiag.optString("function_invocation_status")}")
                    }
                }
            )
            val modules = obs.optJSONArray("modules")
            if (modules != null && modules.length() > 0) {
                val modSummary = buildString {
                    for (i in 0 until modules.length()) {
                        val m = modules.getJSONObject(i)
                        val syms = m.optJSONArray("symbols")
                        var staticCount = 0
                        if (syms != null) {
                            for (j in 0 until syms.length()) {
                                if (syms.getJSONObject(j).optBoolean("static_discovered", false)) staticCount++
                            }
                        }
                        appendLine("• ${m.optString("library_name")} [${m.optString("observation_source")}]")
                        appendLine("  PID=${if (m.isNull("owner_pid")) "-" else m.optInt("owner_pid")} | Base=${m.optString("base_address", "-")} | Size=${m.optLong("mapping_size_bytes")}B | Arch=${m.optString("elf_architecture", "-")}")
                        appendLine("  Path=${m.optString("resolved_path", "-")}")
                        appendLine("  Simbol Statis=$staticCount/${syms?.length() ?: 0} | Handshake=${m.optString("handshake_status")}")
                    }
                }.trimEnd()
                Phase3CodeCard("Inventaris Modul & Simbol TLS", modSummary)
            }
            val lims = obs.optJSONArray("limitations")
            val errs = obs.optJSONArray("errors")
            if ((lims != null && lims.length() > 0) || (errs != null && errs.length() > 0)) {
                val errLimText = buildString {
                    if (errs != null && errs.length() > 0) {
                        appendLine("Errors:")
                        for (i in 0 until errs.length()) appendLine("  - ${errs.getString(i)}")
                    }
                    if (lims != null && lims.length() > 0) {
                        appendLine("Limitations:")
                        for (i in 0 until lims.length()) appendLine("  - ${lims.getString(i)}")
                    }
                }.trimEnd()
                Phase3CodeCard("Errors & Limitations", errLimText)
            }
        }
        vm.runtimeObserveJson?.let { Phase3CodeCard("Laporan JSON Lengkap", it) }
    }
}

@Composable
fun AuditLogViewerScreen(vm: InspectorViewModel) {
    LaunchedEffect(Unit) { vm.refreshAuditHistory() }
    val entries = remember(vm.auditHistoryJson) {
        val list = mutableListOf<JSONObject>()
        vm.auditHistoryJson?.let { raw ->
            runCatching {
                val arr = JSONArray(raw)
                for (i in 0 until arr.length()) list.add(arr.getJSONObject(i))
            }
        }
        list
    }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Audit Log Viewer", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Button(onClick = { vm.refreshAuditHistory() }) { Text("Muat Ulang Audit Log") }
        vm.phase3Error?.let { Phase3WarningBanner(it) }
        if (entries.isEmpty()) {
            Phase3CodeCard("Status Audit Log", "Belum ada entri audit log. Ubah mode atau jalankan Patch Plan untuk mencatat entri baru.")
        } else {
            entries.reversed().forEach { e ->
                Phase3CodeCard(
                    "${e.optString("action")} [${e.optString("status")}]",
                    buildString {
                        appendLine("ID: ${e.optString("entry_id")}")
                        appendLine("Mode: ${e.optString("mode")} | Epoch: ${e.optLong("timestamp_epoch_secs")}")
                        if (!e.isNull("target_path")) appendLine("Target: ${e.optString("target_path")}")
                        append("Detail: ${e.optString("details")}")
                    }
                )
            }
        }
    }
}
