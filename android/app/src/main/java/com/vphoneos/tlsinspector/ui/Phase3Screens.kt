package com.vphoneos.tlsinspector.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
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
        Text(
            text = text,
            color = MaterialTheme.colorScheme.onErrorContainer,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(12.dp)
        )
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
            Text(
                body,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )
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
        OutlinedTextField(
            value = vm.patchTargetPath,
            onValueChange = { vm.updatePatchInputs(targetPath = it) },
            label = { Text("Path Target (Konfigurasi / Fixture)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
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
        } else {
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
                        Text(bId, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                        Text("Target: ${b.optString("original_path")}", style = MaterialTheme.typography.bodySmall)
                        Text("SHA-256: ${b.optString("sha256_original")}", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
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
            title = { Text("Konfirmasi Eksekusi Patch") },
            text = {
                Text("Operasi ini akan membuat backup SHA-256 lalu menulis perubahan secara atomik ke target yang diotorisasi. Lanjutkan?")
            },
            confirmButton = {
                Button(onClick = {
                    showConfirmDialog = false
                    vm.executePatchPlan()
                }) { Text("Ya, Terapkan") }
            },
            dismissButton = {
                TextButton(onClick = { showConfirmDialog = false }) { Text("Batal") }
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
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Runtime TLS Observer (Phase 2D)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text(
            "100% Read-Only: Mengamati mapping modul, resolusi simbol ELF (SSL_do_handshake, SSL_CTX_set_custom_verify, QUIC API), dan korelasi soket TCP/UDP. Melaporkan UNKNOWN bila bukti runtime tidak tersedia.",
            style = MaterialTheme.typography.bodySmall
        )
        Button(onClick = { vm.runRuntimeTlsObserver() }, enabled = !vm.isPhase3Busy) {
            Text(if (vm.isPhase3Busy) "Mengamati..." else "Jalankan Observasi Runtime")
        }
        vm.phase3Error?.let { Phase3WarningBanner(it) }
        vm.runtimeObserveJson?.let { Phase3CodeCard("Laporan Runtime TLS Observer", it) }
    }
}

@Composable
fun AuditLogViewerScreen(vm: InspectorViewModel) {
    LaunchedEffect(Unit) { vm.refreshAuditHistory() }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Audit Log Viewer", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Button(onClick = { vm.refreshAuditHistory() }) { Text("Muat Ulang Audit Log") }
        Phase3CodeCard(
            "Riwayat Audit (Tersanitasi)",
            vm.auditHistoryJson ?: "Belum ada entri audit log."
        )
    }
}
