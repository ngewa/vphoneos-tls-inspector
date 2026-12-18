package com.vphoneos.tlsinspector.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.json.JSONObject

@Composable
fun FridaRuntimeScreen(
    vm: FridaRuntimeViewModel = viewModel(),
    onExportReportV4Json: ((String) -> Unit)? = null,
    onExportReportV4Md: ((String) -> Unit)? = null
) {
    val filteredProcs = remember(vm.processes, vm.searchQuery) {
        val q = vm.searchQuery.trim()
        vm.processes.filter {
            q.isEmpty() || it.name.contains(q, ignoreCase = true) || it.pid.toString().contains(q)
        }
    }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Frida Runtime Inspector (Phase 11)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Mode Read-Only: observasi runtime tanpa modifikasi verifikasi TLS/pinning atau memori target.", style = MaterialTheme.typography.bodySmall)
        }
        item {
            val statusBadge = when {
                vm.attachedPid != null -> "RUNNING"
                vm.connected && vm.versionCompatible == true -> "PASS"
                vm.connected -> "WARN"
                else -> "UNKNOWN"
            }
            StatusCard(
                title = "Status Koneksi Frida Client",
                value = "Endpoint: ${vm.endpoint} | Terhubung: ${vm.connected}\n" +
                    "Versi Server: ${vm.serverVersionText ?: "—"} | Kompatibel: ${vm.versionCompatible ?: "—"}\n" +
                    "Session Aktif: ${vm.attachedPackage ?: "Tidak ada"} (PID=${vm.attachedPid ?: "—"})",
                verdictBadge = statusBadge
            )
        }
        item {
            OutlinedTextField(
                value = vm.endpoint,
                onValueChange = { vm.updateEndpoint(it) },
                label = { Text("Endpoint Loopback Frida Server") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.connect() }, enabled = !vm.isBusy) { Text("Hubungkan") }
                OutlinedButton(onClick = { vm.enumerateProcesses() }, enabled = !vm.isBusy) { Text("Daftar Proses") }
                OutlinedButton(onClick = { vm.disconnect() }, enabled = !vm.isBusy && vm.connected) { Text("Putus") }
            }
        }
        vm.lastError?.let { err ->
            item { StatusCard("Catatan Error", err, verdictBadge = "FAIL") }
        }
        item {
            OutlinedTextField(
                value = vm.searchQuery,
                onValueChange = { vm.updateSearchQuery(it) },
                label = { Text("Cari Package / PID (mis. com.worldance.drama)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (filteredProcs.isEmpty()) {
            item {
                StatusCard(
                    title = "Daftar Proses Kosong",
                    value = "Ketuk 'Daftar Proses' setelah Frida Server aktif di 127.0.0.1:27042.",
                    verdictBadge = "UNKNOWN"
                )
            }
        } else {
            items(filteredProcs.take(40), key = { "${it.pid}_${it.name}" }) { proc ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(proc.name, fontWeight = FontWeight.Bold)
                            Text("PID: ${proc.pid} | ABI: ${proc.abi ?: "—"} | ${proc.state}", style = MaterialTheme.typography.bodySmall)
                        }
                        if (vm.attachedPid == proc.pid) {
                            OutlinedButton(onClick = { vm.detach() }, enabled = !vm.isBusy) { Text("Detach") }
                        } else {
                            Button(onClick = { vm.attachAndLoad(proc.pid, proc.name) }, enabled = !vm.isBusy) { Text("Attach") }
                        }
                    }
                }
            }
        }
        item {
            HorizontalDivider()
            Text("Filter Stream & Evidence (Module / Event / PID)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = vm.moduleFilter, onValueChange = { vm.updateModuleFilter(it) }, label = { Text("Modul") }, modifier = Modifier.weight(1f), singleLine = true)
                OutlinedTextField(value = vm.eventTypeFilter, onValueChange = { vm.updateEventTypeFilter(it) }, label = { Text("Tipe") }, modifier = Modifier.weight(1f), singleLine = true)
                OutlinedTextField(value = vm.pidFilter, onValueChange = { vm.updatePidFilter(it) }, label = { Text("PID") }, modifier = Modifier.weight(0.7f), singleLine = true)
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.generateReportV4(vm.searchQuery) }, enabled = !vm.isBusy) {
                    Text("Buat Report V4")
                }
                vm.reportV4Json?.let { j ->
                    OutlinedButton(onClick = { onExportReportV4Json?.invoke(j) }) { Text("Ekspor JSON") }
                }
                vm.reportV4Markdown?.let { m ->
                    OutlinedButton(onClick = { onExportReportV4Md?.invoke(m) }) { Text("Ekspor MD") }
                }
            }
        }
        vm.reportV4Markdown?.let { md ->
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = md,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }
        }
    }
}
