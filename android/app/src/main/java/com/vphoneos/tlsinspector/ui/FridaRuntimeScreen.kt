package com.vphoneos.tlsinspector.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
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
    var activeSubTab by remember { mutableIntStateOf(0) } // 0=Proses (-U), 1=Aplikasi (-Uai), 2=Events

    LaunchedEffect(Unit) {
        if (!vm.connected && vm.processes.isEmpty() && !vm.isBusy) {
            vm.autoFridaPsU()
        }
    }

    val filteredProcs = remember(vm.processes, vm.searchQuery) {
        val q = vm.searchQuery.trim()
        vm.processes.filter {
            q.isEmpty() || it.name.contains(q, ignoreCase = true) || it.pid.toString().contains(q)
        }
    }
    val filteredApps = remember(vm.applications, vm.searchQuery) {
        val q = vm.searchQuery.trim()
        vm.applications.filter {
            q.isEmpty() || it.name.contains(q, ignoreCase = true) || it.identifier.contains(q, ignoreCase = true)
        }
    }
    val filteredEvents = remember(vm.evidenceEvents, vm.moduleFilter, vm.eventTypeFilter, vm.pidFilter) {
        vm.evidenceEvents.filter { ev ->
            (vm.moduleFilter.isBlank() || (ev.moduleName?.contains(vm.moduleFilter.trim(), ignoreCase = true) == true)) &&
                (vm.eventTypeFilter.isBlank() || ev.eventType.contains(vm.eventTypeFilter.trim(), ignoreCase = true)) &&
                (vm.pidFilter.isBlank() || ev.pid.toString().contains(vm.pidFilter.trim()))
        }
    }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Frida Runtime Inspector (Phase 11)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Auto frida-ps -U / -Uai, Spawn+Attach, Kill & Read-Only Runtime Agent.", style = MaterialTheme.typography.bodySmall)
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
                    "Frontmost App: ${vm.frontmostAppText ?: "—"}\n" +
                    "Session Aktif: ${vm.attachedPackage ?: "Tidak ada"} (PID=${vm.attachedPid ?: "—"})",
                verdictBadge = statusBadge
            )
        }
        item {
            SelectableInputScope {
                OutlinedTextField(
                    value = vm.endpoint,
                    onValueChange = { vm.updateEndpoint(it) },
                    label = { Text("Endpoint Loopback Frida Server") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.autoFridaPsU() }, enabled = !vm.isBusy) { Text("Auto frida-ps -U") }
                OutlinedButton(onClick = { vm.pollLiveEvents() }, enabled = !vm.isBusy && vm.attachedPid != null) { Text("Poll Events") }
                OutlinedButton(onClick = { vm.disconnect() }, enabled = !vm.isBusy && vm.connected) { Text("Putus") }
            }
        }
        vm.lastError?.let { err ->
            item { StatusCard("Catatan Error", err, verdictBadge = "FAIL") }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = activeSubTab == 0, onClick = { activeSubTab = 0 }, label = { Text("Proses -U (${filteredProcs.size})") })
                FilterChip(selected = activeSubTab == 1, onClick = { activeSubTab = 1 }, label = { Text("Aplikasi -Uai (${filteredApps.size})") })
                FilterChip(selected = activeSubTab == 2, onClick = { activeSubTab = 2 }, label = { Text("Events (${filteredEvents.size})") })
            }
            Spacer(Modifier.height(6.dp))
            SelectableInputScope {
                OutlinedTextField(
                    value = vm.searchQuery,
                    onValueChange = { vm.updateSearchQuery(it) },
                    label = { Text("Cari Package / PID (mis. com.worldance.drama)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
        if (activeSubTab == 0) {
            if (filteredProcs.isEmpty()) {
                item {
                    StatusCard(
                        title = "Daftar Proses Kosong",
                        value = "Pastikan Frida Server aktif di 127.0.0.1:27042 lalu ketuk 'Auto frida-ps -U'.",
                        verdictBadge = "UNKNOWN"
                    )
                }
            } else {
                items(filteredProcs.take(50), key = { "${it.pid}_${it.name}" }) { proc ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            SelectionContainer(modifier = Modifier.weight(1f)) {
                                Column {
                                    Text(proc.name, fontWeight = FontWeight.Bold)
                                    Text("PID: ${proc.pid} | ABI: ${proc.abi ?: "—"} | ${proc.state}", style = MaterialTheme.typography.bodySmall)
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (vm.attachedPid == proc.pid) {
                                    OutlinedButton(onClick = { vm.detach() }, enabled = !vm.isBusy) { Text("Detach") }
                                } else {
                                    Button(onClick = { vm.attachAndLoad(proc.pid, proc.name) }, enabled = !vm.isBusy) { Text("Attach") }
                                }
                                OutlinedButton(onClick = { vm.killViaFrida(proc.pid) }, enabled = !vm.isBusy) { Text("Kill") }
                            }
                        }
                    }
                }
            }
        } else if (activeSubTab == 1) {
            if (filteredApps.isEmpty()) {
                item {
                    StatusCard(
                        title = "Daftar Aplikasi (-Uai) Kosong",
                        value = "Ketuk 'Auto frida-ps -U' setelah Frida Server aktif.",
                        verdictBadge = "UNKNOWN"
                    )
                }
            } else {
                items(filteredApps.take(60), key = { it.identifier }) { app ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            SelectionContainer(modifier = Modifier.weight(1f)) {
                                Column {
                                    Text(app.name, fontWeight = FontWeight.Bold)
                                    Text(app.identifier, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                            Button(onClick = { vm.spawnAndAttach(app.identifier) }, enabled = !vm.isBusy) {
                                Text("Spawn+Attach")
                            }
                        }
                    }
                }
            }
        } else {
            if (filteredEvents.isEmpty()) {
                item {
                    StatusCard(
                        title = "Belum Ada Event Runtime",
                        value = "Attach / Spawn target terlebih dahulu lalu ketuk 'Poll Events'.",
                        verdictBadge = "UNKNOWN"
                    )
                }
            } else {
                items(filteredEvents, key = { it.evidenceId }) { ev ->
                    StatusCard(
                        title = "${ev.evidenceId} • ${ev.eventType}",
                        value = "PID: ${ev.pid} | Modul: ${ev.moduleName ?: "—"} | Sumber: ${ev.source}\nProvenance: ${ev.provenance}",
                        verdictBadge = ev.status
                    )
                }
            }
        }
        item {
            HorizontalDivider()
            Text("Filter Stream & Evidence (Module / Event / PID)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            SelectableInputScope {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = vm.moduleFilter, onValueChange = { vm.updateModuleFilter(it) }, label = { Text("Modul") }, modifier = Modifier.weight(1f), singleLine = true)
                    OutlinedTextField(value = vm.eventTypeFilter, onValueChange = { vm.updateEventTypeFilter(it) }, label = { Text("Tipe") }, modifier = Modifier.weight(1f), singleLine = true)
                    OutlinedTextField(value = vm.pidFilter, onValueChange = { vm.updatePidFilter(it) }, label = { Text("PID") }, modifier = Modifier.weight(0.7f), singleLine = true)
                }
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
                    SelectionContainer {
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
}
