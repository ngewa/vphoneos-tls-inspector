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
import androidx.lifecycle.viewmodel.compose.viewModel

@Composable
fun FridaManagerScreen(vm: FridaManagerViewModel = viewModel()) {
    var showStartConfirm by remember { mutableStateOf(false) }

    if (showStartConfirm) {
        AlertDialog(
            onDismissRequest = { showStartConfirm = false },
            title = { GlobalSelectableContainer { Text("Konfirmasi Startup Frida Server") } },
            text = {
                GlobalSelectableContainer {
                    Text("Frida Server hanya akan dijalankan pada loopback 127.0.0.1:27042 setelah verifikasi SHA-256 & ELF64 ARM64. Lanjutkan?")
                }
            },
            confirmButton = {
                GlobalSelectableContainer {
                    Button(onClick = {
                        showStartConfirm = false
                        vm.startServer()
                    }) { Text("Ya, Jalankan") }
                }
            },
            dismissButton = {
                GlobalSelectableContainer {
                    TextButton(onClick = { showStartConfirm = false }) { Text("Batal") }
                }
            }
        )
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("VPhoneOS Frida Manager", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                "KEAMANAN: Root tidak pernah aktif otomatis. Unduhan otomatis mengambil rilis resmi GitHub Frida ARM64, memverifikasi ELF64 + SHA-256, dan bind hanya ke 127.0.0.1:27042.",
                color = MaterialTheme.colorScheme.onErrorContainer,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(12.dp)
            )
        }

        FridaJsonCard("Status", vm.statusBanner + (vm.detectedVersionTag?.let { " (Frida $it)" } ?: ""))

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("Gunakan Root VPhoneOS (su opsional)", modifier = Modifier.weight(1f))
            Switch(checked = vm.checkRootExplicitly, onCheckedChange = { vm.updateCheckRootExplicitly(it) })
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("Konfirmasi Eksplisit Instalasi / Start", modifier = Modifier.weight(1f))
            Switch(checked = vm.userConfirmedAction, onCheckedChange = { vm.updateUserConfirmedAction(it) })
        }

        SelectableInputScope {
            OutlinedTextField(
                value = vm.installDir,
                onValueChange = { vm.updateInstallDir(it) },
                label = { Text("Direktori Instalasi VPhoneOS") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { vm.checkEnvironment() }, enabled = !vm.isBusy) { Text("Cek Env") }
            Button(onClick = { vm.downloadLatestOfficial() }, enabled = !vm.isBusy) { Text("Unduh Otomatis") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { vm.installBinary() }, enabled = !vm.isBusy) { Text("Instal") }
            Button(onClick = { showStartConfirm = true }, enabled = !vm.isBusy) { Text("Start") }
            OutlinedButton(onClick = { vm.stopServer() }, enabled = !vm.isBusy) { Text("Stop") }
            OutlinedButton(onClick = { vm.refreshStatusAndLogs() }, enabled = !vm.isBusy) { Text("Status/Log") }
        }
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Unduhan Opsional Devkit ARM64 (Tidak Wajib)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                Text("Hanya untuk kebutuhan lanjutan/eksternal; tidak wajib untuk menjalankan VTI maupun Frida Runtime.", style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.downloadOptionalDevkit("gum") }, enabled = !vm.isBusy) { Text("frida-gum-devkit") }
                    OutlinedButton(onClick = { vm.downloadOptionalDevkit("gumjs") }, enabled = !vm.isBusy) { Text("frida-gumjs-devkit") }
                }
                if (vm.devkitMetadataJson != null) {
                    TextButton(onClick = { vm.clearDevkitCache() }, enabled = !vm.isBusy) { Text("Hapus Cache Devkit") }
                }
            }
        }

        vm.lastError?.let { err ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), modifier = Modifier.fillMaxWidth()) {
                Text(err, color = MaterialTheme.colorScheme.onErrorContainer, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
        }
        vm.envDiagnosticsJson?.let { FridaJsonCard("Diagnostik VPhoneOS", it) }
        vm.releaseMetadataJson?.let { FridaJsonCard("Rilis Resmi Frida (Terverifikasi)", it) }
        vm.devkitMetadataJson?.let { FridaJsonCard("Devkit Opsional Terunduh (Cache)", it) }
        vm.lifecycleStatusJson?.let { FridaJsonCard("Status Lifecycle Frida", it) }
        vm.logsJson?.let { FridaJsonCard("Log Frida Server", it) }
    }
}

@Composable
private fun FridaJsonCard(title: String, body: String) {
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
                Text(body, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            }
        }
    }
}
