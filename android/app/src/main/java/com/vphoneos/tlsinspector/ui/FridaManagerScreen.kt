package com.vphoneos.tlsinspector.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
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
            title = { Text("Konfirmasi Startup Frida Server") },
            text = {
                Text("Frida Server hanya akan dijalankan pada loopback 127.0.0.1:27042 setelah verifikasi SHA-256 & ELF64 ARM64. Lanjutkan?")
            },
            confirmButton = {
                Button(onClick = {
                    showStartConfirm = false
                    vm.startServer()
                }) { Text("Ya, Jalankan") }
            },
            dismissButton = {
                TextButton(onClick = { showStartConfirm = false }) { Text("Batal") }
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
                "KEAMANAN: Root tidak pernah aktif otomatis. Instalasi dan startup memerlukan konfirmasi eksplisit, verifikasi SHA-256 + ELF64 ARM64, dan bind hanya ke 127.0.0.1:27042.",
                color = MaterialTheme.colorScheme.onErrorContainer,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(12.dp)
            )
        }

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("Gunakan Root VPhoneOS (su opsional)", modifier = Modifier.weight(1f))
            Switch(checked = vm.checkRootExplicitly, onCheckedChange = { vm.updateCheckRootExplicitly(it) })
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("Konfirmasi Eksplisit Instalasi / Start", modifier = Modifier.weight(1f))
            Switch(checked = vm.userConfirmedAction, onCheckedChange = { vm.updateUserConfirmedAction(it) })
        }

        OutlinedTextField(
            value = vm.installDir,
            onValueChange = { vm.updateInstallDir(it) },
            label = { Text("Direktori Instalasi VPhoneOS") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        OutlinedTextField(
            value = vm.releaseUrl,
            onValueChange = { vm.updateReleaseUrl(it) },
            label = { Text("URL Rilis Resmi Frida (HTTPS)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        OutlinedTextField(
            value = vm.expectedSha256,
            onValueChange = { vm.updateExpectedSha256(it) },
            label = { Text("SHA-256 Tepercaya (64 hex)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { vm.checkEnvironment() }, enabled = !vm.isBusy) { Text("Cek Env") }
            OutlinedButton(onClick = { vm.discoverLatestRelease() }, enabled = !vm.isBusy) { Text("Cek Rilis") }
            OutlinedButton(onClick = { vm.downloadArtifact() }, enabled = !vm.isBusy) { Text("Unduh") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { vm.installBinary() }, enabled = !vm.isBusy) { Text("Instal") }
            Button(onClick = { showStartConfirm = true }, enabled = !vm.isBusy) { Text("Start") }
            OutlinedButton(onClick = { vm.stopServer() }, enabled = !vm.isBusy) { Text("Stop") }
            OutlinedButton(onClick = { vm.refreshStatusAndLogs() }, enabled = !vm.isBusy) { Text("Status/Log") }
        }

        vm.lastError?.let { err ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), modifier = Modifier.fillMaxWidth()) {
                Text(err, color = MaterialTheme.colorScheme.onErrorContainer, modifier = Modifier.padding(12.dp), style = MaterialTheme.typography.bodySmall)
            }
        }
        vm.envDiagnosticsJson?.let { FridaJsonCard("Diagnostik VPhoneOS", it) }
        vm.releaseMetadataJson?.let { FridaJsonCard("Metadata Rilis Frida", it) }
        vm.lifecycleStatusJson?.let { FridaJsonCard("Status Lifecycle Frida", it) }
        vm.logsJson?.let { FridaJsonCard("Log Frida Server", it) }
    }
}

@Composable
private fun FridaJsonCard(title: String, body: String) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Text(body, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        }
    }
}
