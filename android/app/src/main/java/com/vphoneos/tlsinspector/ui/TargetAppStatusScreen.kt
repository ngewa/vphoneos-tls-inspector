package com.vphoneos.tlsinspector.ui

import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Launch
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONObject

@Composable
fun TargetAppStatusScreen(vm: InspectorViewModel) {
    val context = LocalContext.current
    var showAppPicker by remember { mutableStateOf(false) }
    var useRoot by remember { mutableStateOf(vm.elevatedMode) }
    var pkgInput by remember(vm.targetPackageFilter) { mutableStateOf(vm.targetPackageFilter) }

    if (showAppPicker) {
        AppPickerDialog(
            selectedPackage = pkgInput,
            onSelectPackage = { pkg ->
                pkgInput = pkg
                vm.updateTargetPackageFilter(pkg)
                showAppPicker = false
                vm.checkTargetAppRunning(pkg, useRoot)
            },
            onReset = {
                pkgInput = ""
                vm.updateTargetPackageFilter("")
                showAppPicker = false
            },
            onDismiss = { showAppPicker = false }
        )
    }

    val parsed = remember(vm.targetRunningJson) {
        runCatching { JSONObject(vm.targetRunningJson ?: "") }.getOrNull()
    }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Cek Status APK Running", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Memeriksa apakah aplikasi/APK target sedang berjalan beserta PID, UID, dan cmdline.", style = MaterialTheme.typography.bodySmall)
        }
        item {
            SelectableInputScope {
                OutlinedTextField(
                    value = pkgInput,
                    onValueChange = { pkgInput = it },
                    label = { Text("Package Name Target (mis. com.worldance.drama)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("Gunakan Root (su) jika /proc dibatasi", modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                Switch(checked = useRoot, onCheckedChange = { useRoot = it })
            }
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        vm.updateTargetPackageFilter(pkgInput.trim())
                        vm.checkTargetAppRunning(pkgInput.trim(), useRoot)
                    },
                    enabled = !vm.isNetProcBusy
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Cek Status")
                }
                OutlinedButton(onClick = { showAppPicker = true }) {
                    Icon(Icons.Default.Apps, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Pilih APK")
                }
                OutlinedButton(
                    onClick = {
                        val pkg = pkgInput.trim()
                        val launchIntent = context.packageManager.getLaunchIntentForPackage(pkg)
                        if (launchIntent != null) {
                            launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            context.startActivity(launchIntent)
                        } else {
                            Toast.makeText(context, "Launcher activity tidak ditemukan untuk $pkg", Toast.LENGTH_SHORT).show()
                        }
                    },
                    enabled = pkgInput.isNotBlank()
                ) {
                    Icon(Icons.Default.Launch, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Buka")
                }
            }
        }
        if (parsed != null) {
            val isRunning = parsed.optBoolean("is_running", false)
            val statusLabel = parsed.optString("status_label", "UNKNOWN")
            val badge = when {
                isRunning -> "PASS"
                statusLabel == "NOT_RUNNING" -> "WARN"
                else -> "UNKNOWN"
            }
            item {
                StatusCard(
                    title = "Status: ${parsed.optString("package_name", pkgInput)}",
                    value = "${parsed.optString("note")}\nJumlah proses aktif: ${parsed.optInt("process_count", 0)}",
                    verdictBadge = badge
                )
            }
            val procs = parsed.optJSONArray("processes")
            if (procs != null && procs.length() > 0) {
                items(procs.length()) { idx ->
                    val p = procs.optJSONObject(idx) ?: return@items
                    StatusCard(
                        title = "${p.optString("name")} (PID ${p.optInt("pid")})",
                        value = "UID: ${if (p.isNull("uid")) "—" else p.optInt("uid")} | Sumber: ${p.optString("source")}\nCmdline: ${p.optString("cmdline")}",
                        verdictBadge = "RUNNING"
                    )
                }
            }
        } else {
            item {
                StatusCard(
                    title = "Belum Diperiksa",
                    value = "Pilih atau masukkan package name lalu ketuk 'Cek Status'.",
                    verdictBadge = "UNKNOWN"
                )
            }
        }
    }
}
