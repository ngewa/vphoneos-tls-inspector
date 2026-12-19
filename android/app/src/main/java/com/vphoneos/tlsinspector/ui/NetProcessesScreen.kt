package com.vphoneos.tlsinspector.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONObject

data class NetProcessItem(
    val pid: Int,
    val uid: Int?,
    val processName: String,
    val cmdline: String,
    val protocol: String,
    val localIp: String,
    val localPort: Int,
    val remoteIp: String,
    val remotePort: Int,
    val state: String,
    val inode: Long,
    val fd: Int?,
    val observationSource: String
)

@Composable
fun NetProcessesScreen(vm: InspectorViewModel) {
    var query by remember { mutableStateOf("") }
    var stateFilter by remember { mutableStateOf("ALL") } // ALL, LISTEN, ESTABLISHED, TCP, UDP
    var useRoot by remember { mutableStateOf(vm.elevatedMode) }
    var confirmKillTarget by remember { mutableStateOf<Pair<NetProcessItem, Boolean>?>(null) }

    LaunchedEffect(Unit) {
        if (vm.netProcesses.isEmpty() && !vm.isNetProcBusy) {
            vm.refreshNetProcesses(useRoot)
        }
    }

    confirmKillTarget?.let { (target, forceKill) ->
        AlertDialog(
            onDismissRequest = { confirmKillTarget = null },
            title = { GlobalSelectableContainer { Text(if (forceKill) "Konfirmasi Force Kill (SIGKILL)" else "Konfirmasi Kill Proses (SIGTERM)") } },
            text = {
                GlobalSelectableContainer {
                    Text(
                        "Hentikan proses berikut?\n\n" +
                            "Nama: ${target.processName}\n" +
                            "PID: ${target.pid} | UID: ${target.uid ?: "—"}\n" +
                            "Socket: ${target.protocol} ${target.localIp}:${target.localPort} -> ${target.remoteIp}:${target.remotePort} (${target.state})\n" +
                            "Mode Root (su): ${if (useRoot) "YA" else "TIDAK"}"
                    )
                }
            },
            confirmButton = {
                GlobalSelectableContainer {
                    Button(
                        onClick = {
                            confirmKillTarget = null
                            vm.killNetProcess(target.pid, target.processName, forceKill, useRoot)
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                    ) {
                        Text(if (forceKill) "Force Kill" else "Kill Proses")
                    }
                }
            },
            dismissButton = {
                GlobalSelectableContainer {
                    TextButton(onClick = { confirmKillTarget = null }) { Text("Batal") }
                }
            }
        )
    }

    val filtered = remember(vm.netProcesses, query, stateFilter) {
        val q = query.trim()
        vm.netProcesses.filter { item ->
            val matchFilter = when (stateFilter) {
                "LISTEN" -> item.state.equals("LISTEN", ignoreCase = true)
                "ESTABLISHED" -> item.state.equals("ESTABLISHED", ignoreCase = true)
                "TCP" -> item.protocol.startsWith("TCP", ignoreCase = true)
                "UDP" -> item.protocol.startsWith("UDP", ignoreCase = true)
                else -> true
            }
            val matchQuery = q.isEmpty() ||
                item.processName.contains(q, ignoreCase = true) ||
                item.cmdline.contains(q, ignoreCase = true) ||
                item.pid.toString().contains(q) ||
                item.localIp.contains(q, ignoreCase = true) ||
                item.localPort.toString().contains(q) ||
                item.remoteIp.contains(q, ignoreCase = true) ||
                item.remotePort.toString().contains(q)
            matchFilter && matchQuery
        }
    }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Proses IP & Port Aktif", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Daftar proses yang memakai socket TCP/UDP beserta detail inode/FD & tombol Kill.", style = MaterialTheme.typography.bodySmall)
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("Gunakan Root (su) untuk proses lintas-app", modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                Switch(checked = useRoot, onCheckedChange = { useRoot = it })
            }
            Spacer(Modifier.height(6.dp))
            Button(
                onClick = { vm.refreshNetProcesses(useRoot) },
                enabled = !vm.isNetProcBusy,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(if (vm.isNetProcBusy) "Memindai Socket..." else "Muat Ulang Proses IP/Port (${filtered.size})")
            }
        }
        item {
            SelectableInputScope {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Cari PID, nama, IP, atau port (mis. 27042, 443)") },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    trailingIcon = {
                        if (query.isNotEmpty()) {
                            IconButton(onClick = { query = "" }) {
                                Icon(Icons.Default.Close, contentDescription = "Bersihkan")
                            }
                        }
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("ALL" to "Semua", "LISTEN" to "LISTEN", "ESTABLISHED" to "ESTABLISHED", "TCP" to "TCP", "UDP" to "UDP").forEach { (key, label) ->
                    FilterChip(
                        selected = stateFilter == key,
                        onClick = { stateFilter = key },
                        label = { Text(label) }
                    )
                }
            }
        }
        vm.netProcMessage?.let { msg ->
            item { StatusCard("Status Operasi", msg, verdictBadge = if (msg.contains("berhasil", ignoreCase = true)) "PASS" else "WARN") }
        }
        if (filtered.isEmpty()) {
            item {
                StatusCard(
                    title = "Tidak Ada Socket Ditemukan",
                    value = "Aktifkan 'Gunakan Root (su)' jika ingin melihat socket milik aplikasi lain di Android.",
                    verdictBadge = "UNKNOWN"
                )
            }
        } else {
            items(filtered, key = { "${it.pid}_${it.protocol}_${it.localPort}_${it.remotePort}_${it.inode}" }) { item ->
                NetProcessCard(
                    item = item,
                    onKill = { confirmKillTarget = item to false },
                    onForceKill = { confirmKillTarget = item to true }
                )
            }
        }
    }
}

@Composable
private fun NetProcessCard(
    item: NetProcessItem,
    onKill: () -> Unit,
    onForceKill: () -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    val badge = when {
        item.state.equals("LISTEN", ignoreCase = true) -> "PASS"
        item.state.equals("ESTABLISHED", ignoreCase = true) -> "WARN"
        else -> "INFO"
    }

    Card(
        onClick = { expanded = !expanded },
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                SelectionContainer(modifier = Modifier.weight(1f)) {
                    Column {
                        Text(item.processName, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleSmall)
                        Text(
                            "PID: ${item.pid} | UID: ${item.uid ?: "—"} | ${item.protocol}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
                VerdictBadge(verdict = item.state)
                Icon(
                    Icons.Default.KeyboardArrowDown,
                    contentDescription = null,
                    modifier = Modifier.size(20.dp).rotate(if (expanded) 180f else 0f)
                )
            }
            SelectionContainer {
                Text(
                    "Local: ${item.localIp}:${item.localPort}  →  Remote: ${item.remoteIp}:${item.remotePort}",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall
                )
            }
            AnimatedVisibility(visible = expanded) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    SelectionContainer {
                        Text(
                            text = "Cmdline: ${item.cmdline.ifBlank { "—" }}\n" +
                                "Inode: ${item.inode} | FD: ${item.fd ?: "—"}\n" +
                                "Sumber: ${item.observationSource}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = onKill,
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)
                ) {
                    Icon(Icons.Default.DeleteForever, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Kill (TERM)")
                }
                Button(
                    onClick = onForceKill,
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) {
                    Text("Force Kill (KILL)")
                }
            }
        }
    }
}
