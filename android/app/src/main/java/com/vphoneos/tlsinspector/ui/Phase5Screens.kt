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
import org.json.JSONArray
import org.json.JSONObject

@Composable
fun TlsDeepAnalysisScreen(vm: InspectorViewModel) {
    val parsed = remember(vm.deepAnalysisJson) {
        runCatching { JSONArray(vm.deepAnalysisJson ?: "[]") }.getOrNull()
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Analisis Mendalam TLS (Phase 5)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Analisis ELF statis read-only (header, DT_NEEDED, simbol, relokasi, Build ID, SHA-256).", style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(6.dp))
            Button(
                onClick = { vm.runDeepAnalysis() },
                enabled = !vm.isPhase5Busy,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (vm.isPhase5Busy) "Menganalisis ELF..." else "Jalankan Analisis ELF Mendalam")
            }
        }
        vm.phase5Error?.let { err ->
            item { StatusCard("Catatan Analisis", err, verdictBadge = "FAIL") }
        }
        if (parsed != null && parsed.length() > 0) {
            items(parsed.length()) { idx ->
                val obj = parsed.optJSONObject(idx) ?: return@items
                val libName = obj.optString("library_name", "unknown.so")
                val fp = obj.optJSONObject("tls_fingerprint")
                val stackClass = fp?.optString("classification", "UNKNOWN") ?: "UNKNOWN"
                val confLabel = fp?.optString("confidence_label", "UNKNOWN") ?: "UNKNOWN"
                val confScore = fp?.optDouble("confidence_score", 0.0) ?: 0.0
                val sha = obj.optString("sha256", "").take(16)
                val buildId = if (obj.isNull("build_id")) "—" else obj.optString("build_id", "—")
                val hdr = obj.optJSONObject("elf_header")
                val syms = obj.optJSONObject("symbols")
                val relocs = obj.optJSONObject("relocations")
                StatusCard(
                    title = "$libName • $stackClass",
                    value = "Keyakinan: $confLabel (${"%.2f".format(confScore)})\n" +
                        "ELF: ${hdr?.optString("elf_class")} ${hdr?.optString("machine")} | SHA-256: $sha… | BuildID: $buildId\n" +
                        "Simbol: imp=${syms?.optInt("imported_count")} / exp=${syms?.optInt("exported_count")} | Reloc PLT=${relocs?.optInt("plt_reloc_count")}\n" +
                        "Pinning disimpulkan dari simbol: ${fp?.optBoolean("pinning_inferred_from_symbols", false)}",
                    verdictBadge = confLabel
                )
            }
        } else {
            item {
                StatusCard(
                    title = "Belum Ada Hasil ELF Mendalam",
                    value = "Ketuk tombol di atas untuk memindai library target yang sedang termuat di proses target.",
                    verdictBadge = "UNKNOWN"
                )
            }
        }
    }
}

@Composable
fun EvidenceExplorerScreen(vm: InspectorViewModel) {
    val corr = remember(vm.correlationJson) {
        runCatching { JSONObject(vm.correlationJson ?: "") }.getOrNull()
    }
    val findings = corr?.optJSONArray("findings")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Penjelajah Bukti (Phase 6)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Membedakan temuan TERKONFIRMASI (Confirmed), TERINFERENSI (Inferred), dan UNKNOWN.", style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(6.dp))
            Button(
                onClick = { vm.runEvidenceCorrelation() },
                enabled = !vm.isPhase5Busy,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (vm.isPhase5Busy) "Mengkorelasikan..." else "Korelasikan Bukti Statis + Runtime + Jaringan")
            }
        }
        if (findings != null && findings.length() > 0) {
            items(findings.length()) { idx ->
                val f = findings.optJSONObject(idx) ?: return@items
                val state = f.optString("epistemic_state", "UNKNOWN")
                val stateId = when (state) {
                    "CONFIRMED" -> "TERKONFIRMASI"
                    "INFERRED" -> "TERINFERENSI"
                    else -> "UNKNOWN"
                }
                val verdict = f.optString("verdict", "UNKNOWN")
                StatusCard(
                    title = "${f.optString("finding_id")} — ${f.optString("title")}",
                    value = "Status Epistemik: $stateId | Sumber: ${f.optString("evidence_source")}\n" +
                        "Aksi Berikutnya: ${f.optString("recommended_next_diagnostic_action")}",
                    verdictBadge = verdict
                )
            }
        } else {
            item {
                StatusCard("Belum Ada Korelasi", "Jalankan korelasi bukti untuk melihat Evidence Graph dan status temuan.", verdictBadge = "UNKNOWN")
            }
        }
    }
}

@Composable
fun RootCauseAnalysisScreen(vm: InspectorViewModel) {
    val corr = remember(vm.correlationJson) {
        runCatching { JSONObject(vm.correlationJson ?: "") }.getOrNull()
    }
    val causes = corr?.optJSONArray("root_cause_candidates")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Analisis Akar Masalah", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Kandidat penyebab kegagalan inspeksi HTTPS berdasarkan korelasi bukti.", style = MaterialTheme.typography.bodySmall)
        }
        if (causes != null && causes.length() > 0) {
            items(causes.length()) { idx ->
                val c = causes.optJSONObject(idx) ?: return@items
                val state = c.optString("epistemic_state", "UNKNOWN")
                val eligible = c.optBoolean("remediation_eligible", false)
                StatusCard(
                    title = "${c.optString("cause_id")} (${c.optString("likelihood")})",
                    value = "${c.optString("summary")}\n" +
                        "Status: $state | Dapat diremediasi otomatis: ${if (eligible) "YA" else "TIDAK"}\n" +
                        "Rekomendasi: ${c.optString("recommended_action")}",
                    verdictBadge = if (eligible) "WARN" else "INFO"
                )
            }
        } else {
            item {
                StatusCard("Belum Ada Kandidat Akar Masalah", "Jalankan korelasi bukti di layar Penjelajah Bukti terlebih dahulu.", verdictBadge = "UNKNOWN")
            }
        }
    }
}

@Composable
fun RemediationCenterScreen(vm: InspectorViewModel) {
    var targetPath by remember { mutableStateOf("") }
    var configKey by remember { mutableStateOf("http_proxy_port") }
    var configVal by remember { mutableStateOf("9000") }
    var category by remember { mutableStateOf("DIAGNOSTIC_CONFIG_FILE") }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Pusat Remediasi Otomatis (Phase 7)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Ekstensi Controlled Patch Engine: klasifikasi SAFE / REVIEW_REQUIRED / BLOCKED & dry-run.", style = MaterialTheme.typography.bodySmall)
        }
        item {
            SelectableInputScope {
                OutlinedTextField(
                    value = targetPath,
                    onValueChange = { targetPath = it },
                    label = { Text("Path File Konfigurasi Milik Sendiri") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = configKey,
                        onValueChange = { configKey = it },
                        label = { Text("Kunci") },
                        modifier = Modifier.weight(1f),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = configVal,
                        onValueChange = { configVal = it },
                        label = { Text("Nilai") },
                        modifier = Modifier.weight(1f),
                        singleLine = true
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = { vm.runRemediationDryRun(targetPath, category, "USER_OWNED_CONFIG", configKey, configVal) },
                enabled = !vm.isPhase5Busy && targetPath.isNotBlank(),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Simulasi Dry-Run Remediasi")
            }
        }
        vm.remediationDryRunJson?.let { raw ->
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    SelectionContainer {
                        Text(
                            text = raw,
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

@Composable
fun BeforeAfterComparisonScreen(vm: InspectorViewModel) {
    val reportV2 = remember(vm.reportV2Json) {
        runCatching { JSONObject(vm.reportV2Json ?: "") }.getOrNull()
    }
    val verify = reportV2?.optJSONObject("verification_results")
    val checks = verify?.optJSONArray("checks")

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Perbandingan Sebelum/Sesudah & Laporan V2 (Phase 8–9)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(6.dp))
            Button(
                onClick = { vm.runDiagnosticReportV2() },
                enabled = !vm.isPhase5Busy,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (vm.isPhase5Busy) "Menghasilkan Laporan V2..." else "Jalankan Verifikasi & Laporan 15 Bagian")
            }
        }
        if (verify != null) {
            item {
                val overall = verify.optString("overall_outcome", "UNKNOWN")
                StatusCard(
                    title = "Hasil Verifikasi Pasca-Remediasi",
                    value = verify.optString("summary", "—"),
                    verdictBadge = overall
                )
            }
            if (checks != null) {
                items(checks.length()) { idx ->
                    val c = checks.optJSONObject(idx) ?: return@items
                    StatusCard(
                        title = c.optString("check_name"),
                        value = "Sebelum: ${c.optString("before_value")}\nSesudah: ${c.optString("after_value")}\n${c.optString("note")}",
                        verdictBadge = c.optString("outcome", "UNKNOWN")
                    )
                }
            }
        } else {
            item {
                StatusCard(
                    title = "Belum Ada Verifikasi",
                    value = "Jalankan verifikasi di atas untuk melihat perbandingan sebelum/sesudah dan laporan diagnostik 15 bagian.",
                    verdictBadge = "UNKNOWN"
                )
            }
        }
    }
}
