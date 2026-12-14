//! Orkestrator pemindaian Phase 1, Verdict Engine, dan serialisasi JSON/Markdown.

use std::fmt::Write;

use crate::error::VtiError;
use crate::models::{DiagnosticCheck, DiagnosticReport, ReportSummary, ScanConfig, Verdict};
use crate::probes::{environment, frida, libraries, native_analysis, processes, root, selinux};
use crate::sys::{now_epoch_secs, CancelToken};

pub const TOOL_NAME: &str = "VPhoneOS TLS Inspector";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Menghitung ringkasan verdict. Bukti yang tidak tersedia (`UNKNOWN`/`SKIPPED`) tidak pernah diklasifikasikan sebagai `FAIL`.
pub fn aggregate_summary(checks: &[DiagnosticCheck]) -> ReportSummary {
    let mut sum = ReportSummary::default();
    for c in checks {
        match c.status {
            Verdict::Pass => sum.pass += 1,
            Verdict::Warn => sum.warn += 1,
            Verdict::Fail => sum.fail += 1,
            Verdict::Unknown => sum.unknown += 1,
            Verdict::Skipped => sum.skipped += 1,
        }
    }
    let overall = if sum.fail > 0 {
        Verdict::Fail
    } else if sum.warn > 0 {
        Verdict::Warn
    } else if sum.pass > 0 {
        Verdict::Pass
    } else if sum.unknown > 0 {
        Verdict::Unknown
    } else {
        Verdict::Skipped
    };
    sum.overall_verdict = overall.as_str().to_string();
    sum
}

/// Menjalankan seluruh audit diagnostik Phase 1 secara read-only dengan dukungan pembatalan.
pub fn run_audit(config: &ScanConfig, cancel: &CancelToken) -> Result<DiagnosticReport, VtiError> {
    cancel.check()?;
    let (env_info, c_env) = environment::collect();

    cancel.check()?;
    let (root_info, c_root) = root::collect(config.permission_mode);

    cancel.check()?;
    let (selinux_state, c_selinux) = selinux::collect();

    cancel.check()?;
    let (proc_res, c_proc) = processes::collect(config.max_procs, cancel)?;

    cancel.check()?;
    let (mut lib_inv, maps_meta, c_libs) = libraries::collect_with_targets(
        &proc_res,
        config.initial_scan_limit,
        config.max_maps,
        config.target_package.as_deref(),
        &config.target_libraries,
        cancel,
    )?;

    if config.detailed_native_analysis {
        native_analysis::enrich_inventory_with_native_analysis(&mut lib_inv);
    }

    cancel.check()?;
    let (frida_info, c_frida) = frida::collect(&proc_res, &lib_inv, config.permission_mode);

    let checks = vec![c_env, c_root, c_selinux, c_proc, c_libs, c_frida];
    let summary = aggregate_summary(&checks);

    Ok(DiagnosticReport {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        phase: "PHASE_2C_READ_ONLY".to_string(),
        mode: "read-only".to_string(),
        permission_mode: config.permission_mode,
        timestamp_epoch_secs: now_epoch_secs(),
        cancelled: cancel.is_cancelled(),
        environment: env_info,
        root: root_info,
        selinux: selinux_state,
        processes: proc_res,
        libraries: lib_inv,
        maps_scan_metadata: maps_meta,
        frida: Some(frida_info),
        checks,
        summary,
    })
}

/// Serialisasi laporan diagnostik ke JSON.
pub fn report_to_json(report: &DiagnosticReport, pretty: bool) -> Result<String, VtiError> {
    if pretty {
        serde_json::to_string_pretty(report)
    } else {
        serde_json::to_string(report)
    }
    .map_err(|e| VtiError::Parse(format!("Gagal serialisasi JSON: {}", e)))
}

/// Serialisasi laporan diagnostik ke format Markdown (Bahasa Indonesia).
pub fn report_to_markdown(report: &DiagnosticReport) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# Laporan Diagnostik — {} v{}",
        report.tool, report.version
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Fase:** `{}`", report.phase);
    let _ = writeln!(
        out,
        "- **Mode:** `{}` (`{:?}`)",
        report.mode, report.permission_mode
    );
    let _ = writeln!(
        out,
        "- **Timestamp (Epoch):** `{}`",
        report.timestamp_epoch_secs
    );
    let _ = writeln!(
        out,
        "- **Overall Verdict:** **{}**",
        report.summary.overall_verdict
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Ringkasan Pemeriksaan");
    let _ = writeln!(
        out,
        "PASS: `{}` | WARN: `{}` | FAIL: `{}` | UNKNOWN: `{}` | SKIPPED: `{}`",
        report.summary.pass,
        report.summary.warn,
        report.summary.fail,
        report.summary.unknown,
        report.summary.skipped
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "| ID | Pemeriksaan | Status | Keyakinan | Ringkasan |");
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- |");
    for c in &report.checks {
        let _ = writeln!(
            out,
            "| `{}` | {} | **{}** | `{:?}` | {} |",
            c.check_id,
            c.check_name,
            c.status.as_str(),
            c.confidence,
            c.summary.replace('|', "\\|")
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Lingkungan Sistem");
    let e = &report.environment;
    let _ = writeln!(
        out,
        "- **Android:** {} (API {})",
        e.android_release, e.android_api_level
    );
    let _ = writeln!(
        out,
        "- **Perangkat:** {} {}",
        e.device_manufacturer, e.device_model
    );
    let _ = writeln!(
        out,
        "- **ABI / Arsitektur:** {} / {}",
        e.abi, e.cpu_architecture
    );
    let _ = writeln!(out, "- **Kernel:** {}", e.kernel_version);
    let _ = writeln!(out, "- **SELinux:** `{}`", report.selinux.as_str());
    let _ = writeln!(
        out,
        "- **Kapabilitas Root:** `{}`",
        report.root.capability_status.as_str()
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "## Inventaris Library Target (Read-Only)");
    if let Some(ref meta) = report.maps_scan_metadata {
        let _ = writeln!(
            out,
            "- **Kelengkapan Pemindaian (`completion`):** `{}` | **Baris Dipindai:** `{}` | **Batas:** `{}` | **Terpotong:** `{}` | **Identitas Proses Terverifikasi:** `{:?}`",
            meta.completion.as_str(),
            meta.scanned_lines,
            meta.scan_limit,
            meta.truncated,
            meta.process_identity_verified
        );
        let _ = writeln!(out);
    }
    let _ = writeln!(
        out,
        "| Library | Klasifikasi | Kategori Bukti | Status Detail | ABI | Mapping | Path | PID Terobservasi |"
    );
    let _ = writeln!(
        out,
        "| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |"
    );
    for lib in &report.libraries {
        let pids = if lib.observed_in_pids.is_empty() {
            "-".to_string()
        } else {
            lib.observed_in_pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            out,
            "| `{}` | **{}** | `{}` | `{:?}` | `{}` | `{}` | `{}` | {} |",
            lib.name,
            lib.classification.as_str(),
            lib.evidence_category.as_str(),
            lib.load_status,
            lib.detected_abi.as_deref().unwrap_or("-"),
            lib.mapping_count,
            lib.path.as_deref().unwrap_or("-"),
            pids
        );
    }

    let detailed: Vec<_> = report
        .libraries
        .iter()
        .filter_map(|lib| lib.native_analysis.as_ref().map(|a| (lib, a)))
        .collect();
    if !detailed.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "## Analisis Detail Metadata ELF (Read-Only, `--detailed`)"
        );
        for (lib, a) in detailed {
            let _ = writeln!(out);
            let _ = writeln!(out, "### `{}`", lib.name);
            let _ = writeln!(
                out,
                "- **Kelas/Mesin ELF:** `{}` / `{}` | **PIE:** `{}` | **Ukuran:** `{}` byte",
                a.elf_class, a.machine, a.is_pie, a.file_size_bytes
            );
            let _ = writeln!(
                out,
                "- **SHA-256:** `{}`",
                lib.sha256.as_deref().unwrap_or("-")
            );
            let _ = writeln!(
                out,
                "- **SONAME:** `{}`",
                a.soname.as_deref().unwrap_or("-")
            );
            let _ = writeln!(
                out,
                "- **Dependensi (`DT_NEEDED`):** {}",
                if a.needed_libraries.is_empty() {
                    "-".to_string()
                } else {
                    a.needed_libraries.join(", ")
                }
            );
            let _ = writeln!(
                out,
                "- **Simbol Dinamis:** `{}` total, sampel {} ditampilkan",
                a.dynsym_count,
                a.exported_symbols_sample.len()
            );
            let _ = writeln!(
                out,
                "- **Petunjuk Stack Jaringan/Kripto:** `{}` (bukan klaim pasti — lihat bukti)",
                a.network_stack_hint
                    .map(|h| h.as_str())
                    .unwrap_or("TIDAK_TERIDENTIFIKASI")
            );
            let _ = writeln!(
                out,
                "- **Versi Terdeteksi:** `{}`",
                a.detected_version.as_deref().unwrap_or("-")
            );
            let _ = writeln!(
                out,
                "- **Bukti String Tertanam:** {}",
                a.version_evidence.as_deref().unwrap_or("-")
            );
            let _ = writeln!(
                out,
                "- **Simbol TLS/Pinning Terdeteksi:** {}",
                if a.tls_symbols_detected.is_empty() {
                    "-".to_string()
                } else {
                    a.tls_symbols_detected.join(", ")
                }
            );
        }
    }

    if let Some(ref f) = report.frida {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Deteksi Lingkungan Frida (Read-Only)");
        let _ = writeln!(
            out,
            "- **Frida Terdeteksi:** `{}`",
            if f.frida_detected { "YA" } else { "TIDAK" }
        );
        if !f.suspicious_processes.is_empty() {
            let _ = writeln!(out, "- **Proses:** {}", f.suspicious_processes.join(", "));
        }
        if !f.listening_ports.is_empty() {
            let ports: Vec<String> = f.listening_ports.iter().map(|p| p.to_string()).collect();
            let _ = writeln!(out, "- **Port Listening:** {}", ports.join(", "));
        }
        if !f.observed_libraries.is_empty() {
            let _ = writeln!(out, "- **Library:** {}", f.observed_libraries.join(", "));
        }
        if !f.tmp_artifacts.is_empty() {
            let _ = writeln!(out, "- **Artefak Tmp:** {}", f.tmp_artifacts.join(", "));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        Confidence, EnvironmentInfo, EvidenceCategory, LibraryClassification, LibraryInventoryItem,
        LibraryLoadStatus, MapsScanMetadata, PermissionMode, ProcessDiscoveryStatus,
        ProcessObserverResult, RootCapabilityStatus, RootInfo, ScanCompletion, SelinuxState,
    };
    use std::collections::BTreeMap;

    fn sample_report() -> DiagnosticReport {
        let checks = vec![
            DiagnosticCheck {
                check_id: "c1".to_string(),
                check_name: "Cek 1".to_string(),
                status: Verdict::Pass,
                summary: "OK".to_string(),
                evidence: BTreeMap::new(),
                error_details: None,
                timestamp_epoch_secs: 1,
                confidence: Confidence::High,
                permission_limitations: vec![],
            },
            DiagnosticCheck {
                check_id: "c2".to_string(),
                check_name: "Cek 2".to_string(),
                status: Verdict::Unknown,
                summary: "Tidak ada izin".to_string(),
                evidence: BTreeMap::new(),
                error_details: None,
                timestamp_epoch_secs: 1,
                confidence: Confidence::Low,
                permission_limitations: vec!["EACCES".to_string()],
            },
        ];
        let summary = aggregate_summary(&checks);
        DiagnosticReport {
            tool: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            phase: "PHASE_1_READ_ONLY".to_string(),
            mode: "read-only".to_string(),
            permission_mode: PermissionMode::Standard,
            timestamp_epoch_secs: 1,
            cancelled: false,
            environment: EnvironmentInfo {
                android_api_level: "31".to_string(),
                android_release: "12".to_string(),
                device_manufacturer: "Samsung".to_string(),
                device_model: "SM-A715F".to_string(),
                build_fingerprint: "fp".to_string(),
                kernel_version: "4.14.180".to_string(),
                cpu_architecture: "aarch64".to_string(),
                abi: "arm64-v8a".to_string(),
                abi_list: "arm64-v8a".to_string(),
                cpu_core_count: Some(8),
                mem_total_kib: Some(8000000),
                mem_available_kib: Some(3000000),
                storage_path: "/data".to_string(),
                storage_total_kib: Some(10000000),
                storage_available_kib: Some(5000000),
                process_architecture: "aarch64".to_string(),
            },
            root: RootInfo {
                permission_mode: PermissionMode::Standard,
                real_uid: Some(2000),
                effective_uid: Some(2000),
                su_paths_found: vec![],
                privileged_readonly_possible: false,
                capability_status: RootCapabilityStatus::RootBinaryAbsent,
            },
            selinux: SelinuxState::Enforcing,
            processes: ProcessObserverResult {
                total_pid_dirs_seen: 1,
                accessible_count: 1,
                permission_denied_count: 0,
                disappeared_count: 0,
                error_count: 0,
                discovery_status: Some(ProcessDiscoveryStatus::ProcessFound),
                processes: vec![],
            },
            libraries: vec![LibraryInventoryItem {
                name: "libsscronet.so".to_string(),
                path: Some("/data/app/libsscronet.so".to_string()),
                load_status: LibraryLoadStatus::MappingObserved,
                classification: LibraryClassification::Loaded,
                observed_in_pids: vec![13718],
                sha256: None,
                note: None,
                evidence_category: EvidenceCategory::MappingObserved,
                mapping_count: 3,
                observed_paths: vec!["/data/app/libsscronet.so".to_string()],
                detected_abi: Some("arm64-v8a".to_string()),
                is_deleted_mapping: false,
                process_attributions: Vec::new(),
                confidence_explanation: Some(
                    "Keyakinan TINGGI: 3 mapping terobservasi".to_string(),
                ),
                native_analysis: None,
            }],
            maps_scan_metadata: Some(MapsScanMetadata {
                total_lines: Some(5481),
                scanned_lines: 5481,
                truncated: false,
                scan_limit: 8192,
                completion: ScanCompletion::Eof,
                read_error: None,
                process_identity_verified: Some(true),
                pid_reused: Some(false),
            }),
            frida: None,
            checks,
            summary,
        }
    }

    #[test]
    fn test_verdict_aggregation_missing_evidence_not_fail() {
        let rep = sample_report();
        assert_eq!(rep.summary.pass, 1);
        assert_eq!(rep.summary.unknown, 1);
        assert_eq!(rep.summary.fail, 0);
        assert_eq!(rep.summary.overall_verdict, "PASS");
    }

    #[test]
    fn test_json_and_markdown_serialization() {
        let rep = sample_report();
        let json_str = report_to_json(&rep, true).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["phase"], "PHASE_1_READ_ONLY");
        assert_eq!(parsed["maps_scan_metadata"]["completion"], "EOF");
        assert_eq!(parsed["libraries"][0]["classification"], "LOADED");

        let md = report_to_markdown(&rep);
        assert!(md.contains("# Laporan Diagnostik"));
        assert!(md.contains("completion"));
        assert!(md.contains("`EOF`"));
        assert!(md.contains("**LOADED**"));
    }

    #[test]
    fn test_standard_elevated_classification_consistency() {
        let std_cls =
            crate::probes::libraries::classify_library_evidence(false, ScanCompletion::Eof, true);
        let elev_cls =
            crate::probes::libraries::classify_library_evidence(false, ScanCompletion::Eof, true);
        assert_eq!(std_cls, LibraryClassification::NotLoaded);
        assert_eq!(std_cls, elev_cls);
    }

    #[test]
    fn test_phase_2d_regression_matrix_all_classifications() {
        use crate::models::{default_target_libraries, ObserverAccessStatus};
        use crate::probes::libraries::{
            apply_pid_reuse_guard, classify_evidence_category, classify_library_evidence,
            collect_with_targets, scan_maps_reader,
        };
        use crate::probes::processes::classify_process_discovery;
        use crate::probes::root::classify_root_capability;
        use std::io::{self, BufReader, Cursor, Read};

        struct ErrReader(io::ErrorKind);
        impl Read for ErrReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "simulated"))
            }
        }

        let cancel = CancelToken::new();

        // 1. Active target: mapping observed -> LOADED / MAPPING_OBSERVED; absent at EOF -> NOT_LOADED / COMPLETE_SCAN_ABSENCE
        let active_maps =
            "70000000-70001000 r-xp 00000000 03:09 100 /data/app/lib/arm64/libsscronet.so\n\
                           70001000-70002000 rw-p 00000000 03:09 100 /data/app/lib/arm64/libc.so\n";
        let active_res = scan_maps_reader(
            BufReader::new(Cursor::new(active_maps)),
            64,
            1024,
            Some(true),
            &cancel,
        )
        .unwrap();
        assert_eq!(active_res.metadata.completion, ScanCompletion::Eof);
        assert_eq!(
            classify_library_evidence(true, active_res.metadata.completion, true),
            LibraryClassification::Loaded
        );
        assert_eq!(
            classify_evidence_category(true, active_res.metadata.completion, true),
            EvidenceCategory::MappingObserved
        );
        assert_eq!(
            classify_library_evidence(false, active_res.metadata.completion, true),
            LibraryClassification::NotLoaded
        );
        assert_eq!(
            classify_evidence_category(false, active_res.metadata.completion, true),
            EvidenceCategory::CompleteScanAbsence
        );

        // 2. Inactive target: PROCESS_NOT_FOUND -> UNKNOWN, maps_scan_metadata == None, no ReadError
        let empty_procs = ProcessObserverResult {
            total_pid_dirs_seen: 10,
            accessible_count: 10,
            permission_denied_count: 0,
            disappeared_count: 0,
            error_count: 0,
            discovery_status: Some(ProcessDiscoveryStatus::ProcessNotFound),
            processes: Vec::new(),
        };
        let (inv_inactive, meta_inactive, check_inactive) = collect_with_targets(
            &empty_procs,
            1024,
            65536,
            Some("com.worldance.drama.inactive_probe"),
            &default_target_libraries(),
            &cancel,
        )
        .unwrap();
        assert!(meta_inactive.is_none());
        assert_eq!(check_inactive.status, Verdict::Unknown);
        assert!(check_inactive.error_details.is_none());
        assert!(inv_inactive
            .iter()
            .all(|i| i.classification == LibraryClassification::Unknown
                && i.evidence_category == EvidenceCategory::ProcessIdentityUnverified));

        // 3. ACCESS_DENIED -> UNKNOWN / PERMISSION_DENIED
        let denied_res = scan_maps_reader(
            BufReader::new(ErrReader(io::ErrorKind::PermissionDenied)),
            64,
            1024,
            Some(false),
            &cancel,
        )
        .unwrap();
        assert_eq!(
            denied_res.metadata.completion,
            ScanCompletion::PermissionDenied
        );
        assert_eq!(
            classify_library_evidence(false, denied_res.metadata.completion, false),
            LibraryClassification::Unknown
        );
        assert_eq!(
            classify_evidence_category(false, denied_res.metadata.completion, false),
            EvidenceCategory::PermissionDenied
        );

        // 4. PROCESS_DISAPPEARED & PID reuse -> UNKNOWN
        let gone_res = scan_maps_reader(
            BufReader::new(ErrReader(io::ErrorKind::NotFound)),
            64,
            1024,
            Some(true),
            &cancel,
        )
        .unwrap();
        assert_eq!(
            gone_res.metadata.completion,
            ScanCompletion::ProcessDisappeared
        );
        assert_eq!(
            classify_library_evidence(false, gone_res.metadata.completion, true),
            LibraryClassification::Unknown
        );
        let reused_res =
            apply_pid_reuse_guard(active_res, Some(true), ObserverAccessStatus::AccessGranted);
        assert!(reused_res.so_paths.is_empty());
        assert_eq!(
            reused_res.metadata.completion,
            ScanCompletion::ProcessDisappeared
        );

        // 5. Identity mismatch -> UNKNOWN / PROCESS_IDENTITY_UNVERIFIED
        assert_eq!(
            classify_process_discovery(
                ObserverAccessStatus::AccessGranted,
                Some("com.other.app"),
                Some("com.worldance.drama"),
                None,
                None,
                None,
                None,
            ),
            ProcessDiscoveryStatus::ProcessIdentityMismatch
        );
        assert_eq!(
            classify_library_evidence(false, ScanCompletion::Eof, false),
            LibraryClassification::Unknown
        );
        assert_eq!(
            classify_evidence_category(false, ScanCompletion::Eof, false),
            EvidenceCategory::ProcessIdentityUnverified
        );

        // 6. Safety limit -> UNKNOWN / PARTIAL_SCAN
        let mut many_lines = String::new();
        for i in 0..40 {
            let addr = 0x70000000usize + i * 0x1000;
            many_lines.push_str(&format!(
                "{:x}-{:x} rw-p 00000000 00:00 0 [anon:{}]\n",
                addr,
                addr + 0x1000,
                i
            ));
        }
        let cap_res = scan_maps_reader(
            BufReader::new(Cursor::new(many_lines)),
            8,
            16,
            Some(true),
            &cancel,
        )
        .unwrap();
        assert_eq!(cap_res.metadata.completion, ScanCompletion::SafetyLimit);
        assert!(cap_res.metadata.truncated);
        assert_eq!(
            classify_library_evidence(false, cap_res.metadata.completion, true),
            LibraryClassification::Unknown
        );
        assert_eq!(
            classify_evidence_category(false, cap_res.metadata.completion, true),
            EvidenceCategory::PartialScan
        );

        // 7. Malformed mapping -> INVALID_DATA / UNKNOWN / INVALID_MAPPING_ENTRY
        let bad_res = scan_maps_reader(
            BufReader::new(Cursor::new("corrupt_line_1\ncorrupt_line_2\n")),
            64,
            1024,
            Some(true),
            &cancel,
        )
        .unwrap();
        assert_eq!(bad_res.metadata.completion, ScanCompletion::InvalidData);
        assert_eq!(
            classify_library_evidence(false, bad_res.metadata.completion, true),
            LibraryClassification::Unknown
        );
        assert_eq!(
            classify_evidence_category(false, bad_res.metadata.completion, true),
            EvidenceCategory::InvalidMappingEntry
        );

        // 8. Standard vs Elevated non-corruption
        let su = vec!["/system/bin/su".to_string()];
        let (cap_std, ok_std, _) =
            classify_root_capability(PermissionMode::Standard, Some(2000), &su, None);
        let (cap_elev_ok, ok_elev, _) = classify_root_capability(
            PermissionMode::Elevated,
            Some(2000),
            &su,
            Some(Ok("0".to_string())),
        );
        let (cap_elev_rej, ok_rej, _) = classify_root_capability(
            PermissionMode::Elevated,
            Some(2000),
            &su,
            Some(Ok("2000".to_string())),
        );
        assert_eq!(cap_std, RootCapabilityStatus::RootBinaryPresent);
        assert!(!ok_std);
        assert_eq!(cap_elev_ok, RootCapabilityStatus::RootCommandSucceeded);
        assert!(ok_elev);
        assert_eq!(cap_elev_rej, RootCapabilityStatus::RootCommandRejected);
        assert!(!ok_rej);
    }
}
