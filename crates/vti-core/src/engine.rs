//! Orkestrator pemindaian Phase 1, Verdict Engine, dan serialisasi JSON/Markdown.

use std::fmt::Write;

use crate::error::VtiError;
use crate::models::{DiagnosticCheck, DiagnosticReport, ReportSummary, ScanConfig, Verdict};
use crate::probes::{environment, libraries, processes, root, selinux};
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
    let (lib_inv, maps_meta, c_libs) = libraries::collect(
        &proc_res,
        config.initial_scan_limit,
        config.max_maps,
        config.target_package.as_deref(),
        cancel,
    )?;

    let checks = vec![c_env, c_root, c_selinux, c_proc, c_libs];
    let summary = aggregate_summary(&checks);

    Ok(DiagnosticReport {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        phase: "PHASE_2A_READ_ONLY".to_string(),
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
        "| Library | Klasifikasi | Status Detail | Path | PID Terobservasi |"
    );
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- |");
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
            "| `{}` | **{}** | `{:?}` | `{}` | {} |",
            lib.name,
            lib.classification.as_str(),
            lib.load_status,
            lib.path.as_deref().unwrap_or("-"),
            pids
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        Confidence, EnvironmentInfo, LibraryClassification, LibraryInventoryItem,
        LibraryLoadStatus, MapsScanMetadata, PermissionMode, ProcessObserverResult, RootInfo,
        ScanCompletion, SelinuxState,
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
            },
            selinux: SelinuxState::Enforcing,
            processes: ProcessObserverResult {
                total_pid_dirs_seen: 1,
                accessible_count: 1,
                permission_denied_count: 0,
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
            }],
            maps_scan_metadata: Some(MapsScanMetadata {
                total_lines: Some(5481),
                scanned_lines: 5481,
                truncated: false,
                scan_limit: 8192,
                completion: ScanCompletion::Eof,
                read_error: None,
                process_identity_verified: Some(true),
            }),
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
}
