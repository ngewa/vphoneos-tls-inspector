//! Probe diagnostik read-only untuk mendeteksi indikasi lingkungan Frida
//! (proses, port standar 27042/27043 di `/proc/net/tcp*`, library `frida-*`, dan artefak `/data/local/tmp`).
//! Tidak pernah menyuntikkan kode, terhubung ke socket, atau memodifikasi proses target.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use crate::models::{
    Confidence, DiagnosticCheck, FridaEnvironmentInfo, LibraryClassification, LibraryInventoryItem,
    PermissionMode, ProcessObserverResult, Verdict,
};
use crate::sys::{now_epoch_secs, run_readonly_cmd};

/// Port default `frida-server` (27042) dan port sekunder umum (27043).
const FRIDA_PORTS: &[u16] = &[27042, 27043];

/// Mem-parsing isi `/proc/net/tcp` atau `/proc/net/tcp6` dan mengembalikan port lokal
/// yang berstatus `LISTEN` (`st == "0A"`) dan cocok dengan `FRIDA_PORTS`.
pub fn parse_proc_net_tcp_for_frida_ports(content: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // Kolom ke-4 (index 3) adalah status socket: "0A" = TCP_LISTEN.
        if cols[3] != "0A" {
            continue;
        }
        // Kolom ke-2 (index 1) adalah local_address format `<hex_ip>:<hex_port>`.
        if let Some((_, hex_port)) = cols[1].rsplit_once(':') {
            if let Ok(port) = u16::from_str_radix(hex_port, 16) {
                if FRIDA_PORTS.contains(&port) && !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// Memeriksa apakah nama proses atau library mengandung indikator Frida.
fn is_frida_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("frida")
}

/// Mengumpulkan informasi diagnostik lingkungan Frida secara read-only.
pub fn collect(
    procs: &ProcessObserverResult,
    libs: &[LibraryInventoryItem],
    permission_mode: PermissionMode,
) -> (FridaEnvironmentInfo, DiagnosticCheck) {
    let mut suspicious_processes: Vec<String> = procs
        .processes
        .iter()
        .filter(|p| is_frida_name(&p.name))
        .map(|p| format!("{} (pid={})", p.name, p.pid))
        .collect();
    suspicious_processes.sort();
    suspicious_processes.dedup();

    let mut observed_libraries: Vec<String> = libs
        .iter()
        .filter(|l| l.classification == LibraryClassification::Loaded && is_frida_name(&l.name))
        .map(|l| l.name.clone())
        .collect();
    observed_libraries.sort();
    observed_libraries.dedup();

    let mut listening_ports: Vec<u16> = Vec::new();
    let mut permission_limitations: Vec<String> = Vec::new();

    for tcp_path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match fs::read_to_string(tcp_path) {
            Ok(content) => {
                for p in parse_proc_net_tcp_for_frida_ports(&content) {
                    if !listening_ports.contains(&p) {
                        listening_ports.push(p);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                if permission_mode == PermissionMode::Elevated {
                    let cmd = format!("cat {} 2>/dev/null", tcp_path);
                    if let Ok(content) = run_readonly_cmd("su", &["-c", &cmd]) {
                        for p in parse_proc_net_tcp_for_frida_ports(&content) {
                            if !listening_ports.contains(&p) {
                                listening_ports.push(p);
                            }
                        }
                        continue;
                    }
                }
                permission_limitations.push(format!("{}: {}", tcp_path, e));
            }
        }
    }
    listening_ports.sort_unstable();

    let mut tmp_artifacts: Vec<String> = Vec::new();
    let tmp_dir = Path::new("/data/local/tmp");
    match fs::read_dir(tmp_dir) {
        Ok(entries) => {
            for entry in entries.flatten().take(256) {
                let fname = entry.file_name().to_string_lossy().to_string();
                if is_frida_name(&fname) {
                    tmp_artifacts.push(entry.path().display().to_string());
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            if permission_mode == PermissionMode::Elevated {
                if let Ok(out) = run_readonly_cmd("su", &["-c", "ls -1 /data/local/tmp 2>/dev/null"])
                {
                    for fname in out.lines().take(256) {
                        let fname = fname.trim();
                        if !fname.is_empty() && is_frida_name(fname) {
                            tmp_artifacts.push(format!("/data/local/tmp/{}", fname));
                        }
                    }
                } else {
                    permission_limitations.push(format!("/data/local/tmp: {}", e));
                }
            } else {
                permission_limitations.push(format!("/data/local/tmp: {}", e));
            }
        }
    }
    tmp_artifacts.sort();

    let frida_detected = !suspicious_processes.is_empty()
        || !listening_ports.is_empty()
        || !observed_libraries.is_empty()
        || !tmp_artifacts.is_empty();

    let info = FridaEnvironmentInfo {
        frida_detected,
        suspicious_processes: suspicious_processes.clone(),
        listening_ports: listening_ports.clone(),
        observed_libraries: observed_libraries.clone(),
        tmp_artifacts: tmp_artifacts.clone(),
        permission_limitations: permission_limitations.clone(),
    };

    let (status, summary, confidence) = if frida_detected {
        (
            Verdict::Warn,
            format!(
                "Indikasi Frida terdeteksi: {} proses, {} port listening, {} library, {} artefak tmp",
                suspicious_processes.len(),
                listening_ports.len(),
                observed_libraries.len(),
                tmp_artifacts.len()
            ),
            Confidence::High,
        )
    } else if permission_limitations.is_empty() {
        (
            Verdict::Pass,
            "Tidak ada indikasi proses, port (27042/27043), library, atau artefak Frida yang teramati".to_string(),
            Confidence::High,
        )
    } else {
        (
            Verdict::Unknown,
            "Tidak ada indikasi Frida teramati, namun sebagian sumber terbatas izin".to_string(),
            Confidence::Medium,
        )
    };

    let mut evidence = BTreeMap::new();
    evidence.insert(
        "frida_detected".to_string(),
        serde_json::json!(frida_detected),
    );
    evidence.insert(
        "suspicious_processes".to_string(),
        serde_json::json!(suspicious_processes),
    );
    evidence.insert(
        "listening_ports".to_string(),
        serde_json::json!(listening_ports),
    );
    evidence.insert(
        "observed_libraries".to_string(),
        serde_json::json!(observed_libraries),
    );
    evidence.insert(
        "tmp_artifacts".to_string(),
        serde_json::json!(tmp_artifacts),
    );

    let check = DiagnosticCheck {
        check_id: "frida_environment".to_string(),
        check_name: "Deteksi Lingkungan Frida".to_string(),
        status,
        summary,
        evidence,
        error_details: None,
        timestamp_epoch_secs: now_epoch_secs(),
        confidence,
        permission_limitations,
    };

    (info, check)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        EvidenceCategory, LibraryLoadStatus, ObserverAccessStatus, ProcessEntry,
    };

    #[test]
    fn test_parse_proc_net_tcp_detects_listening_27042() {
        // 27042 = 0x69A2, 27043 = 0x69A3; st "0A" = LISTEN, "01" = ESTABLISHED
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0
   1: 0100007F:69A3 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 00000000 100 0 0 10 0
   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 00000000 100 0 0 10 0
";
        let ports = parse_proc_net_tcp_for_frida_ports(sample);
        assert_eq!(ports, vec![27042]);
    }

    #[test]
    fn test_collect_detects_frida_process_and_library() {
        let procs = ProcessObserverResult {
            total_pid_dirs_seen: 2,
            accessible_count: 2,
            permission_denied_count: 0,
            disappeared_count: 0,
            error_count: 0,
            discovery_status: None,
            processes: vec![
                ProcessEntry {
                    pid: 100,
                    name: "system_server".to_string(),
                    uid: Some(1000),
                    accessible: true,
                    start_time_ticks: None,
                    access_status: ObserverAccessStatus::AccessGranted,
                },
                ProcessEntry {
                    pid: 4242,
                    name: "frida-server".to_string(),
                    uid: Some(0),
                    accessible: true,
                    start_time_ticks: None,
                    access_status: ObserverAccessStatus::AccessGranted,
                },
            ],
        };
        let libs = vec![LibraryInventoryItem {
            name: "libfrida-gadget.so".to_string(),
            path: Some("/data/local/tmp/libfrida-gadget.so".to_string()),
            load_status: LibraryLoadStatus::MappingObserved,
            classification: LibraryClassification::Loaded,
            observed_in_pids: vec![100],
            sha256: None,
            note: None,
            evidence_category: EvidenceCategory::MappingObserved,
            mapping_count: 1,
            observed_paths: vec![],
            detected_abi: Some("arm64-v8a".to_string()),
            is_deleted_mapping: false,
            process_attributions: vec![],
            confidence_explanation: None,
            native_analysis: None,
        }];

        let (info, check) = collect(&procs, &libs, PermissionMode::Standard);
        assert!(info.frida_detected);
        assert_eq!(info.suspicious_processes, vec!["frida-server (pid=4242)"]);
        assert_eq!(info.observed_libraries, vec!["libfrida-gadget.so"]);
        assert_eq!(check.status, Verdict::Warn);
        assert_eq!(check.check_id, "frida_environment");
    }
}
