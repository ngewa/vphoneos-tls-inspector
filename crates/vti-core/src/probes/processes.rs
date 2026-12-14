//! Probe pengamatan proses yang dapat diakses melalui `/proc` (read-only & bounded).

use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::error::VtiError;
use crate::models::{
    Confidence, DiagnosticCheck, ObserverAccessStatus, ProcessDiscoveryStatus, ProcessEntry,
    ProcessObserverResult, Verdict,
};
use crate::sys::{now_epoch_secs, observe_file_bounded, CancelToken, ObservedRead};

pub fn parse_cmdline(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars_len = 0usize;
    for part in raw.split('\0').filter(|s| !s.is_empty()) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if chars_len > 0 {
            if chars_len >= 160 {
                break;
            }
            out.push(' ');
            chars_len += 1;
        }
        for ch in trimmed.chars() {
            if chars_len >= 160 {
                break;
            }
            out.push(ch);
            chars_len += 1;
        }
        if chars_len >= 160 {
            break;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Membaca `Uid:` dari `/proc/<pid>/status` secara streaming tanpa mengalokasikan `Vec<String>`.
pub fn read_proc_status_uid_streaming(path: &Path) -> Option<u32> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    for _ in 0..32 {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    return rest.split_whitespace().next()?.parse::<u32>().ok();
                }
            }
        }
    }
    None
}

/// Mem-parsing `/proc/<pid>/stat` untuk mengambil field ke-22 (`starttime` dalam clock ticks).
/// Aman terhadap nama `comm` yang mengandung spasi atau tanda kurung tutup `)`.
pub fn parse_proc_stat_start_time(stat_content: &str) -> Option<u64> {
    let rparen = stat_content.rfind(')')?;
    let after = stat_content.get(rparen + 1..)?;
    // Field 3 (`state`) adalah elemen indeks 0 setelah `)`, sehingga field 22 (`starttime`) adalah indeks 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Membaca `starttime` (`/proc/<pid>/stat` field 22) secara sadar-izin.
pub fn read_proc_start_time(pid: u32) -> ObservedRead<u64> {
    let path = Path::new("/proc").join(pid.to_string()).join("stat");
    let obs = observe_file_bounded(&path, 1024, true);
    match obs.status {
        ObserverAccessStatus::AccessGranted => {
            if let Some(raw) = obs.value {
                if let Some(ticks) = parse_proc_stat_start_time(&raw) {
                    ObservedRead {
                        status: ObserverAccessStatus::AccessGranted,
                        value: Some(ticks),
                        error: None,
                    }
                } else {
                    ObservedRead {
                        status: ObserverAccessStatus::InvalidData,
                        value: None,
                        error: Some(format!(
                            "{}: format /proc/<pid>/stat tidak valid",
                            path.display()
                        )),
                    }
                }
            } else {
                ObservedRead {
                    status: ObserverAccessStatus::InvalidData,
                    value: None,
                    error: Some(format!("{}: stat kosong", path.display())),
                }
            }
        }
        other => ObservedRead {
            status: other,
            value: None,
            error: obs.error,
        },
    }
}

/// Memverifikasi apakah PID mengalami *PID reuse* dengan membandingkan `starttime` sebelum dan sesudah.
pub fn verify_pid_not_reused(
    pid: u32,
    expected_start_time: Option<u64>,
) -> (Option<bool>, ObserverAccessStatus) {
    let Some(expected) = expected_start_time else {
        return (None, ObserverAccessStatus::UnknownError);
    };
    let current = read_proc_start_time(pid);
    match (current.status, current.value) {
        (ObserverAccessStatus::AccessGranted, Some(cur)) => {
            (Some(cur != expected), ObserverAccessStatus::AccessGranted)
        }
        (status, _) => (None, status),
    }
}

/// Mengklasifikasikan status penemuan proses target secara deterministik (Phase 2B).
#[allow(clippy::too_many_arguments)]
pub fn classify_process_discovery(
    access_status: ObserverAccessStatus,
    observed_name: Option<&str>,
    target_pkg: Option<&str>,
    observed_uid: Option<u32>,
    expected_uid: Option<u32>,
    observed_start_time: Option<u64>,
    expected_start_time: Option<u64>,
) -> ProcessDiscoveryStatus {
    match access_status {
        ObserverAccessStatus::AccessDenied => {
            return ProcessDiscoveryStatus::ProcessDiscoveryDenied
        }
        ObserverAccessStatus::ProcessDisappeared | ObserverAccessStatus::FileNotFound => {
            return ProcessDiscoveryStatus::ProcessDisappeared
        }
        ObserverAccessStatus::InvalidData | ObserverAccessStatus::UnknownError => {
            return ProcessDiscoveryStatus::ProcessIdentityUnknown
        }
        ObserverAccessStatus::AccessGranted => {}
    }

    if let (Some(exp_st), Some(obs_st)) = (expected_start_time, observed_start_time) {
        if exp_st != obs_st {
            return ProcessDiscoveryStatus::ProcessIdentityMismatch;
        }
    }

    if let (Some(exp_u), Some(obs_u)) = (expected_uid, observed_uid) {
        if exp_u != obs_u {
            return ProcessDiscoveryStatus::ProcessIdentityMismatch;
        }
    }

    let Some(name) = observed_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return ProcessDiscoveryStatus::ProcessIdentityUnknown;
    };

    if let Some(pkg) = target_pkg {
        if !name.contains(pkg) {
            return ProcessDiscoveryStatus::ProcessIdentityMismatch;
        }
    }

    ProcessDiscoveryStatus::ProcessFound
}

pub fn collect(
    max_procs: usize,
    cancel: &CancelToken,
) -> Result<(ProcessObserverResult, DiagnosticCheck), VtiError> {
    cancel.check()?;
    let entries = match fs::read_dir(Path::new("/proc")) {
        Ok(e) => e,
        Err(err) => {
            let vti_err = VtiError::from_io("/proc", err);
            let discovery = match vti_err {
                VtiError::PermissionDenied(_) => ProcessDiscoveryStatus::ProcessDiscoveryDenied,
                _ => ProcessDiscoveryStatus::ProcessIdentityUnknown,
            };
            let res = ProcessObserverResult {
                total_pid_dirs_seen: 0,
                accessible_count: 0,
                permission_denied_count: 1,
                disappeared_count: 0,
                error_count: 0,
                discovery_status: Some(discovery),
                processes: Vec::new(),
            };
            let check = DiagnosticCheck {
                check_id: "process_observer".to_string(),
                check_name: "Pengamat Proses (/proc)".to_string(),
                status: Verdict::Unknown,
                summary: "Direktori /proc tidak dapat diakses".to_string(),
                evidence: BTreeMap::new(),
                error_details: Some(vti_err.to_string()),
                timestamp_epoch_secs: now_epoch_secs(),
                confidence: Confidence::Low,
                permission_limitations: vec!["Izin baca /proc ditolak".to_string()],
            };
            return Ok((res, check));
        }
    };

    let mut processes = Vec::new();
    let mut total_pid_dirs_seen = 0usize;
    let mut accessible_count = 0usize;
    let mut permission_denied_count = 0usize;
    let mut disappeared_count = 0usize;
    let mut error_count = 0usize;

    for entry in entries.flatten() {
        cancel.check()?;
        let fname = entry.file_name();
        let pid: u32 = match fname.to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        total_pid_dirs_seen += 1;

        let base = entry.path();
        let cmd_obs = observe_file_bounded(&base.join("cmdline"), 512, true);
        let parsed_cmd = cmd_obs.value.as_deref().and_then(parse_cmdline);

        let (name, effective_status) = if let Some(cmd_name) = parsed_cmd {
            (cmd_name, ObserverAccessStatus::AccessGranted)
        } else {
            let comm_obs = observe_file_bounded(&base.join("comm"), 128, true);
            let parsed_comm = comm_obs
                .value
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if let Some(comm_name) = parsed_comm {
                (comm_name, ObserverAccessStatus::AccessGranted)
            } else {
                let failure_status = match (cmd_obs.status, comm_obs.status) {
                    (ObserverAccessStatus::AccessDenied, _)
                    | (_, ObserverAccessStatus::AccessDenied) => ObserverAccessStatus::AccessDenied,
                    (ObserverAccessStatus::ProcessDisappeared, _)
                    | (_, ObserverAccessStatus::ProcessDisappeared) => {
                        ObserverAccessStatus::ProcessDisappeared
                    }
                    (ObserverAccessStatus::InvalidData, _)
                    | (_, ObserverAccessStatus::InvalidData) => ObserverAccessStatus::InvalidData,
                    (ObserverAccessStatus::AccessGranted, ObserverAccessStatus::AccessGranted) => {
                        // Keduanya dapat dibaca namun kosong (mis. kernel thread atau proses sedang keluar)
                        ObserverAccessStatus::ProcessDisappeared
                    }
                    _ => ObserverAccessStatus::UnknownError,
                };
                match failure_status {
                    ObserverAccessStatus::AccessDenied => permission_denied_count += 1,
                    ObserverAccessStatus::ProcessDisappeared
                    | ObserverAccessStatus::FileNotFound => disappeared_count += 1,
                    _ => error_count += 1,
                }
                continue;
            }
        };

        accessible_count += 1;
        if processes.len() < max_procs {
            let uid = read_proc_status_uid_streaming(&base.join("status"));
            let start_time_ticks = read_proc_start_time(pid).value;

            processes.push(ProcessEntry {
                pid,
                name,
                uid,
                accessible: true,
                start_time_ticks,
                access_status: effective_status,
            });
        }
    }

    let discovery_status = if accessible_count > 0 {
        ProcessDiscoveryStatus::ProcessFound
    } else if permission_denied_count > 0 {
        ProcessDiscoveryStatus::ProcessDiscoveryDenied
    } else if disappeared_count > 0 {
        ProcessDiscoveryStatus::ProcessDisappeared
    } else {
        ProcessDiscoveryStatus::ProcessNotFound
    };

    let result = ProcessObserverResult {
        total_pid_dirs_seen,
        accessible_count,
        permission_denied_count,
        disappeared_count,
        error_count,
        discovery_status: Some(discovery_status),
        processes,
    };

    let mut limitations = Vec::new();
    if permission_denied_count > 0 {
        limitations.push(format!(
            "{} direktori PID tidak dapat dibaca karena batasan izin",
            permission_denied_count
        ));
    }
    if disappeared_count > 0 {
        limitations.push(format!(
            "{} proses menghilang selama pemindaian /proc (race condition)",
            disappeared_count
        ));
    }
    if error_count > 0 {
        limitations.push(format!(
            "{} direktori PID mengalami kegagalan baca/format",
            error_count
        ));
    }

    let (status, confidence, summary) = if accessible_count > 0 {
        (
            Verdict::Pass,
            Confidence::High,
            format!(
                "{} proses terbaca (dari {} PID terlihat, {} ditolak izin, {} menghilang)",
                accessible_count, total_pid_dirs_seen, permission_denied_count, disappeared_count
            ),
        )
    } else if permission_denied_count > 0 {
        (
            Verdict::Unknown,
            Confidence::Low,
            format!(
                "Semua {} PID ditolak izin saat membaca metadata proses",
                permission_denied_count
            ),
        )
    } else if disappeared_count > 0 {
        (
            Verdict::Unknown,
            Confidence::Low,
            format!(
                "{} PID menghilang sebelum metadata selesai dibaca",
                disappeared_count
            ),
        )
    } else {
        (
            Verdict::Unknown,
            Confidence::Low,
            "Tidak ada proses yang terobservasi".to_string(),
        )
    };

    let mut evidence = BTreeMap::new();
    evidence.insert(
        "total_pid_dirs_seen".to_string(),
        json!(total_pid_dirs_seen),
    );
    evidence.insert("accessible_count".to_string(), json!(accessible_count));
    evidence.insert(
        "permission_denied_count".to_string(),
        json!(permission_denied_count),
    );
    evidence.insert("disappeared_count".to_string(), json!(disappeared_count));
    evidence.insert("error_count".to_string(), json!(error_count));
    evidence.insert(
        "discovery_status".to_string(),
        json!(discovery_status.as_str()),
    );

    let check = DiagnosticCheck {
        check_id: "process_observer".to_string(),
        check_name: "Pengamat Proses (/proc)".to_string(),
        status,
        summary,
        evidence,
        error_details: None,
        timestamp_epoch_secs: now_epoch_secs(),
        confidence,
        permission_limitations: limitations,
    };

    Ok((result, check))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_cmdline_and_cancel() {
        assert_eq!(
            parse_cmdline("com.worldance.drama\0--test\0"),
            Some("com.worldance.drama --test".to_string())
        );
        let cancel = CancelToken::new();
        cancel.cancel();
        assert_eq!(collect(10, &cancel).unwrap_err(), VtiError::Cancelled);
    }

    #[test]
    fn test_parse_proc_stat_start_time_handles_spaces_and_parens() {
        // Simulasi /proc/<pid>/stat dengan nama comm mengandung spasi dan tanda kurung `)`
        let stat = "13718 (RenderThread ) 1) S 100 100 0 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 4 0 9876543 1024 100";
        assert_eq!(parse_proc_stat_start_time(stat), Some(9876543));
        assert_eq!(parse_proc_stat_start_time("invalid_stat"), None);
    }

    #[test]
    fn test_classify_process_discovery_all_states() {
        assert_eq!(
            classify_process_discovery(
                ObserverAccessStatus::AccessGranted,
                Some("com.worldance.drama"),
                Some("com.worldance.drama"),
                Some(10123),
                Some(10123),
                Some(5000),
                Some(5000),
            ),
            ProcessDiscoveryStatus::ProcessFound
        );
        assert_eq!(
            classify_process_discovery(
                ObserverAccessStatus::ProcessDisappeared,
                None,
                Some("com.worldance.drama"),
                None,
                None,
                None,
                None,
            ),
            ProcessDiscoveryStatus::ProcessDisappeared
        );
        assert_eq!(
            classify_process_discovery(
                ObserverAccessStatus::AccessDenied,
                None,
                Some("com.worldance.drama"),
                None,
                None,
                None,
                None,
            ),
            ProcessDiscoveryStatus::ProcessDiscoveryDenied
        );
        // PID reuse terdeteksi lewat perbedaan start_time
        assert_eq!(
            classify_process_discovery(
                ObserverAccessStatus::AccessGranted,
                Some("com.worldance.drama"),
                Some("com.worldance.drama"),
                Some(10123),
                Some(10123),
                Some(9999),
                Some(5000),
            ),
            ProcessDiscoveryStatus::ProcessIdentityMismatch
        );
        // Nama paket berbeda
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
        // Nama kosong / invalid data
        assert_eq!(
            classify_process_discovery(
                ObserverAccessStatus::AccessGranted,
                Some("   "),
                Some("com.worldance.drama"),
                None,
                None,
                None,
                None,
            ),
            ProcessDiscoveryStatus::ProcessIdentityUnknown
        );
    }
}
