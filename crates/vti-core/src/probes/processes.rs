//! Probe pengamatan proses yang dapat diakses melalui `/proc` (read-only & bounded).

use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::error::VtiError;
use crate::models::{Confidence, DiagnosticCheck, ProcessEntry, ProcessObserverResult, Verdict};
use crate::probes::root::parse_proc_status_uid;
use crate::sys::{now_epoch_secs, read_file_bounded, read_lines_bounded, CancelToken};

pub fn parse_cmdline(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .split('\0')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(160).collect())
    }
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
            let res = ProcessObserverResult {
                total_pid_dirs_seen: 0,
                accessible_count: 0,
                permission_denied_count: 1,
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

    for entry in entries.flatten() {
        cancel.check()?;
        let fname = entry.file_name();
        let pid: u32 = match fname.to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        total_pid_dirs_seen += 1;

        let base = entry.path();
        let cmd_res = read_file_bounded(&base.join("cmdline"), 512);
        let comm_res = read_file_bounded(&base.join("comm"), 128);

        let name = match (cmd_res, comm_res) {
            (Ok(cmd), _) if parse_cmdline(&cmd).is_some() => parse_cmdline(&cmd).unwrap(),
            (_, Ok(comm)) if !comm.trim().is_empty() => comm.trim().to_string(),
            (Err(VtiError::PermissionDenied(_)), _) | (_, Err(VtiError::PermissionDenied(_))) => {
                permission_denied_count += 1;
                continue;
            }
            _ => continue,
        };

        let uid = read_lines_bounded(&base.join("status"), 32)
            .ok()
            .and_then(|l| parse_proc_status_uid(&l))
            .map(|(r, _)| r);

        accessible_count += 1;
        if processes.len() < max_procs {
            processes.push(ProcessEntry {
                pid,
                name,
                uid,
                accessible: true,
            });
        }
    }

    let result = ProcessObserverResult {
        total_pid_dirs_seen,
        accessible_count,
        permission_denied_count,
        processes,
    };

    let mut limitations = Vec::new();
    if permission_denied_count > 0 {
        limitations.push(format!(
            "{} direktori PID tidak dapat dibaca karena batasan izin",
            permission_denied_count
        ));
    }

    let (status, confidence, summary) = if accessible_count > 0 {
        (
            Verdict::Pass,
            Confidence::High,
            format!(
                "{} proses terbaca (dari {} PID terlihat, {} ditolak izin)",
                accessible_count, total_pid_dirs_seen, permission_denied_count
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
}
