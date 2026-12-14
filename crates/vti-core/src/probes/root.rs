//! Probe deteksi root opsional (read-only, tanpa mengubah konfigurasi root/SELinux).

use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::error::VtiError;
use crate::models::{
    Confidence, DiagnosticCheck, PermissionMode, RootCapabilityStatus, RootInfo, Verdict,
};
use crate::sys::{now_epoch_secs, observe_lines_bounded, run_readonly_cmd};

pub fn parse_proc_status_uid(lines: &[String]) -> Option<(u32, u32)> {
    for line in lines {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let real = cols.next()?.parse::<u32>().ok()?;
            let eff = cols.next()?.parse::<u32>().ok()?;
            return Some((real, eff));
        }
    }
    None
}

pub fn detect_su_paths(candidates: &[&str]) -> Vec<String> {
    candidates
        .iter()
        .filter(|p| fs::symlink_metadata(p).is_ok())
        .map(|p| (*p).to_string())
        .collect()
}

/// Mengklasifikasikan kapabilitas root secara deterministik (Phase 2B):
/// keberadaan biner `su` tidak pernah disamakan dengan akses root yang dapat digunakan.
pub fn classify_root_capability(
    mode: PermissionMode,
    eff_uid: Option<u32>,
    su_found: &[String],
    su_cmd_result: Option<Result<String, VtiError>>,
) -> (RootCapabilityStatus, bool, Option<String>) {
    if eff_uid == Some(0) {
        return (RootCapabilityStatus::RootCommandSucceeded, true, None);
    }

    match mode {
        PermissionMode::Standard => {
            if !su_found.is_empty() {
                (RootCapabilityStatus::RootBinaryPresent, false, None)
            } else if eff_uid.is_some() {
                (RootCapabilityStatus::RootBinaryAbsent, false, None)
            } else {
                (
                    RootCapabilityStatus::RootCapabilityUnknown,
                    false,
                    Some("UID proses tidak dapat dibaca dari /proc/self/status".to_string()),
                )
            }
        }
        PermissionMode::Elevated => match su_cmd_result {
            Some(Ok(out)) if out.trim() == "0" => {
                (RootCapabilityStatus::RootCommandSucceeded, true, None)
            }
            Some(Ok(out)) => (
                RootCapabilityStatus::RootCommandRejected,
                false,
                Some(format!("su -c id -u mengembalikan UID non-root: {}", out)),
            ),
            Some(Err(VtiError::PermissionDenied(msg))) => {
                (RootCapabilityStatus::RootCommandRejected, false, Some(msg))
            }
            Some(Err(VtiError::NotFound(msg))) => {
                if su_found.is_empty() {
                    (RootCapabilityStatus::RootBinaryAbsent, false, Some(msg))
                } else {
                    (
                        RootCapabilityStatus::RootCapabilityUnknown,
                        false,
                        Some(msg),
                    )
                }
            }
            Some(Err(VtiError::Io(msg))) => {
                // Exit status non-nol dari biner `su` menandakan penolakan atau kegagalan eksekusi su.
                if msg.contains("status Some(") {
                    (RootCapabilityStatus::RootCommandRejected, false, Some(msg))
                } else {
                    (
                        RootCapabilityStatus::RootCapabilityUnknown,
                        false,
                        Some(msg),
                    )
                }
            }
            Some(Err(e)) => (
                RootCapabilityStatus::RootCapabilityUnknown,
                false,
                Some(e.to_string()),
            ),
            None => (
                RootCapabilityStatus::RootCapabilityUnknown,
                false,
                Some("Pemeriksaan su tidak dijalankan".to_string()),
            ),
        },
    }
}

pub fn classify_root_verdict(
    mode: PermissionMode,
    eff_uid: Option<u32>,
    su_found: &[String],
    priv_ok: bool,
) -> (Verdict, Confidence, String) {
    if eff_uid == Some(0) || priv_ok {
        (
            Verdict::Pass,
            Confidence::High,
            "Akses inspeksi read-only ter-elevasi tersedia".to_string(),
        )
    } else if !su_found.is_empty() && mode == PermissionMode::Standard {
        (
            Verdict::Warn,
            Confidence::High,
            format!(
                "Mode STANDARD (non-root); ditemukan {} path su namun hak istimewa tidak digunakan",
                su_found.len()
            ),
        )
    } else if !su_found.is_empty() && mode == PermissionMode::Elevated {
        (
            Verdict::Warn,
            Confidence::Medium,
            "Mode ELEVATED diminta, namun eksekusi su read-only ditolak/tidak tersedia".to_string(),
        )
    } else {
        (
            Verdict::Pass,
            Confidence::High,
            "Berjalan dalam mode STANDARD tanpa akses root (root opsional)".to_string(),
        )
    }
}

pub fn collect(mode: PermissionMode) -> (RootInfo, DiagnosticCheck) {
    let uid_obs = observe_lines_bounded(Path::new("/proc/self/status"), 64, false);
    let uids = uid_obs.value.as_deref().and_then(parse_proc_status_uid);
    let (real_uid, eff_uid) = match uids {
        Some((r, e)) => (Some(r), Some(e)),
        None => (None, None),
    };

    let candidates = [
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/vendor/bin/su",
        "/data/local/tmp/su",
    ];
    let su_paths = detect_su_paths(&candidates);

    // Hanya uji `su -c id -u` secara read-only JIKA pengguna eksplisit memilih mode ELEVATED.
    // Pada mode STANDARD, jangan pernah memanggil su saat startup.
    let su_cmd_res = if mode == PermissionMode::Elevated && eff_uid != Some(0) {
        Some(run_readonly_cmd("su", &["-c", "id -u"]))
    } else {
        None
    };

    let (capability_status, priv_ok, cap_err) =
        classify_root_capability(mode, eff_uid, &su_paths, su_cmd_res);

    let mut limitations = Vec::new();
    if let Some(ref e) = uid_obs.error {
        limitations.push(format!("Gagal membaca /proc/self/status: {}", e));
    }
    if capability_status == RootCapabilityStatus::RootCommandRejected {
        limitations
            .push("Eksekusi su read-only ditolak atau mengembalikan status gagal".to_string());
    } else if capability_status == RootCapabilityStatus::RootCapabilityUnknown {
        limitations.push("Kapabilitas root tidak dapat dipastikan".to_string());
    }

    let (status, confidence, summary) = classify_root_verdict(mode, eff_uid, &su_paths, priv_ok);

    let info = RootInfo {
        permission_mode: mode,
        real_uid,
        effective_uid: eff_uid,
        su_paths_found: su_paths,
        privileged_readonly_possible: priv_ok,
        capability_status,
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("root".to_string(), json!(info));
    evidence.insert(
        "capability_status".to_string(),
        json!(capability_status.as_str()),
    );

    let check = DiagnosticCheck {
        check_id: "root_detection".to_string(),
        check_name: "Deteksi Ketersediaan Root (Opsional, Read-Only)".to_string(),
        status,
        summary,
        evidence,
        error_details: cap_err.or(uid_obs.error),
        timestamp_epoch_secs: now_epoch_secs(),
        confidence,
        permission_limitations: limitations,
    };

    (info, check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_root_classification() {
        let su = vec!["/system/bin/su".to_string()];
        let (v1, _, _) = classify_root_verdict(PermissionMode::Standard, Some(2000), &su, false);
        assert_eq!(v1, Verdict::Warn);

        let (v2, _, _) = classify_root_verdict(PermissionMode::Standard, Some(2000), &[], false);
        assert_eq!(v2, Verdict::Pass);

        let (v3, _, _) = classify_root_verdict(PermissionMode::Elevated, Some(0), &su, true);
        assert_eq!(v3, Verdict::Pass);
    }

    #[test]
    fn test_root_capability_all_states() {
        let su = vec!["/system/bin/su".to_string()];

        // 1. Standard mode dengan biner su -> ROOT_BINARY_PRESENT (bukan usable root)
        let (c1, ok1, _) =
            classify_root_capability(PermissionMode::Standard, Some(2000), &su, None);
        assert_eq!(c1, RootCapabilityStatus::RootBinaryPresent);
        assert!(!ok1);

        // 2. Standard mode tanpa biner su -> ROOT_BINARY_ABSENT
        let (c2, ok2, _) =
            classify_root_capability(PermissionMode::Standard, Some(2000), &[], None);
        assert_eq!(c2, RootCapabilityStatus::RootBinaryAbsent);
        assert!(!ok2);

        // 3. Elevated mode su -c id -u == "0" -> ROOT_COMMAND_SUCCEEDED
        let (c3, ok3, _) = classify_root_capability(
            PermissionMode::Elevated,
            Some(2000),
            &su,
            Some(Ok("0".to_string())),
        );
        assert_eq!(c3, RootCapabilityStatus::RootCommandSucceeded);
        assert!(ok3);

        // 4. Elevated mode su ditolak (PermissionDenied / exit non-0 / non-0 uid) -> ROOT_COMMAND_REJECTED
        let (c4a, ok4a, _) = classify_root_capability(
            PermissionMode::Elevated,
            Some(2000),
            &su,
            Some(Err(VtiError::PermissionDenied("denied".to_string()))),
        );
        assert_eq!(c4a, RootCapabilityStatus::RootCommandRejected);
        assert!(!ok4a);

        let (c4b, ok4b, _) = classify_root_capability(
            PermissionMode::Elevated,
            Some(2000),
            &su,
            Some(Ok("2000".to_string())),
        );
        assert_eq!(c4b, RootCapabilityStatus::RootCommandRejected);
        assert!(!ok4b);

        // 5. Elevated mode su ada di path khusus tapi tidak di PATH (NotFound) -> ROOT_CAPABILITY_UNKNOWN
        let (c5, ok5, _) = classify_root_capability(
            PermissionMode::Elevated,
            Some(2000),
            &su,
            Some(Err(VtiError::NotFound("su not in PATH".to_string()))),
        );
        assert_eq!(c5, RootCapabilityStatus::RootCapabilityUnknown);
        assert!(!ok5);
    }
}
