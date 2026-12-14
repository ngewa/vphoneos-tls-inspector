//! Probe deteksi root opsional (read-only, tanpa mengubah konfigurasi root/SELinux).

use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::models::{Confidence, DiagnosticCheck, PermissionMode, RootInfo, Verdict};
use crate::sys::{now_epoch_secs, read_lines_bounded, run_readonly_cmd};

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
    let uids = read_lines_bounded(Path::new("/proc/self/status"), 64)
        .ok()
        .and_then(|l| parse_proc_status_uid(&l));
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

    // Hanya uji `su -c id` secara read-only JIKA pengguna eksplisit memilih mode ELEVATED.
    // Pada mode STANDARD, jangan pernah memanggil su saat startup.
    let mut priv_ok = eff_uid == Some(0);
    let mut limitations = Vec::new();
    let mut err_details = None;

    if mode == PermissionMode::Elevated && !priv_ok {
        match run_readonly_cmd("su", &["-c", "id -u"]) {
            Ok(out) if out.trim() == "0" => {
                priv_ok = true;
            }
            Ok(out) => {
                limitations.push(format!("su -c id -u mengembalikan: {}", out));
            }
            Err(e) => {
                limitations
                    .push("Eksekusi su read-only tidak diizinkan atau tidak tersedia".to_string());
                err_details = Some(e.to_string());
            }
        }
    }

    let (status, confidence, summary) = classify_root_verdict(mode, eff_uid, &su_paths, priv_ok);

    let info = RootInfo {
        permission_mode: mode,
        real_uid,
        effective_uid: eff_uid,
        su_paths_found: su_paths,
        privileged_readonly_possible: priv_ok,
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("root".to_string(), json!(info));

    let check = DiagnosticCheck {
        check_id: "root_detection".to_string(),
        check_name: "Deteksi Ketersediaan Root (Opsional, Read-Only)".to_string(),
        status,
        summary,
        evidence,
        error_details: err_details,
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
}
