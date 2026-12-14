//! Probe deteksi status SELinux (ENFORCING / PERMISSIVE / DISABLED / UNKNOWN).

use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

use crate::error::VtiError;
use crate::models::{Confidence, DiagnosticCheck, SelinuxState, Verdict};
use crate::sys::{now_epoch_secs, read_file_bounded, run_readonly_cmd};

pub fn parse_enforce_file(raw: &str) -> SelinuxState {
    match raw.trim() {
        "1" => SelinuxState::Enforcing,
        "0" => SelinuxState::Permissive,
        _ => SelinuxState::Unknown,
    }
}

pub fn parse_getenforce_output(raw: &str) -> SelinuxState {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "enforcing" => SelinuxState::Enforcing,
        "permissive" => SelinuxState::Permissive,
        "disabled" => SelinuxState::Disabled,
        _ => SelinuxState::Unknown,
    }
}

pub fn collect() -> (SelinuxState, DiagnosticCheck) {
    let mut limitations = Vec::new();
    let mut err_details = None;
    let mut source = "none";

    let state = match read_file_bounded(Path::new("/sys/fs/selinux/enforce"), 32) {
        Ok(content) => {
            source = "/sys/fs/selinux/enforce";
            parse_enforce_file(&content)
        }
        Err(err) => {
            if let Ok(out) = run_readonly_cmd("getenforce", &[]) {
                source = "getenforce";
                parse_getenforce_output(&out)
            } else {
                match err {
                    VtiError::PermissionDenied(_) => {
                        limitations.push("Akses /sys/fs/selinux/enforce ditolak".to_string());
                    }
                    VtiError::NotFound(_) => {
                        limitations.push("Sysfs SELinux tidak ditemukan".to_string());
                    }
                    _ => {}
                }
                err_details = Some(err.to_string());
                SelinuxState::Unknown
            }
        }
    };

    let (status, confidence, summary) = match state {
        SelinuxState::Enforcing => (
            Verdict::Pass,
            Confidence::High,
            "SELinux aktif dalam mode ENFORCING".to_string(),
        ),
        SelinuxState::Permissive => (
            Verdict::Warn,
            Confidence::High,
            "SELinux dalam mode PERMISSIVE".to_string(),
        ),
        SelinuxState::Disabled => (
            Verdict::Warn,
            Confidence::High,
            "SELinux dalam mode DISABLED".to_string(),
        ),
        SelinuxState::Unknown => (
            Verdict::Unknown,
            Confidence::Low,
            "Status SELinux tidak dapat ditentukan (UNKNOWN)".to_string(),
        ),
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("state".to_string(), json!(state.as_str()));
    evidence.insert("source".to_string(), json!(source));

    let check = DiagnosticCheck {
        check_id: "selinux_detection".to_string(),
        check_name: "Deteksi Status SELinux".to_string(),
        status,
        summary,
        evidence,
        error_details: err_details,
        timestamp_epoch_secs: now_epoch_secs(),
        confidence,
        permission_limitations: limitations,
    };

    (state, check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_selinux_classification() {
        assert_eq!(parse_enforce_file("1\n"), SelinuxState::Enforcing);
        assert_eq!(parse_enforce_file("0"), SelinuxState::Permissive);
        assert_eq!(
            parse_getenforce_output("Disabled\n"),
            SelinuxState::Disabled
        );
        assert_eq!(parse_getenforce_output("invalid"), SelinuxState::Unknown);
    }
}
