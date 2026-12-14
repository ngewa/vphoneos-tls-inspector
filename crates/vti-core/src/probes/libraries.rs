//! Probe inventaris library native (Phase 1 Read-Only).
//! Target awal: libsscronet.so, libttboringssl.so, libmetasec_ml.so, libpglarmor.so, libttmverify.so.
//! Membedakan FILE_FOUND, MAPPING_OBSERVED, LOAD_STATUS_UNKNOWN, dan ACCESS_DENIED.

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::VtiError;
use crate::models::{
    Confidence, DiagnosticCheck, LibraryInventoryItem, LibraryLoadStatus, ProcessObserverResult,
    Verdict,
};
use crate::sys::{now_epoch_secs, read_lines_bounded, sha256_file_bounded, CancelToken};

pub const TARGET_LIBRARIES: &[&str] = &[
    "libsscronet.so",
    "libttboringssl.so",
    "libmetasec_ml.so",
    "libpglarmor.so",
    "libttmverify.so",
];

pub fn extract_so_paths(lines: &[String], max_unique: usize) -> Vec<String> {
    let mut set = BTreeSet::new();
    for line in lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 6 {
            let path = parts[5..].join(" ");
            if path.ends_with(".so") && !path.starts_with('[') {
                set.insert(path);
                if set.len() >= max_unique {
                    break;
                }
            }
        }
    }
    set.into_iter().collect()
}

pub fn classify_target_status(
    observed_pids: &[u32],
    file_exists_on_disk: bool,
    had_access_denied: bool,
) -> LibraryLoadStatus {
    if !observed_pids.is_empty() {
        LibraryLoadStatus::MappingObserved
    } else if file_exists_on_disk {
        LibraryLoadStatus::FileFound
    } else if had_access_denied {
        LibraryLoadStatus::AccessDenied
    } else {
        LibraryLoadStatus::LoadStatusUnknown
    }
}

pub fn collect(
    procs: &ProcessObserverResult,
    max_maps: usize,
    target_pkg: Option<&str>,
    cancel: &CancelToken,
) -> Result<(Vec<LibraryInventoryItem>, DiagnosticCheck), VtiError> {
    cancel.check()?;

    let mut pids: Vec<u32> = vec![std::process::id()];
    for p in &procs.processes {
        if p.pid == std::process::id() {
            continue;
        }
        if let Some(filter) = target_pkg {
            if !p.name.contains(filter) {
                continue;
            }
        }
        pids.push(p.pid);
        if pids.len() >= 24 {
            break;
        }
    }

    let mut mapped_by_lib_name: BTreeMap<String, (Option<String>, Vec<u32>)> = BTreeMap::new();
    let mut maps_denied = 0usize;
    let mut maps_ok = 0usize;

    for pid in &pids {
        cancel.check()?;
        let path = Path::new("/proc").join(pid.to_string()).join("maps");
        match read_lines_bounded(&path, max_maps.max(128)) {
            Ok(lines) => {
                maps_ok += 1;
                for so_path in extract_so_paths(&lines, max_maps) {
                    let fname = so_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&so_path)
                        .to_string();
                    let entry = mapped_by_lib_name
                        .entry(fname)
                        .or_insert_with(|| (Some(so_path.clone()), Vec::new()));
                    if !entry.1.contains(pid) {
                        entry.1.push(*pid);
                    }
                }
            }
            Err(VtiError::PermissionDenied(_)) => {
                maps_denied += 1;
            }
            Err(_) => {}
        }
    }

    let mut inventory = Vec::new();
    for target in TARGET_LIBRARIES {
        if let Some((path_opt, pids_found)) = mapped_by_lib_name.get(*target) {
            let sha = path_opt
                .as_deref()
                .and_then(|p| sha256_file_bounded(Path::new(p), 32 * 1024 * 1024).ok());
            inventory.push(LibraryInventoryItem {
                name: (*target).to_string(),
                path: path_opt.clone(),
                load_status: LibraryLoadStatus::MappingObserved,
                observed_in_pids: pids_found.clone(),
                sha256: sha,
                note: Some("Mapping terobservasi di /proc/<pid>/maps".to_string()),
            });
        } else {
            let status = classify_target_status(&[], false, maps_denied > 0);
            let note = match status {
                LibraryLoadStatus::AccessDenied => {
                    "Sebagian /proc/<pid>/maps ditolak izin sehingga status pemuatan tidak dapat dipastikan"
                }
                _ => "Mapping tidak terobservasi pada proses yang dapat diakses",
            };
            inventory.push(LibraryInventoryItem {
                name: (*target).to_string(),
                path: None,
                load_status: status,
                observed_in_pids: Vec::new(),
                sha256: None,
                note: Some(note.to_string()),
            });
        }
    }

    let observed_targets = inventory
        .iter()
        .filter(|i| i.load_status == LibraryLoadStatus::MappingObserved)
        .count();

    let mut limitations = Vec::new();
    if maps_denied > 0 {
        limitations.push(format!(
            "{} berkas /proc/<pid>/maps ditolak oleh izin proses",
            maps_denied
        ));
    }

    let (status, confidence, summary) = if maps_ok > 0 {
        (
            Verdict::Pass,
            if maps_denied == 0 {
                Confidence::High
            } else {
                Confidence::Medium
            },
            format!(
                "{} proses dipindai (/proc/<pid>/maps), {} dari {} library target terobservasi mapping-nya",
                maps_ok,
                observed_targets,
                TARGET_LIBRARIES.len()
            ),
        )
    } else {
        (
            Verdict::Unknown,
            Confidence::Low,
            "Tidak ada /proc/<pid>/maps yang dapat dibaca".to_string(),
        )
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("maps_scanned_ok".to_string(), json!(maps_ok));
    evidence.insert("maps_permission_denied".to_string(), json!(maps_denied));
    evidence.insert("target_libraries_checked".to_string(), json!(TARGET_LIBRARIES));

    let check = DiagnosticCheck {
        check_id: "native_library_inventory".to_string(),
        check_name: "Inventaris Library Native (Read-Only)".to_string(),
        status,
        summary,
        evidence,
        error_details: None,
        timestamp_epoch_secs: now_epoch_secs(),
        confidence,
        permission_limitations: limitations,
    };

    Ok((inventory, check))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_library_inventory_classification() {
        assert_eq!(
            classify_target_status(&[123], true, false),
            LibraryLoadStatus::MappingObserved
        );
        assert_eq!(
            classify_target_status(&[], true, false),
            LibraryLoadStatus::FileFound
        );
        assert_eq!(
            classify_target_status(&[], false, true),
            LibraryLoadStatus::AccessDenied
        );
        assert_eq!(
            classify_target_status(&[], false, false),
            LibraryLoadStatus::LoadStatusUnknown
        );
    }
}
