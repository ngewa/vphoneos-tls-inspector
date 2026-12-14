//! Probe inventaris library native (Phase 1 & Phase 2A — Adaptive Read-Only Scanner).
//! Target awal: libsscronet.so, libttboringssl.so, libmetasec_ml.so, libpglarmor.so, libttmverify.so.
//! Menerapkan pemindaian adaptif `/proc/<pid>/maps`, verifikasi identitas proses,
//! serta klasifikasi berbasis bukti: LOADED, NOT_LOADED, dan UNKNOWN.

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::error::VtiError;
use crate::models::{
    Confidence, DiagnosticCheck, LibraryClassification, LibraryInventoryItem, LibraryLoadStatus,
    MapsScanMetadata, ProcessObserverResult, ScanCompletion, Verdict,
};
use crate::probes::processes::parse_cmdline;
use crate::sys::{now_epoch_secs, read_file_bounded, sha256_file_bounded, CancelToken};

pub const TARGET_LIBRARIES: &[&str] = &[
    "libsscronet.so",
    "libttboringssl.so",
    "libmetasec_ml.so",
    "libpglarmor.so",
    "libttmverify.so",
];

/// Hasil pemindaian adaptif satu sumber `/proc/<pid>/maps`.
#[derive(Debug, Clone)]
pub struct AdaptiveMapsResult {
    pub so_paths: Vec<String>,
    pub metadata: MapsScanMetadata,
}

/// Memeriksa apakah satu baris `/proc/<pid>/maps` memiliki format dasar `<hex>-<hex> <perms>`.
pub fn is_valid_maps_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(range) = parts.next() else {
        return false;
    };
    let Some(perms) = parts.next() else {
        return false;
    };
    let Some((start, end)) = range.split_once('-') else {
        return false;
    };
    !start.is_empty()
        && !end.is_empty()
        && start.chars().all(|c| c.is_ascii_hexdigit())
        && end.chars().all(|c| c.is_ascii_hexdigit())
        && perms.len() >= 4
}

/// Mengekstrak path file `.so` dari satu baris `/proc/<pid>/maps` bila valid.
pub fn extract_so_path_from_line(line: &str) -> Option<String> {
    if !is_valid_maps_line(line) {
        return None;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 6 {
        let path = parts[5..].join(" ");
        if path.ends_with(".so") && !path.starts_with('[') {
            return Some(path);
        }
    }
    None
}

/// Mengekstrak path file `.so` unik dari kumpulan baris `/proc/<pid>/maps`.
pub fn extract_so_paths(lines: &[String], max_unique: usize) -> Vec<String> {
    let mut set = BTreeSet::new();
    for line in lines {
        if let Some(path) = extract_so_path_from_line(line) {
            set.insert(path);
            if set.len() >= max_unique {
                break;
            }
        }
    }
    set.into_iter().collect()
}

/// Memvalidasi kecocokan identitas proses dengan nama paket target.
pub fn matches_process_identity(observed_name: Option<&str>, target_pkg: Option<&str>) -> bool {
    match (observed_name, target_pkg) {
        (Some(obs), Some(pkg)) => !obs.trim().is_empty() && obs.contains(pkg),
        (Some(obs), None) => !obs.trim().is_empty(),
        (None, _) => false,
    }
}

/// Membaca identitas proses saat ini secara langsung dari `/proc/<pid>/cmdline` atau `comm`.
pub fn verify_process_identity(pid: u32, target_pkg: Option<&str>) -> Option<bool> {
    let base = Path::new("/proc").join(pid.to_string());
    let cmd = read_file_bounded(&base.join("cmdline"), 512)
        .ok()
        .and_then(|s| parse_cmdline(&s));
    let comm = read_file_bounded(&base.join("comm"), 128)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let observed = cmd.or(comm);
    observed
        .as_deref()
        .map(|name| matches_process_identity(Some(name), target_pkg))
}

/// Pembaca adaptif streaming untuk `/proc/<pid>/maps` (dapat diuji deterministik dengan `BufRead`).
pub fn scan_maps_reader<R: BufRead>(
    mut reader: R,
    initial_limit: usize,
    hard_cap: usize,
    process_identity_verified: Option<bool>,
    cancel: &CancelToken,
) -> Result<AdaptiveMapsResult, VtiError> {
    let cap = hard_cap.max(1);
    let mut current_limit = initial_limit.max(1).min(cap);
    let mut scanned_lines = 0usize;
    let mut valid_lines = 0usize;
    let mut so_set = BTreeSet::new();
    let mut buf = String::new();

    loop {
        cancel.check()?;
        buf.clear();
        match reader.read_line(&mut buf) {
            Ok(0) => {
                // EOF terkonfirmasi.
                let completion = if scanned_lines > 0 && valid_lines == 0 {
                    ScanCompletion::InvalidData
                } else {
                    ScanCompletion::Eof
                };
                return Ok(AdaptiveMapsResult {
                    so_paths: so_set.into_iter().collect(),
                    metadata: MapsScanMetadata {
                        total_lines: Some(scanned_lines),
                        scanned_lines,
                        truncated: false,
                        scan_limit: current_limit,
                        completion,
                        read_error: if completion == ScanCompletion::InvalidData {
                            Some("Tidak ada baris maps dengan format valid".to_string())
                        } else {
                            None
                        },
                        process_identity_verified,
                    },
                });
            }
            Ok(_) => {
                scanned_lines += 1;
                let trimmed = buf.trim_end_matches(&['\r', '\n'][..]);
                if is_valid_maps_line(trimmed) {
                    valid_lines += 1;
                    if let Some(so) = extract_so_path_from_line(trimmed) {
                        so_set.insert(so);
                    }
                }

                if scanned_lines >= current_limit {
                    if current_limit >= cap {
                        // Cek apakah masih ada data tersisa setelah hard cap (peek 1 byte).
                        let has_more = reader.fill_buf().map(|b| !b.is_empty()).unwrap_or(false);
                        let completion = if has_more {
                            ScanCompletion::SafetyLimit
                        } else if scanned_lines > 0 && valid_lines == 0 {
                            ScanCompletion::InvalidData
                        } else {
                            ScanCompletion::Eof
                        };
                        return Ok(AdaptiveMapsResult {
                            so_paths: so_set.into_iter().collect(),
                            metadata: MapsScanMetadata {
                                total_lines: if has_more { None } else { Some(scanned_lines) },
                                scanned_lines,
                                truncated: has_more,
                                scan_limit: current_limit,
                                completion,
                                read_error: if has_more {
                                    Some(format!(
                                        "Mencapai batas aman keras {} baris sebelum EOF",
                                        cap
                                    ))
                                } else {
                                    None
                                },
                                process_identity_verified,
                            },
                        });
                    }
                    // Ekspansi batas secara progresif (2x) hingga menyentuh hard_cap.
                    current_limit = current_limit.saturating_mul(2).min(cap);
                }
            }
            Err(e) => {
                let err = VtiError::from_io("maps", e);
                let completion = match err {
                    VtiError::PermissionDenied(_) => ScanCompletion::PermissionDenied,
                    VtiError::NotFound(_) => ScanCompletion::ProcessDisappeared,
                    _ => ScanCompletion::ReadError,
                };
                return Ok(AdaptiveMapsResult {
                    so_paths: so_set.into_iter().collect(),
                    metadata: MapsScanMetadata {
                        total_lines: None,
                        scanned_lines,
                        truncated: true,
                        scan_limit: current_limit,
                        completion,
                        read_error: Some(err.to_string()),
                        process_identity_verified,
                    },
                });
            }
        }
    }
}

/// Membuka dan memindai `/proc/<pid>/maps` secara adaptif dan read-only.
pub fn scan_pid_maps_adaptive(
    pid: u32,
    initial_limit: usize,
    hard_cap: usize,
    target_pkg: Option<&str>,
    cancel: &CancelToken,
) -> Result<AdaptiveMapsResult, VtiError> {
    let identity_verified = verify_process_identity(pid, target_pkg);
    let path = Path::new("/proc").join(pid.to_string()).join("maps");
    match File::open(&path) {
        Ok(file) => scan_maps_reader(
            BufReader::new(file),
            initial_limit,
            hard_cap,
            identity_verified,
            cancel,
        ),
        Err(e) => {
            let err = VtiError::from_io(&path.display().to_string(), e);
            let completion = match err {
                VtiError::PermissionDenied(_) => ScanCompletion::PermissionDenied,
                VtiError::NotFound(_) => ScanCompletion::ProcessDisappeared,
                _ => ScanCompletion::ReadError,
            };
            Ok(AdaptiveMapsResult {
                so_paths: Vec::new(),
                metadata: MapsScanMetadata {
                    total_lines: None,
                    scanned_lines: 0,
                    truncated: false,
                    scan_limit: initial_limit.max(1).min(hard_cap.max(1)),
                    completion,
                    read_error: Some(err.to_string()),
                    process_identity_verified: identity_verified,
                },
            })
        }
    }
}

/// Klasifikasi berbasis bukti ketat (Phase 2A):
/// - Positif terobservasi mapping -> `LOADED`
/// - Identitas proses terverifikasi + EOF lengkap + tidak ditemukan -> `NOT_LOADED`
/// - Selain itu (parsial, ditolak izin, proses hilang, malformed) -> `UNKNOWN`
pub fn classify_library_evidence(
    mapping_observed: bool,
    completion: ScanCompletion,
    identity_verified: bool,
) -> LibraryClassification {
    if mapping_observed {
        LibraryClassification::Loaded
    } else if completion == ScanCompletion::Eof && identity_verified {
        LibraryClassification::NotLoaded
    } else {
        LibraryClassification::Unknown
    }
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
    initial_limit: usize,
    hard_cap: usize,
    target_pkg: Option<&str>,
    cancel: &CancelToken,
) -> Result<
    (
        Vec<LibraryInventoryItem>,
        Option<MapsScanMetadata>,
        DiagnosticCheck,
    ),
    VtiError,
> {
    cancel.check()?;

    let mut pids: Vec<u32> = Vec::new();
    for p in &procs.processes {
        if let Some(filter) = target_pkg {
            if !p.name.contains(filter) {
                continue;
            }
        }
        if p.pid != std::process::id() {
            pids.push(p.pid);
        }
        if pids.len() >= 24 {
            break;
        }
    }
    if target_pkg.is_none() || pids.is_empty() {
        pids.insert(0, std::process::id());
    }

    let mut mapped_by_lib_name: BTreeMap<String, (Option<String>, Vec<u32>)> = BTreeMap::new();
    let mut maps_denied = 0usize;
    let mut maps_ok = 0usize;
    let mut primary_meta: Option<MapsScanMetadata> = None;

    for pid in &pids {
        cancel.check()?;
        let res = scan_pid_maps_adaptive(*pid, initial_limit, hard_cap, target_pkg, cancel)?;

        let is_target_pid = target_pkg.is_none() || *pid != std::process::id();
        if is_target_pid {
            match &mut primary_meta {
                None => primary_meta = Some(res.metadata.clone()),
                Some(agg) => {
                    agg.scanned_lines =
                        agg.scanned_lines.saturating_add(res.metadata.scanned_lines);
                    agg.scan_limit = agg.scan_limit.max(res.metadata.scan_limit);
                    agg.truncated = agg.truncated || res.metadata.truncated;
                    agg.total_lines = match (agg.total_lines, res.metadata.total_lines) {
                        (Some(a), Some(b)) => Some(a.saturating_add(b)),
                        _ => None,
                    };
                    if res.metadata.completion != ScanCompletion::Eof {
                        agg.completion = res.metadata.completion;
                        if agg.read_error.is_none() {
                            agg.read_error = res.metadata.read_error.clone();
                        }
                    }
                    agg.process_identity_verified = Some(
                        agg.process_identity_verified.unwrap_or(false)
                            || res.metadata.process_identity_verified.unwrap_or(false),
                    );
                }
            }
        }

        match res.metadata.completion {
            ScanCompletion::Eof | ScanCompletion::SafetyLimit => {
                maps_ok += 1;
                for so_path in res.so_paths {
                    let fname = so_path.rsplit('/').next().unwrap_or(&so_path).to_string();
                    let entry = mapped_by_lib_name
                        .entry(fname)
                        .or_insert_with(|| (Some(so_path.clone()), Vec::new()));
                    if !entry.1.contains(pid) {
                        entry.1.push(*pid);
                    }
                }
            }
            ScanCompletion::PermissionDenied => {
                maps_denied += 1;
            }
            ScanCompletion::ProcessDisappeared
            | ScanCompletion::ReadError
            | ScanCompletion::InvalidData => {}
        }
    }

    let effective_completion = primary_meta
        .as_ref()
        .map(|m| m.completion)
        .unwrap_or(ScanCompletion::ReadError);
    let effective_identity = primary_meta
        .as_ref()
        .and_then(|m| m.process_identity_verified)
        .unwrap_or(false)
        && (target_pkg.is_none() || pids.iter().any(|p| *p != std::process::id()));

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
                classification: LibraryClassification::Loaded,
                observed_in_pids: pids_found.clone(),
                sha256: sha,
                note: Some("Mapping terobservasi di /proc/<pid>/maps".to_string()),
            });
        } else {
            let classification =
                classify_library_evidence(false, effective_completion, effective_identity);
            let load_status = classify_target_status(&[], false, maps_denied > 0);
            let note = match classification {
                LibraryClassification::NotLoaded => {
                    "Identitas proses terverifikasi, maps terbaca hingga EOF, tidak ditemukan mapping"
                }
                LibraryClassification::Unknown => match effective_completion {
                    ScanCompletion::SafetyLimit => {
                        "Pemindaian mencapai batas aman sebelum EOF; status tidak dapat dipastikan"
                    }
                    ScanCompletion::PermissionDenied => {
                        "Akses /proc/<pid>/maps ditolak izin"
                    }
                    ScanCompletion::ProcessDisappeared => {
                        "Proses target menghilang selama pemindaian"
                    }
                    _ => "Bukti belum mencukupi atau proses target tidak aktif/terverifikasi",
                },
                LibraryClassification::Loaded => "Mapping terobservasi",
            };
            inventory.push(LibraryInventoryItem {
                name: (*target).to_string(),
                path: None,
                load_status,
                classification,
                observed_in_pids: Vec::new(),
                sha256: None,
                note: Some(note.to_string()),
            });
        }
    }

    let observed_targets = inventory
        .iter()
        .filter(|i| i.classification == LibraryClassification::Loaded)
        .count();

    let mut limitations = Vec::new();
    if maps_denied > 0 {
        limitations.push(format!(
            "{} berkas /proc/<pid>/maps ditolak oleh izin proses",
            maps_denied
        ));
    }
    if let Some(ref meta) = primary_meta {
        if meta.completion == ScanCompletion::SafetyLimit {
            limitations.push(format!(
                "Pemindaian mencapai batas keras {} baris sebelum EOF",
                meta.scan_limit
            ));
        }
    }

    let (status, confidence, summary) = if maps_ok > 0 {
        let incomplete = primary_meta
            .as_ref()
            .map(|m| m.completion != ScanCompletion::Eof)
            .unwrap_or(true);
        (
            if incomplete {
                Verdict::Warn
            } else {
                Verdict::Pass
            },
            if maps_denied == 0 && !incomplete {
                Confidence::High
            } else {
                Confidence::Medium
            },
            format!(
                "{} proses dipindai (completion={}), {} dari {} library target LOADED",
                maps_ok,
                effective_completion.as_str(),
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
    evidence.insert(
        "target_libraries_checked".to_string(),
        json!(TARGET_LIBRARIES),
    );
    if let Some(ref meta) = primary_meta {
        evidence.insert("maps_scan_metadata".to_string(), json!(meta));
    }

    let check = DiagnosticCheck {
        check_id: "native_library_inventory".to_string(),
        check_name: "Inventaris Library Native (Read-Only)".to_string(),
        status,
        summary,
        evidence,
        error_details: primary_meta.as_ref().and_then(|m| m.read_error.clone()),
        timestamp_epoch_secs: now_epoch_secs(),
        confidence,
        permission_limitations: limitations,
    };

    Ok((inventory, primary_meta, check))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor, Read};

    fn make_maps_line(idx: usize, so_name: Option<&str>) -> String {
        let addr = 0x70000000usize + idx * 0x1000;
        match so_name {
            Some(name) => format!(
                "{:x}-{:x} r-xp 00000000 03:09 100 /data/app/lib/arm64/{}\n",
                addr,
                addr + 0x1000,
                name
            ),
            None => format!(
                "{:x}-{:x} rw-p 00000000 00:00 0 [anon:test_{}]\n",
                addr,
                addr + 0x1000,
                idx
            ),
        }
    }

    struct FailingReader {
        err_kind: io::ErrorKind,
    }
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(self.err_kind, "simulated error"))
        }
    }

    #[test]
    fn test_01_mapping_found_in_first_chunk() {
        let data = make_maps_line(0, Some("libsscronet.so"));
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            64,
            1024,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::Eof);
        assert_eq!(res.so_paths, vec!["/data/app/lib/arm64/libsscronet.so"]);
        assert_eq!(
            classify_library_evidence(true, res.metadata.completion, true),
            LibraryClassification::Loaded
        );
    }

    #[test]
    fn test_02_mapping_found_after_initial_scan_limit() {
        let mut data = String::new();
        for i in 0..80 {
            data.push_str(&make_maps_line(i, None));
        }
        data.push_str(&make_maps_line(80, Some("libttboringssl.so")));
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            32,
            256,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::Eof);
        assert_eq!(res.metadata.scanned_lines, 81);
        assert_eq!(res.so_paths, vec!["/data/app/lib/arm64/libttboringssl.so"]);
    }

    #[test]
    fn test_03_complete_eof_no_matching_mapping_gives_not_loaded() {
        let data = make_maps_line(0, Some("libc.so"));
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            32,
            128,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::Eof);
        assert!(!res.metadata.truncated);
        assert_eq!(
            classify_library_evidence(false, res.metadata.completion, true),
            LibraryClassification::NotLoaded
        );
    }

    #[test]
    fn test_04_safety_cap_reached_before_eof_gives_unknown() {
        let mut data = String::new();
        for i in 0..100 {
            data.push_str(&make_maps_line(i, None));
        }
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            16,
            64,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::SafetyLimit);
        assert!(res.metadata.truncated);
        assert_eq!(res.metadata.total_lines, None);
        assert_eq!(
            classify_library_evidence(false, res.metadata.completion, true),
            LibraryClassification::Unknown
        );
    }

    #[test]
    fn test_05_permission_denied() {
        let reader = BufReader::new(FailingReader {
            err_kind: io::ErrorKind::PermissionDenied,
        });
        let res = scan_maps_reader(reader, 32, 128, Some(false), &CancelToken::new()).unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::PermissionDenied);
        assert_eq!(
            classify_library_evidence(false, res.metadata.completion, false),
            LibraryClassification::Unknown
        );
    }

    #[test]
    fn test_06_process_disappears_during_scanning() {
        let reader = BufReader::new(FailingReader {
            err_kind: io::ErrorKind::NotFound,
        });
        let res = scan_maps_reader(reader, 32, 128, Some(true), &CancelToken::new()).unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::ProcessDisappeared);
        assert_eq!(
            classify_library_evidence(false, res.metadata.completion, true),
            LibraryClassification::Unknown
        );
    }

    #[test]
    fn test_07_empty_maps_file() {
        let res = scan_maps_reader(
            BufReader::new(Cursor::new("")),
            32,
            128,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::Eof);
        assert_eq!(res.metadata.total_lines, Some(0));
        assert_eq!(res.metadata.scanned_lines, 0);
    }

    #[test]
    fn test_08_malformed_maps_entries() {
        let res = scan_maps_reader(
            BufReader::new(Cursor::new("not_a_valid_maps_line\nanother_bad_line\n")),
            32,
            128,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::InvalidData);
        assert_eq!(
            classify_library_evidence(false, res.metadata.completion, true),
            LibraryClassification::Unknown
        );
    }

    #[test]
    fn test_09_adaptive_expansion_reaches_eof() {
        let mut data = String::new();
        for i in 0..70 {
            data.push_str(&make_maps_line(i, None));
        }
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            16,
            256,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::Eof);
        assert_eq!(res.metadata.scan_limit, 128);
        assert_eq!(res.metadata.total_lines, Some(70));
    }

    #[test]
    fn test_10_adaptive_expansion_reaches_safety_cap() {
        let mut data = String::new();
        for i in 0..150 {
            data.push_str(&make_maps_line(i, None));
        }
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            16,
            100,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::SafetyLimit);
        assert_eq!(res.metadata.scan_limit, 100);
        assert_eq!(res.metadata.scanned_lines, 100);
    }

    #[test]
    fn test_11_process_identity_mismatch() {
        assert!(!matches_process_identity(
            Some("com.other.app"),
            Some("com.worldance.drama")
        ));
        assert!(matches_process_identity(
            Some("com.worldance.drama"),
            Some("com.worldance.drama")
        ));
        assert_eq!(
            classify_library_evidence(false, ScanCompletion::Eof, false),
            LibraryClassification::Unknown
        );
    }

    #[test]
    fn test_12_legacy_classify_target_status_preserved() {
        assert_eq!(
            classify_target_status(&[123], true, false),
            LibraryLoadStatus::MappingObserved
        );
        assert_eq!(
            classify_target_status(&[], false, true),
            LibraryLoadStatus::AccessDenied
        );
    }
}
