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
    Confidence, DiagnosticCheck, EvidenceCategory, LibraryClassification, LibraryInventoryItem,
    LibraryLoadStatus, MapsScanMetadata, ObserverAccessStatus, ProcessLibraryAttribution,
    ProcessObserverResult, ScanCompletion, Verdict,
};
use crate::probes::processes::{parse_cmdline, read_proc_start_time, verify_pid_not_reused};
use crate::sys::{now_epoch_secs, observe_file_bounded, sha256_file_bounded, CancelToken};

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
    pub mapping_counts: BTreeMap<String, usize>,
    pub deleted_paths: BTreeSet<String>,
    pub metadata: MapsScanMetadata,
}

/// Menormalkan path dari `/proc/<pid>/maps` dan mendeteksi penanda ` (deleted)`.
pub fn normalize_so_path(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    let (without_deleted, is_deleted) = if let Some(stripped) = trimmed.strip_suffix("(deleted)") {
        (stripped.trim_end(), true)
    } else {
        (trimmed, false)
    };
    let mut normalized = String::with_capacity(without_deleted.len());
    let mut prev_slash = false;
    for ch in without_deleted.chars() {
        if ch == '/' {
            if !prev_slash {
                normalized.push(ch);
                prev_slash = true;
            }
        } else {
            normalized.push(ch);
            prev_slash = false;
        }
    }
    (normalized, is_deleted)
}

/// Mendeteksi ABI target dari segmen direktori path `.so`.
pub fn detect_abi_from_path(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/lib/arm64-v8a/")
        || lower.contains("/lib/arm64/")
        || lower.contains("/arm64-v8a/")
        || lower.contains("/arm64/")
    {
        Some("arm64-v8a")
    } else if lower.contains("/lib/armeabi-v7a/")
        || lower.contains("/lib/armeabi/")
        || lower.contains("/lib/arm/")
        || lower.contains("/armeabi-v7a/")
    {
        Some("armeabi-v7a")
    } else if lower.contains("/lib/x86_64/") || lower.contains("/x86_64/") {
        Some("x86_64")
    } else if lower.contains("/lib/x86/") || lower.contains("/x86/") {
        Some("x86")
    } else if lower.contains("/lib64/") {
        Some("64-bit")
    } else {
        None
    }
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

/// Batas maksimum byte per baris `/proc/<pid>/maps` untuk mencegah alokasi tak terbatas.
pub const MAX_MAPS_LINE_BYTES: usize = 4096;

/// Membaca satu baris dari `BufRead` dengan batas byte maksimum per baris.
fn read_maps_line_bounded<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    let mut total_consumed = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total_consumed);
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let remaining_cap = max_bytes.saturating_sub(buf.len());
            let copy_len = (nl_pos + 1).min(remaining_cap);
            buf.extend_from_slice(&available[..copy_len]);
            let step = nl_pos + 1;
            reader.consume(step);
            return Ok(total_consumed + step);
        }
        let remaining_cap = max_bytes.saturating_sub(buf.len());
        let copy_len = available.len().min(remaining_cap);
        buf.extend_from_slice(&available[..copy_len]);
        let step = available.len();
        reader.consume(step);
        total_consumed += step;
    }
}

/// Memvalidasi satu baris `/proc/<pid>/maps` dan mengekstrak mapping `.so` dalam satu pass tanpa `Vec`.
pub fn parse_maps_line(line: &str) -> (bool, Option<(String, bool)>) {
    let trimmed = line.trim_end();
    if !is_valid_maps_line(trimmed) {
        return (false, None);
    }
    if !(trimmed.ends_with(".so") || trimmed.ends_with("(deleted)")) {
        return (true, None);
    }

    // Lewati 5 field pertama (<addr> <perms> <offset> <dev> <inode>) secara langsung via indeks byte.
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut idx = 0usize;
    for _ in 0..5 {
        while idx < len && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= len {
            return (true, None);
        }
        while idx < len && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
    }
    while idx < len && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= len {
        return (true, None);
    }

    let raw_path = &trimmed[idx..];
    let (clean, is_deleted) = normalize_so_path(raw_path);
    if clean.ends_with(".so") && !clean.starts_with('[') {
        (true, Some((clean, is_deleted)))
    } else {
        (true, None)
    }
}

/// Mengekstrak path `.so` ternormalisasi beserta status `(deleted)` dari satu baris `/proc/<pid>/maps`.
pub fn extract_so_mapping_from_line(line: &str) -> Option<(String, bool)> {
    parse_maps_line(line).1
}

/// Mengekstrak path file `.so` dari satu baris `/proc/<pid>/maps` bila valid.
pub fn extract_so_path_from_line(line: &str) -> Option<String> {
    extract_so_mapping_from_line(line).map(|(p, _)| p)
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
    let cmd_obs = observe_file_bounded(&base.join("cmdline"), 512, true);
    let cmd = cmd_obs.value.as_deref().and_then(parse_cmdline);

    let observed = if cmd.is_some() {
        cmd
    } else {
        let comm_obs = observe_file_bounded(&base.join("comm"), 128, true);
        comm_obs
            .value
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    observed
        .as_deref()
        .map(|name| matches_process_identity(Some(name), target_pkg))
}

/// Mengaplikasikan hasil verifikasi *PID reuse* (perbandingan `starttime` sebelum dan sesudah) ke `AdaptiveMapsResult`.
pub fn apply_pid_reuse_guard(
    mut res: AdaptiveMapsResult,
    pid_reused: Option<bool>,
    post_status: ObserverAccessStatus,
) -> AdaptiveMapsResult {
    res.metadata.pid_reused = pid_reused;
    if pid_reused == Some(true) {
        res.so_paths.clear();
        res.mapping_counts.clear();
        res.deleted_paths.clear();
        res.metadata.process_identity_verified = Some(false);
        res.metadata.completion = ScanCompletion::ProcessDisappeared;
        res.metadata.read_error =
            Some("PID reuse terdeteksi selama pemindaian /proc/<pid>/maps".to_string());
    } else if post_status == ObserverAccessStatus::ProcessDisappeared
        && res.metadata.completion == ScanCompletion::Eof
    {
        res.so_paths.clear();
        res.mapping_counts.clear();
        res.deleted_paths.clear();
        res.metadata.process_identity_verified = Some(false);
        res.metadata.completion = ScanCompletion::ProcessDisappeared;
        res.metadata.read_error =
            Some("Proses menghilang sebelum verifikasi pasca-baca selesai".to_string());
    }
    res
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
    let mut mapping_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut deleted_paths: BTreeSet<String> = BTreeSet::new();
    let mut raw_buf: Vec<u8> = Vec::with_capacity(256);

    loop {
        cancel.check()?;
        raw_buf.clear();
        match read_maps_line_bounded(&mut reader, &mut raw_buf, MAX_MAPS_LINE_BYTES) {
            Ok(0) => {
                // EOF terkonfirmasi.
                let completion = if scanned_lines > 0 && valid_lines == 0 {
                    ScanCompletion::InvalidData
                } else {
                    ScanCompletion::Eof
                };
                return Ok(AdaptiveMapsResult {
                    so_paths: mapping_counts.keys().cloned().collect(),
                    mapping_counts,
                    deleted_paths,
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
                        pid_reused: None,
                    },
                });
            }
            Ok(_) => {
                scanned_lines += 1;
                let line_str = String::from_utf8_lossy(&raw_buf);
                let trimmed = line_str.trim_end_matches(&['\r', '\n'][..]);
                let (is_valid, maybe_so) = parse_maps_line(trimmed);
                if is_valid {
                    valid_lines += 1;
                    if let Some((so, is_deleted)) = maybe_so {
                        if is_deleted {
                            deleted_paths.insert(so.clone());
                        }
                        *mapping_counts.entry(so).or_insert(0) += 1;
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
                            so_paths: mapping_counts.keys().cloned().collect(),
                            mapping_counts,
                            deleted_paths,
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
                                pid_reused: None,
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
                    so_paths: mapping_counts.keys().cloned().collect(),
                    mapping_counts,
                    deleted_paths,
                    metadata: MapsScanMetadata {
                        total_lines: None,
                        scanned_lines,
                        truncated: true,
                        scan_limit: current_limit,
                        completion,
                        read_error: Some(err.to_string()),
                        process_identity_verified,
                        pid_reused: None,
                    },
                });
            }
        }
    }
}

/// Membuka dan memindai `/proc/<pid>/maps` secara adaptif dan read-only dengan penjagaan *PID reuse*.
pub fn scan_pid_maps_adaptive(
    pid: u32,
    initial_limit: usize,
    hard_cap: usize,
    target_pkg: Option<&str>,
    cancel: &CancelToken,
) -> Result<AdaptiveMapsResult, VtiError> {
    let start_time_before = read_proc_start_time(pid).value;
    let identity_verified = verify_process_identity(pid, target_pkg);
    let path = Path::new("/proc").join(pid.to_string()).join("maps");
    let res = match File::open(&path) {
        Ok(file) => scan_maps_reader(
            BufReader::new(file),
            initial_limit,
            hard_cap,
            identity_verified,
            cancel,
        )?,
        Err(e) => {
            let err = VtiError::from_io(&path.display().to_string(), e);
            let completion = match err {
                VtiError::PermissionDenied(_) => ScanCompletion::PermissionDenied,
                VtiError::NotFound(_) => ScanCompletion::ProcessDisappeared,
                _ => ScanCompletion::ReadError,
            };
            AdaptiveMapsResult {
                so_paths: Vec::new(),
                mapping_counts: BTreeMap::new(),
                deleted_paths: BTreeSet::new(),
                metadata: MapsScanMetadata {
                    total_lines: None,
                    scanned_lines: 0,
                    truncated: false,
                    scan_limit: initial_limit.max(1).min(hard_cap.max(1)),
                    completion,
                    read_error: Some(err.to_string()),
                    process_identity_verified: identity_verified,
                    pid_reused: None,
                },
            }
        }
    };

    let (pid_reused, post_status) = if start_time_before.is_some() {
        verify_pid_not_reused(pid, start_time_before)
    } else {
        (None, ObserverAccessStatus::UnknownError)
    };
    Ok(apply_pid_reuse_guard(res, pid_reused, post_status))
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

/// Memetakan hasil pemindaian menjadi kategori bukti eksplisit (Phase 2C).
pub fn classify_evidence_category(
    mapping_observed: bool,
    completion: ScanCompletion,
    identity_verified: bool,
) -> EvidenceCategory {
    if mapping_observed {
        EvidenceCategory::MappingObserved
    } else if !identity_verified {
        match completion {
            ScanCompletion::PermissionDenied => EvidenceCategory::PermissionDenied,
            ScanCompletion::InvalidData => EvidenceCategory::InvalidMappingEntry,
            _ => EvidenceCategory::ProcessIdentityUnverified,
        }
    } else {
        match completion {
            ScanCompletion::Eof => EvidenceCategory::CompleteScanAbsence,
            ScanCompletion::SafetyLimit => EvidenceCategory::PartialScan,
            ScanCompletion::PermissionDenied => EvidenceCategory::PermissionDenied,
            ScanCompletion::InvalidData => EvidenceCategory::InvalidMappingEntry,
            ScanCompletion::ProcessDisappeared | ScanCompletion::ReadError => {
                EvidenceCategory::PartialScan
            }
        }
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

struct AggregatedLibEvidence {
    primary_path: Option<String>,
    observed_paths: BTreeSet<String>,
    mapping_count: usize,
    detected_abis: BTreeSet<String>,
    has_deleted: bool,
    pids: Vec<u32>,
    attributions: BTreeMap<u32, ProcessLibraryAttribution>,
}

/// Mengumpulkan inventaris library native dengan daftar target default.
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
    let defaults: Vec<String> = TARGET_LIBRARIES.iter().map(|s| (*s).to_string()).collect();
    collect_with_targets(
        procs,
        initial_limit,
        hard_cap,
        target_pkg,
        &defaults,
        cancel,
    )
}

/// Mengumpulkan inventaris library native dengan daftar library target yang dapat dikonfigurasi (Phase 2C).
pub fn collect_with_targets(
    procs: &ProcessObserverResult,
    initial_limit: usize,
    hard_cap: usize,
    target_pkg: Option<&str>,
    target_libraries: &[String],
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

    let effective_targets: Vec<String> = if target_libraries.is_empty() {
        TARGET_LIBRARIES.iter().map(|s| (*s).to_string()).collect()
    } else {
        target_libraries
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };

    let mut pid_names: BTreeMap<u32, String> = BTreeMap::new();
    let mut pids: Vec<u32> = Vec::new();
    for p in &procs.processes {
        pid_names.insert(p.pid, p.name.clone());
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
    if target_pkg.is_none() {
        let self_pid = std::process::id();
        pid_names
            .entry(self_pid)
            .or_insert_with(|| "vti-self".to_string());
        pids.insert(0, self_pid);
    }

    let mut mapped_by_lib_name: BTreeMap<String, AggregatedLibEvidence> = BTreeMap::new();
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
                let proc_name = pid_names
                    .get(pid)
                    .cloned()
                    .unwrap_or_else(|| format!("pid:{}", pid));

                for so_path in res.so_paths {
                    let fname = so_path.rsplit('/').next().unwrap_or(&so_path).to_string();
                    let count = res.mapping_counts.get(&so_path).copied().unwrap_or(1);
                    let is_deleted = res.deleted_paths.contains(&so_path);
                    let abi = detect_abi_from_path(&so_path).map(str::to_string);

                    let entry =
                        mapped_by_lib_name
                            .entry(fname)
                            .or_insert_with(|| AggregatedLibEvidence {
                                primary_path: if is_deleted {
                                    None
                                } else {
                                    Some(so_path.clone())
                                },
                                observed_paths: BTreeSet::new(),
                                mapping_count: 0,
                                detected_abis: BTreeSet::new(),
                                has_deleted: false,
                                pids: Vec::new(),
                                attributions: BTreeMap::new(),
                            });

                    if entry.primary_path.is_none() && !is_deleted {
                        entry.primary_path = Some(so_path.clone());
                    }
                    if entry.primary_path.is_none() {
                        entry.primary_path = Some(so_path.clone());
                    }
                    entry.observed_paths.insert(so_path.clone());
                    entry.mapping_count = entry.mapping_count.saturating_add(count);
                    if let Some(ref a) = abi {
                        entry.detected_abis.insert(a.clone());
                    }
                    entry.has_deleted = entry.has_deleted || is_deleted;
                    if !entry.pids.contains(pid) {
                        entry.pids.push(*pid);
                    }

                    let attr = entry.attributions.entry(*pid).or_insert_with(|| {
                        ProcessLibraryAttribution {
                            pid: *pid,
                            process_name: proc_name.clone(),
                            mapping_count: 0,
                            paths: Vec::new(),
                            detected_abis: Vec::new(),
                            has_deleted_mapping: false,
                        }
                    });
                    attr.mapping_count = attr.mapping_count.saturating_add(count);
                    if !attr.paths.contains(&so_path) {
                        attr.paths.push(so_path);
                    }
                    if let Some(a) = abi {
                        if !attr.detected_abis.contains(&a) {
                            attr.detected_abis.push(a);
                        }
                    }
                    attr.has_deleted_mapping = attr.has_deleted_mapping || is_deleted;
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

    let target_missing = target_pkg.is_some() && pids.is_empty();
    let effective_completion =
        primary_meta
            .as_ref()
            .map(|m| m.completion)
            .unwrap_or(if target_missing {
                ScanCompletion::ProcessDisappeared
            } else {
                ScanCompletion::ReadError
            });
    let effective_identity = primary_meta
        .as_ref()
        .and_then(|m| m.process_identity_verified)
        .unwrap_or(false)
        && (target_pkg.is_none() || pids.iter().any(|p| *p != std::process::id()));

    let mut inventory = Vec::new();
    for target in &effective_targets {
        if let Some(agg) = mapped_by_lib_name.get(target) {
            let sha = agg
                .primary_path
                .as_deref()
                .filter(|_| !agg.has_deleted)
                .and_then(|p| sha256_file_bounded(Path::new(p), 32 * 1024 * 1024).ok());
            let detected_abi = if agg.detected_abis.is_empty() {
                None
            } else {
                Some(
                    agg.detected_abis
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                )
            };
            let explanation = format!(
                "Keyakinan TINGGI: {} mapping terobservasi pada {} proses (kategori {})",
                agg.mapping_count,
                agg.pids.len(),
                EvidenceCategory::MappingObserved.as_str()
            );
            let note = if agg.has_deleted {
                "Mapping terobservasi di /proc/<pid>/maps (termasuk entri (deleted))"
            } else {
                "Mapping terobservasi di /proc/<pid>/maps"
            };
            inventory.push(LibraryInventoryItem {
                name: target.clone(),
                path: agg.primary_path.clone(),
                load_status: LibraryLoadStatus::MappingObserved,
                classification: LibraryClassification::Loaded,
                observed_in_pids: agg.pids.clone(),
                sha256: sha,
                note: Some(note.to_string()),
                evidence_category: EvidenceCategory::MappingObserved,
                mapping_count: agg.mapping_count,
                observed_paths: agg.observed_paths.iter().cloned().collect(),
                detected_abi,
                is_deleted_mapping: agg.has_deleted,
                process_attributions: agg.attributions.values().cloned().collect(),
                confidence_explanation: Some(explanation),
                native_analysis: None,
            });
        } else {
            let classification =
                classify_library_evidence(false, effective_completion, effective_identity);
            let evidence_category =
                classify_evidence_category(false, effective_completion, effective_identity);
            let load_status = classify_target_status(&[], false, maps_denied > 0);
            let (note, explanation) = match classification {
                LibraryClassification::NotLoaded => (
                    "Identitas proses terverifikasi, maps terbaca hingga EOF, tidak ditemukan mapping",
                    format!(
                        "Keyakinan TINGGI: seluruh baris maps terbaca hingga EOF dengan identitas terverifikasi ({})",
                        evidence_category.as_str()
                    ),
                ),
                LibraryClassification::Unknown => match effective_completion {
                    ScanCompletion::SafetyLimit => (
                        "Pemindaian mencapai batas aman sebelum EOF; status tidak dapat dipastikan",
                        format!(
                            "Keyakinan RENDAH: pemindaian terpotong batas aman ({})",
                            evidence_category.as_str()
                        ),
                    ),
                    ScanCompletion::PermissionDenied => (
                        "Akses /proc/<pid>/maps ditolak izin",
                        format!(
                            "Keyakinan RENDAH: izin baca /proc/<pid>/maps ditolak ({})",
                            evidence_category.as_str()
                        ),
                    ),
                    ScanCompletion::ProcessDisappeared => {
                        if target_missing {
                            (
                                "Proses target tidak ditemukan aktif pada saat pemindaian",
                                format!(
                                    "Keyakinan RENDAH: tidak ada PID target aktif ({})",
                                    evidence_category.as_str()
                                ),
                            )
                        } else {
                            (
                                "Proses target menghilang selama pemindaian",
                                format!(
                                    "Keyakinan RENDAH: proses keluar atau PID reuse terdeteksi ({})",
                                    evidence_category.as_str()
                                ),
                            )
                        }
                    }
                    _ => (
                        "Bukti belum mencukupi atau proses target tidak aktif/terverifikasi",
                        format!(
                            "Keyakinan RENDAH: bukti belum lengkap ({})",
                            evidence_category.as_str()
                        ),
                    ),
                },
                LibraryClassification::Loaded => (
                    "Mapping terobservasi",
                    "Keyakinan TINGGI: mapping terobservasi".to_string(),
                ),
            };
            inventory.push(LibraryInventoryItem {
                name: target.clone(),
                path: None,
                load_status,
                classification,
                observed_in_pids: Vec::new(),
                sha256: None,
                note: Some(note.to_string()),
                evidence_category,
                mapping_count: 0,
                observed_paths: Vec::new(),
                detected_abi: None,
                is_deleted_mapping: false,
                process_attributions: Vec::new(),
                confidence_explanation: Some(explanation),
                native_analysis: None,
            });
        }
    }

    // Jika memakai daftar target default, sertakan juga varian Cronet/BoringSSL/SSL/Frida yang
    // terobservasi termuat di memori (mis. `libcronet.128.0.6613.84.so`, `libssl.so.3`, `frida-agent-64.so`).
    let is_default_scan = target_libraries.is_empty()
        || target_libraries == crate::models::default_target_libraries().as_slice();
    if is_default_scan {
        for (fname, agg) in &mapped_by_lib_name {
            if effective_targets.iter().any(|t| t == fname) {
                continue;
            }
            let lower = fname.to_ascii_lowercase();
            let is_variant = lower.contains("cronet")
                || lower.contains("boringssl")
                || lower.starts_with("libssl")
                || lower.starts_with("libcrypto")
                || lower.contains("frida");
            if !is_variant {
                continue;
            }
            let sha = agg
                .primary_path
                .as_deref()
                .filter(|_| !agg.has_deleted)
                .and_then(|p| sha256_file_bounded(Path::new(p), 32 * 1024 * 1024).ok());
            let detected_abi = if agg.detected_abis.is_empty() {
                None
            } else {
                Some(
                    agg.detected_abis
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                )
            };
            let explanation = format!(
                "Keyakinan TINGGI: {} mapping varian Cronet/TLS/Frida terobservasi pada {} proses ({})",
                agg.mapping_count,
                agg.pids.len(),
                EvidenceCategory::MappingObserved.as_str()
            );
            inventory.push(LibraryInventoryItem {
                name: fname.clone(),
                path: agg.primary_path.clone(),
                load_status: LibraryLoadStatus::MappingObserved,
                classification: LibraryClassification::Loaded,
                observed_in_pids: agg.pids.clone(),
                sha256: sha,
                note: Some("Varian library Cronet/BoringSSL/Frida terdeteksi dinamis".to_string()),
                evidence_category: EvidenceCategory::MappingObserved,
                mapping_count: agg.mapping_count,
                observed_paths: agg.observed_paths.iter().cloned().collect(),
                detected_abi,
                is_deleted_mapping: agg.has_deleted,
                process_attributions: agg.attributions.values().cloned().collect(),
                confidence_explanation: Some(explanation),
                native_analysis: None,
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

    let (status, confidence, summary, conf_reason) = if maps_ok > 0 {
        let incomplete = primary_meta
            .as_ref()
            .map(|m| m.completion != ScanCompletion::Eof)
            .unwrap_or(true);
        let conf = if maps_denied == 0 && !incomplete {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let reason = if conf == Confidence::High {
            format!(
                "Seluruh {} proses dipindai lengkap hingga EOF tanpa penolakan izin",
                maps_ok
            )
        } else {
            format!(
                "Terdapat keterbatasan pemindaian (completion={}, maps_denied={})",
                effective_completion.as_str(),
                maps_denied
            )
        };
        (
            if incomplete {
                Verdict::Warn
            } else {
                Verdict::Pass
            },
            conf,
            format!(
                "{} proses dipindai (completion={}), {} dari {} library target LOADED",
                maps_ok,
                effective_completion.as_str(),
                observed_targets,
                effective_targets.len()
            ),
            reason,
        )
    } else if let Some(pkg) = target_pkg.filter(|_| target_missing) {
        (
            Verdict::Unknown,
            Confidence::Low,
            format!(
                "Proses target '{}' tidak ditemukan aktif saat pemindaian",
                pkg
            ),
            "Proses target tidak aktif pada saat pemindaian sehingga maps tidak tersedia"
                .to_string(),
        )
    } else {
        (
            Verdict::Unknown,
            Confidence::Low,
            "Tidak ada /proc/<pid>/maps yang dapat dibaca".to_string(),
            "Semua pembacaan /proc/<pid>/maps gagal atau ditolak izin".to_string(),
        )
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("maps_scanned_ok".to_string(), json!(maps_ok));
    evidence.insert("maps_permission_denied".to_string(), json!(maps_denied));
    evidence.insert(
        "target_libraries_checked".to_string(),
        json!(effective_targets),
    );
    evidence.insert("confidence_explanation".to_string(), json!(conf_reason));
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

    #[test]
    fn test_13_pid_reuse_guard_invalidates_mappings() {
        let data = make_maps_line(0, Some("libsscronet.so"));
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            64,
            1024,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        let guarded = apply_pid_reuse_guard(res, Some(true), ObserverAccessStatus::AccessGranted);
        assert!(guarded.so_paths.is_empty());
        assert_eq!(guarded.metadata.pid_reused, Some(true));
        assert_eq!(guarded.metadata.process_identity_verified, Some(false));
        assert_eq!(
            guarded.metadata.completion,
            ScanCompletion::ProcessDisappeared
        );
        assert_eq!(
            classify_library_evidence(false, guarded.metadata.completion, false),
            LibraryClassification::Unknown
        );
    }

    #[test]
    fn test_14_process_disappears_before_post_check() {
        let data = make_maps_line(0, Some("libc.so"));
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            64,
            1024,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        let guarded = apply_pid_reuse_guard(res, None, ObserverAccessStatus::ProcessDisappeared);
        assert_eq!(
            guarded.metadata.completion,
            ScanCompletion::ProcessDisappeared
        );
        assert_eq!(guarded.metadata.process_identity_verified, Some(false));
    }

    #[test]
    fn test_15_duplicate_mappings_and_path_normalization() {
        let mut data = String::new();
        // 3 segmen mapping untuk library yang sama, termasuk double-slash
        data.push_str(
            "70000000-70001000 r--p 00000000 03:09 100 /data/app//lib/arm64/libsscronet.so\n",
        );
        data.push_str(
            "70001000-70002000 r-xp 00001000 03:09 100 /data/app/lib/arm64/libsscronet.so\n",
        );
        data.push_str(
            "70002000-70003000 rw-p 00002000 03:09 100 /data/app/lib/arm64/libsscronet.so\n",
        );

        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            64,
            1024,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(
            res.so_paths,
            vec!["/data/app/lib/arm64/libsscronet.so".to_string()]
        );
        assert_eq!(
            res.mapping_counts.get("/data/app/lib/arm64/libsscronet.so"),
            Some(&3)
        );
        assert!(res.deleted_paths.is_empty());
    }

    #[test]
    fn test_16_deleted_mapping_and_abi_detection() {
        let data = "70000000-70001000 r-xp 00000000 03:09 100 /data/local/tmp/lib/arm64/libttboringssl.so (deleted)\n";
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            64,
            1024,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(
            res.so_paths,
            vec!["/data/local/tmp/lib/arm64/libttboringssl.so".to_string()]
        );
        assert!(res
            .deleted_paths
            .contains("/data/local/tmp/lib/arm64/libttboringssl.so"));

        assert_eq!(
            detect_abi_from_path("/data/app/lib/arm64/libfoo.so"),
            Some("arm64-v8a")
        );
        assert_eq!(
            detect_abi_from_path("/data/app/lib/arm/libfoo.so"),
            Some("armeabi-v7a")
        );
        assert_eq!(
            detect_abi_from_path("/data/app/lib/x86_64/libfoo.so"),
            Some("x86_64")
        );
        assert_eq!(
            detect_abi_from_path("/data/app/lib/x86/libfoo.so"),
            Some("x86")
        );
        assert_eq!(
            detect_abi_from_path("/system/lib64/libssl.so"),
            Some("64-bit")
        );
    }

    #[test]
    fn test_17_evidence_categories_all_variants() {
        assert_eq!(
            classify_evidence_category(true, ScanCompletion::Eof, true),
            EvidenceCategory::MappingObserved
        );
        assert_eq!(
            classify_evidence_category(false, ScanCompletion::Eof, true),
            EvidenceCategory::CompleteScanAbsence
        );
        assert_eq!(
            classify_evidence_category(false, ScanCompletion::SafetyLimit, true),
            EvidenceCategory::PartialScan
        );
        assert_eq!(
            classify_evidence_category(false, ScanCompletion::PermissionDenied, false),
            EvidenceCategory::PermissionDenied
        );
        assert_eq!(
            classify_evidence_category(false, ScanCompletion::Eof, false),
            EvidenceCategory::ProcessIdentityUnverified
        );
        assert_eq!(
            classify_evidence_category(false, ScanCompletion::InvalidData, true),
            EvidenceCategory::InvalidMappingEntry
        );
    }

    #[test]
    fn test_18_configurable_target_libraries_on_self() {
        let empty_procs = ProcessObserverResult {
            total_pid_dirs_seen: 0,
            accessible_count: 0,
            permission_denied_count: 0,
            disappeared_count: 0,
            error_count: 0,
            discovery_status: None,
            processes: Vec::new(),
        };
        let custom_targets = vec!["libc.so".to_string(), "lib_tidak_ada_vti.so".to_string()];
        let (inv, _meta, check) = collect_with_targets(
            &empty_procs,
            1024,
            65536,
            None,
            &custom_targets,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(inv.len(), 2);
        assert_eq!(inv[0].name, "libc.so");
        assert_eq!(inv[1].name, "lib_tidak_ada_vti.so");
        assert!(check.evidence.contains_key("confidence_explanation"));
    }

    #[test]
    fn test_19_large_maps_stress_and_long_line_bounded() {
        // 1. Uji stres 10.000 baris maps + target di baris akhir
        let mut data = String::with_capacity(10_000 * 64);
        for i in 0..9_999 {
            data.push_str(&make_maps_line(i, None));
        }
        data.push_str(&make_maps_line(9_999, Some("libsscronet.so")));
        let res = scan_maps_reader(
            BufReader::new(Cursor::new(data)),
            1024,
            65_536,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res.metadata.completion, ScanCompletion::Eof);
        assert_eq!(res.metadata.scanned_lines, 10_000);
        assert_eq!(res.so_paths, vec!["/data/app/lib/arm64/libsscronet.so"]);

        // 2. Uji baris sangat panjang (> MAX_MAPS_LINE_BYTES) agar pembaca tetap terikat memori
        let mut long_line = "70000000-70001000 r-xp 00000000 03:09 100 /data/".to_string();
        long_line.push_str(&"a".repeat(MAX_MAPS_LINE_BYTES * 2));
        long_line.push('\n');
        long_line.push_str(&make_maps_line(1, Some("libttboringssl.so")));

        let res_long = scan_maps_reader(
            BufReader::new(Cursor::new(long_line)),
            64,
            1024,
            Some(true),
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(res_long.metadata.completion, ScanCompletion::Eof);
        assert_eq!(res_long.metadata.scanned_lines, 2);
        assert_eq!(
            res_long.so_paths,
            vec!["/data/app/lib/arm64/libttboringssl.so"]
        );
    }
}
