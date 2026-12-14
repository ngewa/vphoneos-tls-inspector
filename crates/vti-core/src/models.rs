//! Model data diagnostik bersama untuk CLI dan Android GUI (vti-core).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Mode izin eksekusi inspeksi (selalu read-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionMode {
    Standard,
    Elevated,
}

/// Verdict pemeriksaan diagnostik.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
    Unknown,
    Skipped,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Warn => "WARN",
            Verdict::Fail => "FAIL",
            Verdict::Unknown => "UNKNOWN",
            Verdict::Skipped => "SKIPPED",
        }
    }
}

/// Tingkat keyakinan bukti pemeriksaan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// Status SELinux yang terdeteksi secara read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SelinuxState {
    Enforcing,
    Permissive,
    Disabled,
    Unknown,
}

impl SelinuxState {
    pub fn as_str(&self) -> &'static str {
        match self {
            SelinuxState::Enforcing => "ENFORCING",
            SelinuxState::Permissive => "PERMISSIVE",
            SelinuxState::Disabled => "DISABLED",
            SelinuxState::Unknown => "UNKNOWN",
        }
    }
}

/// Status pemuatan library native tanpa klaim sepihak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LibraryLoadStatus {
    FileFound,
    MappingObserved,
    LoadStatusUnknown,
    AccessDenied,
}

/// Informasi lingkungan sistem Android/VPhoneOS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvironmentInfo {
    pub android_api_level: String,
    pub android_release: String,
    pub device_manufacturer: String,
    pub device_model: String,
    pub build_fingerprint: String,
    pub kernel_version: String,
    pub cpu_architecture: String,
    pub abi: String,
    pub abi_list: String,
    pub cpu_core_count: Option<usize>,
    pub mem_total_kib: Option<u64>,
    pub mem_available_kib: Option<u64>,
    pub storage_path: String,
    pub storage_total_kib: Option<u64>,
    pub storage_available_kib: Option<u64>,
    pub process_architecture: String,
}

/// Informasi status root read-only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootInfo {
    pub permission_mode: PermissionMode,
    pub real_uid: Option<u32>,
    pub effective_uid: Option<u32>,
    pub su_paths_found: Vec<String>,
    pub privileged_readonly_possible: bool,
}

/// Metadata satu proses yang terobservasi.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub uid: Option<u32>,
    pub accessible: bool,
}

/// Ringkasan observasi proses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessObserverResult {
    pub total_pid_dirs_seen: usize,
    pub accessible_count: usize,
    pub permission_denied_count: usize,
    pub processes: Vec<ProcessEntry>,
}

/// Klasifikasi bukti pemuatan library native (Phase 2A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LibraryClassification {
    Loaded,
    NotLoaded,
    Unknown,
}

impl LibraryClassification {
    pub fn as_str(&self) -> &'static str {
        match self {
            LibraryClassification::Loaded => "LOADED",
            LibraryClassification::NotLoaded => "NOT_LOADED",
            LibraryClassification::Unknown => "UNKNOWN",
        }
    }
}

/// Status kelengkapan pemindaian `/proc/<pid>/maps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScanCompletion {
    Eof,
    SafetyLimit,
    PermissionDenied,
    ProcessDisappeared,
    ReadError,
    InvalidData,
}

impl ScanCompletion {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanCompletion::Eof => "EOF",
            ScanCompletion::SafetyLimit => "SAFETY_LIMIT",
            ScanCompletion::PermissionDenied => "PERMISSION_DENIED",
            ScanCompletion::ProcessDisappeared => "PROCESS_DISAPPEARED",
            ScanCompletion::ReadError => "READ_ERROR",
            ScanCompletion::InvalidData => "INVALID_DATA",
        }
    }
}

/// Metadata kelengkapan pemindaian `/proc/<pid>/maps` (Phase 2A).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MapsScanMetadata {
    pub total_lines: Option<usize>,
    pub scanned_lines: usize,
    pub truncated: bool,
    pub scan_limit: usize,
    pub completion: ScanCompletion,
    pub read_error: Option<String>,
    pub process_identity_verified: Option<bool>,
}

/// Item inventaris library native.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LibraryInventoryItem {
    pub name: String,
    pub path: Option<String>,
    pub load_status: LibraryLoadStatus,
    pub classification: LibraryClassification,
    pub observed_in_pids: Vec<u32>,
    pub sha256: Option<String>,
    pub note: Option<String>,
}

/// Satu hasil pemeriksaan diagnostik terstruktur.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiagnosticCheck {
    pub check_id: String,
    pub check_name: String,
    pub status: Verdict,
    pub summary: String,
    pub evidence: BTreeMap<String, serde_json::Value>,
    pub error_details: Option<String>,
    pub timestamp_epoch_secs: u64,
    pub confidence: Confidence,
    pub permission_limitations: Vec<String>,
}

/// Ringkasan agregat verdict.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub unknown: usize,
    pub skipped: usize,
    pub overall_verdict: String,
}

/// Konfigurasi pemindaian Phase 1 & Phase 2A.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub permission_mode: PermissionMode,
    pub max_procs: usize,
    pub initial_scan_limit: usize,
    pub max_maps: usize,
    pub target_package: Option<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            permission_mode: PermissionMode::Standard,
            max_procs: 256,
            initial_scan_limit: 1024,
            max_maps: 65_536,
            target_package: None,
        }
    }
}

/// Laporan diagnostik lengkap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub tool: String,
    pub version: String,
    pub phase: String,
    pub mode: String,
    pub permission_mode: PermissionMode,
    pub timestamp_epoch_secs: u64,
    pub cancelled: bool,
    pub environment: EnvironmentInfo,
    pub root: RootInfo,
    pub selinux: SelinuxState,
    pub processes: ProcessObserverResult,
    pub libraries: Vec<LibraryInventoryItem>,
    pub maps_scan_metadata: Option<MapsScanMetadata>,
    pub checks: Vec<DiagnosticCheck>,
    pub summary: ReportSummary,
}
