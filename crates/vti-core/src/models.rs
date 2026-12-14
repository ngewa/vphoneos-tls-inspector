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

/// Status penemuan proses target yang deterministik (Phase 2B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessDiscoveryStatus {
    ProcessFound,
    ProcessNotFound,
    ProcessDisappeared,
    ProcessDiscoveryDenied,
    ProcessIdentityMismatch,
    ProcessIdentityUnknown,
}

impl ProcessDiscoveryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProcessDiscoveryStatus::ProcessFound => "PROCESS_FOUND",
            ProcessDiscoveryStatus::ProcessNotFound => "PROCESS_NOT_FOUND",
            ProcessDiscoveryStatus::ProcessDisappeared => "PROCESS_DISAPPEARED",
            ProcessDiscoveryStatus::ProcessDiscoveryDenied => "PROCESS_DISCOVERY_DENIED",
            ProcessDiscoveryStatus::ProcessIdentityMismatch => "PROCESS_IDENTITY_MISMATCH",
            ProcessDiscoveryStatus::ProcessIdentityUnknown => "PROCESS_IDENTITY_UNKNOWN",
        }
    }
}

/// Status akses observer yang sadar-izin (Phase 2B) — tidak pernah meruntuhkan kegagalan menjadi hasil kosong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObserverAccessStatus {
    #[default]
    AccessGranted,
    AccessDenied,
    FileNotFound,
    ProcessDisappeared,
    InvalidData,
    UnknownError,
}

impl ObserverAccessStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ObserverAccessStatus::AccessGranted => "ACCESS_GRANTED",
            ObserverAccessStatus::AccessDenied => "ACCESS_DENIED",
            ObserverAccessStatus::FileNotFound => "FILE_NOT_FOUND",
            ObserverAccessStatus::ProcessDisappeared => "PROCESS_DISAPPEARED",
            ObserverAccessStatus::InvalidData => "INVALID_DATA",
            ObserverAccessStatus::UnknownError => "UNKNOWN_ERROR",
        }
    }
}

/// Status kapabilitas root yang memisahkan keberadaan biner `su` dari izin eksekusi (Phase 2B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RootCapabilityStatus {
    RootBinaryPresent,
    RootBinaryAbsent,
    RootCommandSucceeded,
    RootCommandRejected,
    #[default]
    RootCapabilityUnknown,
}

impl RootCapabilityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            RootCapabilityStatus::RootBinaryPresent => "ROOT_BINARY_PRESENT",
            RootCapabilityStatus::RootBinaryAbsent => "ROOT_BINARY_ABSENT",
            RootCapabilityStatus::RootCommandSucceeded => "ROOT_COMMAND_SUCCEEDED",
            RootCapabilityStatus::RootCommandRejected => "ROOT_COMMAND_REJECTED",
            RootCapabilityStatus::RootCapabilityUnknown => "ROOT_CAPABILITY_UNKNOWN",
        }
    }
}

/// Informasi status root read-only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootInfo {
    pub permission_mode: PermissionMode,
    pub real_uid: Option<u32>,
    pub effective_uid: Option<u32>,
    pub su_paths_found: Vec<String>,
    pub privileged_readonly_possible: bool,
    #[serde(default)]
    pub capability_status: RootCapabilityStatus,
}

/// Metadata satu proses yang terobservasi.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub uid: Option<u32>,
    pub accessible: bool,
    #[serde(default)]
    pub start_time_ticks: Option<u64>,
    #[serde(default)]
    pub access_status: ObserverAccessStatus,
}

/// Ringkasan observasi proses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessObserverResult {
    pub total_pid_dirs_seen: usize,
    pub accessible_count: usize,
    pub permission_denied_count: usize,
    #[serde(default)]
    pub disappeared_count: usize,
    #[serde(default)]
    pub error_count: usize,
    #[serde(default)]
    pub discovery_status: Option<ProcessDiscoveryStatus>,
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

/// Metadata kelengkapan pemindaian `/proc/<pid>/maps` (Phase 2A & 2B).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MapsScanMetadata {
    pub total_lines: Option<usize>,
    pub scanned_lines: usize,
    pub truncated: bool,
    pub scan_limit: usize,
    pub completion: ScanCompletion,
    pub read_error: Option<String>,
    pub process_identity_verified: Option<bool>,
    #[serde(default)]
    pub pid_reused: Option<bool>,
}

/// Kategori bukti pemindaian library native yang eksplisit (Phase 2C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceCategory {
    MappingObserved,
    CompleteScanAbsence,
    #[default]
    PartialScan,
    PermissionDenied,
    ProcessIdentityUnverified,
    InvalidMappingEntry,
}

impl EvidenceCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceCategory::MappingObserved => "MAPPING_OBSERVED",
            EvidenceCategory::CompleteScanAbsence => "COMPLETE_SCAN_ABSENCE",
            EvidenceCategory::PartialScan => "PARTIAL_SCAN",
            EvidenceCategory::PermissionDenied => "PERMISSION_DENIED",
            EvidenceCategory::ProcessIdentityUnverified => "PROCESS_IDENTITY_UNVERIFIED",
            EvidenceCategory::InvalidMappingEntry => "INVALID_MAPPING_ENTRY",
        }
    }
}

/// Atribusi bukti pemuatan library per proses (Phase 2C).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessLibraryAttribution {
    pub pid: u32,
    pub process_name: String,
    pub mapping_count: usize,
    pub paths: Vec<String>,
    pub detected_abis: Vec<String>,
    pub has_deleted_mapping: bool,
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
    #[serde(default)]
    pub evidence_category: EvidenceCategory,
    #[serde(default)]
    pub mapping_count: usize,
    #[serde(default)]
    pub observed_paths: Vec<String>,
    #[serde(default)]
    pub detected_abi: Option<String>,
    #[serde(default)]
    pub is_deleted_mapping: bool,
    #[serde(default)]
    pub process_attributions: Vec<ProcessLibraryAttribution>,
    #[serde(default)]
    pub confidence_explanation: Option<String>,
    /// Analisis statis metadata ELF opsional (Phase 3 — hanya diisi saat mode `--detailed` diminta eksplisit).
    #[serde(default)]
    pub native_analysis: Option<NativeLibraryAnalysis>,
}

/// Petunjuk klasifikasi stack jaringan/kripto native yang terdeteksi dari bukti string tertanam,
/// bukan klaim pasti — selalu disertai `version_evidence` sebagai dasar bukti.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NetworkStackHint {
    Cronet,
    Boringssl,
    Unknown,
}

impl NetworkStackHint {
    pub fn as_str(&self) -> &'static str {
        match self {
            NetworkStackHint::Cronet => "CRONET",
            NetworkStackHint::Boringssl => "BORINGSSL",
            NetworkStackHint::Unknown => "UNKNOWN",
        }
    }
}

/// Analisis statis read-only metadata ELF satu berkas `.so` (Phase 3 — opsional, diminta eksplisit via `--detailed`).
/// Hanya membaca & mem-parsing header/metadata; tidak pernah memuat (`dlopen`), mengeksekusi, menyuntik,
/// atau memodifikasi berkas apa pun.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeLibraryAnalysis {
    /// Kelas ELF: `ELF32` atau `ELF64`.
    pub elf_class: String,
    /// Arsitektur target mesin ELF (mis. `AARCH64`).
    pub machine: String,
    /// Apakah berkas merupakan Position-Independent Executable/shared object (`ET_DYN`).
    pub is_pie: bool,
    /// Alamat entry point bila bukan nol.
    pub entry_point: Option<u64>,
    /// Nilai `DT_SONAME` bila ada.
    pub soname: Option<String>,
    /// Daftar dependensi `DT_NEEDED` (dibatasi jumlahnya untuk keamanan memori/tampilan).
    pub needed_libraries: Vec<String>,
    /// Jumlah total entri pada tabel simbol dinamis (`.dynsym`).
    pub dynsym_count: usize,
    /// Sampel nama simbol dinamis yang didefinisikan (exported), diurutkan & dibatasi jumlahnya.
    pub exported_symbols_sample: Vec<String>,
    /// Jumlah total section header ELF.
    pub section_count: usize,
    /// Ukuran berkas dalam byte.
    pub file_size_bytes: u64,
    /// Versi yang terdeteksi dari string tertanam (mis. dari pola `Cronet/<versi>` atau `Chrome/<versi>`), bila ada.
    pub detected_version: Option<String>,
    /// Penjelasan bukti string tertanam yang mendasari `detected_version`/`network_stack_hint`.
    pub version_evidence: Option<String>,
    /// Petunjuk stack jaringan/kripto (bukan klaim pasti) berdasarkan bukti string tertanam atau nama berkas.
    pub network_stack_hint: Option<NetworkStackHint>,
    /// Daftar simbol TLS/Cronet/BoringSSL/pinning yang terdeteksi dari tabel simbol dinamis.
    #[serde(default)]
    pub tls_symbols_detected: Vec<String>,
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

/// Daftar default library target read-only (Cronet, BoringSSL, OpenSSL, Frida, & anti-tamper).
pub fn default_target_libraries() -> Vec<String> {
    vec![
        "libsscronet.so".to_string(),
        "libttboringssl.so".to_string(),
        "libttcrypto.so".to_string(),
        "libcronet.so".to_string(),
        "libboringssl.so".to_string(),
        "libssl.so".to_string(),
        "libcrypto.so".to_string(),
        "libfrida-gadget.so".to_string(),
        "libfrida-agent.so".to_string(),
        "libmetasec_ml.so".to_string(),
        "libpglarmor.so".to_string(),
        "libttmverify.so".to_string(),
    ]
}

/// Konfigurasi pemindaian Phase 1, Phase 2A, Phase 2B, & Phase 2C.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub permission_mode: PermissionMode,
    pub max_procs: usize,
    pub initial_scan_limit: usize,
    pub max_maps: usize,
    pub target_package: Option<String>,
    #[serde(default = "default_target_libraries")]
    pub target_libraries: Vec<String>,
    /// Bila `true`, perkaya setiap item library `LOADED` dengan `native_analysis`
    /// (header ELF, dynamic section, symbol table, pemindaian string versi). Read-only, opsional, non-default.
    #[serde(default)]
    pub detailed_native_analysis: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            permission_mode: PermissionMode::Standard,
            max_procs: 256,
            initial_scan_limit: 1024,
            max_maps: 65_536,
            target_package: None,
            target_libraries: default_target_libraries(),
            detailed_native_analysis: false,
        }
    }
}

/// Informasi deteksi lingkungan Frida secara read-only.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaEnvironmentInfo {
    pub frida_detected: bool,
    pub suspicious_processes: Vec<String>,
    pub listening_ports: Vec<u16>,
    pub observed_libraries: Vec<String>,
    pub tmp_artifacts: Vec<String>,
    pub permission_limitations: Vec<String>,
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
    #[serde(default)]
    pub frida: Option<FridaEnvironmentInfo>,
    pub checks: Vec<DiagnosticCheck>,
    pub summary: ReportSummary,
}
