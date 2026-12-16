//! Model data untuk VPhoneOS Frida Server Manager (Phase 3.1).

use serde::{Deserialize, Serialize};

pub const FRIDA_INSTALL_DIR: &str = "/data/local/tmp/vti-frida";
pub const FRIDA_BINARY_NAME: &str = "frida-server";
pub const FRIDA_DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:27042";

/// Status siklus hidup Frida Server di VPhoneOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FridaServerStatus {
    NotInstalled,
    InstalledStopped,
    Running,
    Stopped,
    #[default]
    Unknown,
    Error,
}

impl FridaServerStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FridaServerStatus::NotInstalled => "NOT_INSTALLED",
            FridaServerStatus::InstalledStopped => "INSTALLED_STOPPED",
            FridaServerStatus::Running => "RUNNING",
            FridaServerStatus::Stopped => "STOPPED",
            FridaServerStatus::Unknown => "UNKNOWN",
            FridaServerStatus::Error => "ERROR",
        }
    }
}

/// Informasi lingkungan target VPhoneOS (terpisah dari root host Termux).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VphoneOsTargetInfo {
    pub abi: String,
    pub android_api: String,
    pub is_arm64: bool,
    pub root_available_in_vphoneos: bool,
    pub root_check_note: String,
    pub install_dir: String,
}

/// Metadata aset rilis resmi Frida Server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaReleaseAsset {
    pub name: String,
    pub tag_name: String,
    pub download_url: String,
    pub size_bytes: u64,
    pub sha256_expected: Option<String>,
}

/// Metadata rilis Frida terbaru dari GitHub Releases API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaReleaseMetadata {
    pub tag_name: String,
    pub published_at: Option<String>,
    pub asset: FridaReleaseAsset,
}

/// Hasil unduhan artefak Frida Server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaDownloadResult {
    pub downloaded_path: String,
    pub sha256_actual: String,
    pub size_bytes: u64,
    pub verified: bool,
}

/// Laporan verifikasi integritas SHA-256 dan header ELF64 ARM64.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaIntegrityReport {
    pub sha256_match: bool,
    pub sha256_expected: String,
    pub sha256_actual: String,
    pub elf_valid: bool,
    pub elf_class: String,
    pub elf_machine: String,
    pub verified: bool,
}

/// Hasil instalasi terotorisasi ke `/data/local/tmp/vti-frida/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaInstallResult {
    pub installed_path: String,
    pub permissions_octal: String,
    pub sha256: String,
    pub elf_verified: bool,
    pub root_used: bool,
    pub success: bool,
    pub message: String,
}

/// Identitas proses Frida Server untuk mencegah kill terhadap proses lain (PID reuse guard).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaProcessIdentity {
    pub pid: u32,
    pub start_time_ticks: Option<u64>,
    pub cmdline: String,
    pub binary_path: String,
    pub listen_address: String,
}

/// Status lifecycle Frida Server saat ini.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaLifecycleState {
    pub status: FridaServerStatus,
    pub pid: Option<u32>,
    pub identity: Option<FridaProcessIdentity>,
    pub stdout_log: String,
    pub stderr_log: String,
    pub last_error: Option<String>,
    pub message: String,
}

/// Laporan diagnostik menyeluruh subsistem Frida VPhoneOS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaDiagnosticsReport {
    pub target_info: VphoneOsTargetInfo,
    pub lifecycle: FridaLifecycleState,
    pub installed_binary_sha256: Option<String>,
    pub elf_valid: Option<bool>,
    pub read_only_default: bool,
    pub warnings: Vec<String>,
}
