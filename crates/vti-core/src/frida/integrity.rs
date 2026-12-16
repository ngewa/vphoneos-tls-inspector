//! Verifikasi integritas SHA-256 dan validasi header ELF64 ARM64 sebelum eksekusi.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use goblin::elf::{header, Elf};

use crate::error::VtiError;
use crate::frida::models::FridaIntegrityReport;
use crate::sys::sha256_file_bounded;

/// Batas maksimum ukuran biner Frida Server (128 MiB).
pub const MAX_FRIDA_BINARY_BYTES: usize = 128 * 1024 * 1024;

/// Memverifikasi SHA-256 berkas terhadap nilai yang diharapkan (case-insensitive).
pub fn verify_sha256(path: &Path, expected_sha256: &str) -> Result<String, VtiError> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(VtiError::InvalidInput(
            "Format SHA-256 yang diharapkan tidak valid (harus 64 karakter hex)".to_string(),
        ));
    }

    let actual = sha256_file_bounded(path, MAX_FRIDA_BINARY_BYTES)?;
    if actual != expected {
        return Err(VtiError::ValidationFailed(format!(
            "Checksum SHA-256 tidak cocok untuk '{}': diharapkan={}, aktual={}",
            path.display(),
            expected,
            actual
        )));
    }
    Ok(actual)
}

/// Memvalidasi bahwa berkas merupakan ELF64 ARM64 (`EM_AARCH64`).
pub fn validate_arm64_elf(path: &Path) -> Result<(String, String), VtiError> {
    let mut file =
        File::open(path).map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    let len = file
        .metadata()
        .map_err(|e| VtiError::from_io(&path.display().to_string(), e))?
        .len();
    if len as usize > MAX_FRIDA_BINARY_BYTES {
        return Err(VtiError::ValidationFailed(format!(
            "Ukuran biner {} byte melebihi batas {} byte",
            len, MAX_FRIDA_BINARY_BYTES
        )));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;

    let elf = Elf::parse(&buf).map_err(|e| {
        VtiError::ValidationFailed(format!("Berkas '{}' bukan ELF valid: {}", path.display(), e))
    })?;

    if !elf.is_64 {
        return Err(VtiError::ValidationFailed(format!(
            "Berkas '{}' bukan ELF64 (wajib 64-bit ARM64)",
            path.display()
        )));
    }
    if elf.header.e_machine != header::EM_AARCH64 {
        return Err(VtiError::ValidationFailed(format!(
            "Arsitektur ELF '{}' bukan AArch64 (e_machine={})",
            path.display(),
            elf.header.e_machine
        )));
    }

    Ok(("ELF64".to_string(), "AARCH64".to_string()))
}

/// Menjalankan verifikasi gabungan SHA-256 + ELF64 AArch64.
pub fn verify_frida_binary_integrity(
    path: &Path,
    expected_sha256: &str,
) -> Result<FridaIntegrityReport, VtiError> {
    let actual = verify_sha256(path, expected_sha256)?;
    let (elf_class, elf_machine) = validate_arm64_elf(path)?;

    Ok(FridaIntegrityReport {
        sha256_match: true,
        sha256_expected: expected_sha256.trim().to_ascii_lowercase(),
        sha256_actual: actual,
        elf_valid: true,
        elf_class,
        elf_machine,
        verified: true,
    })
}
