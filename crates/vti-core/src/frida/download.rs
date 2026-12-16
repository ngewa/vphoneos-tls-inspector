//! Unduhan artefak Frida Server ARM64 dengan verifikasi SHA-256 wajib.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::error::VtiError;
use crate::frida::integrity::{verify_sha256, MAX_FRIDA_BINARY_BYTES};
use crate::frida::models::FridaDownloadResult;
use crate::sys::sha256_file_bounded;

/// Mengunduh artefak dari `url` ke `dest_path` dan memverifikasi SHA-256 sebelum digunakan.
/// Bila `expected_sha256` tidak cocok, berkas unduhan langsung dihapus.
pub fn download_frida_artifact(
    url: &str,
    dest_path: &Path,
    expected_sha256: &str,
) -> Result<FridaDownloadResult, VtiError> {
    if !url.starts_with("https://") {
        return Err(VtiError::PolicyViolation(
            "URL unduhan Frida wajib menggunakan HTTPS resmi".to_string(),
        ));
    }
    if expected_sha256.trim().is_empty() {
        return Err(VtiError::ValidationFailed(
            "Checksum SHA-256 tepercaya wajib disediakan sebelum mengunduh".to_string(),
        ));
    }

    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| VtiError::from_io(&parent.display().to_string(), e))?;
        }
    }

    let output = Command::new("curl")
        .args(["-fsSL", "-o", &dest_path.display().to_string(), url])
        .output()
        .map_err(|e| VtiError::Io(format!("Gagal menjalankan curl: {}", e)))?;

    if !output.status.success() {
        let _ = fs::remove_file(dest_path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(VtiError::Io(format!(
            "Unduhan Frida gagal (status={:?}): {}",
            output.status.code(),
            stderr.trim()
        )));
    }

    if let Err(e) = verify_sha256(dest_path, expected_sha256) {
        let _ = fs::remove_file(dest_path);
        return Err(e);
    }

    let actual_sha = sha256_file_bounded(dest_path, MAX_FRIDA_BINARY_BYTES)?;
    let size_bytes = fs::metadata(dest_path)
        .map_err(|e| VtiError::from_io(&dest_path.display().to_string(), e))?
        .len();

    Ok(FridaDownloadResult {
        downloaded_path: dest_path.display().to_string(),
        sha256_actual: actual_sha,
        size_bytes,
        verified: true,
    })
}

/// Mengekstrak berkas `.xz` menggunakan `xz -d -k -f` ke berkas biner tujuan.
pub fn decompress_xz_artifact(xz_path: &Path, out_bin_path: &Path) -> Result<(), VtiError> {
    let status = Command::new("xz")
        .args(["-d", "-k", "-f", &xz_path.display().to_string()])
        .status()
        .map_err(|e| VtiError::Io(format!("Gagal menjalankan xz: {}", e)))?;

    if !status.success() {
        return Err(VtiError::Io(format!(
            "Dekompresi xz gagal untuk '{}'",
            xz_path.display()
        )));
    }

    let decompressed = xz_path.with_extension("");
    if decompressed != out_bin_path && decompressed.exists() {
        fs::rename(&decompressed, out_bin_path)
            .map_err(|e| VtiError::from_io(&out_bin_path.display().to_string(), e))?;
    }
    Ok(())
}
