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

/// Mengekstrak berkas `.xz` secara native menggunakan pure-Rust `lzma_rs` tanpa membutuhkan biner `xz` eksternal.
pub fn decompress_xz_artifact(xz_path: &Path, out_bin_path: &Path) -> Result<(), VtiError> {
    if let Some(parent) = out_bin_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| VtiError::from_io(&parent.display().to_string(), e))?;
        }
    }
    let in_file = fs::File::open(xz_path)
        .map_err(|e| VtiError::from_io(&xz_path.display().to_string(), e))?;
    let mut reader = std::io::BufReader::new(in_file);
    let mut out_file = fs::File::create(out_bin_path)
        .map_err(|e| VtiError::from_io(&out_bin_path.display().to_string(), e))?;

    lzma_rs::xz_decompress(&mut reader, &mut out_file).map_err(|e| {
        let _ = fs::remove_file(out_bin_path);
        VtiError::Parse(format!(
            "Dekompresi XZ gagal untuk '{}': {}",
            xz_path.display(),
            e
        ))
    })?;
    Ok(())
}

/// Memproses artefak Frida yang sudah diunduh (mis. via HttpURLConnection di Android):
/// auto-create folder tujuan, dekompresi `.xz` bila perlu, verifikasi SHA-256 (bila ada),
/// dan validasi ELF64 AArch64 sebelum diizinkan untuk instalasi/eksekusi.
pub fn prepare_downloaded_frida_artifact(
    downloaded_path: &Path,
    dest_bin_path: &Path,
    expected_sha256: Option<&str>,
) -> Result<FridaDownloadResult, VtiError> {
    if let Some(parent) = dest_bin_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| VtiError::from_io(&parent.display().to_string(), e))?;
        }
    }

    // Verifikasi SHA-256 terhadap berkas unduhan mentah (mis. .xz dari GitHub Releases digest)
    // sebelum dekompresi agar cocok dengan digest aset asli.
    if let Some(exp) = expected_sha256
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("null"))
    {
        if let Err(e) = verify_sha256(downloaded_path, exp) {
            let _ = fs::remove_file(downloaded_path);
            return Err(e);
        }
    }

    let is_xz = downloaded_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("xz"))
        .unwrap_or(false);

    if is_xz {
        if let Err(e) = decompress_xz_artifact(downloaded_path, dest_bin_path) {
            let _ = fs::remove_file(dest_bin_path);
            return Err(e);
        }
        let _ = fs::remove_file(downloaded_path);
    } else if downloaded_path != dest_bin_path {
        fs::copy(downloaded_path, dest_bin_path)
            .map_err(|e| VtiError::from_io(&dest_bin_path.display().to_string(), e))?;
    }

    if let Err(e) = crate::frida::integrity::validate_arm64_elf(dest_bin_path) {
        let _ = fs::remove_file(dest_bin_path);
        return Err(e);
    }

    let actual_sha = sha256_file_bounded(dest_bin_path, MAX_FRIDA_BINARY_BYTES)?;
    let size_bytes = fs::metadata(dest_bin_path)
        .map_err(|e| VtiError::from_io(&dest_bin_path.display().to_string(), e))?
        .len();

    Ok(FridaDownloadResult {
        downloaded_path: dest_bin_path.display().to_string(),
        sha256_actual: actual_sha,
        size_bytes,
        verified: true,
    })
}

/// Mengunduh rilis resmi Frida Server (`.xz` atau biner langsung) dari URL HTTPS GitHub resmi,
/// mengekstraknya jika `.xz`, memvalidasi ELF64 AArch64, dan mengembalikan hasil + SHA-256 aktual.
pub fn download_and_prepare_official_frida(
    url: &str,
    dest_bin_path: &Path,
    expected_sha256: Option<&str>,
) -> Result<FridaDownloadResult, VtiError> {
    if !url.starts_with("https://github.com/frida/frida/releases/download/") {
        return Err(VtiError::PolicyViolation(
            "URL wajib berasal dari rilis resmi GitHub frida/frida (HTTPS)".to_string(),
        ));
    }

    if let Some(parent) = dest_bin_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| VtiError::from_io(&parent.display().to_string(), e))?;
        }
    }

    let is_xz = url.ends_with(".xz");
    let download_target = if is_xz {
        dest_bin_path.with_extension("xz")
    } else {
        dest_bin_path.to_path_buf()
    };

    let output = Command::new("curl")
        .args(["-fsSL", "-o", &download_target.display().to_string(), url])
        .output()
        .map_err(|e| VtiError::Io(format!("Gagal menjalankan curl: {}", e)))?;

    if !output.status.success() {
        let _ = fs::remove_file(&download_target);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(VtiError::Io(format!(
            "Unduhan Frida gagal (status={:?}): {}",
            output.status.code(),
            stderr.trim()
        )));
    }

    // Verifikasi SHA-256 terhadap artefak unduhan mentah (.xz atau biner langsung) sebelum dekompresi.
    if let Some(exp) = expected_sha256
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("null"))
    {
        if let Err(e) = verify_sha256(&download_target, exp) {
            let _ = fs::remove_file(&download_target);
            return Err(e);
        }
    }

    if is_xz {
        if let Err(e) = decompress_xz_artifact(&download_target, dest_bin_path) {
            let _ = fs::remove_file(&download_target);
            let _ = fs::remove_file(dest_bin_path);
            return Err(e);
        }
        let _ = fs::remove_file(&download_target);
    }

    if let Err(e) = crate::frida::integrity::validate_arm64_elf(dest_bin_path) {
        let _ = fs::remove_file(dest_bin_path);
        return Err(e);
    }

    let actual_sha = sha256_file_bounded(dest_bin_path, MAX_FRIDA_BINARY_BYTES)?;
    let size_bytes = fs::metadata(dest_bin_path)
        .map_err(|e| VtiError::from_io(&dest_bin_path.display().to_string(), e))?
        .len();

    Ok(FridaDownloadResult {
        downloaded_path: dest_bin_path.display().to_string(),
        sha256_actual: actual_sha,
        size_bytes,
        verified: true,
    })
}
