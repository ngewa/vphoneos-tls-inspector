//! Deteksi lingkungan VPhoneOS dan instalasi terotorisasi ke `/data/local/tmp/vti-frida/`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use crate::error::VtiError;
use crate::frida::integrity::verify_frida_binary_integrity;
use crate::frida::models::{
    FridaInstallResult, VphoneOsTargetInfo, FRIDA_BINARY_NAME, FRIDA_INSTALL_DIR,
};
use crate::sys::sha256_file_bounded;

fn read_android_prop(prop: &str) -> Option<String> {
    let out = Command::new("getprop").arg(prop).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Memeriksa apakah root (`su`) tersedia di dalam VPhoneOS hanya jika diminta eksplisit.
/// Tidak pernah mengasumsikan root host Termux sama dengan root VPhoneOS.
pub fn check_vphoneos_root_available(explicit_check: bool) -> (bool, String) {
    if !explicit_check {
        return (
            false,
            "Pemeriksaan root dilewati (mode default READ_ONLY / non-elevated)".to_string(),
        );
    }
    match Command::new("su").args(["-c", "id -u"]).output() {
        Ok(out) if out.status.success() => {
            let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if uid == "0" {
                (true, "Root tersedia di dalam VPhoneOS (uid=0)".to_string())
            } else {
                (
                    false,
                    format!("Perintah su mengembalikan uid={} (bukan 0)", uid),
                )
            }
        }
        Ok(out) => (
            false,
            format!("Perintah su ditolak (exit={:?})", out.status.code()),
        ),
        Err(e) => (false, format!("Biner su tidak tersedia: {}", e)),
    }
}

/// Mendeteksi ABI, Android API level, dan ketersediaan root opsional di VPhoneOS.
pub fn detect_vphoneos_target_info(check_root: bool) -> VphoneOsTargetInfo {
    let abi = read_android_prop("ro.product.cpu.abi")
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let android_api =
        read_android_prop("ro.build.version.sdk").unwrap_or_else(|| "UNKNOWN".to_string());
    let is_arm64 = abi == "arm64-v8a" || abi == "aarch64";
    let (root_available_in_vphoneos, root_check_note) = check_vphoneos_root_available(check_root);

    VphoneOsTargetInfo {
        abi,
        android_api,
        is_arm64,
        root_available_in_vphoneos,
        root_check_note,
        install_dir: FRIDA_INSTALL_DIR.to_string(),
    }
}

/// Menginstal biner Frida Server yang telah terverifikasi SHA-256 & ELF64 ARM64.
/// Memerlukan konfirmasi eksplisit pengguna (`user_confirmed == true`) dan izin restriktif `0700`.
pub fn install_frida_binary(
    verified_src: &Path,
    expected_sha256: &str,
    install_dir: &Path,
    user_confirmed: bool,
    use_root: bool,
) -> Result<FridaInstallResult, VtiError> {
    if !user_confirmed {
        return Err(VtiError::UnauthorizedMode(
            "Instalasi Frida Server ditolak: konfirmasi eksplisit pengguna diperlukan"
                .to_string(),
        ));
    }

    // Verifikasi integritas SHA-256 & ELF64 AArch64 sebelum menyentuh tujuan instalasi.
    let integrity = verify_frida_binary_integrity(verified_src, expected_sha256)?;

    let dest_bin = install_dir.join(FRIDA_BINARY_NAME);
    if use_root {
        let (root_ok, note) = check_vphoneos_root_available(true);
        if !root_ok {
            return Err(VtiError::PermissionDenied(format!(
                "Instalasi root gagal: {}",
                note
            )));
        }
        let cmd = format!(
            "mkdir -p '{}' && chmod 755 '{}' && cp '{}' '{}' && chmod 700 '{}'",
            install_dir.display(),
            install_dir.display(),
            verified_src.display(),
            dest_bin.display(),
            dest_bin.display()
        );
        let status = Command::new("su")
            .args(["-c", &cmd])
            .status()
            .map_err(|e| VtiError::Io(format!("Gagal menjalankan su untuk instalasi: {}", e)))?;
        if !status.success() {
            return Err(VtiError::Io(format!(
                "Instalasi Frida via su gagal (exit={:?})",
                status.code()
            )));
        }
    } else {
        fs::create_dir_all(install_dir).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                VtiError::PermissionDenied(format!(
                    "{}: izin ditolak (gunakan direktori privat aplikasi atau aktifkan Root su)",
                    install_dir.display()
                ))
            } else {
                VtiError::from_io(&install_dir.display().to_string(), e)
            }
        })?;
        fs::copy(verified_src, &dest_bin).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                VtiError::PermissionDenied(format!(
                    "{}: izin ditolak (gunakan direktori privat aplikasi atau aktifkan Root su)",
                    dest_bin.display()
                ))
            } else {
                VtiError::from_io(&dest_bin.display().to_string(), e)
            }
        })?;
        let mut perms = fs::metadata(&dest_bin)
            .map_err(|e| VtiError::from_io(&dest_bin.display().to_string(), e))?
            .permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&dest_bin, perms)
            .map_err(|e| VtiError::from_io(&dest_bin.display().to_string(), e))?;
    }

    let dest_sha = match sha256_file_bounded(
        &dest_bin,
        crate::frida::integrity::MAX_FRIDA_BINARY_BYTES,
    ) {
        Ok(s) => s,
        Err(VtiError::PermissionDenied(_)) if use_root => {
            let out = Command::new("su")
                .args(["-c", &format!("sha256sum '{}'", dest_bin.display())])
                .output()
                .map_err(|e| VtiError::Io(format!("Gagal verifikasi SHA-256 via su: {}", e)))?;
            if !out.status.success() {
                return Err(VtiError::Io(format!(
                    "Verifikasi SHA-256 via su gagal (exit={:?})",
                    out.status.code()
                )));
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        }
        Err(e) => return Err(e),
    };
    if dest_sha != integrity.sha256_actual {
        return Err(VtiError::ValidationFailed(
            "Verifikasi pasca-instalasi gagal: SHA-256 di lokasi tujuan tidak cocok".to_string(),
        ));
    }

    Ok(FridaInstallResult {
        installed_path: dest_bin.display().to_string(),
        permissions_octal: "0700".to_string(),
        sha256: dest_sha,
        elf_verified: integrity.elf_valid,
        root_used: use_root,
        success: true,
        message: "Frida Server terinstal dan terverifikasi dengan izin restriktif 0700"
            .to_string(),
    })
}
