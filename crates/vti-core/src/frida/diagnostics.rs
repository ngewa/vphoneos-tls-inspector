//! Diagnostik read-only subsistem Frida VPhoneOS.

use crate::frida::installer::detect_vphoneos_target_info;
use crate::frida::integrity::{validate_arm64_elf, MAX_FRIDA_BINARY_BYTES};
use crate::frida::lifecycle::{get_frida_status, FridaPaths};
use crate::frida::models::FridaDiagnosticsReport;
use crate::sys::sha256_file_bounded;

/// Mengumpulkan laporan diagnostik lingkungan VPhoneOS & status Frida Server secara read-only.
pub fn collect_frida_diagnostics(paths: &FridaPaths, check_root: bool) -> FridaDiagnosticsReport {
    let target_info = detect_vphoneos_target_info(check_root);
    let lifecycle = get_frida_status(paths);

    let mut warnings = Vec::new();
    if !target_info.is_arm64 {
        warnings.push(format!(
            "Arsitektur terdeteksi '{}' bukan arm64-v8a/aarch64",
            target_info.abi
        ));
    }
    if check_root && !target_info.root_available_in_vphoneos {
        warnings.push(format!(
            "Root tidak tersedia di VPhoneOS: {}",
            target_info.root_check_note
        ));
    }

    let (installed_binary_sha256, elf_valid) = if paths.binary_path.exists() {
        let sha = sha256_file_bounded(&paths.binary_path, MAX_FRIDA_BINARY_BYTES).ok();
        let elf_ok = validate_arm64_elf(&paths.binary_path).is_ok();
        if !elf_ok {
            warnings.push("Biner terinstal gagal validasi ELF64 AArch64".to_string());
        }
        (sha, Some(elf_ok))
    } else {
        (None, None)
    };

    FridaDiagnosticsReport {
        target_info,
        lifecycle,
        installed_binary_sha256,
        elf_valid,
        read_only_default: true,
        warnings,
    }
}
