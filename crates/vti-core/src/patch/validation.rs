//! Validasi kebijakan, otorisasi, izin berkas, dan deteksi konflik hash sebelum eksekusi patch.

use std::fs;
use std::path::Path;

use crate::error::VtiError;
use crate::models::{
    OperationMode, PatchAuthorization, PatchOperation, PatchPlan, PatchTargetOwnership,
};
use crate::patch::{
    contains_forbidden_tls_security_keyword, has_forbidden_path_or_keyword, is_allowed_extension,
    MAX_PATCH_FILE_BYTES,
};
use crate::sys::sha256_file_bounded;

/// Memvalidasi bahwa otorisasi eksplisit memenuhi seluruh syarat keamanan `CONTROLLED_PATCH`.
pub fn validate_authorization(auth: &PatchAuthorization) -> Result<(), VtiError> {
    if auth.mode != OperationMode::ControlledPatch {
        return Err(VtiError::UnauthorizedMode(
            "Operasi modifikasi ditolak: mode aktif adalah READ_ONLY (wajib CONTROLLED_PATCH)"
                .to_string(),
        ));
    }
    if !auth.user_confirmed {
        return Err(VtiError::UnauthorizedMode(
            "Operasi modifikasi ditolak: konfirmasi eksplisit pengguna (user_confirmed=true) diperlukan"
                .to_string(),
        ));
    }
    if auth.confirmed_by.trim().is_empty() || auth.authorized_scope.trim().is_empty() {
        return Err(VtiError::UnauthorizedMode(
            "Otorisasi tidak lengkap: confirmed_by dan authorized_scope wajib diisi".to_string(),
        ));
    }
    if auth.ownership == PatchTargetOwnership::ThirdPartyTarget {
        return Err(VtiError::PolicyViolation(
            "Target pihak ketiga (THIRD_PARTY_TARGET) dilarang dimodifikasi".to_string(),
        ));
    }
    Ok(())
}

/// Memvalidasi kebijakan target berkas dan operasi:
/// - Hanya mengizinkan `UserOwnedConfig` atau `AuthorizedTestFixture`.
/// - Menolak biner ELF/APK/DEX, direktori sistem, target pihak ketiga, dan modifikasi verifikasi TLS/pinning.
pub fn validate_target_policy(
    target_path: &Path,
    ownership: PatchTargetOwnership,
    operations: &[PatchOperation],
) -> Result<(), VtiError> {
    if ownership == PatchTargetOwnership::ThirdPartyTarget {
        return Err(VtiError::PolicyViolation(
            "Kebijakan menolak modifikasi target pihak ketiga".to_string(),
        ));
    }
    if let Some(bad) = has_forbidden_path_or_keyword(target_path) {
        return Err(VtiError::PolicyViolation(format!(
            "Target '{}' melanggar kebijakan jalur/kata kunci terlarang ('{}')",
            target_path.display(),
            bad
        )));
    }
    if !is_allowed_extension(target_path) {
        return Err(VtiError::PolicyViolation(format!(
            "Ekstensi target '{}' tidak termasuk konfigurasi/test fixture yang diizinkan",
            target_path.display()
        )));
    }
    for op in operations {
        for field in [
            Some(op.description.as_str()),
            op.target_pattern.as_deref(),
            op.replacement.as_deref(),
            op.config_key.as_deref(),
            op.config_value.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(kw) = contains_forbidden_tls_security_keyword(field) {
                return Err(VtiError::PolicyViolation(format!(
                    "Operasi '{}' ditolak: terdeteksi upaya modifikasi verifikasi/pinning TLS ('{}')",
                    op.operation_id, kw
                )));
            }
        }
    }
    Ok(())
}

/// Memvalidasi `PatchPlan` terhadap kondisi disk terkini:
/// - Kebijakan target & otorisasi
/// - Keberadaan berkas, ukuran, dan izin tulis
/// - Deteksi konflik hash (`sha256` saat ini harus sama dengan `plan.sha256_before`)
pub fn validate_patch_plan(
    plan: &PatchPlan,
    auth: &PatchAuthorization,
) -> Result<(), VtiError> {
    validate_authorization(auth)?;
    let target = Path::new(&plan.target_path);
    validate_target_policy(target, plan.ownership, &plan.operations)?;

    if plan.ownership != auth.ownership {
        return Err(VtiError::PolicyViolation(
            "Ownership pada PatchPlan tidak cocok dengan PatchAuthorization".to_string(),
        ));
    }

    let meta = fs::metadata(target)
        .map_err(|e| VtiError::from_io(&target.display().to_string(), e))?;
    if !meta.is_file() {
        return Err(VtiError::ValidationFailed(format!(
            "Target '{}' bukan berkas reguler",
            target.display()
        )));
    }
    if meta.len() > MAX_PATCH_FILE_BYTES as u64 {
        return Err(VtiError::PolicyViolation(format!(
            "Ukuran target {} byte melebihi batas {} byte",
            meta.len(),
            MAX_PATCH_FILE_BYTES
        )));
    }
    if meta.permissions().readonly() {
        return Err(VtiError::PermissionDenied(format!(
            "Target '{}' berstatus read-only",
            target.display()
        )));
    }

    let current_sha256 = sha256_file_bounded(target, MAX_PATCH_FILE_BYTES)?;
    if current_sha256 != plan.sha256_before {
        return Err(VtiError::HashConflict(format!(
            "Konflik terdeteksi: hash target '{}' berubah sejak PatchPlan dibuat (plan={}, aktual={})",
            target.display(),
            plan.sha256_before,
            current_sha256
        )));
    }

    Ok(())
}
