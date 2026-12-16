//! Pembuatan PatchPlan (100% non-destruktif; tidak pernah mengubah berkas target).

use std::fs;
use std::path::Path;

use crate::error::VtiError;
use crate::models::{OperationMode, PatchOperation, PatchPlan, PatchTargetOwnership};
use crate::patch::audit::make_audit_id;
use crate::patch::validation::validate_target_policy;
use crate::patch::MAX_PATCH_FILE_BYTES;
use crate::sys::{now_epoch_secs, sha256_file_bounded};

/// Menghasilkan `PatchPlan` tanpa melakukan perubahan apa pun pada disk.
/// Mencatat ukuran berkas dan SHA-256 awal untuk deteksi konflik saat eksekusi nanti.
pub fn create_patch_plan(
    mode: OperationMode,
    target_path: &Path,
    ownership: PatchTargetOwnership,
    operations: Vec<PatchOperation>,
) -> Result<PatchPlan, VtiError> {
    if operations.is_empty() {
        return Err(VtiError::InvalidInput(
            "PatchPlan harus memiliki minimal satu operasi".to_string(),
        ));
    }

    // Validasi kebijakan target & operasi sebelum membuat rencana.
    validate_target_policy(target_path, ownership, &operations)?;

    let meta = fs::metadata(target_path)
        .map_err(|e| VtiError::from_io(&target_path.display().to_string(), e))?;
    if !meta.is_file() {
        return Err(VtiError::InvalidInput(format!(
            "Target '{}' bukan berkas reguler",
            target_path.display()
        )));
    }
    let size = meta.len();
    if size > MAX_PATCH_FILE_BYTES as u64 {
        return Err(VtiError::PolicyViolation(format!(
            "Ukuran berkas {} byte melebihi batas patch {} byte",
            size, MAX_PATCH_FILE_BYTES
        )));
    }

    let sha256_before = sha256_file_bounded(target_path, MAX_PATCH_FILE_BYTES)?;

    let mut warnings = Vec::new();
    if mode == OperationMode::ReadOnly {
        warnings.push(
            "Rencana dibuat dalam mode READ_ONLY; eksekusi ditolak hingga mode CONTROLLED_PATCH diaktifkan dan dikonfirmasi pengguna."
                .to_string(),
        );
    }

    Ok(PatchPlan {
        plan_id: make_audit_id("plan"),
        created_at_epoch_secs: now_epoch_secs(),
        operation_mode: mode,
        target_path: target_path.display().to_string(),
        ownership,
        file_size_bytes: size,
        sha256_before,
        operations,
        warnings,
        requires_confirmation: true,
        executed: false,
    })
}
