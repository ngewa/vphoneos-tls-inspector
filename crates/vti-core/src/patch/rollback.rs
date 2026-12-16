//! Rollback menggunakan backup yang telah tervalidasi integritasnya.

use std::fs;
use std::path::Path;

use crate::error::VtiError;
use crate::models::{OperationMode, PatchRollbackResult};
use crate::patch::audit::{append_audit_entry, make_audit_id};
use crate::patch::backup::validate_backup;
use crate::patch::executor::atomic_write_bytes;
use crate::patch::MAX_PATCH_FILE_BYTES;
use crate::sys::{now_epoch_secs, sha256_file_bounded};

/// Mengembalikan berkas target ke kondisi semula dari backup yang tervalidasi.
pub fn rollback_from_backup(
    backup_dir: &Path,
    backup_id: &str,
    audit_log_path: &Path,
) -> Result<PatchRollbackResult, VtiError> {
    let backup = validate_backup(backup_dir, backup_id)?;
    let target = Path::new(&backup.original_path);
    let bak_path = Path::new(&backup.backup_path);

    let sha_before_rollback = sha256_file_bounded(target, MAX_PATCH_FILE_BYTES).ok();
    let bak_bytes = fs::read(bak_path)
        .map_err(|e| VtiError::from_io(&bak_path.display().to_string(), e))?;

    atomic_write_bytes(target, &bak_bytes)?;

    let restored_sha256 = sha256_file_bounded(target, MAX_PATCH_FILE_BYTES)?;
    let verified = restored_sha256 == backup.sha256_original;
    if !verified {
        return Err(VtiError::RollbackFailed(format!(
            "Verifikasi rollback gagal: SHA-256 hasil restore ({}) != SHA-256 asli ({})",
            restored_sha256, backup.sha256_original
        )));
    }

    let rollback_id = make_audit_id("rbk");
    let _ = append_audit_entry(
        audit_log_path,
        "PATCH_ROLLBACK_SUCCESS",
        OperationMode::ControlledPatch,
        Some(&backup.original_path),
        Some(&backup.plan_id),
        Some(&backup.backup_id),
        sha_before_rollback.as_deref(),
        Some(&restored_sha256),
        "SUCCESS",
        &format!("Rollback {} selesai dan terverifikasi", rollback_id),
    );

    Ok(PatchRollbackResult {
        rollback_id,
        backup_id: backup.backup_id,
        target_path: backup.original_path,
        success: true,
        restored_sha256,
        verified: true,
        rolled_back_at_epoch_secs: now_epoch_secs(),
        message: "Rollback berhasil dan integritas SHA-256 terverifikasi".to_string(),
    })
}
