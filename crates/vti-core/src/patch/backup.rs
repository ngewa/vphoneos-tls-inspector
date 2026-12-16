//! Manajemen backup tervalidasi sebelum operasi Controlled Patch.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::VtiError;
use crate::models::PatchBackup;
use crate::patch::audit::make_audit_id;
use crate::patch::MAX_PATCH_FILE_BYTES;
use crate::sys::{now_epoch_secs, sha256_file_bounded};

fn meta_path_for(backup_dir: &Path, backup_id: &str) -> PathBuf {
    backup_dir.join(format!("{}.meta.json", backup_id))
}

/// Membuat backup berkas target dan memverifikasi integritas SHA-256 hasil salinan.
pub fn create_backup(
    target_path: &Path,
    backup_dir: &Path,
    plan_id: &str,
) -> Result<PatchBackup, VtiError> {
    fs::create_dir_all(backup_dir)
        .map_err(|e| VtiError::from_io(&backup_dir.display().to_string(), e))?;

    let sha256_original = sha256_file_bounded(target_path, MAX_PATCH_FILE_BYTES)?;
    let size_bytes = fs::metadata(target_path)
        .map_err(|e| VtiError::from_io(&target_path.display().to_string(), e))?
        .len();

    let backup_id = make_audit_id("bak");
    let backup_path = backup_dir.join(format!("{}.bak", backup_id));

    fs::copy(target_path, &backup_path)
        .map_err(|e| VtiError::from_io(&backup_path.display().to_string(), e))?;

    let sha256_bak = sha256_file_bounded(&backup_path, MAX_PATCH_FILE_BYTES)?;
    if sha256_bak != sha256_original {
        let _ = fs::remove_file(&backup_path);
        return Err(VtiError::ValidationFailed(
            "Integritas backup gagal: SHA-256 backup tidak cocok dengan berkas asli".to_string(),
        ));
    }

    let backup = PatchBackup {
        backup_id: backup_id.clone(),
        plan_id: plan_id.to_string(),
        original_path: target_path.display().to_string(),
        backup_path: backup_path.display().to_string(),
        sha256_original,
        size_bytes,
        created_at_epoch_secs: now_epoch_secs(),
        validated: true,
    };

    let meta_json = serde_json::to_string_pretty(&backup)
        .map_err(|e| VtiError::Parse(format!("Gagal serialisasi metadata backup: {}", e)))?;
    let meta_path = meta_path_for(backup_dir, &backup_id);
    fs::write(&meta_path, meta_json)
        .map_err(|e| VtiError::from_io(&meta_path.display().to_string(), e))?;

    Ok(backup)
}

/// Memvalidasi bahwa backup dan metadatanya ada serta hash SHA-256-nya masih utuh.
pub fn validate_backup(backup_dir: &Path, backup_id: &str) -> Result<PatchBackup, VtiError> {
    let meta_path = meta_path_for(backup_dir, backup_id);
    let raw = fs::read_to_string(&meta_path)
        .map_err(|e| VtiError::from_io(&meta_path.display().to_string(), e))?;
    let mut backup: PatchBackup = serde_json::from_str(&raw)
        .map_err(|e| VtiError::Parse(format!("Metadata backup korup: {}", e)))?;

    let bak_path = Path::new(&backup.backup_path);
    if !bak_path.exists() {
        return Err(VtiError::RollbackFailed(format!(
            "Berkas backup '{}' tidak ditemukan",
            bak_path.display()
        )));
    }

    let actual_sha = sha256_file_bounded(bak_path, MAX_PATCH_FILE_BYTES)?;
    if actual_sha != backup.sha256_original {
        return Err(VtiError::RollbackFailed(format!(
            "Backup '{}' korup: SHA-256 tidak cocok (diharapkan={}, aktual={})",
            backup_id, backup.sha256_original, actual_sha
        )));
    }

    backup.validated = true;
    Ok(backup)
}

/// Mendaftar seluruh backup yang tersimpan di direktori backup.
pub fn list_backups(backup_dir: &Path) -> Result<Vec<PatchBackup>, VtiError> {
    if !backup_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let rd = fs::read_dir(backup_dir)
        .map_err(|e| VtiError::from_io(&backup_dir.display().to_string(), e))?;
    for entry in rd {
        let entry = entry.map_err(|e| VtiError::from_io(&backup_dir.display().to_string(), e))?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.ends_with(".meta.json") {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(b) = serde_json::from_str::<PatchBackup>(&raw) {
                        out.push(b);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| b.created_at_epoch_secs.cmp(&a.created_at_epoch_secs));
    Ok(out)
}
