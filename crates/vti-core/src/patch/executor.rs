//! Eksekutor Controlled Patch dengan backup, atomic write, verifikasi hash, dan audit trail.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::VtiError;
use crate::models::{
    PatchAuthorization, PatchOperation, PatchOperationKind, PatchPlan, PatchResult,
};
use crate::patch::audit::append_audit_entry;
use crate::patch::backup::create_backup;
use crate::patch::rollback::rollback_from_backup;
use crate::patch::validation::validate_patch_plan;
use crate::patch::MAX_PATCH_FILE_BYTES;
use crate::sys::{now_epoch_secs, sha256_file_bounded};

fn apply_operations_in_memory(
    original: &str,
    operations: &[PatchOperation],
) -> Result<String, VtiError> {
    let mut content = original.to_string();
    for op in operations {
        match op.kind {
            PatchOperationKind::ReplaceContent => {
                let pattern = op.target_pattern.as_deref().ok_or_else(|| {
                    VtiError::ValidationFailed(format!(
                        "Operasi '{}' (ReplaceContent) memerlukan target_pattern",
                        op.operation_id
                    ))
                })?;
                let replacement = op.replacement.as_deref().ok_or_else(|| {
                    VtiError::ValidationFailed(format!(
                        "Operasi '{}' (ReplaceContent) memerlukan replacement",
                        op.operation_id
                    ))
                })?;
                if !content.contains(pattern) {
                    return Err(VtiError::ValidationFailed(format!(
                        "Pola target untuk operasi '{}' tidak ditemukan dalam berkas",
                        op.operation_id
                    )));
                }
                content = content.replacen(pattern, replacement, 1);
            }
            PatchOperationKind::SetConfigKey => {
                let key = op.config_key.as_deref().ok_or_else(|| {
                    VtiError::ValidationFailed(format!(
                        "Operasi '{}' (SetConfigKey) memerlukan config_key",
                        op.operation_id
                    ))
                })?;
                let val = op.config_value.as_deref().ok_or_else(|| {
                    VtiError::ValidationFailed(format!(
                        "Operasi '{}' (SetConfigKey) memerlukan config_value",
                        op.operation_id
                    ))
                })?;
                let mut found = false;
                let mut lines: Vec<String> = content
                    .lines()
                    .map(|line| {
                        let trimmed = line.trim_start();
                        if trimmed.starts_with(key)
                            && trimmed[key.len()..].trim_start().starts_with('=')
                        {
                            found = true;
                            format!("{}={}", key, val)
                        } else {
                            line.to_string()
                        }
                    })
                    .collect();
                if !found {
                    lines.push(format!("{}={}", key, val));
                }
                content = lines.join("\n");
                if original.ends_with('\n') && !content.ends_with('\n') {
                    content.push('\n');
                }
            }
            PatchOperationKind::AppendLine => {
                let line = op.replacement.as_deref().ok_or_else(|| {
                    VtiError::ValidationFailed(format!(
                        "Operasi '{}' (AppendLine) memerlukan replacement",
                        op.operation_id
                    ))
                })?;
                if !content.is_empty() && !content.ends_with('\n') {
                    content.push('\n');
                }
                content.push_str(line);
                content.push('\n');
            }
        }
    }
    Ok(content)
}

pub(crate) fn atomic_write_bytes(target_path: &Path, bytes: &[u8]) -> Result<(), VtiError> {
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("target");
    let tmp_path = parent.join(format!(".vti_atomic_tmp_{}_{}", file_name, now_epoch_secs()));

    let write_res = (|| -> Result<(), VtiError> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| VtiError::from_io(&tmp_path.display().to_string(), e))?;
        f.write_all(bytes)
            .map_err(|e| VtiError::from_io(&tmp_path.display().to_string(), e))?;
        f.sync_all()
            .map_err(|e| VtiError::from_io(&tmp_path.display().to_string(), e))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    fs::rename(&tmp_path, target_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        VtiError::from_io(&target_path.display().to_string(), e)
    })?;

    Ok(())
}

/// Mengeksekusi `PatchPlan` secara atomik dengan validasi penuh, backup, verifikasi pasca-tulis, dan audit trail.
pub fn apply_patch_plan(
    plan: &PatchPlan,
    auth: &PatchAuthorization,
    backup_dir: &Path,
    audit_log_path: &Path,
) -> Result<PatchResult, VtiError> {
    if let Err(err) = validate_patch_plan(plan, auth) {
        let _ = append_audit_entry(
            audit_log_path,
            "PATCH_APPLY_REJECTED",
            auth.mode,
            Some(&plan.target_path),
            Some(&plan.plan_id),
            None,
            Some(&plan.sha256_before),
            None,
            "REJECTED",
            &err.to_string(),
        );
        return Err(err);
    }

    let target = Path::new(&plan.target_path);
    let original_text = fs::read_to_string(target)
        .map_err(|e| VtiError::from_io(&target.display().to_string(), e))?;

    let new_text = match apply_operations_in_memory(&original_text, &plan.operations) {
        Ok(t) => t,
        Err(err) => {
            let _ = append_audit_entry(
                audit_log_path,
                "PATCH_APPLY_VALIDATION_FAILED",
                auth.mode,
                Some(&plan.target_path),
                Some(&plan.plan_id),
                None,
                Some(&plan.sha256_before),
                None,
                "FAILED",
                &err.to_string(),
            );
            return Err(err);
        }
    };

    let backup = create_backup(target, backup_dir, &plan.plan_id)?;

    let mut hasher = Sha256::new();
    hasher.update(new_text.as_bytes());
    let expected_sha256_after = format!("{:x}", hasher.finalize());

    if let Err(err) = atomic_write_bytes(target, new_text.as_bytes()) {
        let _ = rollback_from_backup(backup_dir, &backup.backup_id, audit_log_path);
        let _ = append_audit_entry(
            audit_log_path,
            "PATCH_APPLY_WRITE_FAILED",
            auth.mode,
            Some(&plan.target_path),
            Some(&plan.plan_id),
            Some(&backup.backup_id),
            Some(&plan.sha256_before),
            None,
            "FAILED",
            &err.to_string(),
        );
        return Err(err);
    }

    let actual_sha256_after = sha256_file_bounded(target, MAX_PATCH_FILE_BYTES)?;
    let verified = actual_sha256_after == expected_sha256_after;
    if !verified {
        let _ = rollback_from_backup(backup_dir, &backup.backup_id, audit_log_path);
        return Err(VtiError::ValidationFailed(
            "Verifikasi pasca-tulis gagal: SHA-256 tidak sesuai; rollback otomatis dijalankan"
                .to_string(),
        ));
    }

    let _ = append_audit_entry(
        audit_log_path,
        "PATCH_APPLY_SUCCESS",
        auth.mode,
        Some(&plan.target_path),
        Some(&plan.plan_id),
        Some(&backup.backup_id),
        Some(&plan.sha256_before),
        Some(&actual_sha256_after),
        "SUCCESS",
        &format!(
            "Patch diterapkan ({} operasi) oleh {}",
            plan.operations.len(),
            auth.confirmed_by
        ),
    );

    Ok(PatchResult {
        plan_id: plan.plan_id.clone(),
        operation_mode: auth.mode,
        success: true,
        target_path: plan.target_path.clone(),
        sha256_before: plan.sha256_before.clone(),
        sha256_after: actual_sha256_after,
        backup: Some(backup),
        verified: true,
        executed_at_epoch_secs: now_epoch_secs(),
        message: "Patch berhasil diterapkan dan terverifikasi secara atomik".to_string(),
    })
}
