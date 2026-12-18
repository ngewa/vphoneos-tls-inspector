//! Phase 7 — Automated Remediation Engine (ekstensi langsung Controlled Patch Engine Phase 3).
//!
//! Menggunakan subsistem `patch` yang sudah ada (plan, validation, backup, executor, rollback, audit)
//! tanpa membuat subsistem patch kedua. Mendukung klasifikasi risiko:
//! - `SAFE`: Dapat diterapkan otomatis setelah validasi (jika mode `CONTROLLED_PATCH` & diotorisasi).
//! - `REVIEW_REQUIRED`: Menghasilkan patch plan dan membutuhkan persetujuan eksplisit.
//! - `BLOCKED`: Ditolak (target APK pihak ketiga, `.so`, atau modifikasi verifikasi TLS/pinning).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::VtiError;
use crate::models::{
    OperationMode, PatchAuthorization, PatchOperation, PatchOperationKind, PatchPlan,
    PatchResult, PatchTargetOwnership,
};
use crate::patch::{
    append_audit_entry, apply_patch_plan, create_patch_plan, rollback_from_backup,
    validate_target_policy,
};
use crate::sys::sha256_file_bounded;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemediationRisk {
    Safe,
    ReviewRequired,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemediationTargetCategory {
    UserOwnedAppConfig,
    AuthorizedTestFixture,
    DiagnosticConfigFile,
    AndroidCaTrustConfig,
    VpnProxyConfig,
    DnsConfig,
    InspectorOwnedConfig,
    ForbiddenThirdPartyTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationProposal {
    pub proposal_id: String,
    pub title: String,
    pub category: RemediationTargetCategory,
    pub risk: RemediationRisk,
    pub target_path: String,
    pub ownership: PatchTargetOwnership,
    pub explanation: String,
    pub operations: Vec<PatchOperation>,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationExecutionOutcome {
    pub proposal_id: String,
    pub dry_run: bool,
    pub risk: RemediationRisk,
    pub preflight_passed: bool,
    pub applied: bool,
    pub post_verify_passed: bool,
    pub auto_rolled_back: bool,
    pub sha256_before: String,
    pub sha256_after: String,
    pub explanation: String,
    pub patch_result: Option<PatchResult>,
}

/// Mengklasifikasikan risiko remediasi berdasarkan kategori target, ownership, dan operasi.
pub fn classify_remediation_risk(
    target_path: &Path,
    category: RemediationTargetCategory,
    ownership: PatchTargetOwnership,
    operations: &[PatchOperation],
) -> (RemediationRisk, Option<String>) {
    if category == RemediationTargetCategory::ForbiddenThirdPartyTarget
        || ownership == PatchTargetOwnership::ThirdPartyTarget
    {
        return (
            RemediationRisk::Blocked,
            Some("Modifikasi target pihak ketiga / APK / library native dilarang keras.".to_string()),
        );
    }

    if let Err(e) = validate_target_policy(target_path, ownership, operations) {
        return (RemediationRisk::Blocked, Some(e.to_string()));
    }

    match category {
        RemediationTargetCategory::DiagnosticConfigFile
        | RemediationTargetCategory::InspectorOwnedConfig
        | RemediationTargetCategory::AuthorizedTestFixture => (RemediationRisk::Safe, None),
        RemediationTargetCategory::UserOwnedAppConfig
        | RemediationTargetCategory::AndroidCaTrustConfig
        | RemediationTargetCategory::VpnProxyConfig
        | RemediationTargetCategory::DnsConfig => (RemediationRisk::ReviewRequired, None),
        RemediationTargetCategory::ForbiddenThirdPartyTarget => (
            RemediationRisk::Blocked,
            Some("Kategori target diblokir oleh kebijakan keamanan.".to_string()),
        ),
    }
}

/// Membangun proposal remediasi terstruktur dari temuan diagnostik.
pub fn create_remediation_proposal(
    proposal_id: &str,
    title: &str,
    category: RemediationTargetCategory,
    target_path: &Path,
    ownership: PatchTargetOwnership,
    explanation: &str,
    operations: Vec<PatchOperation>,
) -> RemediationProposal {
    let (risk, blocked_reason) =
        classify_remediation_risk(target_path, category, ownership, &operations);

    RemediationProposal {
        proposal_id: proposal_id.to_string(),
        title: title.to_string(),
        category,
        risk,
        target_path: target_path.display().to_string(),
        ownership,
        explanation: explanation.to_string(),
        operations,
        blocked_reason,
    }
}

/// Menjalankan preflight audit, pembuatan plan, dry-run atau apply atomik, verifikasi pasca-apply,
/// dan auto-rollback jika `post_verify` gagal.
pub fn execute_remediation_proposal(
    proposal: &RemediationProposal,
    auth: &PatchAuthorization,
    dry_run: bool,
    explicit_review_approved: bool,
    backup_dir: &Path,
    audit_log_path: &Path,
    post_verify_fn: impl FnOnce(&Path) -> bool,
) -> Result<RemediationExecutionOutcome, VtiError> {
    if proposal.risk == RemediationRisk::Blocked {
        let reason = proposal
            .blocked_reason
            .clone()
            .unwrap_or_else(|| "Proposal diblokir oleh kebijakan keamanan".to_string());
        let _ = append_audit_entry(
            audit_log_path,
            "REMEDIATION_BLOCKED",
            auth.mode,
            Some(&proposal.target_path),
            Some(&proposal.proposal_id),
            None,
            None,
            None,
            "BLOCKED",
            &reason,
        );
        return Err(VtiError::PolicyViolation(reason));
    }

    let target = Path::new(&proposal.target_path);
    let sha_before = sha256_file_bounded(target, crate::patch::MAX_PATCH_FILE_BYTES)?;
    let plan: PatchPlan = create_patch_plan(
        auth.mode,
        target,
        proposal.ownership,
        proposal.operations.clone(),
    )?;

    if dry_run {
        let _ = append_audit_entry(
            audit_log_path,
            "REMEDIATION_DRY_RUN",
            auth.mode,
            Some(&proposal.target_path),
            Some(&plan.plan_id),
            None,
            Some(&sha_before),
            Some(&sha_before),
            "DRY_RUN_OK",
            &proposal.explanation,
        );
        return Ok(RemediationExecutionOutcome {
            proposal_id: proposal.proposal_id.clone(),
            dry_run: true,
            risk: proposal.risk,
            preflight_passed: true,
            applied: false,
            post_verify_passed: true,
            auto_rolled_back: false,
            sha256_before: sha_before.clone(),
            sha256_after: sha_before,
            explanation: format!("[DRY-RUN] {}", proposal.explanation),
            patch_result: None,
        });
    }

    if auth.mode != OperationMode::ControlledPatch || !auth.user_confirmed {
        return Err(VtiError::UnauthorizedMode(
            "Remediasi otomatis membutuhkan mode CONTROLLED_PATCH dan user_confirmed=true".to_string(),
        ));
    }

    if proposal.risk == RemediationRisk::ReviewRequired && !explicit_review_approved {
        return Err(VtiError::UnauthorizedMode(
            "Proposal REVIEW_REQUIRED membutuhkan persetujuan eksplisit sebelum diterapkan"
                .to_string(),
        ));
    }

    let exec_res = apply_patch_plan(&plan, auth, backup_dir, audit_log_path)?;
    let post_ok = post_verify_fn(target);

    if !post_ok {
        let mut rolled_back = false;
        if let Some(bak) = &exec_res.backup {
            if rollback_from_backup(backup_dir, &bak.backup_id, audit_log_path).is_ok() {
                rolled_back = true;
            }
        }
        let sha_after = sha256_file_bounded(target, crate::patch::MAX_PATCH_FILE_BYTES)
            .unwrap_or_else(|_| sha_before.clone());
        return Ok(RemediationExecutionOutcome {
            proposal_id: proposal.proposal_id.clone(),
            dry_run: false,
            risk: proposal.risk,
            preflight_passed: true,
            applied: false,
            post_verify_passed: false,
            auto_rolled_back: rolled_back,
            sha256_before: sha_before,
            sha256_after: sha_after,
            explanation: format!(
                "Verifikasi pasca-apply gagal; rollback otomatis={}",
                rolled_back
            ),
            patch_result: Some(exec_res),
        });
    }

    Ok(RemediationExecutionOutcome {
        proposal_id: proposal.proposal_id.clone(),
        dry_run: false,
        risk: proposal.risk,
        preflight_passed: true,
        applied: true,
        post_verify_passed: true,
        auto_rolled_back: false,
        sha256_before: exec_res.sha256_before.clone(),
        sha256_after: exec_res.sha256_after.clone(),
        explanation: proposal.explanation.clone(),
        patch_result: Some(exec_res),
    })
}

/// Helper untuk membuat operasi `SetConfigKey` pada file konfigurasi diagnostik/properti.
pub fn config_key_operation(id: &str, description: &str, key: &str, value: &str) -> PatchOperation {
    PatchOperation {
        operation_id: id.to_string(),
        kind: PatchOperationKind::SetConfigKey,
        description: description.to_string(),
        target_pattern: None,
        replacement: None,
        config_key: Some(key.to_string()),
        config_value: Some(value.to_string()),
    }
}
