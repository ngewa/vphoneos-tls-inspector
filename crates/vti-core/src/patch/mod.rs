//! Controlled Patch Engine (Phase 3).
//!
//! Mendukung modifikasi terbatas hanya pada konfigurasi dan test fixture milik sendiri
//! yang diotorisasi secara eksplisit dalam mode `CONTROLLED_PATCH`.
//! Seluruh binary/APK pihak ketiga dan mekanisme verifikasi TLS/pinning ditolak secara ketat.

pub mod audit;
pub mod backup;
pub mod executor;
pub mod plan;
pub mod remediation;
pub mod rollback;
pub mod validation;

use std::path::Path;

pub use audit::{append_audit_entry, read_audit_history, sanitize_audit_text};
pub use backup::{create_backup, list_backups, validate_backup};
pub use executor::apply_patch_plan;
pub use plan::create_patch_plan;
pub use remediation::{
    classify_remediation_risk, config_key_operation, create_remediation_proposal,
    execute_remediation_proposal, RemediationExecutionOutcome, RemediationProposal,
    RemediationRisk, RemediationTargetCategory,
};
pub use rollback::rollback_from_backup;
pub use validation::{validate_authorization, validate_patch_plan, validate_target_policy};

/// Batas maksimum ukuran file konfigurasi/test fixture yang diizinkan untuk patch (2 MiB).
pub const MAX_PATCH_FILE_BYTES: usize = 2 * 1024 * 1024;

const ALLOWED_EXTENSIONS: &[&str] = &[
    "json",
    "toml",
    "yaml",
    "yml",
    "conf",
    "cfg",
    "ini",
    "txt",
    "properties",
    "xml",
];

const FORBIDDEN_EXTENSIONS: &[&str] = &[
    "so", "apk", "dex", "jar", "oat", "vdex", "odex", "art", "bin", "elf", "exe", "dylib",
];

const FORBIDDEN_PATH_PREFIXES: &[&str] = &[
    "/system/",
    "/vendor/",
    "/apex/",
    "/product/",
    "/odm/",
    "/proc/",
    "/sys/",
    "/dev/",
];

const FORBIDDEN_TARGET_KEYWORDS: &[&str] = &[
    "melolo",
    "com.worldance.drama",
    "libsscronet",
    "libttboringssl",
    "libttcrypto",
    "libmetasec",
    "libpglarmor",
    "libttmverify",
];

const FORBIDDEN_TLS_SECURITY_KEYWORDS: &[&str] = &[
    "ssl_ctx_set_custom_verify",
    "ssl_ctx_set_verify",
    "ssl_set_verify",
    "ssl_ctx_set_cert_verify_callback",
    "x509_verify_cert",
    "trustmanager",
    "hostnameverifier",
    "certificatepinning",
    "cert_pinning",
    "disable_tls_verify",
    "disable_ssl_verify",
    "bypass_pinning",
];

pub(crate) fn is_allowed_extension(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext {
        Some(e) => {
            if FORBIDDEN_EXTENSIONS.contains(&e.as_str()) {
                return false;
            }
            ALLOWED_EXTENSIONS.contains(&e.as_str())
        }
        None => false,
    }
}

pub(crate) fn has_forbidden_path_or_keyword(path: &Path) -> Option<&'static str> {
    let normalized = path.to_string_lossy().to_ascii_lowercase();
    for prefix in FORBIDDEN_PATH_PREFIXES {
        if normalized.starts_with(prefix) {
            return Some(prefix);
        }
    }
    for kw in FORBIDDEN_TARGET_KEYWORDS {
        if normalized.contains(kw) {
            return Some(kw);
        }
    }
    None
}

pub(crate) fn contains_forbidden_tls_security_keyword(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_TLS_SECURITY_KEYWORDS
        .iter()
        .copied()
        .find(|kw| lower.contains(kw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VtiError;
    use crate::models::{
        OperationMode, PatchAuthorization, PatchOperation, PatchOperationKind, PatchTargetOwnership,
    };
    use crate::sys::sha256_file_bounded;
    use std::fs;
    use std::path::PathBuf;

    fn temp_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vti_phase3_test_{}_{}",
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_auth(mode: OperationMode, confirmed: bool) -> PatchAuthorization {
        PatchAuthorization {
            authorization_id: "auth_test".to_string(),
            mode,
            user_confirmed: confirmed,
            ownership: PatchTargetOwnership::AuthorizedTestFixture,
            authorized_scope: "unit-test-fixture".to_string(),
            confirmed_by: "test-runner".to_string(),
            issued_at_epoch_secs: 1000,
        }
    }

    fn sample_op() -> PatchOperation {
        PatchOperation {
            operation_id: "op_1".to_string(),
            kind: PatchOperationKind::SetConfigKey,
            description: "Update log level".to_string(),
            target_pattern: None,
            replacement: None,
            config_key: Some("log_level".to_string()),
            config_value: Some("debug".to_string()),
        }
    }

    #[test]
    fn test_default_operation_mode_is_read_only() {
        assert_eq!(OperationMode::default(), OperationMode::ReadOnly);
        assert_eq!(OperationMode::ReadOnly.as_str(), "READ_ONLY");
    }

    #[test]
    fn test_patch_plan_does_not_modify_target_file() {
        let dir = temp_test_dir("plan_readonly");
        let target = dir.join("fixture.conf");
        fs::write(&target, "log_level=info\n").unwrap();
        let sha_before = sha256_file_bounded(&target, MAX_PATCH_FILE_BYTES).unwrap();

        let plan = create_patch_plan(
            OperationMode::ReadOnly,
            &target,
            PatchTargetOwnership::AuthorizedTestFixture,
            vec![sample_op()],
        )
        .unwrap();

        let sha_after = sha256_file_bounded(&target, MAX_PATCH_FILE_BYTES).unwrap();
        assert_eq!(sha_before, sha_after);
        assert_eq!(plan.sha256_before, sha_before);
        assert!(!plan.executed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reject_operation_without_authorization_or_read_only() {
        let dir = temp_test_dir("unauth");
        let target = dir.join("fixture.conf");
        fs::write(&target, "log_level=info\n").unwrap();

        let plan = create_patch_plan(
            OperationMode::ReadOnly,
            &target,
            PatchTargetOwnership::AuthorizedTestFixture,
            vec![sample_op()],
        )
        .unwrap();

        // 1. Mode READ_ONLY ditolak
        let err_ro = apply_patch_plan(
            &plan,
            &sample_auth(OperationMode::ReadOnly, true),
            &dir.join("bak"),
            &dir.join("audit.jsonl"),
        )
        .unwrap_err();
        assert!(matches!(err_ro, VtiError::UnauthorizedMode(_)));

        // 2. Tanpa user_confirmed=true ditolak
        let err_unconfirmed = apply_patch_plan(
            &plan,
            &sample_auth(OperationMode::ControlledPatch, false),
            &dir.join("bak"),
            &dir.join("audit.jsonl"),
        )
        .unwrap_err();
        assert!(matches!(err_unconfirmed, VtiError::UnauthorizedMode(_)));
        assert_eq!(fs::read_to_string(&target).unwrap(), "log_level=info\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reject_policy_violations_third_party_binary_and_tls_bypass() {
        let dir = temp_test_dir("policy");
        let so_target = dir.join("libttboringssl.so");
        let melolo_cfg = dir.join("melolo_config.json");
        let valid_cfg = dir.join("app_fixture.conf");
        fs::write(&so_target, "dummy").unwrap();
        fs::write(&melolo_cfg, "{}").unwrap();
        fs::write(&valid_cfg, "a=1\n").unwrap();

        // Binary .so & third-party name ditolak
        assert!(matches!(
            validate_target_policy(
                &so_target,
                PatchTargetOwnership::AuthorizedTestFixture,
                &[sample_op()]
            ),
            Err(VtiError::PolicyViolation(_))
        ));

        // Target Melolo ditolak
        assert!(matches!(
            validate_target_policy(
                &melolo_cfg,
                PatchTargetOwnership::AuthorizedTestFixture,
                &[sample_op()]
            ),
            Err(VtiError::PolicyViolation(_))
        ));

        // ThirdPartyTarget ownership ditolak
        assert!(matches!(
            validate_target_policy(
                &valid_cfg,
                PatchTargetOwnership::ThirdPartyTarget,
                &[sample_op()]
            ),
            Err(VtiError::PolicyViolation(_))
        ));

        // Upaya modifikasi verifikasi TLS / pinning ditolak
        let tls_op = PatchOperation {
            operation_id: "op_bad".to_string(),
            kind: PatchOperationKind::SetConfigKey,
            description: "disable_tls_verify".to_string(),
            target_pattern: None,
            replacement: None,
            config_key: Some("SSL_CTX_set_custom_verify".to_string()),
            config_value: Some("0".to_string()),
        };
        assert!(matches!(
            validate_target_policy(
                &valid_cfg,
                PatchTargetOwnership::UserOwnedConfig,
                &[tls_op]
            ),
            Err(VtiError::PolicyViolation(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_conflict_detection_when_file_changes_after_plan() {
        let dir = temp_test_dir("conflict");
        let target = dir.join("fixture.conf");
        fs::write(&target, "log_level=info\n").unwrap();

        let plan = create_patch_plan(
            OperationMode::ControlledPatch,
            &target,
            PatchTargetOwnership::AuthorizedTestFixture,
            vec![sample_op()],
        )
        .unwrap();

        // Ubah file setelah plan dibuat -> konflik hash
        fs::write(&target, "log_level=warn\n").unwrap();

        let err = apply_patch_plan(
            &plan,
            &sample_auth(OperationMode::ControlledPatch, true),
            &dir.join("bak"),
            &dir.join("audit.jsonl"),
        )
        .unwrap_err();
        assert!(matches!(err, VtiError::HashConflict(_)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_hash_mismatch_on_corrupted_backup_blocks_rollback() {
        let dir = temp_test_dir("bak_mismatch");
        let target = dir.join("fixture.conf");
        let bak_dir = dir.join("bak");
        let audit_log = dir.join("audit.jsonl");
        fs::write(&target, "mode=safe\n").unwrap();

        let backup = create_backup(&target, &bak_dir, "plan_1").unwrap();
        // Rusak isi file backup
        fs::write(&backup.backup_path, "corrupted_bytes").unwrap();

        let err = rollback_from_backup(&bak_dir, &backup.backup_id, &audit_log).unwrap_err();
        assert!(matches!(err, VtiError::RollbackFailed(_)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_backup_atomic_write_rollback_and_audit_trail_sanitization() {
        let dir = temp_test_dir("full_flow");
        let target = dir.join("fixture.conf");
        let bak_dir = dir.join("bak");
        let audit_log = dir.join("audit.jsonl");
        fs::write(&target, "log_level=info\n").unwrap();
        let original_sha = sha256_file_bounded(&target, MAX_PATCH_FILE_BYTES).unwrap();

        let plan = create_patch_plan(
            OperationMode::ControlledPatch,
            &target,
            PatchTargetOwnership::AuthorizedTestFixture,
            vec![sample_op()],
        )
        .unwrap();

        let res = apply_patch_plan(
            &plan,
            &sample_auth(OperationMode::ControlledPatch, true),
            &bak_dir,
            &audit_log,
        )
        .unwrap();
        assert!(res.success);
        assert!(res.verified);
        assert_eq!(res.sha256_before, original_sha);
        assert_ne!(res.sha256_after, original_sha);
        assert_eq!(fs::read_to_string(&target).unwrap(), "log_level=debug\n");

        let backup = res.backup.unwrap();
        assert!(backup.validated);

        // Rollback dari backup yang tervalidasi
        let rb = rollback_from_backup(&bak_dir, &backup.backup_id, &audit_log).unwrap();
        assert!(rb.success);
        assert!(rb.verified);
        assert_eq!(rb.restored_sha256, original_sha);
        assert_eq!(fs::read_to_string(&target).unwrap(), "log_level=info\n");

        // Uji sanitasi audit log (token/password tidak boleh tersimpan)
        append_audit_entry(
            &audit_log,
            "TEST_SENSITIVE",
            OperationMode::ControlledPatch,
            None,
            None,
            None,
            None,
            None,
            "OK",
            "bearer_token=super_secret_value",
        )
        .unwrap();

        let history = read_audit_history(&audit_log).unwrap();
        assert!(history.len() >= 3);
        let raw_audit = fs::read_to_string(&audit_log).unwrap();
        assert!(!raw_audit.contains("super_secret_value"));
        assert!(raw_audit.contains("[REDACTED_SENSITIVE_DATA:TOKEN]"));

        let _ = fs::remove_dir_all(&dir);
    }
}
