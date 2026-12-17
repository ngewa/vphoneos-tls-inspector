use std::fs;
use std::path::PathBuf;

use vti_core::correlation::{
    correlate_evidence, FindingEpistemicState, FindingVerdict, NetworkDiagnosticsSnapshot,
};
use vti_core::models::{
    OperationMode, PatchAuthorization, PatchTargetOwnership,
};
use vti_core::patch::{
    config_key_operation, create_remediation_proposal, execute_remediation_proposal,
    RemediationRisk, RemediationTargetCategory,
};
use vti_core::report_v2::{
    build_diagnostic_report_v2, render_diagnostic_report_v2_markdown, RollbackSummaryInfo,
};
use vti_core::tls_deep::{deep_analyze_elf_bytes, TlsStackClass};
use vti_core::verification::{verify_post_remediation, VerificationOutcome};

fn minimal_elf64_aarch64_with_marker(marker: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD
    buf[64..68].copy_from_slice(&1u32.to_le_bytes());
    buf[68..72].copy_from_slice(&5u32.to_le_bytes());
    buf[96..104].copy_from_slice(&4096u64.to_le_bytes());
    buf[104..112].copy_from_slice(&4096u64.to_le_bytes());
    buf[112..120].copy_from_slice(&4096u64.to_le_bytes());
    let end = (512 + marker.len()).min(buf.len());
    buf[512..end].copy_from_slice(&marker[..(end - 512)]);
    buf
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "vti_p5_9_{}_{}",
        name,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|x| x.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn test_phase5_deep_elf_classifies_stacks_and_never_infers_pinning() {
    let cronet_bytes = minimal_elf64_aarch64_with_marker(b"Cronet/128.0.6613.84");
    let cronet = deep_analyze_elf_bytes("libsscronet.so", None, &cronet_bytes).unwrap();
    assert_eq!(cronet.tls_fingerprint.classification, TlsStackClass::Cronet);
    assert!(!cronet.tls_fingerprint.pinning_inferred_from_symbols);
    assert_eq!(cronet.sha256.len(), 64);

    let boring_bytes = minimal_elf64_aarch64_with_marker(b"BoringSSL");
    let boring = deep_analyze_elf_bytes("libttboringssl.so", None, &boring_bytes).unwrap();
    assert_eq!(boring.tls_fingerprint.classification, TlsStackClass::BoringSsl);
    assert!(!boring.tls_fingerprint.pinning_inferred_from_symbols);

    let unknown_bytes = minimal_elf64_aarch64_with_marker(b"plain_library");
    let unknown = deep_analyze_elf_bytes("libfoo.so", None, &unknown_bytes).unwrap();
    assert_eq!(unknown.tls_fingerprint.classification, TlsStackClass::Unknown);
}

#[test]
fn test_phase6_correlation_never_promotes_unknown_without_evidence() {
    let net = NetworkDiagnosticsSnapshot {
        http_proxy: None,
        vpn_interfaces: vec![],
        dns_servers: vec![],
        user_ca_cert_count: None,
        system_ca_cert_count: None,
        proxy_reachable: None,
        reqable_outcome: None,
        notes: vec![],
    };
    let corr = correlate_evidence("com.example.app", &[], None, &net);
    assert!(corr
        .findings
        .iter()
        .all(|f| f.verdict == FindingVerdict::Unknown && f.epistemic_state == FindingEpistemicState::Unknown));
}

#[test]
fn test_phase7_remediation_risk_dryrun_and_auto_rollback() {
    let dir = temp_dir("remediation");
    let cfg = dir.join("diag.conf");
    let bak = dir.join("bak");
    let audit = dir.join("audit.jsonl");
    fs::write(&cfg, "proxy_port=8888\n").unwrap();

    // 1. Third-party target is BLOCKED
    let blocked = create_remediation_proposal(
        "p_blk",
        "Blocked",
        RemediationTargetCategory::ForbiddenThirdPartyTarget,
        &cfg,
        PatchTargetOwnership::ThirdPartyTarget,
        "Should block",
        vec![config_key_operation("op1", "set", "proxy_port", "9000")],
    );
    assert_eq!(blocked.risk, RemediationRisk::Blocked);

    // 2. SAFE proposal dry-run succeeds in READ_ONLY without modifying file
    let safe = create_remediation_proposal(
        "p_safe",
        "Update proxy port",
        RemediationTargetCategory::DiagnosticConfigFile,
        &cfg,
        PatchTargetOwnership::UserOwnedConfig,
        "Set proxy_port=9000",
        vec![config_key_operation("op2", "set", "proxy_port", "9000")],
    );
    assert_eq!(safe.risk, RemediationRisk::Safe);

    let ro_auth = PatchAuthorization {
        authorization_id: "a1".to_string(),
        mode: OperationMode::ReadOnly,
        user_confirmed: false,
        ownership: PatchTargetOwnership::UserOwnedConfig,
        authorized_scope: "diag".to_string(),
        confirmed_by: "test".to_string(),
        issued_at_epoch_secs: 100,
    };
    let dry = execute_remediation_proposal(&safe, &ro_auth, true, false, &bak, &audit, |_| true).unwrap();
    assert!(dry.dry_run);
    assert!(!dry.applied);
    assert_eq!(fs::read_to_string(&cfg).unwrap(), "proxy_port=8888\n");

    // 3. Apply with failed post-verification triggers automatic rollback
    let cp_auth = PatchAuthorization {
        mode: OperationMode::ControlledPatch,
        user_confirmed: true,
        ..ro_auth
    };
    let rb = execute_remediation_proposal(&safe, &cp_auth, false, false, &bak, &audit, |_| false).unwrap();
    assert!(!rb.applied);
    assert!(!rb.post_verify_passed);
    assert!(rb.auto_rolled_back);
    assert_eq!(fs::read_to_string(&cfg).unwrap(), "proxy_port=8888\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_phase8_and_9_verification_and_report_v2() {
    let net_before = NetworkDiagnosticsSnapshot {
        http_proxy: None,
        vpn_interfaces: vec![],
        dns_servers: vec!["8.8.8.8".to_string()],
        user_ca_cert_count: Some(0),
        system_ca_cert_count: Some(120),
        proxy_reachable: None,
        reqable_outcome: None,
        notes: vec![],
    };
    let net_after = NetworkDiagnosticsSnapshot {
        http_proxy: Some("127.0.0.1:9000".to_string()),
        vpn_interfaces: vec!["tun0".to_string()],
        dns_servers: vec!["8.8.8.8".to_string()],
        user_ca_cert_count: Some(1),
        system_ca_cert_count: Some(120),
        proxy_reachable: Some(true),
        reqable_outcome: Some("PASS".to_string()),
        notes: vec![],
    };

    let verify = verify_post_remediation("aaa", "bbb", &net_before, &net_after, Some(true), Some(true), None);
    assert!(verify.config_write_only_not_sufficient);
    assert_eq!(verify.overall_outcome, VerificationOutcome::PartialPass);

    let corr = correlate_evidence("com.example.app", &[], None, &net_after);
    let (env_info, _) = vti_core::probes::environment::collect();
    let report = build_diagnostic_report_v2(
        "com.example.app",
        env_info,
        vec![],
        vec![],
        None,
        &corr,
        vec![],
        vec![],
        RollbackSummaryInfo {
            available_backups: 0,
            auto_rolled_back: false,
            last_backup_id: None,
        },
        Some(verify),
    );
    let md = render_diagnostic_report_v2_markdown(&report);
    assert!(md.contains("## 1. Executive Summary"));
    assert!(md.contains("## 15. Verification Results"));
}
