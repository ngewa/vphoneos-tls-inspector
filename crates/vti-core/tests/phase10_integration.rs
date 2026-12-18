use std::collections::HashMap;

use vti_core::correlation::NetworkDiagnosticsSnapshot;
use vti_core::phase10::{
    build_diagnostic_report_v3, compute_confidence_dimensions, correlate_phase10_root_causes,
    filter_and_sanitize_logcat_lines, parse_proc_net_table, render_diagnostic_report_v3_markdown,
    BaselineValidation, BrowserControlValidation, Phase10EpistemicStatus, Phase10RootCauseCode,
    ReqableActiveValidation, ReqableValidationMatrix, TargetAppValidation, TriStateEvidence,
};
use vti_core::tls_deep::{deep_analyze_elf_bytes, resolve_elf_symbol_detailed, ElfSymbolResolutionKind};
use vti_core::verification::VerificationOutcome;

fn sample_elf_with_defined_and_imported_sym() -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[40..48].copy_from_slice(&512u64.to_le_bytes()); // e_shoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    // PT_LOAD
    buf[64..68].copy_from_slice(&1u32.to_le_bytes());
    buf[68..72].copy_from_slice(&5u32.to_le_bytes());
    buf[96..104].copy_from_slice(&4096u64.to_le_bytes());
    buf[104..112].copy_from_slice(&4096u64.to_le_bytes());
    buf[112..120].copy_from_slice(&4096u64.to_le_bytes());

    // Section 1: .symtab at 1024 (3 entries * 24 bytes = 72 bytes)
    let sh1 = 512 + 64;
    buf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes()); // ".symtab"
    buf[sh1 + 4..sh1 + 8].copy_from_slice(&2u32.to_le_bytes()); // SHT_SYMTAB
    buf[sh1 + 24..sh1 + 32].copy_from_slice(&1024u64.to_le_bytes());
    buf[sh1 + 32..sh1 + 40].copy_from_slice(&72u64.to_le_bytes());
    buf[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes()); // sh_link -> .dynstr
    buf[sh1 + 56..sh1 + 64].copy_from_slice(&24u64.to_le_bytes());

    // Section 2: .dynstr at 1200
    let sh2 = 512 + 128;
    buf[sh2..sh2 + 4].copy_from_slice(&9u32.to_le_bytes()); // ".dynstr"
    buf[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    buf[sh2 + 24..sh2 + 32].copy_from_slice(&1200u64.to_le_bytes());
    buf[sh2 + 32..sh2 + 40].copy_from_slice(&64u64.to_le_bytes());

    // Section 3: .shstrtab at 1300
    let sh3 = 512 + 192;
    buf[sh3..sh3 + 4].copy_from_slice(&17u32.to_le_bytes());
    buf[sh3 + 4..sh3 + 8].copy_from_slice(&3u32.to_le_bytes());
    buf[sh3 + 24..sh3 + 32].copy_from_slice(&1300u64.to_le_bytes());
    buf[sh3 + 32..sh3 + 40].copy_from_slice(&64u64.to_le_bytes());

    let shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0";
    buf[1300..1300 + shstr.len()].copy_from_slice(shstr);
    let dynstr = b"\0SSL_do_handshake\0SSL_CTX_set_custom_verify\0";
    buf[1200..1200 + dynstr.len()].copy_from_slice(dynstr);

    // Sym 1: SSL_do_handshake -> defined function (st_shndx=1, st_value=0x1234, st_info=0x12 GLOBAL FUNC)
    let s1 = 1024 + 24;
    buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[s1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    buf[s1 + 6..s1 + 8].copy_from_slice(&1u16.to_le_bytes());
    buf[s1 + 8..s1 + 16].copy_from_slice(&0x1234u64.to_le_bytes());

    // Sym 2: SSL_CTX_set_custom_verify -> imported function (st_shndx=0, st_value=0, st_info=0x12)
    let s2 = 1024 + 48;
    buf[s2..s2 + 4].copy_from_slice(&18u32.to_le_bytes());
    buf[s2 + 4] = 0x12;
    buf[s2 + 6..s2 + 8].copy_from_slice(&0u16.to_le_bytes());
    buf[s2 + 8..s2 + 16].copy_from_slice(&0u64.to_le_bytes());

    // Marker Cronet
    buf[2000..2012].copy_from_slice(b"Cronet/128.0");
    buf
}

#[test]
fn test_phase10_elf_symbol_zero_offset_not_treated_as_valid_local_function() {
    let bytes = sample_elf_with_defined_and_imported_sym();
    let elf = goblin::elf::Elf::parse(&bytes).unwrap();

    let def_sym = resolve_elf_symbol_detailed(&elf, "SSL_do_handshake");
    assert_eq!(def_sym.resolution_kind, ElfSymbolResolutionKind::DefinedFunction);
    assert!(def_sym.valid_local_address);
    assert_eq!(def_sym.st_value, 0x1234);

    let imp_sym = resolve_elf_symbol_detailed(&elf, "SSL_CTX_set_custom_verify");
    assert_eq!(imp_sym.resolution_kind, ElfSymbolResolutionKind::ImportedFunction);
    assert!(!imp_sym.valid_local_address);
    assert_eq!(imp_sym.st_value, 0);

    let missing = resolve_elf_symbol_detailed(&elf, "NonExistent_Symbol");
    assert_eq!(missing.resolution_kind, ElfSymbolResolutionKind::NotFound);
    assert!(!missing.valid_local_address);
}

#[test]
fn test_phase10_confidence_dimensions_separate_presence_from_usage_and_pinning() {
    let bytes = sample_elf_with_defined_and_imported_sym();
    let deep = deep_analyze_elf_bytes("libsscronet.so", None, &bytes).unwrap();
    let dims = compute_confidence_dimensions(&[deep], None, &[], &[]);
    assert!(dims.stack_presence_confidence > 0.0);
    assert_eq!(dims.stack_usage_confidence, 0.0);
    assert_eq!(dims.pinning_evidence_confidence, 0.0);
    assert_eq!(dims.quic_usage_confidence, 0.0);
}

#[test]
fn test_phase10_socket_correlation_udp_443_not_assumed_quic() {
    let proc_net_udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C40 08080808:01BB 01 00000000:00000000 00:00000000 00000000 10119        0 98765 2 00000000 0
";
    let mut fd_map = HashMap::new();
    fd_map.insert(98765u64, 42u32);
    let recs = parse_proc_net_table(
        proc_net_udp,
        "UDP",
        4222,
        Some(10119),
        "com.example.app",
        "/proc/4222/net/udp",
        &fd_map,
        &["libsscronet.so".to_string()],
        1000,
    );
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].remote_port, 443);
    assert_eq!(recs[0].fd, Some(42));
    assert!(!recs[0].quic_confirmed);
}

#[test]
fn test_phase10_logcat_sanitizes_secrets() {
    let raw = "\
12-18 05:50:10.100 4222 I Cronet: Handshake SSL failed with token=secret_abc_123
12-18 05:50:10.101 4222 D Cookie: Cookie: session=xyz_private
12-18 05:50:10.102 4222 I ActivityManager: unrelated line
";
    let entries = filter_and_sanitize_logcat_lines(raw);
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].message.contains("secret_abc_123"));
    assert!(entries[0].message.contains("[REDACTED_SENSITIVE_DATA:TOKEN]"));
}

#[test]
fn test_phase10_root_cause_unknown_propagation_and_report_v3() {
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
    let matrix = ReqableValidationMatrix {
        baseline_without_reqable: BaselineValidation {
            app_connectivity: TriStateEvidence::Unknown,
            dns_resolution: TriStateEvidence::Unknown,
            tcp_udp_connections_observed: 0,
            tls_outcome: TriStateEvidence::Unknown,
        },
        reqable_active: ReqableActiveValidation {
            vpn_state: TriStateEvidence::False,
            proxy_state: TriStateEvidence::False,
            proxy_reachability: TriStateEvidence::Unknown,
            ca_trust_state: TriStateEvidence::Unknown,
            dns_state: TriStateEvidence::Unknown,
            request_capture_result: TriStateEvidence::Unknown,
        },
        browser_control: BrowserControlValidation {
            https_request_tested: true,
            visible_in_reqable: TriStateEvidence::True,
            certificate_verified: TriStateEvidence::True,
        },
        target_application: TargetAppValidation {
            https_request_tested: true,
            connection_visible_in_reqable: TriStateEvidence::False,
            tls_succeeded: TriStateEvidence::Unknown,
            request_decrypted: TriStateEvidence::Unknown,
        },
        notes: vec![],
    };

    let causes = correlate_phase10_root_causes(&[], None, &net, &[], &matrix);
    assert!(causes.iter().any(|c| c.code == Phase10RootCauseCode::ProxyNotConfigured && c.status == Phase10EpistemicStatus::Confirmed));
    assert!(causes.iter().any(|c| c.code == Phase10RootCauseCode::ConnectionBypassesExpectedProxy && c.status == Phase10EpistemicStatus::Inferred));

    let v3 = build_diagnostic_report_v3("com.example.app", &[], None, &net, &[], matrix, vec![]);
    assert_eq!(v3.overall_verdict, VerificationOutcome::Unknown);
    assert!(!v3.coverage.missing_evidence.is_empty());
    let md = render_diagnostic_report_v3_markdown(&v3);
    assert!(md.contains("Report V3"));
    assert!(md.contains("Bukti yang Hilang (Missing Evidence)"));
}
