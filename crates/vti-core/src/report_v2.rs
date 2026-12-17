//! Phase 9 — Comprehensive Diagnostic Report (JSON & Markdown, 15 Bagian).

use serde::{Deserialize, Serialize};

use crate::correlation::{CorrelationReport, NetworkDiagnosticsSnapshot, RootCauseCandidate};
use crate::models::{EnvironmentInfo, LibraryInventoryItem, RuntimeTlsObservation};
use crate::patch::remediation::{RemediationExecutionOutcome, RemediationProposal};
use crate::tls_deep::DeepElfAnalysis;
use crate::verification::PostRemediationVerificationReport;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfidenceSummaryItem {
    pub subject: String,
    pub score: f32,
    pub label: String,
    pub epistemic_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackSummaryInfo {
    pub available_backups: usize,
    pub auto_rolled_back: bool,
    pub last_backup_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReportV2 {
    pub executive_summary: String,
    pub target_application_identity: String,
    pub environment_information: EnvironmentInfo,
    pub native_library_inventory: Vec<LibraryInventoryItem>,
    pub tls_stack_classification: Vec<String>,
    pub elf_analysis: Vec<DeepElfAnalysis>,
    pub runtime_observations: Option<RuntimeTlsObservation>,
    pub trust_configuration: String,
    pub proxy_vpn_dns_diagnostics: NetworkDiagnosticsSnapshot,
    pub root_cause_candidates: Vec<RootCauseCandidate>,
    pub confidence_scores: Vec<ConfidenceSummaryItem>,
    pub remediation_proposals: Vec<RemediationProposal>,
    pub applied_changes: Vec<RemediationExecutionOutcome>,
    pub rollback_information: RollbackSummaryInfo,
    pub verification_results: Option<PostRemediationVerificationReport>,
}

/// Membangun objek `DiagnosticReportV2` 15 bagian dari seluruh hasil Phase 1–8.
#[allow(clippy::too_many_arguments)]
pub fn build_diagnostic_report_v2(
    target_package: &str,
    env: EnvironmentInfo,
    inventory: Vec<LibraryInventoryItem>,
    elf_analysis: Vec<DeepElfAnalysis>,
    runtime_observations: Option<RuntimeTlsObservation>,
    correlation: &CorrelationReport,
    remediation_proposals: Vec<RemediationProposal>,
    applied_changes: Vec<RemediationExecutionOutcome>,
    rollback_information: RollbackSummaryInfo,
    verification_results: Option<PostRemediationVerificationReport>,
) -> DiagnosticReportV2 {
    let tls_stack_classification: Vec<String> = elf_analysis
        .iter()
        .map(|a| {
            format!(
                "{}: {:?} ({:.2} / {})",
                a.library_name,
                a.tls_fingerprint.classification,
                a.tls_fingerprint.confidence_score,
                a.tls_fingerprint.confidence_label
            )
        })
        .collect();

    let mut confidence_scores: Vec<ConfidenceSummaryItem> = elf_analysis
        .iter()
        .map(|a| ConfidenceSummaryItem {
            subject: format!("ELF:{}", a.library_name),
            score: a.tls_fingerprint.confidence_score,
            label: a.tls_fingerprint.confidence_label.clone(),
            epistemic_state: "CONFIRMED_STATIC".to_string(),
        })
        .collect();

    for f in &correlation.findings {
        confidence_scores.push(ConfidenceSummaryItem {
            subject: f.finding_id.clone(),
            score: f.confidence,
            label: format!("{:?}", f.verdict),
            epistemic_state: format!("{:?}", f.epistemic_state),
        });
    }

    let trust_configuration = format!(
        "User CA: {:?} | System CA: {:?}",
        correlation.network_snapshot.user_ca_cert_count,
        correlation.network_snapshot.system_ca_cert_count
    );

    let executive_summary = format!(
        "Target '{}' | {} modul ELF dianalisis | {} temuan korelasi | {} kandidat akar masalah | {} proposal remediasi.",
        target_package,
        elf_analysis.len(),
        correlation.findings.len(),
        correlation.root_cause_candidates.len(),
        remediation_proposals.len()
    );

    DiagnosticReportV2 {
        executive_summary,
        target_application_identity: target_package.to_string(),
        environment_information: env,
        native_library_inventory: inventory,
        tls_stack_classification,
        elf_analysis,
        runtime_observations,
        trust_configuration,
        proxy_vpn_dns_diagnostics: correlation.network_snapshot.clone(),
        root_cause_candidates: correlation.root_cause_candidates.clone(),
        confidence_scores,
        remediation_proposals,
        applied_changes,
        rollback_information,
        verification_results,
    }
}

/// Merender `DiagnosticReportV2` menjadi laporan Markdown 15 bagian lengkap.
pub fn render_diagnostic_report_v2_markdown(report: &DiagnosticReportV2) -> String {
    let mut md = String::new();
    md.push_str("# Laporan Diagnostik TLS VPhoneOS (Phase 5–9)\n\n");
    md.push_str(&format!("## 1. Executive Summary\n{}\n\n", report.executive_summary));
    md.push_str(&format!(
        "## 2. Target Application Identity\n- Package: `{}`\n\n",
        report.target_application_identity
    ));
    md.push_str(&format!(
        "## 3. Environment Information\n- Android: `{}` (API `{}`)\n- ABI: `{}`\n- Kernel: `{}`\n\n",
        report.environment_information.android_release,
        report.environment_information.android_api_level,
        report.environment_information.abi,
        report.environment_information.kernel_version,
    ));
    md.push_str(&format!(
        "## 4. Native Library Inventory\nTotal library dievaluasi: {}\n\n",
        report.native_library_inventory.len()
    ));
    md.push_str("## 5. TLS Stack Classification\n");
    if report.tls_stack_classification.is_empty() {
        md.push_str("- UNKNOWN (belum ada ELF dianalisis)\n");
    } else {
        for s in &report.tls_stack_classification {
            md.push_str(&format!("- {}\n", s));
        }
    }
    md.push('\n');

    md.push_str("## 6. ELF Analysis\n");
    for elf in &report.elf_analysis {
        md.push_str(&format!(
            "- **{}** (`{}`, `{}`): SHA-256 `{}`, BuildID `{:?}`, DT_NEEDED `{:?}`, Symbols `imp={}/exp={}`\n",
            elf.library_name,
            elf.elf_header.elf_class,
            elf.elf_header.machine,
            elf.sha256,
            elf.build_id,
            elf.dt_needed,
            elf.symbols.imported_count,
            elf.symbols.exported_count
        ));
    }
    md.push('\n');

    md.push_str("## 7. Runtime Observations\n");
    if let Some(rt) = &report.runtime_observations {
        let loaded_count = rt.modules.iter().filter(|m| m.resolved_path.is_some()).count();
        md.push_str(&format!(
            "- Target: `{}` | Modul terpetakan: {} | Koneksi jaringan: {}\n\n",
            rt.target_package.as_deref().unwrap_or("all-accessible"),
            loaded_count,
            rt.socket_correlations.len()
        ));
    } else {
        md.push_str("- UNKNOWN (belum ada observasi runtime)\n\n");
    }

    md.push_str(&format!("## 8. Trust Configuration\n- {}\n\n", report.trust_configuration));
    md.push_str(&format!(
        "## 9. Proxy/VPN/DNS Diagnostics\n- Proxy: `{:?}` (reachable=`{:?}`)\n- VPN: `{:?}`\n- DNS: `{:?}`\n\n",
        report.proxy_vpn_dns_diagnostics.http_proxy,
        report.proxy_vpn_dns_diagnostics.proxy_reachable,
        report.proxy_vpn_dns_diagnostics.vpn_interfaces,
        report.proxy_vpn_dns_diagnostics.dns_servers
    ));

    md.push_str("## 10. Root-Cause Candidates\n");
    for rc in &report.root_cause_candidates {
        md.push_str(&format!(
            "- **{}** [`{:?}` / likelihood={}]: {}\n",
            rc.cause_id, rc.epistemic_state, rc.likelihood, rc.summary
        ));
    }
    md.push('\n');

    md.push_str("## 11. Confidence Scores\n");
    for cs in &report.confidence_scores {
        md.push_str(&format!(
            "- `{}`: {:.2} (`{}` / `{}`)\n",
            cs.subject, cs.score, cs.label, cs.epistemic_state
        ));
    }
    md.push('\n');

    md.push_str("## 12. Remediation Proposals\n");
    for p in &report.remediation_proposals {
        md.push_str(&format!(
            "- **{}** [`{:?}`]: {} (`{}`)\n",
            p.proposal_id, p.risk, p.title, p.target_path
        ));
    }
    md.push('\n');

    md.push_str("## 13. Applied Changes\n");
    for ch in &report.applied_changes {
        md.push_str(&format!(
            "- **{}**: dry_run=`{}`, applied=`{}`, verified=`{}`, rollback=`{}`\n",
            ch.proposal_id, ch.dry_run, ch.applied, ch.post_verify_passed, ch.auto_rolled_back
        ));
    }
    md.push('\n');

    md.push_str(&format!(
        "## 14. Rollback Information\n- Backups tersedia: {} | Auto rollback: `{}` | Last backup ID: `{:?}`\n\n",
        report.rollback_information.available_backups,
        report.rollback_information.auto_rolled_back,
        report.rollback_information.last_backup_id
    ));

    md.push_str("## 15. Verification Results\n");
    if let Some(v) = &report.verification_results {
        md.push_str(&format!("- Overall: `{:?}` — {}\n", v.overall_outcome, v.summary));
        for c in &v.checks {
            md.push_str(&format!(
                "  - **{}**: `{:?}` (`{}` -> `{}`)\n",
                c.check_name, c.outcome, c.before_value, c.after_value
            ));
        }
    } else {
        md.push_str("- UNKNOWN (belum ada verifikasi pasca-remediasi)\n");
    }

    md
}
