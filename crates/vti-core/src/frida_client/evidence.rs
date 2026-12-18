//! Phase 11D & 11E — Evidence Pipeline & Diagnostic Report V4.
//!
//! Mengumpulkan bukti dari Frida runtime agent + static ELF + /proc maps + socket + Reqable
//! dengan deduplikasi, pemisahan PID, preservasi confidence, dan pembuatan Report V4 (JSON/MD).

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::frida_client::agent::{AgentEventKind, AgentRuntimeEvent};
use crate::frida_client::client::{FridaAttachSession, FridaServerInfo};
use crate::phase10::{DiagnosticReportV3, Phase10RootCauseCandidate};
use crate::verification::VerificationOutcome;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceSourceKind {
    StaticElf,
    ProcMaps,
    FridaRuntime,
    SocketObservation,
    TlsLifecycle,
    ReqableManualValidation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceObservationStatus {
    Confirmed,
    Inferred,
    Unknown,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase11EvidenceRecord {
    pub evidence_id: String,
    pub source: EvidenceSourceKind,
    pub event_type: String,
    pub timestamp: u64,
    pub pid: u32,
    pub package_name: String,
    pub module_name: Option<String>,
    pub confidence: f32,
    pub observation_status: EvidenceObservationStatus,
    pub provenance: String,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct EvidencePipeline {
    records: Vec<Phase11EvidenceRecord>,
    seen_keys: HashSet<String>,
}

impl EvidencePipeline {
    pub fn new() -> Self {
        Self::default()
    }

    /// Menambahkan event agent ke Evidence Pipeline dengan deduplikasi & tanpa menaikkan confidence hanya karena jumlah event.
    pub fn ingest_agent_event(&mut self, package_name: &str, ev: &AgentRuntimeEvent) -> bool {
        let (source, event_type, base_conf, status) = match ev.event_kind {
            AgentEventKind::ModuleObservation => (
                EvidenceSourceKind::FridaRuntime,
                "MODULE_MAPPED",
                if ev.metadata_valid { 0.85 } else { 0.25 },
                if ev.metadata_valid {
                    EvidenceObservationStatus::Confirmed
                } else {
                    EvidenceObservationStatus::Unknown
                },
            ),
            AgentEventKind::FunctionObservation => (
                EvidenceSourceKind::FridaRuntime,
                "FUNCTION_INVOKED",
                if ev.metadata_valid { 0.90 } else { 0.25 },
                if ev.metadata_valid {
                    EvidenceObservationStatus::Confirmed
                } else {
                    EvidenceObservationStatus::Unknown
                },
            ),
            AgentEventKind::NetworkObservation => (
                EvidenceSourceKind::SocketObservation,
                "SOCKET_CONNECT",
                if ev.metadata_valid { 0.80 } else { 0.20 },
                if ev.metadata_valid {
                    EvidenceObservationStatus::Confirmed
                } else {
                    EvidenceObservationStatus::Unknown
                },
            ),
            AgentEventKind::TlsLifecycleObservation => (
                EvidenceSourceKind::TlsLifecycle,
                "TLS_HANDSHAKE_EVENT",
                if ev.metadata_valid { 0.85 } else { 0.20 },
                if ev.metadata_valid {
                    EvidenceObservationStatus::Confirmed
                } else {
                    EvidenceObservationStatus::Unknown
                },
            ),
        };

        let dedup_key = format!(
            "{:?}:{}:{}:{}:{}:{}",
            source,
            ev.pid,
            event_type,
            ev.module_name.as_deref().unwrap_or(""),
            ev.symbol_name.as_deref().unwrap_or(""),
            ev.remote_endpoint.as_deref().unwrap_or("")
        );
        if !self.seen_keys.insert(dedup_key) {
            return false;
        }

        let id = format!("EV-{}-{}", ev.pid, self.records.len() + 1);
        self.records.push(Phase11EvidenceRecord {
            evidence_id: id,
            source,
            event_type: event_type.to_string(),
            timestamp: ev.timestamp_epoch_secs,
            pid: ev.pid,
            package_name: package_name.to_string(),
            module_name: ev.module_name.clone(),
            confidence: base_conf,
            observation_status: status,
            provenance: format!("Frida Agent PID={} ({})", ev.pid, package_name),
            error: ev.error_category.clone(),
        });
        true
    }

    pub fn records_for_pid(&self, pid: u32) -> Vec<&Phase11EvidenceRecord> {
        let mut out: Vec<&Phase11EvidenceRecord> =
            self.records.iter().filter(|r| r.pid == pid).collect();
        out.sort_by_key(|r| r.timestamp);
        out
    }

    pub fn all_records(&self) -> &[Phase11EvidenceRecord] {
        &self.records
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReportV4 {
    pub schema_version: String,
    pub session_information: String,
    pub frida_server_information: Option<FridaServerInfo>,
    pub frida_client_information: String,
    pub target_process_information: String,
    pub attachment_status: String,
    pub runtime_module_events: Vec<Phase11EvidenceRecord>,
    pub runtime_function_events: Vec<Phase11EvidenceRecord>,
    pub socket_events: Vec<Phase11EvidenceRecord>,
    pub tls_lifecycle_events: Vec<Phase11EvidenceRecord>,
    pub static_vs_runtime_correlation: String,
    pub evidence_provenance: Vec<String>,
    pub instrumentation_limitations: Vec<String>,
    pub missing_evidence: Vec<String>,
    pub root_cause_candidates: Vec<Phase10RootCauseCandidate>,
    pub overall_verdict: VerificationOutcome,
    pub report_v3_compatible: Option<DiagnosticReportV3>,
}

/// Membangun Report V4 (15 bagian) dengan tetap mempertahankan kompatibilitas Report V3.
pub fn build_diagnostic_report_v4(
    target_package: &str,
    server_info: Option<FridaServerInfo>,
    session: Option<&FridaAttachSession>,
    pipeline: &EvidencePipeline,
    report_v3: Option<DiagnosticReportV3>,
) -> DiagnosticReportV4 {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let all = pipeline.all_records();
    let mod_events: Vec<_> = all
        .iter()
        .filter(|r| r.event_type == "MODULE_MAPPED")
        .cloned()
        .collect();
    let fn_events: Vec<_> = all
        .iter()
        .filter(|r| r.event_type == "FUNCTION_INVOKED")
        .cloned()
        .collect();
    let sock_events: Vec<_> = all
        .iter()
        .filter(|r| r.event_type == "SOCKET_CONNECT")
        .cloned()
        .collect();
    let tls_events: Vec<_> = all
        .iter()
        .filter(|r| r.event_type == "TLS_HANDSHAKE_EVENT")
        .cloned()
        .collect();

    let mut missing = Vec::new();
    if session.is_none() {
        missing.push("Belum ada session attachment Frida yang aktif".to_string());
    }
    if mod_events.is_empty() {
        missing.push("Belum ada event modul runtime dari Frida agent".to_string());
    }
    if fn_events.is_empty() {
        missing.push("Belum ada pemanggilan fungsi TLS yang terobservasi di runtime".to_string());
    }
    if tls_events.is_empty() {
        missing.push("Belum ada event lifecycle TLS handshake yang terobservasi".to_string());
    }

    let attachment_status = match session {
        Some(s) if s.active => format!("ATTACHED (session_id={}, pid={})", s.session_id, s.pid),
        Some(s) => format!("DETACHED (session_id={}, pid={})", s.session_id, s.pid),
        None => "NOT_ATTACHED".to_string(),
    };

    let overall_verdict = if !tls_events.is_empty()
        && report_v3
            .as_ref()
            .map(|v3| v3.overall_verdict == VerificationOutcome::Pass)
            .unwrap_or(false)
    {
        VerificationOutcome::Pass
    } else if session.map(|s| s.active).unwrap_or(false) && !mod_events.is_empty() {
        VerificationOutcome::Unknown
    } else {
        VerificationOutcome::Unknown
    };

    let root_causes = report_v3
        .as_ref()
        .map(|v3| v3.root_cause_candidates.clone())
        .unwrap_or_default();

    let provenance: Vec<String> = all.iter().map(|r| format!("{}: {}", r.evidence_id, r.provenance)).collect();

    DiagnosticReportV4 {
        schema_version: "4.0".to_string(),
        session_information: format!("Phase 11 Read-Only Runtime Session @ ts={}", ts),
        frida_server_information: server_info,
        frida_client_information: "vti-core pure-Rust D-Bus Frida Client (loopback-only, READ_ONLY)".to_string(),
        target_process_information: format!("Package: {} | PID: {:?}", target_package, session.map(|s| s.pid)),
        attachment_status,
        runtime_module_events: mod_events.clone(),
        runtime_function_events: fn_events.clone(),
        socket_events: sock_events,
        tls_lifecycle_events: tls_events,
        static_vs_runtime_correlation: format!(
            "Runtime modules observed={}, functions invoked={}. Attachment/module load tidak membuktikan TLS handshake berhasil.",
            mod_events.len(),
            fn_events.len()
        ),
        evidence_provenance: provenance,
        instrumentation_limitations: vec![
            "Instrumentasi bersifat read-only; tidak pernah memodifikasi callback verifikasi TLS atau memori target.".to_string(),
            "Attach ke aplikasi pihak ketiga membutuhkan frida-server berjalan dengan hak akses yang memadai di VPhoneOS.".to_string(),
        ],
        missing_evidence: missing,
        root_cause_candidates: root_causes,
        overall_verdict,
        report_v3_compatible: report_v3,
    }
}

/// Merender `DiagnosticReportV4` ke Markdown 15 bagian.
pub fn render_diagnostic_report_v4_markdown(report: &DiagnosticReportV4) -> String {
    let mut md = String::new();
    md.push_str("# Laporan Phase 11 — In-App Frida Runtime Instrumentation (Report V4)\n\n");
    md.push_str(&format!("## 1. Session Information\n{}\n\n", report.session_information));
    md.push_str(&format!("## 2. Frida Server Information\n{:?}\n\n", report.frida_server_information));
    md.push_str(&format!("## 3. Frida Client Information\n{}\n\n", report.frida_client_information));
    md.push_str(&format!("## 4. Target Process Information\n{}\n\n", report.target_process_information));
    md.push_str(&format!("## 5. Attachment Status\n{}\n\n", report.attachment_status));
    md.push_str(&format!("## 6. Runtime Module Events ({})\n", report.runtime_module_events.len()));
    for e in &report.runtime_module_events {
        md.push_str(&format!("- `{}` {:?} (PID {})\n", e.evidence_id, e.module_name, e.pid));
    }
    md.push('\n');
    md.push_str(&format!("## 7. Runtime Function Events ({})\n", report.runtime_function_events.len()));
    for e in &report.runtime_function_events {
        md.push_str(&format!("- `{}` {:?} (PID {})\n", e.evidence_id, e.module_name, e.pid));
    }
    md.push('\n');
    md.push_str(&format!("## 8. Socket Events ({})\n\n", report.socket_events.len()));
    md.push_str(&format!("## 9. TLS Lifecycle Events ({})\n\n", report.tls_lifecycle_events.len()));
    md.push_str(&format!("## 10. Static vs Runtime Correlation\n{}\n\n", report.static_vs_runtime_correlation));
    md.push_str(&format!("## 11. Evidence Provenance ({})\n\n", report.evidence_provenance.len()));
    md.push_str("## 12. Instrumentation Limitations\n");
    for l in &report.instrumentation_limitations {
        md.push_str(&format!("- {}\n", l));
    }
    md.push('\n');
    md.push_str("## 13. Missing Evidence\n");
    for m in &report.missing_evidence {
        md.push_str(&format!("- {}\n", m));
    }
    md.push('\n');
    md.push_str(&format!("## 14. Root Cause Candidates ({})\n\n", report.root_cause_candidates.len()));
    md.push_str(&format!("## 15. Overall Verdict\n`{:?}`\n", report.overall_verdict));
    md
}
