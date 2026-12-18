//! Phase 6 — Evidence Correlation Engine.
//!
//! Mengkorelasikan bukti statis ELF (Phase 5), pemetaan runtime `/proc/<pid>/maps`,
//! observasi runtime TLS (Phase 4), konfigurasi jaringan Android (VPN/Proxy/DNS/Trust Store),
//! dan hasil uji Reqable menjadi Evidence Graph + Root Cause Candidates.
//!
//! Prinsip wajib: Tidak pernah mempromosikan `UNKNOWN` menjadi `PASS` atau `FAIL` tanpa bukti.

use std::net::TcpStream;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::models::RuntimeTlsObservation;
use crate::tls_deep::{DeepElfAnalysis, TlsStackClass};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingVerdict {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingEpistemicState {
    Confirmed,
    Inferred,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedFinding {
    pub finding_id: String,
    pub title: String,
    pub verdict: FindingVerdict,
    pub epistemic_state: FindingEpistemicState,
    pub evidence_source: String,
    pub evidence_timestamp_epoch_secs: u64,
    pub confidence: f32,
    pub supporting_observations: Vec<String>,
    pub contradicting_observations: Vec<String>,
    pub unknown_or_missing_evidence: Vec<String>,
    pub recommended_next_diagnostic_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceEdge {
    pub from_node: String,
    pub relation: String,
    pub to_node: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootCauseCandidate {
    pub cause_id: String,
    pub summary: String,
    pub likelihood: String,
    pub epistemic_state: FindingEpistemicState,
    pub linked_finding_ids: Vec<String>,
    pub remediation_eligible: bool,
    pub recommended_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDiagnosticsSnapshot {
    pub http_proxy: Option<String>,
    pub vpn_interfaces: Vec<String>,
    pub dns_servers: Vec<String>,
    pub user_ca_cert_count: Option<usize>,
    pub system_ca_cert_count: Option<usize>,
    pub proxy_reachable: Option<bool>,
    pub reqable_outcome: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationReport {
    pub generated_at_epoch_secs: u64,
    pub target_package: String,
    pub network_snapshot: NetworkDiagnosticsSnapshot,
    pub findings: Vec<CorrelatedFinding>,
    pub evidence_graph: Vec<EvidenceEdge>,
    pub root_cause_candidates: Vec<RootCauseCandidate>,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_prop(prop: &str) -> Option<String> {
    let out = Command::new("getprop").arg(prop).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Mengumpulkan snapshot jaringan Android (proxy, VPN, DNS, CA trust store) secara read-only.
pub fn collect_network_diagnostics_snapshot(
    reqable_outcome: Option<String>,
) -> NetworkDiagnosticsSnapshot {
    let mut notes = Vec::new();
    let http_proxy = read_prop("http.proxy")
        .or_else(|| read_prop("net.gprs.http-proxy"))
        .or_else(|| std::env::var("HTTP_PROXY").ok().filter(|s| !s.is_empty()));

    let mut dns_servers = Vec::new();
    for p in ["net.dns1", "net.dns2", "net.dns3"] {
        if let Some(v) = read_prop(p) {
            dns_servers.push(v);
        }
    }

    let mut vpn_interfaces = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("tun") || name.starts_with("ppp") || name.starts_with("wg") {
                vpn_interfaces.push(name);
            }
        }
    }

    let system_ca_cert_count = std::fs::read_dir("/system/etc/security/cacerts")
        .ok()
        .map(|it| it.count());
    let user_ca_cert_count = std::fs::read_dir("/data/misc/user/0/cacerts-added")
        .ok()
        .map(|it| it.count());
    if user_ca_cert_count.is_none() {
        notes.push("Direktori user CA (/data/misc/user/0/cacerts-added) tidak dapat dibaca langsung pada mode saat ini.".to_string());
    }

    let proxy_reachable = http_proxy.as_deref().and_then(|addr| {
        let trimmed = addr.trim_start_matches("http://").trim_start_matches("https://");
        if trimmed.contains(':') {
            Some(
                trimmed
                    .parse()
                    .ok()
                    .and_then(|sa| TcpStream::connect_timeout(&sa, Duration::from_millis(600)).ok())
                    .is_some(),
            )
        } else {
            None
        }
    });

    NetworkDiagnosticsSnapshot {
        http_proxy,
        vpn_interfaces,
        dns_servers,
        user_ca_cert_count,
        system_ca_cert_count,
        proxy_reachable,
        reqable_outcome,
        notes,
    }
}

/// Mengkorelasikan seluruh bukti Phase 4 + Phase 5 + Jaringan menjadi Evidence Graph & Root Cause.
pub fn correlate_evidence(
    target_package: &str,
    deep_analyses: &[DeepElfAnalysis],
    runtime_obs: Option<&RuntimeTlsObservation>,
    network: &NetworkDiagnosticsSnapshot,
) -> CorrelationReport {
    let ts = now_epoch_secs();
    let mut findings = Vec::new();
    let mut edges = Vec::new();
    let mut root_causes = Vec::new();

    // 1. Korelasi Stack TLS Statis vs Runtime
    let mut tls_support = Vec::new();
    let mut tls_contra = Vec::new();
    let mut tls_unknown = Vec::new();
    let has_cronet = deep_analyses
        .iter()
        .any(|a| a.tls_fingerprint.classification == TlsStackClass::Cronet);
    let has_boring = deep_analyses
        .iter()
        .any(|a| a.tls_fingerprint.classification == TlsStackClass::BoringSsl);

    for a in deep_analyses {
        tls_support.push(format!(
            "{}: {:?} (confidence={:.2})",
            a.library_name, a.tls_fingerprint.classification, a.tls_fingerprint.confidence_score
        ));
        edges.push(EvidenceEdge {
            from_node: format!("elf:{}", a.library_name),
            relation: "CLASSIFIES_AS".to_string(),
            to_node: format!("stack:{:?}", a.tls_fingerprint.classification),
        });
    }
    if let Some(rt) = runtime_obs {
        let loaded_mods: Vec<_> = rt.modules.iter().filter(|m| m.resolved_path.is_some()).collect();
        for m in &loaded_mods {
            tls_support.push(format!("Runtime mapped module: {}", m.library_name));
            edges.push(EvidenceEdge {
                from_node: format!("proc:{}", target_package),
                relation: "MAPS_RUNTIME".to_string(),
                to_node: format!("elf:{}", m.library_name),
            });
        }
        if loaded_mods.is_empty() && !deep_analyses.is_empty() {
            tls_contra.push("Analisis ELF statis tersedia, namun modul belum terpetakan di proses aktif.".to_string());
        }
    } else {
        tls_unknown.push("Observasi runtime TLS belum tersedia pada sesi ini.".to_string());
    }

    let (tls_verdict, tls_state) = if !tls_support.is_empty() && tls_unknown.is_empty() {
        (FindingVerdict::Pass, FindingEpistemicState::Confirmed)
    } else if !tls_support.is_empty() {
        (FindingVerdict::Warn, FindingEpistemicState::Inferred)
    } else {
        (FindingVerdict::Unknown, FindingEpistemicState::Unknown)
    };

    findings.push(CorrelatedFinding {
        finding_id: "CORR-TLS-STACK".to_string(),
        title: "Identifikasi & Korelasi Stack TLS".to_string(),
        verdict: tls_verdict,
        epistemic_state: tls_state,
        evidence_source: "ELF_STATIC + PROC_MAPS".to_string(),
        evidence_timestamp_epoch_secs: ts,
        confidence: if tls_state == FindingEpistemicState::Confirmed { 0.90 } else if tls_state == FindingEpistemicState::Inferred { 0.65 } else { 0.0 },
        supporting_observations: tls_support,
        contradicting_observations: tls_contra,
        unknown_or_missing_evidence: tls_unknown,
        recommended_next_diagnostic_action: "Jalankan observasi runtime saat target aktif melakukan koneksi HTTPS.".to_string(),
    });

    // 2. Korelasi Proxy & VPN
    let (proxy_verdict, proxy_state, proxy_support, proxy_unknown) = match (&network.http_proxy, network.proxy_reachable) {
        (Some(p), Some(true)) => (
            FindingVerdict::Pass,
            FindingEpistemicState::Confirmed,
            vec![format!("Proxy {} aktif dan dapat dijangkau", p)],
            vec![],
        ),
        (Some(p), Some(false)) => (
            FindingVerdict::Fail,
            FindingEpistemicState::Confirmed,
            vec![format!("Proxy {} terkonfigurasi tetapi tidak dapat dijangkau", p)],
            vec![],
        ),
        (Some(p), None) => (
            FindingVerdict::Warn,
            FindingEpistemicState::Inferred,
            vec![format!("Proxy {} terkonfigurasi, jangkauan port belum terverifikasi", p)],
            vec!["Reachability TCP proxy belum diuji".to_string()],
        ),
        (None, _) if !network.vpn_interfaces.is_empty() => (
            FindingVerdict::Pass,
            FindingEpistemicState::Confirmed,
            vec![format!("Interface VPN aktif: {}", network.vpn_interfaces.join(", "))],
            vec![],
        ),
        _ => (
            FindingVerdict::Unknown,
            FindingEpistemicState::Unknown,
            vec![],
            vec!["Tidak ada konfigurasi HTTP proxy maupun interface VPN yang terdeteksi".to_string()],
        ),
    };

    findings.push(CorrelatedFinding {
        finding_id: "CORR-PROXY-VPN".to_string(),
        title: "Status Proxy & VPN Inspeksi".to_string(),
        verdict: proxy_verdict,
        epistemic_state: proxy_state,
        evidence_source: "ANDROID_NETWORK_PROPS".to_string(),
        evidence_timestamp_epoch_secs: ts,
        confidence: if proxy_state == FindingEpistemicState::Confirmed { 0.90 } else if proxy_state == FindingEpistemicState::Inferred { 0.55 } else { 0.0 },
        supporting_observations: proxy_support,
        contradicting_observations: vec![],
        unknown_or_missing_evidence: proxy_unknown,
        recommended_next_diagnostic_action: "Pastikan Reqable/VPN atau HTTP proxy aktif dan dapat dijangkau di 127.0.0.1.".to_string(),
    });

    // 3. Korelasi Trust Store CA
    let (ca_verdict, ca_state, ca_support, ca_unknown) = match network.user_ca_cert_count {
        Some(n) if n > 0 => (
            FindingVerdict::Pass,
            FindingEpistemicState::Confirmed,
            vec![format!("{} sertifikat CA pengguna terpasang", n)],
            vec![],
        ),
        Some(_) => (
            FindingVerdict::Warn,
            FindingEpistemicState::Confirmed,
            vec!["Tidak ada sertifikat CA pengguna di trust store user".to_string()],
            vec![],
        ),
        None => (
            FindingVerdict::Unknown,
            FindingEpistemicState::Unknown,
            vec![],
            vec!["Akses baca direktori User CA tidak tersedia pada izin saat ini".to_string()],
        ),
    };

    findings.push(CorrelatedFinding {
        finding_id: "CORR-CA-TRUST".to_string(),
        title: "Status Trust Store Sertifikat CA".to_string(),
        verdict: ca_verdict,
        epistemic_state: ca_state,
        evidence_source: "ANDROID_CA_STORE".to_string(),
        evidence_timestamp_epoch_secs: ts,
        confidence: if ca_state == FindingEpistemicState::Confirmed { 0.85 } else { 0.0 },
        supporting_observations: ca_support,
        contradicting_observations: vec![],
        unknown_or_missing_evidence: ca_unknown,
        recommended_next_diagnostic_action: "Periksa pemasangan sertifikat CA Reqable di User/System Trust Store.".to_string(),
    });

    // 4. Root Cause Candidates
    if has_cronet || has_boring {
        root_causes.push(RootCauseCandidate {
            cause_id: "RC-CUSTOM-TLS-STACK".to_string(),
            summary: "Aplikasi memakai stack native Cronet/BoringSSL yang mungkin mengabaikan proxy sistem atau User CA Android tanpa konfigurasi yang tepat.".to_string(),
            likelihood: "HIGH".to_string(),
            epistemic_state: FindingEpistemicState::Inferred,
            linked_finding_ids: vec!["CORR-TLS-STACK".to_string()],
            remediation_eligible: false,
            recommended_action: "Gunakan VPN/TUN mode (Reqable) dan pastikan CA trust + routing jaringan benar; jangan memodifikasi binary aplikasi.".to_string(),
        });
    }
    if proxy_verdict == FindingVerdict::Fail || proxy_verdict == FindingVerdict::Unknown {
        root_causes.push(RootCauseCandidate {
            cause_id: "RC-PROXY-ROUTING".to_string(),
            summary: "Konfigurasi proxy/VPN tidak aktif atau tidak dapat dijangkau oleh perangkat.".to_string(),
            likelihood: "MEDIUM".to_string(),
            epistemic_state: proxy_state,
            linked_finding_ids: vec!["CORR-PROXY-VPN".to_string()],
            remediation_eligible: true,
            recommended_action: "Perbaiki konfigurasi proxy/DNS diagnostik milik sendiri melalui Remediation Engine.".to_string(),
        });
    }

    CorrelationReport {
        generated_at_epoch_secs: ts,
        target_package: target_package.to_string(),
        network_snapshot: network.clone(),
        findings,
        evidence_graph: edges,
        root_cause_candidates: root_causes,
    }
}
