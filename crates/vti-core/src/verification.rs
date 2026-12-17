//! Phase 8 — Post-Remediation Verification Engine.
//!
//! Membandingkan kondisi sebelum dan sesudah remediasi: konfigurasi, CA trust store,
//! keterjangkauan proxy, resolusi DNS, hasil TLS handshake, temuan runtime observer,
//! dan konektivitas aplikasi.
//!
//! Prinsip wajib: Keberhasilan penulisan file konfigurasi TIDAK PERNAH dianggap sebagai
//! bukti bahwa inspeksi HTTPS sudah berjalan.

use serde::{Deserialize, Serialize};

use crate::correlation::NetworkDiagnosticsSnapshot;
use crate::models::RuntimeTlsObservation;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationOutcome {
    Pass,
    PartialPass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationCheckItem {
    pub check_name: String,
    pub before_value: String,
    pub after_value: String,
    pub outcome: VerificationOutcome,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostRemediationVerificationReport {
    pub overall_outcome: VerificationOutcome,
    pub config_write_only_not_sufficient: bool,
    pub summary: String,
    pub checks: Vec<VerificationCheckItem>,
}

/// Membandingkan snapshot sebelum dan sesudah remediasi untuk menghasilkan status verifikasi.
pub fn verify_post_remediation(
    config_sha_before: &str,
    config_sha_after: &str,
    net_before: &NetworkDiagnosticsSnapshot,
    net_after: &NetworkDiagnosticsSnapshot,
    tls_handshake_ok_after: Option<bool>,
    app_connectivity_ok_after: Option<bool>,
    runtime_after: Option<&RuntimeTlsObservation>,
) -> PostRemediationVerificationReport {
    let mut checks = Vec::new();

    // 1. Perubahan konfigurasi
    let cfg_changed = !config_sha_before.is_empty() && config_sha_before != config_sha_after;
    checks.push(VerificationCheckItem {
        check_name: "Perubahan Konfigurasi".to_string(),
        before_value: config_sha_before.chars().take(12).collect(),
        after_value: config_sha_after.chars().take(12).collect(),
        outcome: if cfg_changed {
            VerificationOutcome::Pass
        } else {
            VerificationOutcome::Warn
        },
        note: "Penulisan konfigurasi saja belum membuktikan inspeksi HTTPS berhasil.".to_string(),
    });

    // 2. CA Trust Store
    let ca_outcome = match net_after.user_ca_cert_count {
        Some(n) if n > 0 => VerificationOutcome::Pass,
        Some(_) => VerificationOutcome::Warn,
        None => VerificationOutcome::Unknown,
    };
    checks.push(VerificationCheckItem {
        check_name: "CA Trust State".to_string(),
        before_value: net_before
            .user_ca_cert_count
            .map(|c| format!("{} user CA", c))
            .unwrap_or_else(|| "UNKNOWN".to_string()),
        after_value: net_after
            .user_ca_cert_count
            .map(|c| format!("{} user CA", c))
            .unwrap_or_else(|| "UNKNOWN".to_string()),
        outcome: ca_outcome,
        note: "Status sertifikat CA pengguna di trust store Android.".to_string(),
    });

    // 3. Proxy Reachability
    let proxy_outcome = match net_after.proxy_reachable {
        Some(true) => VerificationOutcome::Pass,
        Some(false) => VerificationOutcome::Fail,
        None if !net_after.vpn_interfaces.is_empty() => VerificationOutcome::Pass,
        None => VerificationOutcome::Unknown,
    };
    checks.push(VerificationCheckItem {
        check_name: "Proxy / VPN Reachability".to_string(),
        before_value: format!("{:?} (reachable={:?})", net_before.http_proxy, net_before.proxy_reachable),
        after_value: format!("{:?} (reachable={:?})", net_after.http_proxy, net_after.proxy_reachable),
        outcome: proxy_outcome,
        note: "Keterjangkauan TCP ke proxy atau interface VPN aktif.".to_string(),
    });

    // 4. DNS Resolution
    let dns_outcome = if !net_after.dns_servers.is_empty() {
        VerificationOutcome::Pass
    } else {
        VerificationOutcome::Unknown
    };
    checks.push(VerificationCheckItem {
        check_name: "DNS Configuration".to_string(),
        before_value: net_before.dns_servers.join(", ").if_empty("UNKNOWN"),
        after_value: net_after.dns_servers.join(", ").if_empty("UNKNOWN"),
        outcome: dns_outcome,
        note: "Daftar resolver DNS aktif pada perangkat.".to_string(),
    });

    // 5. TLS Handshake & Connectivity
    let tls_outcome = match tls_handshake_ok_after {
        Some(true) => VerificationOutcome::Pass,
        Some(false) => VerificationOutcome::Fail,
        None => VerificationOutcome::Unknown,
    };
    checks.push(VerificationCheckItem {
        check_name: "TLS Handshake Outcome".to_string(),
        before_value: "N/A".to_string(),
        after_value: match tls_handshake_ok_after {
            Some(true) => "SUCCESS".to_string(),
            Some(false) => "FAILED".to_string(),
            None => "UNKNOWN".to_string(),
        },
        outcome: tls_outcome,
        note: "Hasil uji jabat tangan TLS aktual pasca-remediasi.".to_string(),
    });

    let conn_outcome = match app_connectivity_ok_after {
        Some(true) => VerificationOutcome::Pass,
        Some(false) => VerificationOutcome::Fail,
        None => VerificationOutcome::Unknown,
    };
    checks.push(VerificationCheckItem {
        check_name: "Application Connectivity".to_string(),
        before_value: "N/A".to_string(),
        after_value: match app_connectivity_ok_after {
            Some(true) => "CONNECTED".to_string(),
            Some(false) => "FAILED".to_string(),
            None => "UNKNOWN".to_string(),
        },
        outcome: conn_outcome,
        note: "Konektivitas aplikasi target setelah perubahan.".to_string(),
    });

    // 6. Runtime Observer
    let loaded_rt_count = runtime_after
        .map(|r| r.modules.iter().filter(|m| m.resolved_path.is_some()).count())
        .unwrap_or(0);
    let rt_outcome = match runtime_after {
        Some(_) if loaded_rt_count > 0 => VerificationOutcome::Pass,
        Some(_) => VerificationOutcome::Warn,
        None => VerificationOutcome::Unknown,
    };
    checks.push(VerificationCheckItem {
        check_name: "Runtime Observer Findings".to_string(),
        before_value: "N/A".to_string(),
        after_value: runtime_after
            .map(|_| format!("{} modul terpetakan", loaded_rt_count))
            .unwrap_or_else(|| "UNKNOWN".to_string()),
        outcome: rt_outcome,
        note: "Status pemetaan modul TLS pada proses berjalan.".to_string(),
    });

    // Agregasi overall_outcome secara ketat:
    // - Ada Fail -> Fail
    // - Semua Pass -> Pass
    // - Sebagian Pass dan sebagian Unknown/Warn (tanpa Fail) -> PartialPass (jika ada bukti HTTPS/proxy Pass) atau Warn
    // - Semua Unknown -> Unknown
    let has_fail = checks.iter().any(|c| c.outcome == VerificationOutcome::Fail);
    let pass_count = checks.iter().filter(|c| c.outcome == VerificationOutcome::Pass).count();
    let unknown_count = checks.iter().filter(|c| c.outcome == VerificationOutcome::Unknown).count();

    let overall_outcome = if has_fail {
        VerificationOutcome::Fail
    } else if pass_count == checks.len() {
        VerificationOutcome::Pass
    } else if unknown_count == checks.len() {
        VerificationOutcome::Unknown
    } else if tls_outcome == VerificationOutcome::Pass || proxy_outcome == VerificationOutcome::Pass {
        VerificationOutcome::PartialPass
    } else {
        VerificationOutcome::Warn
    };

    let summary = format!(
        "Verifikasi pasca-remediasi: {:?} ({} PASS, {} UNKNOWN). Penulisan config tidak otomatis membuktikan inspeksi HTTPS berhasil.",
        overall_outcome, pass_count, unknown_count
    );

    PostRemediationVerificationReport {
        overall_outcome,
        config_write_only_not_sufficient: true,
        summary,
        checks,
    }
}

trait StrExt {
    fn if_empty(self, fallback: &str) -> String;
}
impl StrExt for String {
    fn if_empty(self, fallback: &str) -> String {
        if self.trim().is_empty() {
            fallback.to_string()
        } else {
            self
        }
    }
}
