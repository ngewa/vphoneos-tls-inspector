//! Phase 10 — Real-World TLS Validation, Socket Correlation, Reqable Matrix,
//! Sanitized Logcat TLS Evidence, Root Cause Correlation & Report V3.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::correlation::NetworkDiagnosticsSnapshot;
use crate::models::RuntimeTlsObservation;
use crate::patch::sanitize_audit_text;
use crate::tls_deep::{ConfidenceDimensions, DeepElfAnalysis, TlsStackClass};
use crate::verification::VerificationOutcome;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Phase10EpistemicStatus {
    Confirmed,
    Inferred,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketCorrelationRecord {
    pub pid: u32,
    pub uid: Option<u32>,
    pub inode: u64,
    pub fd: Option<u32>,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub connection_state: String,
    pub timestamp_epoch_secs: u64,
    pub process_identity: String,
    pub observation_source: String,
    pub quic_confirmed: bool,
    pub quic_note: String,
    pub correlated_tls_modules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriStateEvidence {
    True,
    False,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineValidation {
    pub app_connectivity: TriStateEvidence,
    pub dns_resolution: TriStateEvidence,
    pub tcp_udp_connections_observed: usize,
    pub tls_outcome: TriStateEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReqableActiveValidation {
    pub vpn_state: TriStateEvidence,
    pub proxy_state: TriStateEvidence,
    pub proxy_reachability: TriStateEvidence,
    pub ca_trust_state: TriStateEvidence,
    pub dns_state: TriStateEvidence,
    pub request_capture_result: TriStateEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserControlValidation {
    pub https_request_tested: bool,
    pub visible_in_reqable: TriStateEvidence,
    pub certificate_verified: TriStateEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetAppValidation {
    pub https_request_tested: bool,
    pub connection_visible_in_reqable: TriStateEvidence,
    pub tls_succeeded: TriStateEvidence,
    pub request_decrypted: TriStateEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReqableValidationMatrix {
    pub baseline_without_reqable: BaselineValidation,
    pub reqable_active: ReqableActiveValidation,
    pub browser_control: BrowserControlValidation,
    pub target_application: TargetAppValidation,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizedLogcatEntry {
    pub timestamp: String,
    pub pid_tid: String,
    pub tag: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Phase10RootCauseCode {
    ProxyNotConfigured,
    ProxyUnreachable,
    VpnNotActive,
    UserCaNotPresent,
    CertificateValidationFailure,
    NativeStackPresent,
    CronetRuntimeUsageConfirmed,
    QuicUsageConfirmed,
    ConnectionBypassesExpectedProxy,
    TlsHandshakeFailure,
    InsufficientRuntimeEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase10RootCauseCandidate {
    pub code: Phase10RootCauseCode,
    pub status: Phase10EpistemicStatus,
    pub likelihood: String,
    pub supporting_evidence: Vec<String>,
    pub contradicting_evidence: Vec<String>,
    pub missing_evidence: Vec<String>,
    pub source_timestamp: u64,
    pub confidence_explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportV3Coverage {
    pub elf_analyzed: usize,
    pub runtime_modules_mapped: usize,
    pub runtime_functions_invoked: usize,
    pub socket_connections_observed: usize,
    pub tls_handshakes_observed: usize,
    pub reqable_requests_captured: TriStateEvidence,
    pub certificates_trusted: TriStateEvidence,
    pub application_connectivity_verified: TriStateEvidence,
    pub coverage_ratio: f32,
    pub missing_evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReportV3 {
    pub phase: String,
    pub target_package: String,
    pub generated_at_epoch_secs: u64,
    pub overall_verdict: VerificationOutcome,
    pub confidence_dimensions: ConfidenceDimensions,
    pub coverage: ReportV3Coverage,
    pub socket_correlations: Vec<SocketCorrelationRecord>,
    pub reqable_matrix: ReqableValidationMatrix,
    pub sanitized_logcat_tls: Vec<SanitizedLogcatEntry>,
    pub root_cause_candidates: Vec<Phase10RootCauseCandidate>,
    pub remediation_safety_note: String,
    pub android_permission_limitations: Vec<String>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn decode_ipv4_hex(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    let bytes = val.to_le_bytes();
    Some(format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]))
}

fn parse_addr_port(token: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if ip_hex.len() == 8 {
        decode_ipv4_hex(ip_hex).unwrap_or_else(|| ip_hex.to_string())
    } else {
        ip_hex.to_string()
    };
    Some((ip, port))
}

fn tcp_state_name(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// Memetakan `socket:[inode]` dari `/proc/<pid>/fd` (jika izin memungkinkan).
pub fn read_pid_socket_inodes(proc_root: &Path, pid: u32) -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let fd_dir = proc_root.join(pid.to_string()).join("fd");
    let Ok(entries) = fs::read_dir(fd_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let Ok(fd_num) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Ok(target) = fs::read_link(entry.path()) {
            let s = target.to_string_lossy();
            if let Some(rest) = s.strip_prefix("socket:[") {
                if let Some(inode_str) = rest.strip_suffix(']') {
                    if let Ok(inode) = inode_str.parse::<u64>() {
                        map.insert(inode, fd_num);
                    }
                }
            }
        }
    }
    map
}

/// Mem-parsing tabel `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` dan mengkorelasikannya dengan inode FD & modul TLS.
pub fn parse_proc_net_table(
    raw: &str,
    protocol: &str,
    pid: u32,
    uid_default: Option<u32>,
    process_identity: &str,
    observation_source: &str,
    fd_inodes: &HashMap<u64, u32>,
    tls_modules: &[String],
    ts: u64,
) -> Vec<SocketCorrelationRecord> {
    let mut out = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_addr_port(cols[1]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_addr_port(cols[2]) else {
            continue;
        };
        let state = if protocol.starts_with("TCP") {
            tcp_state_name(cols[3]).to_string()
        } else {
            format!("UDP_STATE_{}", cols[3])
        };
        let uid = cols[7].parse::<u32>().ok().or(uid_default);
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        let fd = fd_inodes.get(&inode).copied();

        if !fd_inodes.is_empty() && fd.is_none() {
            continue;
        }

        // Jangan mengasumsikan setiap UDP/443 adalah QUIC tanpa bukti protokol tambahan.
        let quic_note = if protocol.starts_with("UDP") && remote_port == 443 {
            "UDP port 443 terobservasi; BUKAN bukti QUIC tanpa konfirmasi protokol/logcat/frame."
                .to_string()
        } else {
            "Koneksi non-UDP/443.".to_string()
        };

        out.push(SocketCorrelationRecord {
            pid,
            uid,
            inode,
            fd,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            protocol: protocol.to_string(),
            connection_state: state,
            timestamp_epoch_secs: ts,
            process_identity: process_identity.to_string(),
            observation_source: observation_source.to_string(),
            quic_confirmed: false,
            quic_note,
            correlated_tls_modules: tls_modules.to_vec(),
        });
    }
    out
}

/// Mengobservasi socket proses secara read-only dari `/proc/<pid>/fd`, `/proc/<pid>/net`, atau `/proc/net`.
pub fn observe_process_sockets(
    proc_root: &Path,
    pid: u32,
    process_identity: &str,
    tls_modules: &[String],
) -> Vec<SocketCorrelationRecord> {
    let ts = now_secs();
    let fd_inodes = read_pid_socket_inodes(proc_root, pid);
    let mut all = Vec::new();
    let net_tables = [("tcp", "TCP"), ("tcp6", "TCP6"), ("udp", "UDP"), ("udp6", "UDP6")];

    for (file_name, proto) in net_tables {
        let pid_net = proc_root.join(pid.to_string()).join("net").join(file_name);
        let (content, src) = if let Ok(raw) = fs::read_to_string(&pid_net) {
            (Some(raw), format!("/proc/{}/net/{}", pid, file_name))
        } else if let Ok(raw) = fs::read_to_string(proc_root.join("net").join(file_name)) {
            (Some(raw), format!("/proc/net/{}", file_name))
        } else {
            (None, String::new())
        };
        if let Some(raw) = content {
            all.extend(parse_proc_net_table(
                &raw,
                proto,
                pid,
                None,
                process_identity,
                &src,
                &fd_inodes,
                tls_modules,
                ts,
            ));
        }
    }
    all.truncate(128);
    all
}

/// Memfilter dan mensanitasi logcat TLS read-only agar bebas dari token/password/cookie/header privat.
pub fn filter_and_sanitize_logcat_lines(raw_logcat: &str) -> Vec<SanitizedLogcatEntry> {
    const KEYWORDS: &[&str] = &[
        "ssl",
        "tls",
        "cronet",
        "conscrypt",
        "chromium",
        "certificate",
        "x509",
        "proxy",
        "dns",
        "quic",
    ];
    let mut entries = Vec::new();
    for line in raw_logcat.lines() {
        let lower = line.to_ascii_lowercase();
        if !KEYWORDS.iter().any(|kw| lower.contains(kw)) {
            continue;
        }
        // Sanitasi token, password, cookie, authorization, secret
        let mut msg = sanitize_audit_text(line);
        let msg_lower = msg.to_ascii_lowercase();
        if msg_lower.contains("cookie:") || msg_lower.contains("set-cookie:") {
            msg = "[REDACTED_COOKIE_HEADER]".to_string();
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (timestamp, pid_tid, tag, level) = if parts.len() >= 5 {
            (
                format!("{} {}", parts[0], parts[1]),
                parts[2].to_string(),
                parts[4].trim_end_matches(':').to_string(),
                parts[3].to_string(),
            )
        } else {
            ("".to_string(), "".to_string(), "logcat".to_string(), "I".to_string())
        };
        entries.push(SanitizedLogcatEntry {
            timestamp,
            pid_tid,
            tag,
            level,
            message: msg,
        });
        if entries.len() >= 100 {
            break;
        }
    }
    entries
}

/// Mengambil logcat TLS read-only dari sistem (terbatas ke UID aplikasi kecuali izin sistem tersedia).
pub fn collect_sanitized_tls_logcat(pid: Option<u32>) -> Vec<SanitizedLogcatEntry> {
    let mut cmd = Command::new("logcat");
    cmd.args(["-d", "-t", "200", "-v", "time"]);
    if let Some(p) = pid {
        cmd.arg(format!("--pid={}", p));
    }
    match cmd.output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            filter_and_sanitize_logcat_lines(&text)
        }
        _ => Vec::new(),
    }
}

/// Menghitung 5 dimensi confidence secara terpisah tanpa mencampur presence dengan runtime usage/pinning.
pub fn compute_confidence_dimensions(
    deep_analyses: &[DeepElfAnalysis],
    runtime_obs: Option<&RuntimeTlsObservation>,
    sockets: &[SocketCorrelationRecord],
    logcat: &[SanitizedLogcatEntry],
) -> ConfidenceDimensions {
    let stack_presence_confidence = deep_analyses
        .iter()
        .map(|a| a.tls_fingerprint.confidence_score)
        .fold(0.0f32, f32::max);

    let mapped_count = runtime_obs
        .map(|r| r.modules.iter().filter(|m| m.resolved_path.is_some()).count())
        .unwrap_or(0);
    let logcat_cronet = logcat
        .iter()
        .any(|l| l.message.to_ascii_lowercase().contains("cronet"));
    let stack_usage_confidence = if mapped_count > 0 && logcat_cronet {
        0.75
    } else if mapped_count > 0 && !sockets.is_empty() {
        0.55
    } else if mapped_count > 0 {
        0.35
    } else {
        0.0
    };

    let quic_confirmed = sockets.iter().any(|s| s.quic_confirmed)
        || logcat.iter().any(|l| l.message.to_ascii_lowercase().contains("quic"));
    let quic_usage_confidence = if quic_confirmed { 0.70 } else { 0.0 };

    ConfidenceDimensions {
        stack_presence_confidence,
        stack_usage_confidence,
        // Pinning tidak pernah disimpulkan dari simbol statis saja.
        pinning_evidence_confidence: 0.0,
        proxy_bypass_evidence_confidence: 0.0,
        quic_usage_confidence,
    }
}

/// Mengkorelasikan seluruh kandidat akar masalah Phase 10 tanpa memaksa `UNKNOWN` menjadi `CONFIRMED`.
pub fn correlate_phase10_root_causes(
    deep_analyses: &[DeepElfAnalysis],
    runtime_obs: Option<&RuntimeTlsObservation>,
    net: &NetworkDiagnosticsSnapshot,
    sockets: &[SocketCorrelationRecord],
    matrix: &ReqableValidationMatrix,
) -> Vec<Phase10RootCauseCandidate> {
    let ts = now_secs();
    let mut candidates = Vec::new();

    if net.http_proxy.is_none() && net.vpn_interfaces.is_empty() {
        candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::ProxyNotConfigured,
            status: Phase10EpistemicStatus::Confirmed,
            likelihood: "HIGH".to_string(),
            supporting_evidence: vec!["http.proxy kosong dan tidak ada interface VPN aktif".to_string()],
            contradicting_evidence: vec![],
            missing_evidence: vec![],
            source_timestamp: ts,
            confidence_explanation: "Properti proxy dan interface VPN terobservasi tidak aktif.".to_string(),
        });
    } else if net.proxy_reachable == Some(false) {
        candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::ProxyUnreachable,
            status: Phase10EpistemicStatus::Confirmed,
            likelihood: "HIGH".to_string(),
            supporting_evidence: vec![format!("Proxy {:?} gagal dijangkau via TCP", net.http_proxy)],
            contradicting_evidence: vec![],
            missing_evidence: vec![],
            source_timestamp: ts,
            confidence_explanation: "Koneksi TCP ke endpoint proxy ditolak/timeout.".to_string(),
        });
    }

    if net.vpn_interfaces.is_empty() {
        candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::VpnNotActive,
            status: Phase10EpistemicStatus::Confirmed,
            likelihood: "MEDIUM".to_string(),
            supporting_evidence: vec!["Tidak ada interface tun/ppp/wg di /sys/class/net".to_string()],
            contradicting_evidence: vec![],
            missing_evidence: vec![],
            source_timestamp: ts,
            confidence_explanation: "VPN capture (seperti Reqable TUN) tidak terdeteksi aktif.".to_string(),
        });
    }

    match net.user_ca_cert_count {
        Some(0) => candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::UserCaNotPresent,
            status: Phase10EpistemicStatus::Confirmed,
            likelihood: "HIGH".to_string(),
            supporting_evidence: vec!["Direktori user CA berisi 0 sertifikat".to_string()],
            contradicting_evidence: vec![],
            missing_evidence: vec![],
            source_timestamp: ts,
            confidence_explanation: "Sertifikat CA inspeksi belum terpasang di User Trust Store.".to_string(),
        }),
        None => candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::UserCaNotPresent,
            status: Phase10EpistemicStatus::Unknown,
            likelihood: "UNKNOWN".to_string(),
            supporting_evidence: vec![],
            contradicting_evidence: vec![],
            missing_evidence: vec!["Izin baca /data/misc/user/0/cacerts-added tidak tersedia".to_string()],
            source_timestamp: ts,
            confidence_explanation: "Status User CA tidak dapat dipastikan karena keterbatasan izin Android.".to_string(),
        }),
        _ => {}
    }

    let has_cronet = deep_analyses
        .iter()
        .any(|a| a.tls_fingerprint.classification == TlsStackClass::Cronet);
    if !deep_analyses.is_empty() {
        candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::NativeStackPresent,
            status: Phase10EpistemicStatus::Confirmed,
            likelihood: "HIGH".to_string(),
            supporting_evidence: deep_analyses
                .iter()
                .map(|a| format!("{} ({:?})", a.library_name, a.tls_fingerprint.classification))
                .collect(),
            contradicting_evidence: vec![],
            missing_evidence: vec![],
            source_timestamp: ts,
            confidence_explanation: "Library TLS native terkonfirmasi ada pada ELF target.".to_string(),
        });
    }

    if has_cronet && runtime_obs.map(|r| r.modules.iter().any(|m| m.resolved_path.is_some())).unwrap_or(false) {
        candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::CronetRuntimeUsageConfirmed,
            status: Phase10EpistemicStatus::Inferred,
            likelihood: "MEDIUM".to_string(),
            supporting_evidence: vec!["Cronet ELF terpetakan di memori proses target".to_string()],
            contradicting_evidence: vec![],
            missing_evidence: vec!["Pemanggilan fungsi Cronet runtime belum di-trace langsung".to_string()],
            source_timestamp: ts,
            confidence_explanation: "Mapping memori ada, namun pemanggilan fungsi belum diobservasi langsung sehingga berstatus INFERRED.".to_string(),
        });
    }

    if matrix.browser_control.visible_in_reqable == TriStateEvidence::True
        && matrix.target_application.connection_visible_in_reqable == TriStateEvidence::False
    {
        candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::ConnectionBypassesExpectedProxy,
            status: Phase10EpistemicStatus::Inferred,
            likelihood: "HIGH".to_string(),
            supporting_evidence: vec!["Browser control terlihat di Reqable, namun aplikasi target tidak terlihat".to_string()],
            contradicting_evidence: vec![],
            missing_evidence: vec!["Trace socket/proxy bypass langsung".to_string()],
            source_timestamp: ts,
            confidence_explanation: "Perbedaan antara browser control dan aplikasi target mengindikasikan bypass proxy/routing.".to_string(),
        });
    }

    if sockets.is_empty() || runtime_obs.is_none() {
        candidates.push(Phase10RootCauseCandidate {
            code: Phase10RootCauseCode::InsufficientRuntimeEvidence,
            status: Phase10EpistemicStatus::Confirmed,
            likelihood: "HIGH".to_string(),
            supporting_evidence: vec![format!("Socket observed={}, runtime_obs={}", sockets.len(), runtime_obs.is_some())],
            contradicting_evidence: vec![],
            missing_evidence: vec!["Bukti socket aktif / logcat TLS / hasil Reqable control belum lengkap".to_string()],
            source_timestamp: ts,
            confidence_explanation: "Data runtime tidak mencukupi untuk menarik kesimpulan TLS definitif.".to_string(),
        });
    }

    candidates
}

/// Membangun `DiagnosticReportV3` lengkap dengan cakupan bukti eksplisit.
pub fn build_diagnostic_report_v3(
    target_package: &str,
    deep_analyses: &[DeepElfAnalysis],
    runtime_obs: Option<&RuntimeTlsObservation>,
    net: &NetworkDiagnosticsSnapshot,
    sockets: &[SocketCorrelationRecord],
    matrix: ReqableValidationMatrix,
    logcat: Vec<SanitizedLogcatEntry>,
) -> DiagnosticReportV3 {
    let ts = now_secs();
    let runtime_mapped = runtime_obs
        .map(|r| r.modules.iter().filter(|m| m.resolved_path.is_some()).count())
        .unwrap_or(0);
    let runtime_invoked = runtime_obs
        .map(|r| {
            r.modules
                .iter()
                .flat_map(|m| m.symbols.iter())
                .filter(|s| s.runtime_invocation_status == crate::models::RuntimeEvidenceStatus::Observed)
                .count()
        })
        .unwrap_or(0);

    let mut missing = Vec::new();
    if deep_analyses.is_empty() {
        missing.push("ELF statis target belum terbaca/dianalisis".to_string());
    }
    if runtime_mapped == 0 {
        missing.push("Belum ada modul TLS terpetakan di proses aktif".to_string());
    }
    if runtime_invoked == 0 {
        missing.push("Pemanggilan fungsi TLS runtime belum terobservasi".to_string());
    }
    if sockets.is_empty() {
        missing.push("Belum ada koneksi socket proses target yang terobservasi".to_string());
    }
    if matrix.target_application.request_decrypted == TriStateEvidence::Unknown {
        missing.push("Hasil dekripsi request Reqable belum diuji".to_string());
    }

    let total_dims = 8.0f32;
    let covered_dims = [
        !deep_analyses.is_empty(),
        runtime_mapped > 0,
        runtime_invoked > 0,
        !sockets.is_empty(),
        matrix.target_application.tls_succeeded != TriStateEvidence::Unknown,
        matrix.reqable_active.request_capture_result != TriStateEvidence::Unknown,
        matrix.reqable_active.ca_trust_state != TriStateEvidence::Unknown,
        matrix.baseline_without_reqable.app_connectivity != TriStateEvidence::Unknown,
    ]
    .iter()
    .filter(|&&b| b)
    .count() as f32;

    let overall_verdict = if matrix.target_application.request_decrypted == TriStateEvidence::True
        && matrix.target_application.tls_succeeded == TriStateEvidence::True
    {
        VerificationOutcome::Pass
    } else if matrix.target_application.tls_succeeded == TriStateEvidence::False {
        VerificationOutcome::Fail
    } else if covered_dims == 0.0 {
        VerificationOutcome::Unknown
    } else {
        VerificationOutcome::Unknown
    };

    let confidence_dimensions =
        compute_confidence_dimensions(deep_analyses, runtime_obs, sockets, &logcat);
    let root_cause_candidates =
        correlate_phase10_root_causes(deep_analyses, runtime_obs, net, sockets, &matrix);

    DiagnosticReportV3 {
        phase: "PHASE_10_REAL_WORLD_TLS_VALIDATION".to_string(),
        target_package: target_package.to_string(),
        generated_at_epoch_secs: ts,
        overall_verdict,
        confidence_dimensions,
        coverage: ReportV3Coverage {
            elf_analyzed: deep_analyses.len(),
            runtime_modules_mapped: runtime_mapped,
            runtime_functions_invoked: runtime_invoked,
            socket_connections_observed: sockets.len(),
            tls_handshakes_observed: 0,
            reqable_requests_captured: matrix.reqable_active.request_capture_result,
            certificates_trusted: matrix.reqable_active.ca_trust_state,
            application_connectivity_verified: matrix.baseline_without_reqable.app_connectivity,
            coverage_ratio: covered_dims / total_dims,
            missing_evidence: missing,
        },
        socket_correlations: sockets.to_vec(),
        reqable_matrix: matrix,
        sanitized_logcat_tls: logcat,
        root_cause_candidates,
        remediation_safety_note:
            "Mode default READ_ONLY. Tidak ada modifikasi mekanisme verifikasi TLS/pinning pihak ketiga.".to_string(),
        android_permission_limitations: vec![
            "Akses /proc/<pid>/fd dan /proc/<pid>/net antar-aplikasi membutuhkan izin shell/elevated atau app sendiri.".to_string(),
            "logcat pada Android 4.1+ terbatas pada UID aplikasi kecuali izin READ_LOGS atau su diaktifkan eksplisit.".to_string(),
        ],
    }
}

/// Merender `DiagnosticReportV3` menjadi Markdown yang eksplisit memisahkan cakupan & missing evidence.
pub fn render_diagnostic_report_v3_markdown(report: &DiagnosticReportV3) -> String {
    let mut md = String::new();
    md.push_str("# Laporan Phase 10 — Validasi TLS & Korelasi Bukti (Report V3)\n\n");
    md.push_str(&format!("- **Target**: `{}`\n", report.target_package));
    md.push_str(&format!("- **Overall Verdict**: `{:?}`\n", report.overall_verdict));
    md.push_str(&format!("- **Evidence Coverage**: `{:.0}%`\n\n", report.coverage.coverage_ratio * 100.0));

    md.push_str("## Cakupan Bukti (Evidence Coverage)\n");
    md.push_str(&format!("- ELF Analyzed: `{}`\n", report.coverage.elf_analyzed));
    md.push_str(&format!("- Runtime Modules Mapped: `{}`\n", report.coverage.runtime_modules_mapped));
    md.push_str(&format!("- Runtime Functions Invoked: `{}`\n", report.coverage.runtime_functions_invoked));
    md.push_str(&format!("- Socket Connections Observed: `{}`\n", report.coverage.socket_connections_observed));
    md.push_str(&format!("- TLS Handshakes Observed: `{}`\n", report.coverage.tls_handshakes_observed));
    md.push_str(&format!("- Reqable Requests Captured: `{:?}`\n", report.coverage.reqable_requests_captured));
    md.push_str(&format!("- Certificates Trusted: `{:?}`\n", report.coverage.certificates_trusted));
    md.push_str(&format!("- Application Connectivity Verified: `{:?}`\n\n", report.coverage.application_connectivity_verified));

    md.push_str("## Dimensi Keyakinan (Confidence Dimensions)\n");
    md.push_str(&format!("- Stack Presence: `{:.2}`\n", report.confidence_dimensions.stack_presence_confidence));
    md.push_str(&format!("- Stack Usage: `{:.2}`\n", report.confidence_dimensions.stack_usage_confidence));
    md.push_str(&format!("- Pinning Evidence: `{:.2}`\n", report.confidence_dimensions.pinning_evidence_confidence));
    md.push_str(&format!("- Proxy Bypass Evidence: `{:.2}`\n", report.confidence_dimensions.proxy_bypass_evidence_confidence));
    md.push_str(&format!("- QUIC Usage: `{:.2}`\n\n", report.confidence_dimensions.quic_usage_confidence));

    md.push_str("## Bukti yang Hilang (Missing Evidence)\n");
    for m in &report.coverage.missing_evidence {
        md.push_str(&format!("- {}\n", m));
    }
    md.push('\n');

    md.push_str("## Kandidat Akar Masalah\n");
    for rc in &report.root_cause_candidates {
        md.push_str(&format!("- **{:?}** [`{:?}` / {}]: {}\n", rc.code, rc.status, rc.likelihood, rc.confidence_explanation));
    }
    md
}
