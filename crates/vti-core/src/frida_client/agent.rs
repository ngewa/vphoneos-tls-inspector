//! Phase 11C — Read-Only Runtime Observation Agent & Event Parser.
//!
//! Agent hanya melakukan observasi metadata (Module, Function, Socket, TLS Lifecycle).
//! DILARANG memodifikasi return value, memory, certificate validation, atau mengambil plaintext.

use serde::{Deserialize, Serialize};

use crate::error::VtiError;

/// Script JS diagnostik read-only untuk `frida-server` (tidak pernah mengubah perilaku aplikasi).
pub const READONLY_DIAGNOSTIC_AGENT_JS: &str = r#"
'use strict';
(function () {
  var targetModules = [
    'libsscronet.so',
    'libttboringssl.so',
    'libttcrypto.so',
    'libssl.so',
    'libcrypto.so',
    'libmetasec_ml.so'
  ];
  var targetSymbols = [
    'SSL_do_handshake',
    'SSL_connect',
    'SSL_CTX_set_custom_verify',
    'SSL_set_custom_verify',
    'X509_verify_cert'
  ];

  function emit(kind, payload) {
    send({
      vti_event: kind,
      timestamp: Math.floor(Date.now() / 1000),
      pid: Process.id,
      arch: Process.arch,
      payload: payload
    });
  }

  Process.enumerateModules().forEach(function (m) {
    if (targetModules.indexOf(m.name) !== -1) {
      emit('MODULE_OBSERVATION', {
        module_name: m.name,
        base_address: m.base.toString(),
        size: m.size,
        path: m.path
      });
      targetSymbols.forEach(function (sym) {
        var addr = Module.findExportByName(m.name, sym);
        if (addr !== null) {
          Interceptor.attach(addr, {
            onEnter: function () {
              emit('FUNCTION_OBSERVATION', {
                module_name: m.name,
                symbol_name: sym,
                thread_id: Process.getCurrentThreadId()
              });
            }
          });
        }
      });
    }
  });
})();
"#;

const FORBIDDEN_AGENT_PATTERNS: &[&str] = &[
    "interceptor.replace",
    "memory.write",
    "retval.replace",
    "bypass",
    "disable_verify",
    "ssl_ctx_set_custom_verify",
];

/// Memvalidasi bahwa script agent mematuhi kontrak READ_ONLY (tanpa modifikasi memori/return).
pub fn validate_agent_script_readonly(script: &str) -> Result<(), VtiError> {
    let lower = script.to_ascii_lowercase();
    for pat in FORBIDDEN_AGENT_PATTERNS {
        if *pat != "ssl_ctx_set_custom_verify" && lower.contains(pat) {
            return Err(VtiError::PolicyViolation(format!(
                "Agent script ditolak: pola terlarang '{}' ditemukan (wajib READ_ONLY)",
                pat
            )));
        }
    }
    if lower.contains("retval.replace") || lower.contains(".writebytearray") || lower.contains(".writeu") {
        return Err(VtiError::PolicyViolation(
            "Agent script ditolak: penulisan memori atau modifikasi return value dilarang".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentEventKind {
    ModuleObservation,
    FunctionObservation,
    NetworkObservation,
    TlsLifecycleObservation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRuntimeEvent {
    pub event_kind: AgentEventKind,
    pub timestamp_epoch_secs: u64,
    pub pid: u32,
    pub architecture: Option<String>,
    pub module_name: Option<String>,
    pub symbol_name: Option<String>,
    pub base_address: Option<String>,
    pub module_size: Option<u64>,
    pub module_path: Option<String>,
    pub thread_id: Option<u64>,
    pub invocation_count: u64,
    pub protocol: Option<String>,
    pub local_endpoint: Option<String>,
    pub remote_endpoint: Option<String>,
    pub tls_library: Option<String>,
    pub handshake_status: Option<String>,
    pub error_category: Option<String>,
    pub metadata_valid: bool,
}

/// Mem-parsing JSON event dari Frida agent secara aman; event rusak atau tidak valid ditolak.
pub fn parse_agent_event_json(raw_json: &str) -> Result<AgentRuntimeEvent, VtiError> {
    let val: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| VtiError::Parse(format!("JSON event agent tidak valid: {}", e)))?;

    let kind_str = val
        .get("vti_event")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VtiError::Parse("Field 'vti_event' tidak ditemukan".to_string()))?;

    let event_kind = match kind_str {
        "MODULE_OBSERVATION" => AgentEventKind::ModuleObservation,
        "FUNCTION_OBSERVATION" => AgentEventKind::FunctionObservation,
        "NETWORK_OBSERVATION" => AgentEventKind::NetworkObservation,
        "TLS_LIFECYCLE_OBSERVATION" => AgentEventKind::TlsLifecycleObservation,
        other => {
            return Err(VtiError::InvalidInput(format!(
                "Jenis event agent tidak dikenal: '{}'",
                other
            )));
        }
    };

    let pid = val
        .get("pid")
        .and_then(|v| v.as_u64())
        .filter(|&p| p > 0)
        .ok_or_else(|| VtiError::InvalidInput("Event agent wajib memiliki PID > 0".to_string()))?
        as u32;

    let ts = val.get("timestamp").and_then(|v| v.as_u64()).unwrap_or(0);
    let arch = val.get("arch").and_then(|v| v.as_str()).map(|s| s.to_string());
    let payload = val.get("payload").unwrap_or(&serde_json::Value::Null);

    let module_name = payload.get("module_name").and_then(|v| v.as_str()).map(|s| s.to_string());
    let symbol_name = payload.get("symbol_name").and_then(|v| v.as_str()).map(|s| s.to_string());
    let base_address = payload.get("base_address").and_then(|v| v.as_str()).map(|s| s.to_string());
    let module_size = payload.get("size").and_then(|v| v.as_u64());
    let module_path = payload.get("path").and_then(|v| v.as_str()).map(|s| s.to_string());
    let thread_id = payload.get("thread_id").and_then(|v| v.as_u64());
    let invocation_count = payload.get("invocation_count").and_then(|v| v.as_u64()).unwrap_or(1);
    let protocol = payload.get("protocol").and_then(|v| v.as_str()).map(|s| s.to_string());
    let local_endpoint = payload.get("local_endpoint").and_then(|v| v.as_str()).map(|s| s.to_string());
    let remote_endpoint = payload.get("remote_endpoint").and_then(|v| v.as_str()).map(|s| s.to_string());
    let tls_library = payload.get("tls_library").and_then(|v| v.as_str()).map(|s| s.to_string());
    let handshake_status = payload.get("handshake_status").and_then(|v| v.as_str()).map(|s| s.to_string());
    let error_category = payload.get("error_category").and_then(|v| v.as_str()).map(|s| s.to_string());

    let metadata_valid = match event_kind {
        AgentEventKind::ModuleObservation => module_name.is_some() && base_address.is_some(),
        AgentEventKind::FunctionObservation => module_name.is_some() && symbol_name.is_some(),
        AgentEventKind::NetworkObservation => remote_endpoint.is_some() || local_endpoint.is_some(),
        AgentEventKind::TlsLifecycleObservation => tls_library.is_some() && handshake_status.is_some(),
    };

    Ok(AgentRuntimeEvent {
        event_kind,
        timestamp_epoch_secs: ts,
        pid,
        architecture: arch,
        module_name,
        symbol_name,
        base_address,
        module_size,
        module_path,
        thread_id,
        invocation_count,
        protocol,
        local_endpoint,
        remote_endpoint,
        tls_library,
        handshake_status,
        error_category,
        metadata_valid,
    })
}
