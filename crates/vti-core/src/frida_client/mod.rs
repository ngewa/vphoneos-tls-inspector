//! Phase 11 — In-App Frida Client & Read-Only Runtime Instrumentation.

pub mod agent;
pub mod client;
pub mod dbus_wire;
pub mod evidence;

pub use agent::{
    parse_agent_event_json, validate_agent_script_readonly, AgentEventKind, AgentRuntimeEvent,
    READONLY_DIAGNOSTIC_AGENT_JS,
};
pub use client::{
    check_version_compatibility, validate_loopback_endpoint, validate_target_pid_and_package,
    FridaAttachSession, FridaClientConfig, FridaDbusClient, FridaRemoteApplication,
    FridaRemoteProcess, FridaServerInfo, DEFAULT_FRIDA_LOOPBACK,
};
pub use evidence::{
    build_diagnostic_report_v4, render_diagnostic_report_v4_markdown, DiagnosticReportV4,
    EvidenceObservationStatus, EvidencePipeline, EvidenceSourceKind, Phase11EvidenceRecord,
};
