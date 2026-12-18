use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::thread;

use vti_core::error::VtiError;
use vti_core::frida_client::{
    build_diagnostic_report_v4, check_version_compatibility, parse_agent_event_json,
    render_diagnostic_report_v4_markdown, validate_agent_script_readonly, validate_loopback_endpoint,
    validate_target_pid_and_package, EvidencePipeline, FridaAttachSession, FridaClientConfig,
    FridaDbusClient, READONLY_DIAGNOSTIC_AGENT_JS,
};
use vti_core::frida_client::dbus_wire::{
    encode_dbus_message, read_dbus_message, write_dbus_string, DbusMessage, DBUS_MSG_METHOD_RETURN,
};
use vti_core::sys::CancelToken;
use vti_core::verification::VerificationOutcome;

#[test]
fn test_phase11_client_rejects_public_endpoint_and_unavailable_server() {
    let err_pub = validate_loopback_endpoint("8.8.8.8:27042").unwrap_err();
    assert!(matches!(err_pub, VtiError::PolicyViolation(_)));

    let cfg = FridaClientConfig {
        endpoint: "127.0.0.1:27999".to_string(),
        timeout_ms: 300,
        expected_major_version: None,
    };
    let cancel = CancelToken::new();
    let err_unavail = FridaDbusClient::connect(&cfg, &cancel).err().unwrap();
    assert!(matches!(err_unavail, VtiError::Io(_)));
}

#[test]
fn test_phase11_version_compatibility_and_mismatch() {
    let (ok, _) = check_version_compatibility(Some("17.32.1"));
    assert!(ok);
    let (ok16, _) = check_version_compatibility(Some("16.5.9"));
    assert!(ok16);
    let (bad, _) = check_version_compatibility(Some("14.0.0"));
    assert!(!bad);
    let (none, _) = check_version_compatibility(None);
    assert!(!none);
}

#[test]
fn test_phase11_mock_dbus_server_connect_attach_load_detach() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut auth_line = String::new();
        reader.read_line(&mut auth_line).unwrap();
        stream.write_all(b"OK 1234567890abcdef\r\n").unwrap();
        let mut begin_line = String::new();
        reader.read_line(&mut begin_line).unwrap();

        // Handle Hello, QuerySystemParameters, Attach, CreateScript, Load, Detach
        for _ in 0..6 {
            let Ok(req) = read_dbus_message(&mut stream) else {
                break;
            };
            let member = req.member.as_deref().unwrap_or("");
            let mut body = Vec::new();
            let sig = match member {
                "Hello" => {
                    write_dbus_string(&mut body, ":1.1");
                    "s"
                }
                "QuerySystemParameters" => {
                    // Emit simple string pair for extract_dbus_strings
                    write_dbus_string(&mut body, "version");
                    write_dbus_string(&mut body, "17.32.1");
                    "a{sv}"
                }
                "Attach" => {
                    body.extend_from_slice(&42u32.to_le_bytes());
                    "u"
                }
                "CreateScript" => {
                    body.extend_from_slice(&7u32.to_le_bytes());
                    "u"
                }
                _ => "",
            };
            let reply = DbusMessage {
                msg_type: DBUS_MSG_METHOD_RETURN,
                serial: req.serial + 100,
                path: None,
                interface: None,
                member: None,
                error_name: None,
                reply_serial: Some(req.serial),
                destination: None,
                signature: sig.to_string(),
                body,
            };
            stream.write_all(&encode_dbus_message(&reply)).unwrap();
        }
    });

    let cfg = FridaClientConfig {
        endpoint: addr.to_string(),
        timeout_ms: 2000,
        expected_major_version: None,
    };
    let cancel = CancelToken::new();
    let mut client = FridaDbusClient::connect(&cfg, &cancel).unwrap();
    let info = client.query_server_info(&cancel).unwrap();
    assert!(info.connected);
    assert!(info.version_compatible);
    assert_eq!(info.server_version.as_deref(), Some("17.32.1"));

    let self_pid = std::process::id();
    let mut sess = client.attach_process(self_pid, "", &cancel).unwrap();
    assert!(sess.active);
    assert_eq!(sess.session_id, 42);

    let script_id = client
        .load_readonly_script(&mut sess, READONLY_DIAGNOSTIC_AGENT_JS, &cancel)
        .unwrap();
    assert_eq!(script_id, 7);

    client.detach_session(&mut sess, &cancel).unwrap();
    assert!(!sess.active);
    let _ = server_handle.join();
}

#[test]
fn test_phase11_pid_validation_and_reuse_guard() {
    assert!(matches!(
        validate_target_pid_and_package(0, "com.worldance.drama", Path::new("/proc")),
        Err(VtiError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_target_pid_and_package(999_999_999, "com.worldance.drama", Path::new("/proc")),
        Err(VtiError::NotFound(_))
    ));
    let self_pid = std::process::id();
    assert!(matches!(
        validate_target_pid_and_package(self_pid, "com.worldance.drama", Path::new("/proc")),
        Err(VtiError::ValidationFailed(_))
    ));
}

#[test]
fn test_phase11_agent_readonly_guard_and_event_pipeline() {
    validate_agent_script_readonly(READONLY_DIAGNOSTIC_AGENT_JS).unwrap();
    assert!(matches!(
        validate_agent_script_readonly("Interceptor.replace(addr, cb);"),
        Err(VtiError::PolicyViolation(_))
    ));

    let ev_mod = parse_agent_event_json(
        r#"{"vti_event":"MODULE_OBSERVATION","timestamp":100,"pid":4222,"arch":"arm64","payload":{"module_name":"libsscronet.so","base_address":"0x7000"}}"#,
    )
    .unwrap();
    let ev_fn = parse_agent_event_json(
        r#"{"vti_event":"FUNCTION_OBSERVATION","timestamp":101,"pid":4222,"payload":{"module_name":"libsscronet.so","symbol_name":"SSL_do_handshake","thread_id":1}}"#,
    )
    .unwrap();
    let ev_invalid = parse_agent_event_json(r#"{"vti_event":"UNKNOWN_EVENT","pid":4222}"#);
    assert!(ev_invalid.is_err());

    let mut pipeline = EvidencePipeline::new();
    assert!(pipeline.ingest_agent_event("com.worldance.drama", &ev_mod));
    // Duplicate event is deduplicated
    assert!(!pipeline.ingest_agent_event("com.worldance.drama", &ev_mod));
    assert!(pipeline.ingest_agent_event("com.worldance.drama", &ev_fn));

    // PID separation
    assert_eq!(pipeline.records_for_pid(4222).len(), 2);
    assert_eq!(pipeline.records_for_pid(9999).len(), 0);
}

#[test]
fn test_phase11_report_v4_json_markdown_and_unknown_preservation() {
    let pipeline = EvidencePipeline::new();
    let sess = FridaAttachSession {
        session_id: 1,
        pid: 4222,
        package_name: "com.worldance.drama".to_string(),
        host_session_interface: "re.frida.HostSession17".to_string(),
        active: true,
        script_id: Some(1),
    };
    let v4 = build_diagnostic_report_v4("com.worldance.drama", None, Some(&sess), &pipeline, None);
    assert_eq!(v4.overall_verdict, VerificationOutcome::Unknown);
    assert!(!v4.missing_evidence.is_empty());

    let json = serde_json::to_string(&v4).unwrap();
    assert!(json.contains("\"schema_version\":\"4.0\""));
    let md = render_diagnostic_report_v4_markdown(&v4);
    assert!(md.contains("## 1. Session Information"));
    assert!(md.contains("## 15. Overall Verdict"));
}
