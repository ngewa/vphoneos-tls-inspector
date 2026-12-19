//! Phase 11A & 11B — Frida Client Runtime & Process Attachment.
//!
//! Berkomunikasi dengan `frida-server` lokal (`127.0.0.1:27042`) via protokol D-Bus resmi,
//! dengan timeout, cancellation, pemeriksaan kompatibilitas versi, serta validasi PID/package.

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::VtiError;
use crate::frida_client::agent::{parse_agent_event_json, AgentRuntimeEvent};
use crate::frida_client::dbus_wire::{
    align_up, decode_body_u32, encode_dbus_message, extract_dbus_strings, perform_sasl_handshake,
    read_dbus_message, write_dbus_string, DbusMessage, DBUS_MSG_ERROR, DBUS_MSG_METHOD_CALL,
    DBUS_MSG_METHOD_RETURN, DBUS_MSG_SIGNAL,
};
use crate::sys::CancelToken;

pub const DEFAULT_FRIDA_LOOPBACK: &str = "127.0.0.1:27042";
pub const SUPPORTED_FRIDA_MAJOR_MIN: u32 = 16;
pub const SUPPORTED_FRIDA_MAJOR_MAX: u32 = 17;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FridaClientConfig {
    pub endpoint: String,
    pub timeout_ms: u64,
    pub expected_major_version: Option<u32>,
}

impl Default for FridaClientConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_FRIDA_LOOPBACK.to_string(),
            timeout_ms: 4000,
            expected_major_version: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FridaServerInfo {
    pub endpoint: String,
    pub connected: bool,
    pub server_version: Option<String>,
    pub client_protocol_range: String,
    pub version_compatible: bool,
    pub compatibility_note: String,
    pub device_os: Option<String>,
    pub device_arch: Option<String>,
    pub host_session_interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaRemoteProcess {
    pub pid: u32,
    pub name: String,
    pub abi: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FridaRemoteApplication {
    pub identifier: String,
    pub name: String,
    pub pid: u32,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FridaAttachSession {
    pub session_id: u32,
    pub pid: u32,
    pub package_name: String,
    pub host_session_interface: String,
    pub active: bool,
    pub script_id: Option<u32>,
}

/// Memvalidasi bahwa endpoint hanya mengarah ke loopback lokal (`127.0.0.1` / `localhost` / `::1`).
pub fn validate_loopback_endpoint(endpoint: &str) -> Result<SocketAddr, VtiError> {
    let trimmed = endpoint.trim();
    let normalized = trimmed.strip_prefix("localhost:").map(|p| format!("127.0.0.1:{}", p)).unwrap_or_else(|| trimmed.to_string());
    let addr: SocketAddr = normalized.parse().map_err(|_| {
        VtiError::InvalidInput(format!("Endpoint Frida tidak valid: '{}'", endpoint))
    })?;
    if !addr.ip().is_loopback() {
        return Err(VtiError::PolicyViolation(format!(
            "Endpoint Frida '{}' ditolak: hanya loopback lokal (127.0.0.1 / ::1) yang diizinkan",
            endpoint
        )));
    }
    Ok(addr)
}

pub fn parse_frida_major(version: &str) -> Option<u32> {
    version.trim().trim_start_matches('v').split('.').next()?.parse::<u32>().ok()
}

pub fn check_version_compatibility(server_version: Option<&str>) -> (bool, String) {
    match server_version.and_then(parse_frida_major) {
        Some(major) if (SUPPORTED_FRIDA_MAJOR_MIN..=SUPPORTED_FRIDA_MAJOR_MAX).contains(&major) => (
            true,
            format!(
                "Kompatibel: Frida Server v{} didukung oleh protokol client ({}..={})",
                server_version.unwrap_or("?"),
                SUPPORTED_FRIDA_MAJOR_MIN,
                SUPPORTED_FRIDA_MAJOR_MAX
            ),
        ),
        Some(major) => (
            false,
            format!(
                "Ketidakcocokan versi: Frida Server major={} di luar rentang didukung ({}..={})",
                major, SUPPORTED_FRIDA_MAJOR_MIN, SUPPORTED_FRIDA_MAJOR_MAX
            ),
        ),
        None => (
            false,
            "Versi Frida Server tidak diketahui (QuerySystemParameters tidak mengembalikan versi)".to_string(),
        ),
    }
}

pub struct FridaDbusClient {
    stream: TcpStream,
    next_serial: u32,
    pub endpoint: String,
    pub host_interface: String,
    pub agent_interface: String,
}

impl FridaDbusClient {
    pub fn connect(config: &FridaClientConfig, cancel: &CancelToken) -> Result<Self, VtiError> {
        if cancel.is_cancelled() {
            return Err(VtiError::Cancelled);
        }
        let addr = validate_loopback_endpoint(&config.endpoint)?;
        let timeout = Duration::from_millis(config.timeout_ms.max(250));
        let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
            VtiError::Io(format!(
                "Gagal terhubung ke Frida Server di {}: {}",
                addr, e
            ))
        })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        perform_sasl_handshake(&mut stream)?;

        let mut client = Self {
            stream,
            next_serial: 1,
            endpoint: addr.to_string(),
            host_interface: "re.frida.HostSession17".to_string(),
            agent_interface: "re.frida.AgentSession17".to_string(),
        };

        // org.freedesktop.DBus.Hello
        let _ = client.call_method(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            Some("org.freedesktop.DBus"),
            "",
            Vec::new(),
            cancel,
        );

        Ok(client)
    }

    fn call_method(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        destination: Option<&str>,
        signature: &str,
        body: Vec<u8>,
        cancel: &CancelToken,
    ) -> Result<DbusMessage, VtiError> {
        if cancel.is_cancelled() {
            return Err(VtiError::Cancelled);
        }
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        let msg = DbusMessage {
            msg_type: DBUS_MSG_METHOD_CALL,
            serial,
            path: Some(path.to_string()),
            interface: Some(interface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: destination.map(|s| s.to_string()),
            signature: signature.to_string(),
            body,
        };
        let bytes = encode_dbus_message(&msg);
        self.stream
            .write_all(&bytes)
            .map_err(|e| VtiError::Io(format!("Gagal mengirim D-Bus {}: {}", member, e)))?;
        self.stream
            .flush()
            .map_err(|e| VtiError::Io(format!("Gagal flush D-Bus {}: {}", member, e)))?;

        for _ in 0..16 {
            if cancel.is_cancelled() {
                return Err(VtiError::Cancelled);
            }
            let reply = read_dbus_message(&mut self.stream)?;
            if reply.reply_serial == Some(serial) {
                if reply.msg_type == DBUS_MSG_ERROR {
                    let err_msg = extract_dbus_strings(&reply.body).join(" ");
                    return Err(VtiError::Io(format!(
                        "Frida D-Bus error ({}): {}",
                        reply.error_name.unwrap_or_else(|| "UNKNOWN".to_string()),
                        err_msg
                    )));
                }
                if reply.msg_type == DBUS_MSG_METHOD_RETURN {
                    return Ok(reply);
                }
            }
        }
        Err(VtiError::Io(format!("Timeout menunggu balasan D-Bus '{}'", member)))
    }

    /// Mengambil informasi versi Frida Server & perangkat (`QuerySystemParameters`).
    pub fn query_server_info(&mut self, cancel: &CancelToken) -> Result<FridaServerInfo, VtiError> {
        let mut reply = self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "QuerySystemParameters",
            None,
            "",
            Vec::new(),
            cancel,
        );
        if reply.is_err() {
            // Fallback ke Frida 16 interface
            self.host_interface = "re.frida.HostSession16".to_string();
            self.agent_interface = "re.frida.AgentSession16".to_string();
            reply = self.call_method(
                "/re/frida/HostSession",
                &self.host_interface.clone(),
                "QuerySystemParameters",
                None,
                "",
                Vec::new(),
                cancel,
            );
        }

        let msg = reply?;
        let strings = extract_dbus_strings(&msg.body);
        let mut version: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut os: Option<String> = None;
        for w in strings.windows(2) {
            match w[0].as_str() {
                "version" => version = Some(w[1].clone()),
                "arch" => arch = Some(w[1].clone()),
                "os" | "platform" => os = Some(w[1].clone()),
                _ => {}
            }
        }
        let (compat, compat_note) = check_version_compatibility(version.as_deref());
        Ok(FridaServerInfo {
            endpoint: self.endpoint.clone(),
            connected: true,
            server_version: version,
            client_protocol_range: format!("{}.x - {}.x", SUPPORTED_FRIDA_MAJOR_MIN, SUPPORTED_FRIDA_MAJOR_MAX),
            version_compatible: compat,
            compatibility_note: compat_note,
            device_os: os,
            device_arch: arch,
            host_session_interface: self.host_interface.clone(),
        })
    }

    /// Mengenumerasi proses yang tersedia melalui `HostSession.EnumerateProcesses`.
    pub fn enumerate_processes(&mut self, cancel: &CancelToken) -> Result<Vec<FridaRemoteProcess>, VtiError> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes()); // empty a{sv} options
        let reply = self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "EnumerateProcesses",
            None,
            "a{sv}",
            body,
            cancel,
        )?;

        let mut procs = Vec::new();
        let strings = extract_dbus_strings(&reply.body);
        // Ekstrak entri PID + nama proses dari payload D-Bus
        let mut i = 4usize; // skip outer array byte length
        while i + 8 <= reply.body.len() {
            i = align_up(i, 8);
            if i + 8 > reply.body.len() {
                break;
            }
            let pid = u32::from_le_bytes([reply.body[i], reply.body[i + 1], reply.body[i + 2], reply.body[i + 3]]);
            let name_len = u32::from_le_bytes([reply.body[i + 4], reply.body[i + 5], reply.body[i + 6], reply.body[i + 7]]) as usize;
            if pid > 0 && (1..=128).contains(&name_len) && i + 8 + name_len < reply.body.len() && reply.body[i + 8 + name_len] == 0 {
                let name = String::from_utf8_lossy(&reply.body[i + 8..i + 8 + name_len]).to_string();
                if name.chars().all(|c| !c.is_control()) {
                    procs.push(FridaRemoteProcess {
                        pid,
                        name,
                        abi: None,
                        state: "RUNNING".to_string(),
                    });
                    i += 8 + name_len + 1;
                    continue;
                }
            }
            i += 4;
        }

        if procs.is_empty() && !strings.is_empty() {
            for (idx, s) in strings.into_iter().enumerate() {
                procs.push(FridaRemoteProcess {
                    pid: (idx + 1) as u32,
                    name: s,
                    abi: None,
                    state: "OBSERVED".to_string(),
                });
            }
        }
        Ok(procs)
    }

    /// Melakukan attach eksplisit ke PID target setelah validasi kesesuaian PID & package.
    pub fn attach_process(
        &mut self,
        pid: u32,
        package_name: &str,
        cancel: &CancelToken,
    ) -> Result<FridaAttachSession, VtiError> {
        validate_target_pid_and_package(pid, package_name, Path::new("/proc"))?;
        let mut body = Vec::new();
        body.extend_from_slice(&pid.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // empty a{sv} options
        let reply = self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "Attach",
            None,
            "ua{sv}",
            body,
            cancel,
        )?;
        let session_id = decode_body_u32(&reply.body)
            .ok_or_else(|| VtiError::Parse("Respon Attach tidak berisi session_id".to_string()))?;

        Ok(FridaAttachSession {
            session_id,
            pid,
            package_name: package_name.to_string(),
            host_session_interface: self.host_interface.clone(),
            active: true,
            script_id: None,
        })
    }

    /// Memuat script JS read-only pada session aktif.
    pub fn load_readonly_script(
        &mut self,
        session: &mut FridaAttachSession,
        script_source: &str,
        cancel: &CancelToken,
    ) -> Result<u32, VtiError> {
        if !session.active {
            return Err(VtiError::InvalidInput("Session Frida sudah tidak aktif".to_string()));
        }
        let session_path = format!("/re/frida/AgentSession/{}", session.session_id);
        let mut body = Vec::new();
        write_dbus_string(&mut body, script_source);
        let pad = align_up(body.len(), 4) - body.len();
        body.resize(body.len() + pad, 0);
        body.extend_from_slice(&0u32.to_le_bytes()); // empty a{sv}

        let reply = self.call_method(
            &session_path,
            &self.agent_interface.clone(),
            "CreateScript",
            None,
            "sa{sv}",
            body,
            cancel,
        )?;
        let script_id = decode_body_u32(&reply.body)
            .ok_or_else(|| VtiError::Parse("CreateScript tidak mengembalikan script_id".to_string()))?;

        let load_body = script_id.to_le_bytes().to_vec();
        self.call_method(
            &session_path,
            &self.agent_interface.clone(),
            "Load",
            None,
            "u",
            load_body,
            cancel,
        )?;
        session.script_id = Some(script_id);
        Ok(script_id)
    }

    /// Melepas session Frida secara bersih (`AgentSession.Detach`).
    pub fn detach_session(
        &mut self,
        session: &mut FridaAttachSession,
        cancel: &CancelToken,
    ) -> Result<(), VtiError> {
        if !session.active {
            return Ok(());
        }
        let session_path = format!("/re/frida/AgentSession/{}", session.session_id);
        let res = self.call_method(
            &session_path,
            &self.agent_interface.clone(),
            "Detach",
            None,
            "",
            Vec::new(),
            cancel,
        );
        session.active = false;
        session.script_id = None;
        res.map(|_| ())
    }

    /// Mengenumerasi aplikasi terpasang & berjalan (`HostSession.EnumerateApplications`, setara `frida-ps -Uai`).
    pub fn enumerate_applications(&mut self, cancel: &CancelToken) -> Result<Vec<FridaRemoteApplication>, VtiError> {
        let body = 0u32.to_le_bytes().to_vec(); // empty a{sv}
        let reply = self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "EnumerateApplications",
            None,
            "a{sv}",
            body,
            cancel,
        )?;

        let strings = extract_dbus_strings(&reply.body);
        let mut apps = Vec::new();
        let mut i = 0usize;
        while i + 1 < strings.len() {
            let ident = &strings[i];
            let name = &strings[i + 1];
            if ident.contains('.') && !ident.starts_with('/') && !name.is_empty() {
                apps.push(FridaRemoteApplication {
                    identifier: ident.clone(),
                    name: name.clone(),
                    pid: 0,
                    state: "INSTALLED".to_string(),
                });
                i += 2;
            } else {
                i += 1;
            }
        }
        Ok(apps)
    }

    /// Mendapatkan aplikasi yang sedang di foreground (`HostSession.GetFrontmostApplication`).
    pub fn get_frontmost_application(&mut self, cancel: &CancelToken) -> Result<Option<FridaRemoteApplication>, VtiError> {
        let body = 0u32.to_le_bytes().to_vec();
        let reply = self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "GetFrontmostApplication",
            None,
            "a{sv}",
            body,
            cancel,
        )?;
        let strings = extract_dbus_strings(&reply.body);
        if strings.len() >= 2 {
            Ok(Some(FridaRemoteApplication {
                identifier: strings[0].clone(),
                name: strings[1].clone(),
                pid: decode_body_u32(&reply.body).unwrap_or(0),
                state: "FRONTMOST".to_string(),
            }))
        } else {
            Ok(None)
        }
    }

    /// Menjalankan aplikasi target dalam kondisi suspended (`HostSession.Spawn`, setara `frida -U -f <pkg>`).
    pub fn spawn_process(&mut self, package_name: &str, cancel: &CancelToken) -> Result<u32, VtiError> {
        let pkg = package_name.trim();
        if pkg.is_empty() {
            return Err(VtiError::InvalidInput("Package name wajib diisi untuk Spawn".to_string()));
        }
        let mut body = Vec::new();
        write_dbus_string(&mut body, pkg);
        let pad = align_up(body.len(), 4) - body.len();
        body.resize(body.len() + pad, 0);
        body.extend_from_slice(&0u32.to_le_bytes()); // empty a{sv} options
        let reply = self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "Spawn",
            None,
            "sa{sv}",
            body,
            cancel,
        )?;
        decode_body_u32(&reply.body)
            .ok_or_else(|| VtiError::Parse("Spawn tidak mengembalikan PID".to_string()))
    }

    /// Melanjutkan proses yang di-spawn (`HostSession.Resume`).
    pub fn resume_process(&mut self, pid: u32, cancel: &CancelToken) -> Result<(), VtiError> {
        let body = pid.to_le_bytes().to_vec();
        self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "Resume",
            None,
            "u",
            body,
            cancel,
        )
        .map(|_| ())
    }

    /// Menghentikan proses melalui Frida Server (`HostSession.Kill`, setara `frida-kill -U <pid>`).
    pub fn kill_process(&mut self, pid: u32, cancel: &CancelToken) -> Result<(), VtiError> {
        if pid <= 1 {
            return Err(VtiError::PolicyViolation("PID <= 1 dilindungi dan tidak boleh di-kill".to_string()));
        }
        let body = pid.to_le_bytes().to_vec();
        self.call_method(
            "/re/frida/HostSession",
            &self.host_interface.clone(),
            "Kill",
            None,
            "u",
            body,
            cancel,
        )
        .map(|_| ())
    }

    /// Membaca event `MessageFromScript` dari agent secara non-blocking / timeout singkat.
    pub fn poll_agent_events(&mut self, max_reads: usize) -> Vec<AgentRuntimeEvent> {
        let prev_timeout = self.stream.read_timeout().ok().flatten();
        let _ = self.stream.set_read_timeout(Some(Duration::from_millis(120)));
        let mut events = Vec::new();
        for _ in 0..max_reads {
            let Ok(msg) = read_dbus_message(&mut self.stream) else {
                break;
            };
            if msg.msg_type == DBUS_MSG_SIGNAL {
                for s in extract_dbus_strings(&msg.body) {
                    if s.contains("\"vti_event\"") {
                        if let Ok(ev) = parse_agent_event_json(&s) {
                            events.push(ev);
                        }
                    }
                }
            }
        }
        let _ = self.stream.set_read_timeout(prev_timeout);
        events
    }
}

/// Memvalidasi PID target (wajib > 0; jika `/proc/<pid>` dapat dibaca, pastikan hidup & cocok package).
pub fn validate_target_pid_and_package(
    pid: u32,
    package_name: &str,
    proc_root: &Path,
) -> Result<(), VtiError> {
    if pid == 0 {
        return Err(VtiError::InvalidInput("PID 0 tidak valid untuk attachment".to_string()));
    }
    let pid_dir = proc_root.join(pid.to_string());
    if proc_root.exists() && !pid_dir.exists() {
        return Err(VtiError::NotFound(format!(
            "Proses PID {} sudah mati atau tidak ditemukan di {}",
            pid,
            proc_root.display()
        )));
    }
    let cmdline_path = pid_dir.join("cmdline");
    if let Ok(raw) = std::fs::read(&cmdline_path) {
        let cmd = String::from_utf8_lossy(&raw).replace('\0', " ");
        let trimmed = cmd.trim();
        if !trimmed.is_empty() && !package_name.trim().is_empty() && !trimmed.contains(package_name.trim()) {
            return Err(VtiError::ValidationFailed(format!(
                "PID reuse / mismatch: PID {} milik '{}', bukan '{}'",
                pid, trimmed, package_name
            )));
        }
    }
    Ok(())
}
