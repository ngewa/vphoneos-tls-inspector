//! Implementasi D-Bus wire protocol (little-endian) untuk komunikasi dengan `frida-server`
//! di endpoint loopback `127.0.0.1:27042`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

use crate::error::VtiError;

pub const DBUS_LITTLE_ENDIAN: u8 = b'l';
pub const DBUS_MSG_METHOD_CALL: u8 = 1;
pub const DBUS_MSG_METHOD_RETURN: u8 = 2;
pub const DBUS_MSG_ERROR: u8 = 3;
pub const DBUS_MSG_SIGNAL: u8 = 4;

#[derive(Debug, Clone)]
pub struct DbusMessage {
    pub msg_type: u8,
    pub serial: u32,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub signature: String,
    pub body: Vec<u8>,
}

/// Melakukan handshake SASL D-Bus (`AUTH ANONYMOUS` + `BEGIN`).
pub fn perform_sasl_handshake(stream: &mut TcpStream) -> Result<String, VtiError> {
    stream
        .write_all(b"\0AUTH ANONYMOUS 767469\r\n")
        .map_err(|e| VtiError::Io(format!("Gagal mengirim SASL AUTH: {}", e)))?;
    stream
        .flush()
        .map_err(|e| VtiError::Io(format!("Gagal flush SASL AUTH: {}", e)))?;

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| VtiError::Io(format!("Gagal clone stream: {}", e)))?,
    );
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| VtiError::Io(format!("Gagal membaca respon SASL: {}", e)))?;
    let trimmed = line.trim();
    if !trimmed.starts_with("OK ") {
        return Err(VtiError::Io(format!("SASL AUTH ditolak: '{}'", trimmed)));
    }
    let guid = trimmed.trim_start_matches("OK ").trim().to_string();

    stream
        .write_all(b"BEGIN\r\n")
        .map_err(|e| VtiError::Io(format!("Gagal mengirim SASL BEGIN: {}", e)))?;
    stream
        .flush()
        .map_err(|e| VtiError::Io(format!("Gagal flush SASL BEGIN: {}", e)))?;
    Ok(guid)
}

pub fn align_up(len: usize, align: usize) -> usize {
    if align <= 1 {
        return len;
    }
    (len + align - 1) & !(align - 1)
}

pub fn write_dbus_string(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
    buf.push(0);
}

pub fn write_dbus_signature(buf: &mut Vec<u8>, sig: &str) {
    let bytes = sig.as_bytes();
    buf.push(bytes.len() as u8);
    buf.extend_from_slice(bytes);
    buf.push(0);
}

fn push_header_string_field(fields: &mut Vec<u8>, code: u8, sig: &str, val: &str) {
    let pad = align_up(fields.len(), 8) - fields.len();
    fields.resize(fields.len() + pad, 0);
    fields.push(code);
    write_dbus_signature(fields, sig);
    let pad_val = align_up(fields.len(), 4) - fields.len();
    fields.resize(fields.len() + pad_val, 0);
    write_dbus_string(fields, val);
}

fn push_header_u32_field(fields: &mut Vec<u8>, code: u8, val: u32) {
    let pad = align_up(fields.len(), 8) - fields.len();
    fields.resize(fields.len() + pad, 0);
    fields.push(code);
    write_dbus_signature(fields, "u");
    let pad_val = align_up(fields.len(), 4) - fields.len();
    fields.resize(fields.len() + pad_val, 0);
    fields.extend_from_slice(&val.to_le_bytes());
}

/// Meng-encode `DbusMessage` menjadi frame wire D-Bus little-endian.
pub fn encode_dbus_message(msg: &DbusMessage) -> Vec<u8> {
    let mut fields = Vec::new();
    if let Some(ref p) = msg.path {
        push_header_string_field(&mut fields, 1, "o", p);
    }
    if let Some(ref iface) = msg.interface {
        push_header_string_field(&mut fields, 2, "s", iface);
    }
    if let Some(ref m) = msg.member {
        push_header_string_field(&mut fields, 3, "s", m);
    }
    if let Some(ref err) = msg.error_name {
        push_header_string_field(&mut fields, 4, "s", err);
    }
    if let Some(rs) = msg.reply_serial {
        push_header_u32_field(&mut fields, 5, rs);
    }
    if let Some(ref dst) = msg.destination {
        push_header_string_field(&mut fields, 6, "s", dst);
    }
    if !msg.signature.is_empty() {
        let pad = align_up(fields.len(), 8) - fields.len();
        fields.resize(fields.len() + pad, 0);
        fields.push(8);
        write_dbus_signature(&mut fields, "g");
        write_dbus_signature(&mut fields, &msg.signature);
    }

    let mut frame = Vec::with_capacity(16 + fields.len() + 8 + msg.body.len());
    frame.push(DBUS_LITTLE_ENDIAN);
    frame.push(msg.msg_type);
    frame.push(0); // flags
    frame.push(1); // protocol version
    frame.extend_from_slice(&(msg.body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&msg.serial.to_le_bytes());
    frame.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    frame.extend_from_slice(&fields);
    let pad_body = align_up(frame.len(), 8) - frame.len();
    frame.resize(frame.len() + pad_body, 0);
    frame.extend_from_slice(&msg.body);
    frame
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    *pos = align_up(*pos, 4);
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_dbus_string(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_u32_le(bytes, pos)? as usize;
    let slice = bytes.get(*pos..*pos + len)?;
    *pos += len + 1; // NUL terminator
    Some(String::from_utf8_lossy(slice).to_string())
}

fn read_dbus_sig(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = *bytes.get(*pos)? as usize;
    *pos += 1;
    let slice = bytes.get(*pos..*pos + len)?;
    *pos += len + 1;
    Some(String::from_utf8_lossy(slice).to_string())
}

/// Membaca satu `DbusMessage` penuh dari `TcpStream`.
pub fn read_dbus_message(stream: &mut TcpStream) -> Result<DbusMessage, VtiError> {
    let mut hdr = [0u8; 16];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| VtiError::Io(format!("Gagal membaca header D-Bus: {}", e)))?;
    if hdr[0] != DBUS_LITTLE_ENDIAN {
        return Err(VtiError::Parse("Hanya endianness little-endian D-Bus yang didukung".to_string()));
    }
    let msg_type = hdr[1];
    let body_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let serial = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let fields_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;

    if fields_len > 1024 * 1024 || body_len > 16 * 1024 * 1024 {
        return Err(VtiError::Parse("Ukuran pesan D-Bus melebihi batas aman".to_string()));
    }

    let mut fields_buf = vec![0u8; fields_len];
    stream
        .read_exact(&mut fields_buf)
        .map_err(|e| VtiError::Io(format!("Gagal membaca header fields D-Bus: {}", e)))?;

    let total_hdr = 16 + fields_len;
    let pad = align_up(total_hdr, 8) - total_hdr;
    if pad > 0 {
        let mut pad_buf = vec![0u8; pad];
        stream
            .read_exact(&mut pad_buf)
            .map_err(|e| VtiError::Io(format!("Gagal membaca padding D-Bus: {}", e)))?;
    }

    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        stream
            .read_exact(&mut body)
            .map_err(|e| VtiError::Io(format!("Gagal membaca body D-Bus: {}", e)))?;
    }

    let mut path = None;
    let mut interface = None;
    let mut member = None;
    let mut error_name = None;
    let mut reply_serial = None;
    let mut destination = None;
    let mut signature = String::new();

    let mut pos = 0usize;
    while pos < fields_buf.len() {
        pos = align_up(pos, 8);
        if pos >= fields_buf.len() {
            break;
        }
        let code = fields_buf[pos];
        pos += 1;
        let Some(sig) = read_dbus_sig(&fields_buf, &mut pos) else {
            break;
        };
        match (code, sig.as_str()) {
            (1, "o") => path = read_dbus_string(&fields_buf, &mut pos),
            (2, "s") => interface = read_dbus_string(&fields_buf, &mut pos),
            (3, "s") => member = read_dbus_string(&fields_buf, &mut pos),
            (4, "s") => error_name = read_dbus_string(&fields_buf, &mut pos),
            (5, "u") => reply_serial = read_u32_le(&fields_buf, &mut pos),
            (6, "s") => destination = read_dbus_string(&fields_buf, &mut pos),
            (8, "g") => signature = read_dbus_sig(&fields_buf, &mut pos).unwrap_or_default(),
            _ => break,
        }
    }

    Ok(DbusMessage {
        msg_type,
        serial,
        path,
        interface,
        member,
        error_name,
        reply_serial,
        destination,
        signature,
        body,
    })
}

/// Helper membaca `u32` dari body D-Bus.
pub fn decode_body_u32(body: &[u8]) -> Option<u32> {
    let mut pos = 0;
    read_u32_le(body, &mut pos)
}

/// Helper mengekstrak string ASCII yang terlihat dari body `QuerySystemParameters` / `EnumerateProcesses`.
pub fn extract_dbus_strings(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 5 <= body.len() {
        let len = u32::from_le_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]) as usize;
        if (1..=256).contains(&len) && i + 4 + len < body.len() && body[i + 4 + len] == 0 {
            if let Ok(s) = std::str::from_utf8(&body[i + 4..i + 4 + len]) {
                if s.chars().all(|c| !c.is_control()) {
                    out.push(s.to_string());
                    i += 4 + len + 1;
                    i = align_up(i, 4);
                    continue;
                }
            }
        }
        i += 4;
    }
    out
}
