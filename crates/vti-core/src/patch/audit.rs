//! Audit Trail JSON untuk Controlled Patch Engine.
//! Menjamin tidak ada token, password, atau data sensitif lain yang tersimpan ke audit log.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use crate::error::VtiError;
use crate::models::{AuditTrailEntry, OperationMode};
use crate::sys::now_epoch_secs;

const SENSITIVE_MARKERS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "cookie",
    "private_key",
];

/// Menyensor string apabila mengandung pola sensitif (token/password/secret) sebelum ditulis ke audit log.
pub fn sanitize_audit_text(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    for marker in SENSITIVE_MARKERS {
        if lower.contains(marker) {
            return format!("[REDACTED_SENSITIVE_DATA:{}]", marker.to_ascii_uppercase());
        }
    }
    input.to_string()
}

/// Membuat ID unik deterministik ringan berbasis timestamp & aksi.
pub fn make_audit_id(prefix: &str) -> String {
    let ts = now_epoch_secs();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{}_{}_{:09}", prefix, ts, nanos)
}

/// Menambahkan satu entri audit ke file JSON Lines (`audit_log.jsonl`) secara aman dan tersanitasi.
pub fn append_audit_entry(
    audit_log_path: &Path,
    action: &str,
    mode: OperationMode,
    target_path: Option<&str>,
    plan_id: Option<&str>,
    backup_id: Option<&str>,
    sha256_before: Option<&str>,
    sha256_after: Option<&str>,
    status: &str,
    details: &str,
) -> Result<AuditTrailEntry, VtiError> {
    if let Some(parent) = audit_log_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| VtiError::from_io(&parent.display().to_string(), e))?;
        }
    }

    let entry = AuditTrailEntry {
        entry_id: make_audit_id("aud"),
        timestamp_epoch_secs: now_epoch_secs(),
        action: sanitize_audit_text(action),
        mode,
        target_path: target_path.map(sanitize_audit_text),
        plan_id: plan_id.map(sanitize_audit_text),
        backup_id: backup_id.map(sanitize_audit_text),
        sha256_before: sha256_before.map(|s| s.to_string()),
        sha256_after: sha256_after.map(|s| s.to_string()),
        status: sanitize_audit_text(status),
        details: sanitize_audit_text(details),
    };

    let line = serde_json::to_string(&entry)
        .map_err(|e| VtiError::Parse(format!("Gagal serialisasi audit log: {}", e)))?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_log_path)
        .map_err(|e| VtiError::from_io(&audit_log_path.display().to_string(), e))?;

    writeln!(file, "{}", line)
        .map_err(|e| VtiError::from_io(&audit_log_path.display().to_string(), e))?;
    file.sync_all()
        .map_err(|e| VtiError::from_io(&audit_log_path.display().to_string(), e))?;

    Ok(entry)
}

/// Membaca seluruh entri audit trail dari file JSON Lines.
/// Otomatis membuat folder induk jika belum ada.
pub fn read_audit_history(audit_log_path: &Path) -> Result<Vec<AuditTrailEntry>, VtiError> {
    if let Some(parent) = audit_log_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)
                .map_err(|e| VtiError::from_io(&parent.display().to_string(), e))?;
        }
    }
    if !audit_log_path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(audit_log_path)
        .map_err(|e| VtiError::from_io(&audit_log_path.display().to_string(), e))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| VtiError::from_io(&audit_log_path.display().to_string(), e))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: AuditTrailEntry = serde_json::from_str(trimmed)
            .map_err(|e| VtiError::Parse(format!("Audit log korup: {}", e)))?;
        entries.push(entry);
    }
    Ok(entries)
}
