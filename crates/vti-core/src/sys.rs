//! Utilitas I/O read-only, hashing SHA-256, dan dukungan pembatalan (cancellation).

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::error::VtiError;

/// Token pembatalan thread-safe untuk membatalkan pemindaian yang sedang berjalan.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> Result<(), VtiError> {
        if self.is_cancelled() {
            Err(VtiError::Cancelled)
        } else {
            Ok(())
        }
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Membaca berkas teks dengan batas byte agar penggunaan memori tetap terukur.
pub fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<String, VtiError> {
    let file = File::open(path).map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    let mut reader = BufReader::new(file.take(max_bytes as u64));
    let mut buf = String::new();
    reader
        .read_to_string(&mut buf)
        .map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    Ok(buf)
}

/// Membaca baris berkas teks dengan batas maksimum baris.
pub fn read_lines_bounded(path: &Path, max_lines: usize) -> Result<Vec<String>, VtiError> {
    let file = File::open(path).map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    let reader = BufReader::new(file);
    let mut lines = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        if idx >= max_lines {
            break;
        }
        match line_res {
            Ok(line) => lines.push(line),
            Err(e) => return Err(VtiError::from_io(&path.display().to_string(), e)),
        }
    }
    Ok(lines)
}

/// Menjalankan perintah sistem read-only tetap (tanpa shell) dengan daftar argumen eksplisit.
pub fn run_readonly_cmd(program: &str, args: &[&str]) -> Result<String, VtiError> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| VtiError::from_io(program, e))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.to_ascii_lowercase().contains("permission denied") {
            Err(VtiError::PermissionDenied(format!(
                "{} {:?}: {}",
                program, args, stderr
            )))
        } else {
            Err(VtiError::Io(format!(
                "{} {:?} status {:?}: {}",
                program,
                args,
                output.status.code(),
                stderr
            )))
        }
    }
}

/// Menghitung SHA-256 berkas secara streaming (memori konstan, maks 64 MiB untuk keamanan).
pub fn sha256_file_bounded(path: &Path, max_bytes: usize) -> Result<String, VtiError> {
    let mut file =
        File::open(path).map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
        if n == 0 {
            break;
        }
        total += n;
        if total > max_bytes {
            return Err(VtiError::InvalidInput(format!(
                "Ukuran berkas {} melebihi batas {} byte",
                path.display(),
                max_bytes
            )));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cancel_token() {
        let token = CancelToken::new();
        assert!(token.check().is_ok());
        token.cancel();
        assert_eq!(token.check(), Err(VtiError::Cancelled));
    }
}
