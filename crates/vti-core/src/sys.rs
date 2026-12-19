//! Utilitas I/O read-only, hashing SHA-256, dan dukungan pembatalan (cancellation).

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::error::VtiError;
use crate::models::ObserverAccessStatus;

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

/// Hasil pembacaan berkas yang sadar-izin (Phase 2B): tidak pernah meruntuhkan error menjadi hasil kosong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRead<T> {
    pub status: ObserverAccessStatus,
    pub value: Option<T>,
    pub error: Option<String>,
}

/// Memetakan `io::Error` ke `ObserverAccessStatus` secara deterministik.
pub fn classify_io_error(err: &io::Error, is_proc_pid: bool) -> ObserverAccessStatus {
    match err.kind() {
        io::ErrorKind::PermissionDenied => ObserverAccessStatus::AccessDenied,
        io::ErrorKind::NotFound => {
            if is_proc_pid {
                ObserverAccessStatus::ProcessDisappeared
            } else {
                ObserverAccessStatus::FileNotFound
            }
        }
        io::ErrorKind::InvalidData => ObserverAccessStatus::InvalidData,
        _ => ObserverAccessStatus::UnknownError,
    }
}

/// Memetakan `VtiError` ke `ObserverAccessStatus`.
pub fn classify_vti_error(err: &VtiError, is_proc_pid: bool) -> ObserverAccessStatus {
    match err {
        VtiError::PermissionDenied(_) => ObserverAccessStatus::AccessDenied,
        VtiError::NotFound(_) => {
            if is_proc_pid {
                ObserverAccessStatus::ProcessDisappeared
            } else {
                ObserverAccessStatus::FileNotFound
            }
        }
        VtiError::Parse(_)
        | VtiError::InvalidInput(_)
        | VtiError::ValidationFailed(_) => ObserverAccessStatus::InvalidData,
        VtiError::UnauthorizedMode(_) | VtiError::PolicyViolation(_) => {
            ObserverAccessStatus::AccessDenied
        }
        VtiError::Io(_)
        | VtiError::Cancelled
        | VtiError::HashConflict(_)
        | VtiError::RollbackFailed(_) => ObserverAccessStatus::UnknownError,
    }
}

/// Membaca berkas teks dengan batas byte dan melaporkan status izin/kegagalan secara eksplisit.
pub fn observe_file_bounded(
    path: &Path,
    max_bytes: usize,
    is_proc_pid: bool,
) -> ObservedRead<String> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return ObservedRead {
                status: classify_io_error(&e, is_proc_pid),
                value: None,
                error: Some(format!("{}: {}", path.display(), e)),
            };
        }
    };
    let mut reader = BufReader::new(file.take(max_bytes as u64));
    let mut buf = String::new();
    match reader.read_to_string(&mut buf) {
        Ok(_) => ObservedRead {
            status: ObserverAccessStatus::AccessGranted,
            value: Some(buf),
            error: None,
        },
        Err(e) => ObservedRead {
            status: classify_io_error(&e, is_proc_pid),
            value: None,
            error: Some(format!("{}: {}", path.display(), e)),
        },
    }
}

/// Membaca baris berkas teks dengan batas maksimum baris dan status izin eksplisit.
pub fn observe_lines_bounded(
    path: &Path,
    max_lines: usize,
    is_proc_pid: bool,
) -> ObservedRead<Vec<String>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return ObservedRead {
                status: classify_io_error(&e, is_proc_pid),
                value: None,
                error: Some(format!("{}: {}", path.display(), e)),
            };
        }
    };
    let reader = BufReader::new(file);
    let mut lines = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        if idx >= max_lines {
            break;
        }
        match line_res {
            Ok(line) => lines.push(line),
            Err(e) => {
                return ObservedRead {
                    status: classify_io_error(&e, is_proc_pid),
                    value: None,
                    error: Some(format!("{}: {}", path.display(), e)),
                };
            }
        }
    }
    ObservedRead {
        status: ObserverAccessStatus::AccessGranted,
        value: Some(lines),
        error: None,
    }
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

/// Menjalankan perintah dengan `stdin` ditutup (`Stdio::null()`) dan batas waktu eksekusi.
/// Mencegah proses seperti `su` menggantung selamanya saat menunggu input atau membaca `/proc` yang macet.
pub fn run_cmd_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Output, VtiError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| VtiError::from_io(program, e))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(VtiError::Io(format!(
                        "Perintah '{}' timeout setelah {} detik",
                        program,
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(VtiError::from_io(program, e));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Menjalankan perintah root `su -c <cmd>` dengan `stdin` tertutup dan timeout aman.
pub fn run_su_cmd_with_timeout(su_cmd: &str, timeout_secs: u64) -> Result<Output, VtiError> {
    run_cmd_with_timeout("su", &["-c", su_cmd], Duration::from_secs(timeout_secs))
}

/// Menjalankan perintah sistem read-only tetap (tanpa shell) dengan daftar argumen eksplisit.
pub fn run_readonly_cmd(program: &str, args: &[&str]) -> Result<String, VtiError> {
    let timeout_secs = if program == "su" { 10 } else { 15 };
    let output = run_cmd_with_timeout(program, args, Duration::from_secs(timeout_secs))?;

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

    #[test]
    fn test_classify_io_error_and_observe_missing_file() {
        let e_perm = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(
            classify_io_error(&e_perm, true),
            ObserverAccessStatus::AccessDenied
        );
        let e_nf_proc = io::Error::new(io::ErrorKind::NotFound, "gone");
        assert_eq!(
            classify_io_error(&e_nf_proc, true),
            ObserverAccessStatus::ProcessDisappeared
        );
        assert_eq!(
            classify_io_error(&e_nf_proc, false),
            ObserverAccessStatus::FileNotFound
        );
        let e_inv = io::Error::new(io::ErrorKind::InvalidData, "utf8");
        assert_eq!(
            classify_io_error(&e_inv, false),
            ObserverAccessStatus::InvalidData
        );
        let e_oth = io::Error::other("other");
        assert_eq!(
            classify_io_error(&e_oth, false),
            ObserverAccessStatus::UnknownError
        );

        let obs = observe_file_bounded(
            Path::new("/nonexistent_vti_phase2b_probe_path/cmdline"),
            128,
            true,
        );
        assert_eq!(obs.status, ObserverAccessStatus::ProcessDisappeared);
        assert!(obs.value.is_none());
        assert!(obs.error.is_some());
    }
}
