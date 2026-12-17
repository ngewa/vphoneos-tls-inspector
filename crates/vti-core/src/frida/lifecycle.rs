//! Manajemen siklus hidup Frida Server (start, stop, restart, status, logs)
//! dengan verifikasi integritas pra-eksekusi, bind loopback `127.0.0.1:27042`, dan PID guard.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::VtiError;
use crate::frida::installer::check_vphoneos_root_available;
use crate::frida::integrity::verify_frida_binary_integrity;
use crate::frida::models::{
    FridaLifecycleState, FridaProcessIdentity, FridaServerStatus, FRIDA_BINARY_NAME,
    FRIDA_DEFAULT_LISTEN_ADDR, FRIDA_INSTALL_DIR,
};
use crate::probes::frida::parse_proc_net_tcp_for_frida_ports;
use crate::probes::processes::parse_proc_stat_start_time;

/// Jalur berkas runtime Frida Server di VPhoneOS.
#[derive(Debug, Clone)]
pub struct FridaPaths {
    pub install_dir: PathBuf,
    pub binary_path: PathBuf,
    pub pid_file: PathBuf,
    pub identity_file: PathBuf,
    pub stdout_log: PathBuf,
    pub stderr_log: PathBuf,
}

impl FridaPaths {
    pub fn default_vphoneos() -> Self {
        Self::for_dir(Path::new(FRIDA_INSTALL_DIR))
    }

    pub fn for_dir(dir: &Path) -> Self {
        Self {
            install_dir: dir.to_path_buf(),
            binary_path: dir.join(FRIDA_BINARY_NAME),
            pid_file: dir.join("frida-server.pid"),
            identity_file: dir.join("frida-server.identity.json"),
            stdout_log: dir.join("frida-server.stdout.log"),
            stderr_log: dir.join("frida-server.stderr.log"),
        }
    }
}

/// Memeriksa apakah proses pada `identity` masih berjalan DAN cocok secara identitas
/// (`start_time_ticks` & `cmdline`) sehingga tidak pernah salah menghentikan proses lain.
pub fn verify_process_identity_matches(
    identity: &FridaProcessIdentity,
    proc_root: &Path,
) -> Result<bool, VtiError> {
    let pid_dir = proc_root.join(identity.pid.to_string());
    if !pid_dir.exists() {
        return Ok(false);
    }

    let stat_path = pid_dir.join("stat");
    if let Ok(stat_raw) = fs::read_to_string(&stat_path) {
        let actual_ticks = parse_proc_stat_start_time(&stat_raw);
        if identity.start_time_ticks.is_some() && actual_ticks != identity.start_time_ticks {
            return Err(VtiError::ValidationFailed(format!(
                "PID mismatch: PID {} telah digunakan ulang oleh proses lain",
                identity.pid
            )));
        }
    }

    let cmdline_path = pid_dir.join("cmdline");
    if let Ok(cmd_bytes) = fs::read(&cmdline_path) {
        let cmd_str = String::from_utf8_lossy(&cmd_bytes).replace('\0', " ");
        if !cmd_str.trim().is_empty() && !cmd_str.contains("frida-server") {
            return Err(VtiError::ValidationFailed(format!(
                "PID mismatch: cmdline PID {} ('{}') bukan frida-server",
                identity.pid,
                cmd_str.trim()
            )));
        }
    }

    Ok(true)
}

/// Memeriksa apakah port default Frida (27042/27043) sudah LISTEN pada salah satu jalur
/// `/proc/net/tcp*` yang diberikan, terlepas dari identity file aplikasi ini sendiri.
/// Dipisah menerima daftar jalur (bukan hardcode) supaya dapat diuji dengan jalur palsu.
pub(crate) fn ports_already_listening(tcp_paths: &[PathBuf]) -> Vec<u16> {
    let mut busy = Vec::new();
    for tcp_path in tcp_paths {
        if let Ok(content) = fs::read_to_string(tcp_path) {
            for p in parse_proc_net_tcp_for_frida_ports(&content) {
                if !busy.contains(&p) {
                    busy.push(p);
                }
            }
        }
    }
    busy
}

fn read_identity(paths: &FridaPaths) -> Option<FridaProcessIdentity> {
    let raw = fs::read_to_string(&paths.identity_file).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Membaca ekor log stdout/stderr Frida Server.
pub fn read_frida_logs(paths: &FridaPaths, max_lines: usize) -> (String, String) {
    let tail = |p: &Path| -> String {
        match fs::read_to_string(p) {
            Ok(content) => {
                let lines: Vec<&str> = content.lines().collect();
                let start = lines.len().saturating_sub(max_lines);
                lines[start..].join("\n")
            }
            Err(_) => String::new(),
        }
    };
    (tail(&paths.stdout_log), tail(&paths.stderr_log))
}

/// Mengambil status siklus hidup Frida Server saat ini secara aman.
pub fn get_frida_status(paths: &FridaPaths) -> FridaLifecycleState {
    let (stdout_log, stderr_log) = read_frida_logs(paths, 50);
    if !paths.binary_path.exists() {
        return FridaLifecycleState {
            status: FridaServerStatus::NotInstalled,
            pid: None,
            identity: None,
            stdout_log,
            stderr_log,
            last_error: None,
            message: "Frida Server belum terinstal".to_string(),
        };
    }

    if let Some(identity) = read_identity(paths) {
        match verify_process_identity_matches(&identity, Path::new("/proc")) {
            Ok(true) => {
                return FridaLifecycleState {
                    status: FridaServerStatus::Running,
                    pid: Some(identity.pid),
                    identity: Some(identity),
                    stdout_log,
                    stderr_log,
                    last_error: None,
                    message: "Frida Server sedang berjalan (terverifikasi)".to_string(),
                };
            }
            Ok(false) => {
                return FridaLifecycleState {
                    status: FridaServerStatus::Stopped,
                    pid: None,
                    identity: Some(identity),
                    stdout_log,
                    stderr_log,
                    last_error: None,
                    message: "Frida Server dalam kondisi berhenti".to_string(),
                };
            }
            Err(e) => {
                return FridaLifecycleState {
                    status: FridaServerStatus::Error,
                    pid: None,
                    identity: Some(identity),
                    stdout_log,
                    stderr_log,
                    last_error: Some(e.to_string()),
                    message: e.to_string(),
                };
            }
        }
    }

    FridaLifecycleState {
        status: FridaServerStatus::InstalledStopped,
        pid: None,
        identity: None,
        stdout_log,
        stderr_log,
        last_error: None,
        message: "Frida Server terinstal dan siap dijalankan".to_string(),
    }
}

/// Menjalankan Frida Server yang terverifikasi pada `127.0.0.1:27042` (hanya setelah konfirmasi eksplisit).
pub fn start_frida_server(
    paths: &FridaPaths,
    expected_sha256: &str,
    user_confirmed: bool,
    use_root: bool,
) -> Result<FridaLifecycleState, VtiError> {
    if !user_confirmed {
        return Err(VtiError::UnauthorizedMode(
            "Startup Frida Server ditolak: konfirmasi eksplisit pengguna diperlukan".to_string(),
        ));
    }

    if !paths.binary_path.exists() {
        return Err(VtiError::NotFound(format!(
            "Biner '{}' belum terinstal",
            paths.binary_path.display()
        )));
    }

    // Tolak eksekusi bila verifikasi SHA-256 atau ELF64 AArch64 gagal.
    match verify_frida_binary_integrity(&paths.binary_path, expected_sha256) {
        Ok(_) => {}
        Err(VtiError::PermissionDenied(_)) if use_root => {
            let expected = expected_sha256.trim().to_ascii_lowercase();
            if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(VtiError::InvalidInput(
                    "Format SHA-256 yang diharapkan tidak valid (harus 64 karakter hex)".to_string(),
                ));
            }
            let out = Command::new("su")
                .args(["-c", &format!("sha256sum '{}'", paths.binary_path.display())])
                .output()
                .map_err(|e| VtiError::Io(format!("Gagal verifikasi SHA-256 via su: {}", e)))?;
            if !out.status.success() {
                return Err(VtiError::Io(format!(
                    "Verifikasi SHA-256 via su gagal (exit={:?})",
                    out.status.code()
                )));
            }
            let actual = String::from_utf8_lossy(&out.stdout)
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if actual != expected {
                return Err(VtiError::ValidationFailed(format!(
                    "Checksum SHA-256 tidak cocok untuk '{}': diharapkan={}, aktual={}",
                    paths.binary_path.display(),
                    expected,
                    actual
                )));
            }
        }
        Err(e) => return Err(e),
    }

    let current = get_frida_status(paths);
    if current.status == FridaServerStatus::Running {
        return Err(VtiError::InvalidInput(format!(
            "Frida Server sudah berjalan (PID {:?})",
            current.pid
        )));
    }

    // Guard tambahan di luar pelacakan identity file kita sendiri: kalau port default
    // Frida (27042/27043) sudah LISTEN — misalnya ada frida-server yang sebelumnya
    // di-start manual di luar aplikasi ini dan tidak tercatat di identity file — JANGAN
    // start instance kedua. Ini mencegah duplikasi proses di /proc walau identity file
    // kosong/hilang (mis. setelah reinstall app atau start manual via shell).
    let busy_ports = ports_already_listening(&[
        PathBuf::from("/proc/net/tcp"),
        PathBuf::from("/proc/net/tcp6"),
    ]);
    if !busy_ports.is_empty() {
        return Err(VtiError::InvalidInput(format!(
            "Port {:?} sudah LISTEN oleh proses lain yang tidak tercatat di identity file \
             (kemungkinan frida-server sudah berjalan di luar pelacakan aplikasi ini) — \
             hentikan proses tersebut secara manual dahulu sebelum start ulang",
            busy_ports
        )));
    }

    // Bind HANYA pada loopback 127.0.0.1:27042 — jangan ekspos ke jaringan publik.
    let pid: u32 = if use_root {
        let (root_ok, note) = check_vphoneos_root_available(true);
        if !root_ok {
            return Err(VtiError::PermissionDenied(format!(
                "Start root gagal: {}",
                note
            )));
        }
        // CATATAN: command ini TIDAK bisa pakai `exec` untuk menggantikan image shell,
        // karena dipanggil lewat `.output()` yang menunggu seluruh command `-c` selesai —
        // kalau frida-server (daemon jangka panjang) di-exec langsung tanpa di-background,
        // `.output()` akan hang selamanya menunggu frida-server keluar. Makanya dipakai
        // `nohup ... & echo $!` supaya shell `-c` membackground frida-server (nohup meng-exec
        // ke biner target tanpa fork tambahan) lalu segera keluar sendiri setelah mencetak
        // PID — plus `; exit 0` eksplisit di akhir supaya shell `-c` tidak pernah menggantung
        // menunggu apa pun lagi setelah mem-background job-nya.
        let cmd = format!(
            "mkdir -p '{}' && chmod 755 '{}' && nohup '{}' -l {} > '{}' 2> '{}' </dev/null & echo $!; exit 0",
            paths.install_dir.display(),
            paths.install_dir.display(),
            paths.binary_path.display(),
            FRIDA_DEFAULT_LISTEN_ADDR,
            paths.stdout_log.display(),
            paths.stderr_log.display()
        );
        let out = Command::new("su")
            .args(["-c", &cmd])
            .output()
            .map_err(|e| VtiError::Io(format!("Gagal menjalankan frida-server via su: {}", e)))?;
        if !out.status.success() {
            return Err(VtiError::Io(format!(
                "frida-server via su gagal (exit={:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .lines()
            .last()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .ok_or_else(|| VtiError::Io("Gagal membaca PID frida-server dari su".to_string()))?
    } else {
        fs::create_dir_all(&paths.install_dir)
            .map_err(|e| VtiError::from_io(&paths.install_dir.display().to_string(), e))?;

        let stdout_file = File::create(&paths.stdout_log)
            .map_err(|e| VtiError::from_io(&paths.stdout_log.display().to_string(), e))?;
        let stderr_file = File::create(&paths.stderr_log)
            .map_err(|e| VtiError::from_io(&paths.stderr_log.display().to_string(), e))?;

        let child = Command::new(&paths.binary_path)
            .args(["-l", FRIDA_DEFAULT_LISTEN_ADDR])
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .map_err(|e| VtiError::Io(format!("Gagal menjalankan frida-server: {}", e)))?;
        child.id()
    };

    let start_time_ticks = fs::read_to_string(format!("/proc/{}/stat", pid))
        .ok()
        .and_then(|s| parse_proc_stat_start_time(&s));

    let identity = FridaProcessIdentity {
        pid,
        start_time_ticks,
        cmdline: format!(
            "{} -l {}",
            paths.binary_path.display(),
            FRIDA_DEFAULT_LISTEN_ADDR
        ),
        binary_path: paths.binary_path.display().to_string(),
        listen_address: FRIDA_DEFAULT_LISTEN_ADDR.to_string(),
    };

    let id_json = serde_json::to_string_pretty(&identity)
        .map_err(|e| VtiError::Parse(format!("Gagal serialisasi identitas proses: {}", e)))?;

    if use_root {
        if fs::write(&paths.pid_file, pid.to_string()).is_err()
            || fs::write(&paths.identity_file, &id_json).is_err()
        {
            let write_cmd = format!(
                "printf '%s' '{}' > '{}' && cat <<'VTI_ID_EOF' > '{}'\n{}\nVTI_ID_EOF\nchmod 644 '{}' '{}' '{}' '{}' 2>/dev/null || true",
                pid,
                paths.pid_file.display(),
                paths.identity_file.display(),
                id_json,
                paths.pid_file.display(),
                paths.identity_file.display(),
                paths.stdout_log.display(),
                paths.stderr_log.display()
            );
            let status = Command::new("su")
                .args(["-c", &write_cmd])
                .status()
                .map_err(|e| VtiError::Io(format!("Gagal menulis metadata PID via su: {}", e)))?;
            if !status.success() {
                return Err(VtiError::Io("Gagal menulis file PID/identity via su".to_string()));
            }
        }
    } else {
        fs::write(&paths.pid_file, pid.to_string())
            .map_err(|e| VtiError::from_io(&paths.pid_file.display().to_string(), e))?;
        fs::write(&paths.identity_file, &id_json)
            .map_err(|e| VtiError::from_io(&paths.identity_file.display().to_string(), e))?;
    }

    Ok(get_frida_status(paths))
}

/// Menghentikan Frida Server secara bersih setelah memverifikasi identitas PID (tidak pernah membunuh proses lain).
pub fn stop_frida_server(
    paths: &FridaPaths,
    use_root: bool,
) -> Result<FridaLifecycleState, VtiError> {
    let Some(identity) = read_identity(paths) else {
        let _ = fs::remove_file(&paths.pid_file);
        return Ok(FridaLifecycleState {
            status: if paths.binary_path.exists() {
                FridaServerStatus::Stopped
            } else {
                FridaServerStatus::NotInstalled
            },
            pid: None,
            identity: None,
            stdout_log: String::new(),
            stderr_log: String::new(),
            last_error: None,
            message: "Tidak ada proses Frida Server aktif yang tercatat".to_string(),
        });
    };

    let still_alive = verify_process_identity_matches(&identity, Path::new("/proc"))?;
    if still_alive {
        let pid_str = identity.pid.to_string();
        let status = if use_root {
            Command::new("su")
                .args(["-c", &format!("kill -TERM {}", pid_str)])
                .status()
        } else {
            Command::new("kill").args(["-TERM", &pid_str]).status()
        }
        .map_err(|e| VtiError::Io(format!("Gagal mengirim SIGTERM ke PID {}: {}", pid_str, e)))?;

        if !status.success() {
            return Err(VtiError::Io(format!(
                "kill -TERM {} gagal (exit={:?})",
                pid_str,
                status.code()
            )));
        }
    }

    if fs::remove_file(&paths.pid_file).is_err() && use_root {
        let _ = Command::new("su")
            .args(["-c", &format!("rm -f '{}'", paths.pid_file.display())])
            .status();
    }
    if fs::remove_file(&paths.identity_file).is_err() && use_root {
        let _ = Command::new("su")
            .args(["-c", &format!("rm -f '{}'", paths.identity_file.display())])
            .status();
    }

    let (stdout_log, stderr_log) = read_frida_logs(paths, 50);
    Ok(FridaLifecycleState {
        status: FridaServerStatus::Stopped,
        pid: None,
        identity: None,
        stdout_log,
        stderr_log,
        last_error: None,
        message: format!("Frida Server (PID {}) berhasil dihentikan", identity.pid),
    })
}

/// Me-restart Frida Server secara bersih (stop terverifikasi + start terverifikasi).
pub fn restart_frida_server(
    paths: &FridaPaths,
    expected_sha256: &str,
    user_confirmed: bool,
    use_root: bool,
) -> Result<FridaLifecycleState, VtiError> {
    if !user_confirmed {
        return Err(VtiError::UnauthorizedMode(
            "Restart Frida Server ditolak: konfirmasi eksplisit pengguna diperlukan".to_string(),
        ));
    }
    let _ = stop_frida_server(paths, use_root)?;
    start_frida_server(paths, expected_sha256, user_confirmed, use_root)
}
