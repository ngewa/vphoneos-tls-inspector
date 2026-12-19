//! Probe read-only daftar proses yang menggunakan IP & port (TCP/UDP) serta terminasi terkontrol.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::VtiError;
use crate::phase10::{parse_proc_net_table, read_pid_socket_inodes};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetProcessSocketEntry {
    pub pid: u32,
    pub uid: Option<u32>,
    pub process_name: String,
    pub cmdline: String,
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub inode: u64,
    pub fd: Option<u32>,
    pub observation_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillProcessResult {
    pub success: bool,
    pub pid: u32,
    pub signal: String,
    pub root_used: bool,
    pub message: String,
}

fn read_proc_name_and_cmd(proc_root: &Path, pid: u32) -> (String, String, Option<u32>) {
    let pid_dir = proc_root.join(pid.to_string());
    let comm = fs::read_to_string(pid_dir.join("comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let cmdline = fs::read(pid_dir.join("cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
        .unwrap_or_default();
    let name = if !cmdline.is_empty() {
        cmdline.split_whitespace().next().unwrap_or(&comm).to_string()
    } else if !comm.is_empty() {
        comm
    } else {
        format!("pid-{}", pid)
    };

    let uid = fs::read_to_string(pid_dir.join("status")).ok().and_then(|st| {
        st.lines()
            .find(|l| l.starts_with("Uid:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u32>().ok())
    });
    (name, cmdline, uid)
}

/// Mengumpulkan daftar proses beserta IP & port yang sedang digunakan.
/// Jika `use_root == true`, mencoba membaca pemetaan socket inode lintas proses via `su`.
pub fn collect_net_processes(proc_root: &Path, use_root: bool) -> Vec<NetProcessSocketEntry> {
    let mut results = Vec::new();
    let mut inode_to_proc: HashMap<u64, (u32, u32, String, String, Option<u32>)> = HashMap::new();

    if let Ok(entries) = fs::read_dir(proc_root) {
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let fd_map = read_pid_socket_inodes(proc_root, pid);
            if fd_map.is_empty() {
                continue;
            }
            let (name, cmdline, uid) = read_proc_name_and_cmd(proc_root, pid);
            for (inode, fd) in fd_map {
                inode_to_proc.insert(inode, (pid, fd, name.clone(), cmdline.clone(), uid));
            }
        }
    }

    // Jika mode root diaktifkan oleh pengguna, kumpulkan socket:[inode] lintas proses via su.
    // Baca cmdline/comm secara malas hanya untuk PID yang benar-benar memiliki socket.
    if use_root {
        let su_cmd = "for p in /proc/[0-9]*; do pid=${p#/proc/}; cmd=''; for f in \"$p\"/fd/*; do l=$(readlink \"$f\" 2>/dev/null) || continue; case \"$l\" in socket:\\[*\\]) if [ -z \"$cmd\" ]; then cmd=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); [ -z \"$cmd\" ] && cmd=$(cat \"$p/comm\" 2>/dev/null); fi; echo \"$pid|${f##*/}|$l|$cmd\";; esac; done; done";
        if let Ok(out) = crate::sys::run_su_cmd_with_timeout(su_cmd, 8) {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let parts: Vec<&str> = line.splitn(4, '|').collect();
                    if parts.len() < 4 {
                        continue;
                    }
                    let Ok(pid) = parts[0].trim().parse::<u32>() else { continue };
                    let Ok(fd) = parts[1].trim().parse::<u32>() else { continue };
                    let Some(inode) = parts[2]
                        .trim()
                        .strip_prefix("socket:[")
                        .and_then(|s| s.strip_suffix(']'))
                        .and_then(|s| s.parse::<u64>().ok())
                    else {
                        continue;
                    };
                    let cmd = parts[3].trim().to_string();
                    let name = cmd.split_whitespace().next().unwrap_or("unknown").to_string();
                    inode_to_proc.entry(inode).or_insert((pid, fd, name, cmd, None));
                }
            }
        }
    }

    let tables = [("tcp", "TCP"), ("tcp6", "TCP6"), ("udp", "UDP"), ("udp6", "UDP6")];
    let empty_fd = HashMap::new();
    for (file_name, proto) in tables {
        let net_path = proc_root.join("net").join(file_name);
        let raw = match fs::read_to_string(&net_path) {
            Ok(r) => r,
            Err(_) if use_root => {
                let out = crate::sys::run_su_cmd_with_timeout(
                    &format!("cat '{}'", net_path.display()),
                    5,
                );
                match out {
                    Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
                    _ => continue,
                }
            }
            Err(_) => continue,
        };

        let rows = parse_proc_net_table(
            &raw,
            proto,
            0,
            None,
            "system",
            &net_path.display().to_string(),
            &empty_fd,
            &[],
            0,
        );
        for r in rows {
            if let Some((pid, fd, name, cmdline, p_uid)) = inode_to_proc.get(&r.inode) {
                results.push(NetProcessSocketEntry {
                    pid: *pid,
                    uid: r.uid.or(*p_uid),
                    process_name: name.clone(),
                    cmdline: cmdline.clone(),
                    protocol: r.protocol,
                    local_ip: r.local_ip,
                    local_port: r.local_port,
                    remote_ip: r.remote_ip,
                    remote_port: r.remote_port,
                    state: r.connection_state,
                    inode: r.inode,
                    fd: Some(*fd),
                    observation_source: r.observation_source,
                });
            }
        }
    }

    results.sort_by(|a, b| a.local_port.cmp(&b.local_port).then(a.pid.cmp(&b.pid)));
    results.truncate(256);
    results
}

/// Menghentikan proses berdasarkan PID dengan verifikasi konfirmasi pengguna & PID reuse guard.
pub fn kill_network_process(
    proc_root: &Path,
    pid: u32,
    expected_name: &str,
    force_kill: bool,
    use_root: bool,
    user_confirmed: bool,
) -> Result<KillProcessResult, VtiError> {
    if !user_confirmed {
        return Err(VtiError::UnauthorizedMode(
            "Penghentian proses ditolak: konfirmasi eksplisit pengguna diperlukan".to_string(),
        ));
    }
    if pid <= 1 || pid == std::process::id() {
        return Err(VtiError::PolicyViolation(format!(
            "PID {} dilindungi dan tidak boleh dihentikan",
            pid
        )));
    }

    let pid_dir = proc_root.join(pid.to_string());
    if proc_root.exists() && !pid_dir.exists() {
        return Err(VtiError::NotFound(format!("PID {} sudah tidak aktif", pid)));
    }
    let (actual_name, actual_cmd, _) = read_proc_name_and_cmd(proc_root, pid);
    if !expected_name.trim().is_empty()
        && !actual_name.is_empty()
        && !actual_name.contains(expected_name.trim())
        && !actual_cmd.contains(expected_name.trim())
    {
        return Err(VtiError::ValidationFailed(format!(
            "PID reuse guard: PID {} sekarang milik '{}', bukan '{}'",
            pid, actual_name, expected_name
        )));
    }

    let sig = if force_kill { "KILL" } else { "TERM" };
    let output = if use_root {
        crate::sys::run_su_cmd_with_timeout(&format!("kill -{} {}", sig, pid), 5)
    } else {
        crate::sys::run_cmd_with_timeout(
            "kill",
            &[&format!("-{}", sig), &pid.to_string()],
            std::time::Duration::from_secs(5),
        )
    }
    .map_err(|e| VtiError::Io(format!("Gagal menjalankan kill -{} {}: {}", sig, pid, e)))?;
    let status = output.status;

    if !status.success() {
        return Err(VtiError::PermissionDenied(format!(
            "kill -{} {} gagal (exit={:?}) — aktifkan Root (su) jika proses milik app/uid lain",
            sig,
            pid,
            status.code()
        )));
    }

    Ok(KillProcessResult {
        success: true,
        pid,
        signal: sig.to_string(),
        root_used: use_root,
        message: format!("Sinyal SIG{} berhasil dikirim ke PID {} ({})", sig, pid, expected_name),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetRunningProcessDetail {
    pub pid: u32,
    pub uid: Option<u32>,
    pub name: String,
    pub cmdline: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetAppRunningStatus {
    pub package_name: String,
    pub is_running: bool,
    pub status_label: String,
    pub process_count: usize,
    pub processes: Vec<TargetRunningProcessDetail>,
    pub note: String,
}

/// Memeriksa apakah APK / package target sedang berjalan di `/proc` (atau via `su` jika diaktifkan).
pub fn check_target_package_running(
    proc_root: &Path,
    package_name: &str,
    use_root: bool,
) -> TargetAppRunningStatus {
    let target = package_name.trim();
    if target.is_empty() {
        return TargetAppRunningStatus {
            package_name: String::new(),
            is_running: false,
            status_label: "UNKNOWN".to_string(),
            process_count: 0,
            processes: Vec::new(),
            note: "Masukkan atau pilih package name target terlebih dahulu.".to_string(),
        };
    }

    let mut found = Vec::new();
    let mut seen_pids = std::collections::HashSet::new();

    if let Ok(entries) = fs::read_dir(proc_root) {
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let (name, cmdline, uid) = read_proc_name_and_cmd(proc_root, pid);
            if name.contains(target) || cmdline.contains(target) {
                if seen_pids.insert(pid) {
                    found.push(TargetRunningProcessDetail {
                        pid,
                        uid,
                        name,
                        cmdline,
                        source: "/proc".to_string(),
                    });
                }
            }
        }
    }

    if use_root {
        let su_cmd = "for p in /proc/[0-9]*; do pid=${p#/proc/}; cmd=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); [ -z \"$cmd\" ] && cmd=$(cat \"$p/comm\" 2>/dev/null); echo \"$pid|$cmd\"; done";
        if let Ok(out) = crate::sys::run_su_cmd_with_timeout(su_cmd, 6) {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let Some((pid_s, cmd)) = line.split_once('|') else { continue };
                    let Ok(pid) = pid_s.trim().parse::<u32>() else { continue };
                    if cmd.contains(target) && seen_pids.insert(pid) {
                        let name = cmd.split_whitespace().next().unwrap_or(target).to_string();
                        found.push(TargetRunningProcessDetail {
                            pid,
                            uid: None,
                            name,
                            cmdline: cmd.trim().to_string(),
                            source: "su:/proc".to_string(),
                        });
                    }
                }
            }
        }
    }

    let is_running = !found.is_empty();
    let status_label = if is_running {
        "RUNNING".to_string()
    } else if use_root {
        "NOT_RUNNING".to_string()
    } else {
        "NOT_FOUND_NON_ROOT".to_string()
    };
    let note = if is_running {
        format!("Package '{}' terdeteksi aktif ({} proses).", target, found.len())
    } else if use_root {
        format!("Package '{}' tidak ditemukan berjalan (sudah dicek via su).", target)
    } else {
        format!("Package '{}' tidak terlihat dari /proc non-root. Aktifkan 'Gunakan Root (su)' jika perangkat membatasi visibilitas /proc.", target)
    };

    TargetAppRunningStatus {
        package_name: target.to_string(),
        is_running,
        status_label,
        process_count: found.len(),
        processes: found,
        note,
    }
}
