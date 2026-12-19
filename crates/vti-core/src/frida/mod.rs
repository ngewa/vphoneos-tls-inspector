//! Subsistem VPhoneOS Frida Server Manager (Phase 3.1).
//!
//! Mengelola penemuan rilis resmi Frida, unduhan artefak ARM64, verifikasi SHA-256 & ELF,
//! instalasi terotorisasi ke `/data/local/tmp/vti-frida/`, manajemen siklus hidup server
//! (bind `127.0.0.1:27042` saja), serta diagnostik read-only.

pub mod diagnostics;
pub mod download;
pub mod integrity;
pub mod installer;
pub mod lifecycle;
pub mod models;
pub mod release;

pub use diagnostics::collect_frida_diagnostics;
pub use download::{
    download_and_prepare_official_frida, download_frida_artifact,
    prepare_downloaded_frida_artifact,
};
pub use integrity::{validate_arm64_elf, verify_frida_binary_integrity, verify_sha256};
pub use installer::{detect_vphoneos_target_info, install_frida_binary};
pub use lifecycle::{
    get_frida_status, read_frida_logs, restart_frida_server, start_frida_server,
    stop_frida_server, FridaPaths,
};
pub use models::*;
pub use release::{
    discover_latest_frida_release, parse_github_release_json, parse_optional_devkit_json,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VtiError;
    use crate::frida::lifecycle::{ports_already_listening, verify_process_identity_matches};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn temp_frida_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vti_frida_test_{}_{}",
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn minimal_elf64_aarch64() -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        format!("{:x}", h.finalize())
    }

    #[test]
    fn test_abi_detection_does_not_enable_root_silently() {
        let info = detect_vphoneos_target_info(false);
        assert!(!info.abi.is_empty());
        assert!(!info.root_available_in_vphoneos);
        assert_eq!(info.install_dir, FRIDA_INSTALL_DIR);
    }

    #[test]
    fn test_release_metadata_parsing_arm64() {
        let sample_json = r#"{
            "tag_name": "16.5.9",
            "published_at": "2025-01-01T00:00:00Z",
            "assets": [
                {
                    "name": "frida-server-16.5.9-android-arm.xz",
                    "browser_download_url": "https://github.com/frida/frida/releases/download/16.5.9/frida-server-16.5.9-android-arm.xz",
                    "size": 1000
                },
                {
                    "name": "frida-server-16.5.9-android-arm64.xz",
                    "browser_download_url": "https://github.com/frida/frida/releases/download/16.5.9/frida-server-16.5.9-android-arm64.xz",
                    "size": 2048,
                    "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }
            ]
        }"#;
        let meta = parse_github_release_json(sample_json, "arm64").unwrap();
        assert_eq!(meta.tag_name, "16.5.9");
        assert_eq!(meta.asset.name, "frida-server-16.5.9-android-arm64.xz");
        assert_eq!(
            meta.asset.sha256_expected.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
    }

    #[test]
    fn test_download_failure_rejects_non_https_and_empty_checksum() {
        let dir = temp_frida_dir("dl_fail");
        let dest = dir.join("frida.xz");
        let err_http = download_frida_artifact(
            "http://example.com/frida.xz",
            &dest,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_err();
        assert!(matches!(err_http, VtiError::PolicyViolation(_)));

        let err_empty_sha =
            download_frida_artifact("https://github.com/frida/frida.xz", &dest, "").unwrap_err();
        assert!(matches!(err_empty_sha, VtiError::ValidationFailed(_)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_checksum_mismatch_and_invalid_elf_rejected() {
        let dir = temp_frida_dir("integrity");
        let bin = dir.join("frida-server");
        let elf = minimal_elf64_aarch64();
        fs::write(&bin, &elf).unwrap();

        let bad_sha = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(matches!(
            verify_frida_binary_integrity(&bin, bad_sha),
            Err(VtiError::ValidationFailed(_))
        ));

        let non_elf = dir.join("not_elf");
        let non_elf_bytes = b"not an elf binary";
        fs::write(&non_elf, non_elf_bytes).unwrap();
        assert!(matches!(
            verify_frida_binary_integrity(&non_elf, &sha256_hex(non_elf_bytes)),
            Err(VtiError::ValidationFailed(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_install_requires_confirmation_and_sets_0700() {
        let dir = temp_frida_dir("install");
        let src = dir.join("src_frida");
        let install_dir = dir.join("dest");
        let elf = minimal_elf64_aarch64();
        let sha = sha256_hex(&elf);
        fs::write(&src, &elf).unwrap();

        // Tanpa konfirmasi harus ditolak
        let err_unconfirmed =
            install_frida_binary(&src, &sha, &install_dir, false, false).unwrap_err();
        assert!(matches!(err_unconfirmed, VtiError::UnauthorizedMode(_)));

        // Dengan konfirmasi & tanpa root di test dir lokal
        let res = install_frida_binary(&src, &sha, &install_dir, true, false).unwrap();
        assert!(res.success);
        assert!(res.elf_verified);
        assert_eq!(res.permissions_octal, "0700");
        assert_eq!(res.sha256, sha);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_lifecycle_stopped_running_pid_mismatch_and_cleanup() {
        let dir = temp_frida_dir("lifecycle");
        let paths = FridaPaths::for_dir(&dir);

        // 1. NotInstalled
        assert_eq!(get_frida_status(&paths).status, FridaServerStatus::NotInstalled);

        // 2. InstalledStopped
        let elf = minimal_elf64_aarch64();
        let sha = sha256_hex(&elf);
        fs::write(&paths.binary_path, &elf).unwrap();
        assert_eq!(
            get_frida_status(&paths).status,
            FridaServerStatus::InstalledStopped
        );

        // 3. Start tanpa konfirmasi ditolak
        assert!(matches!(
            start_frida_server(&paths, &sha, false, false),
            Err(VtiError::UnauthorizedMode(_))
        ));

        // 4. Simulasi proses sudah berjalan (menggunakan PID self di /proc) -> terdeteksi mismatch cmdline!
        let self_pid = std::process::id();
        let fake_id = FridaProcessIdentity {
            pid: self_pid,
            start_time_ticks: Some(999999999999),
            cmdline: "frida-server -l 127.0.0.1:27042".to_string(),
            binary_path: paths.binary_path.display().to_string(),
            listen_address: FRIDA_DEFAULT_LISTEN_ADDR.to_string(),
        };
        assert!(matches!(
            verify_process_identity_matches(&fake_id, Path::new("/proc")),
            Err(VtiError::ValidationFailed(_))
        ));

        // 5. Simulasi identity proses yang tidak ada lagi -> Stopped & cleanup
        let dead_id = FridaProcessIdentity {
            pid: 999_999_999,
            start_time_ticks: Some(1),
            cmdline: "frida-server -l 127.0.0.1:27042".to_string(),
            binary_path: paths.binary_path.display().to_string(),
            listen_address: FRIDA_DEFAULT_LISTEN_ADDR.to_string(),
        };
        fs::write(&paths.pid_file, "999999999").unwrap();
        fs::write(
            &paths.identity_file,
            serde_json::to_string(&dead_id).unwrap(),
        )
        .unwrap();
        assert_eq!(get_frida_status(&paths).status, FridaServerStatus::Stopped);

        let stopped = stop_frida_server(&paths, false).unwrap();
        assert_eq!(stopped.status, FridaServerStatus::Stopped);
        assert!(!paths.pid_file.exists());
        assert!(!paths.identity_file.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ports_already_listening_detects_27042_and_ignores_other_ports() {
        let dir = temp_frida_dir("portcheck");
        let fake_tcp = dir.join("fake_proc_net_tcp");
        // 27042 = 0x69A2 dalam status LISTEN ("0A"); port 8080 (0x1F90) LISTEN juga ada
        // tapi bukan port Frida sehingga tidak boleh ikut terdeteksi.
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:69A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 00000000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 00000000 100 0 0 10 0
";
        fs::write(&fake_tcp, sample).unwrap();

        let busy = ports_already_listening(&[fake_tcp.clone()]);
        assert_eq!(busy, vec![27042]);

        // Jalur yang tidak ada (mis. /proc/net/tcp6 tanpa IPv6) tidak boleh menyebabkan panik
        // ataupun false positive — cukup diabaikan secara diam-diam seperti probe read-only lain.
        let missing = dir.join("does_not_exist");
        let busy_with_missing = ports_already_listening(&[fake_tcp, missing]);
        assert_eq!(busy_with_missing, vec![27042]);

        let _ = fs::remove_dir_all(&dir);
    }
}
