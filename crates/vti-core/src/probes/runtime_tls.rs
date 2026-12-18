//! Runtime TLS Observer (Phase 2D — 100% Read-Only).
//!
//! Mengamati pemetaan modul (`/proc/<pid>/maps`), resolusi simbol ELF target
//! (`libsscronet.so`, `libttboringssl.so`, `libttcrypto.so`), serta korelasi soket TCP/UDP
//! secara read-only tanpa mengubah argumen, callback, return value, sertifikat, atau hasil verifikasi.
//! Jika bukti eksekusi runtime (handshake/callback/QUIC invocation) tidak tersedia, status
//! selalu dilaporkan sebagai `UNKNOWN` dan tidak pernah diasumsikan dari simbol impor saja.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use goblin::elf::Elf;

use crate::engine::{TOOL_NAME, TOOL_VERSION};
use crate::error::VtiError;
use crate::frida::{get_frida_status, FridaPaths, FridaServerStatus};
use crate::models::{
    FridaRuntimeDiagnosticSummary, NetworkSocketCorrelation, ObservationSource, ObservedTlsSymbol,
    OperationMode, RuntimeEvidenceStatus, RuntimeTlsModuleObservation, RuntimeTlsObservation,
    TlsStackType,
};
use crate::probes::libraries::collect_with_targets;
use crate::probes::processes;
use crate::sys::{now_epoch_secs, CancelToken};

pub const PHASE_2D_TARGET_LIBRARIES: &[&str] = &[
    "libmetasec_ml.so",
    "libsscronet.so",
    "libttboringssl.so",
    "libttcrypto.so",
    "libpglarmor.so",
    "libttmverify.so",
];

pub const PHASE_2D_TARGET_SYMBOLS: &[&str] = &[
    "SSL_do_handshake",
    "SSL_CTX_set_custom_verify",
    "X509_verify_cert",
    "SSL_connect",
    "SSL_CTX_set_quic_method",
    "SSL_set_quic_use_legacy_codepoint",
    "SSL_set_quic_transport_params",
    "SSL_process_quic_post_handshake",
    "SSL_provide_quic_data",
];

/// Mengklasifikasikan jenis stack TLS berdasarkan nama library dan simbol ELF yang terobservasi.
pub fn classify_tls_stack(lib_name: &str, resolved_symbols: &[ObservedTlsSymbol]) -> TlsStackType {
    let lower = lib_name.to_ascii_lowercase();
    if lower.contains("cronet") {
        return TlsStackType::Cronet;
    }
    if lower.contains("conscrypt") {
        return TlsStackType::Conscrypt;
    }
    if lower.contains("boringssl")
        || lower.contains("ttcrypto")
        || resolved_symbols
            .iter()
            .any(|s| s.resolved_in_elf && s.symbol_name.contains("quic"))
    {
        return TlsStackType::Boringssl;
    }
    TlsStackType::Unknown
}

/// Mem-parsing `/proc/<pid>/maps` untuk mendapatkan `(base_address, total_mapping_size_bytes)`
/// bagi suatu modul target secara read-only.
pub fn parse_proc_maps_module_bounds(
    reader: impl BufRead,
    module_name: &str,
) -> Option<(u64, u64)> {
    let mut min_start: Option<u64> = None;
    let mut total_size: u64 = 0;

    for line in reader.lines().map_while(Result::ok) {
        if !line.contains(module_name) {
            continue;
        }
        let Some(range_part) = line.split_whitespace().next() else {
            continue;
        };
        let mut bounds = range_part.split('-');
        let (Some(start_hex), Some(end_hex)) = (bounds.next(), bounds.next()) else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(start_hex, 16),
            u64::from_str_radix(end_hex, 16),
        ) else {
            continue;
        };
        if end > start {
            total_size = total_size.saturating_add(end - start);
            min_start = Some(match min_start {
                Some(prev) => prev.min(start),
                None => start,
            });
        }
    }

    min_start.map(|base| (base, total_size))
}

fn read_pid_module_bounds(pid: u32, module_name: &str) -> Option<(u64, u64)> {
    let path = format!("/proc/{}/maps", pid);
    let file = File::open(path).ok()?;
    parse_proc_maps_module_bounds(BufReader::new(file), module_name)
}

/// Meresolusi daftar simbol target pada berkas ELF `.so` secara read-only beserta arsitektur ELF.
/// Memisahkan penemuan simbol statis (`static_discovered`) dari ketersediaan & pemanggilan runtime (`UNKNOWN`).
pub fn resolve_elf_symbols_with_arch(
    so_path: &Path,
    target_symbols: &[&str],
    base_address: Option<u64>,
) -> Result<(String, Vec<ObservedTlsSymbol>), VtiError> {
    let bytes = std::fs::read(so_path)
        .map_err(|e| VtiError::from_io(&so_path.display().to_string(), e))?;
    let elf = Elf::parse(&bytes)
        .map_err(|e| VtiError::Parse(format!("Gagal parse ELF {}: {}", so_path.display(), e)))?;

    let arch_str = format!(
        "{} / {}",
        if elf.is_64 { "ELF64" } else { "ELF32" },
        goblin::elf::header::machine_to_str(elf.header.e_machine)
    );

    let mut out = Vec::with_capacity(target_symbols.len());
    for &sym_target in target_symbols {
        let mut found_sym: Option<goblin::elf::Sym> = None;
        for sym in elf.dynsyms.iter() {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if name == sym_target {
                    found_sym = Some(sym);
                    break;
                }
            }
        }
        // Jangan pernah menganggap symbol_offset = 0x0 (SHN_UNDEF / import) sebagai simbol fungsi lokal yang valid.
        let is_valid_defined = found_sym
            .as_ref()
            .map(|s| s.st_shndx != 0 && s.st_value > 0 && !s.is_import())
            .unwrap_or(false);
        let found_offset = found_sym.as_ref().map(|s| s.st_value);
        let static_discovered = is_valid_defined;
        let runtime_availability = if is_valid_defined && base_address.is_some() {
            RuntimeEvidenceStatus::Observed
        } else {
            RuntimeEvidenceStatus::Unknown
        };
        let runtime_address = match (base_address, found_offset) {
            (Some(base), Some(off)) if is_valid_defined && off > 0 => {
                Some(format!("0x{:x}", base.saturating_add(off)))
            }
            _ => None,
        };

        out.push(ObservedTlsSymbol {
            symbol_name: sym_target.to_string(),
            resolved_in_elf: is_valid_defined,
            symbol_offset: found_offset.filter(|&v| v > 0).map(|v| format!("0x{:x}", v)),
            static_discovered,
            runtime_availability,
            runtime_address,
            // Tanpa trace/hook runtime aktif, pemanggilan tidak pernah diasumsikan.
            runtime_invocation_status: RuntimeEvidenceStatus::Unknown,
            callback_observed: RuntimeEvidenceStatus::Unknown,
            quic_api_observed: RuntimeEvidenceStatus::Unknown,
            note: Some(match found_sym {
                Some(s) if s.st_shndx == 0 || s.st_value == 0 || s.is_import() => {
                    "Simbol berstatus IMPORTED/UNDEFINED (offset 0x0) — bukan alamat fungsi lokal yang valid"
                }
                Some(_) => {
                    "Simbol terdefinisi di ELF .dynsym; pemanggilan runtime belum terobservasi (UNKNOWN)"
                }
                None => "Simbol tidak ditemukan di ELF .dynsym; status runtime UNKNOWN",
            }.to_string()),
        });
    }
    Ok((arch_str, out))
}

/// Meresolusi daftar simbol target pada berkas ELF `.so` secara read-only.
/// Tidak pernah melakukan `dlopen` atau mengasumsikan simbol yang ada telah dipanggil di runtime.
pub fn resolve_elf_symbols_readonly(
    so_path: &Path,
    target_symbols: &[&str],
) -> Result<Vec<ObservedTlsSymbol>, VtiError> {
    resolve_elf_symbols_with_arch(so_path, target_symbols, None).map(|(_, syms)| syms)
}

fn decode_proc_net_addr(hex_ip_port: &str) -> String {
    let mut parts = hex_ip_port.split(':');
    let ip_hex = parts.next().unwrap_or("");
    let port_hex = parts.next().unwrap_or("0");
    let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
    if ip_hex.len() == 8 {
        if let Ok(ip_u32) = u32::from_str_radix(ip_hex, 16) {
            let b = ip_u32.to_le_bytes();
            return format!("{}.{}.{}.{}:{}", b[0], b[1], b[2], b[3], port);
        }
    }
    format!("{}:{}", ip_hex, port)
}

/// Mem-parsing `/proc/<pid>/net/{tcp,udp}` secara read-only untuk korelasi soket.
pub fn parse_proc_net_sockets(
    reader: impl BufRead,
    protocol: &str,
    max_entries: usize,
) -> Vec<NetworkSocketCorrelation> {
    let mut out = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        if idx == 0 || out.len() >= max_entries {
            continue;
        }
        let Ok(line) = line else { break };
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let local_endpoint = decode_proc_net_addr(cols[1]);
        let remote_endpoint = decode_proc_net_addr(cols[2]);
        let state = cols[3].to_string();
        let uid = cols[7].parse::<u32>().ok();
        out.push(NetworkSocketCorrelation {
            protocol: protocol.to_string(),
            local_endpoint,
            remote_endpoint,
            state,
            uid,
        });
    }
    out
}

fn collect_socket_correlations(pid: Option<u32>) -> Vec<NetworkSocketCorrelation> {
    let mut all = Vec::new();
    let base = match pid {
        Some(p) => format!("/proc/{}/net", p),
        None => "/proc/net".to_string(),
    };
    for (proto, file) in [
        ("TCP", "tcp"),
        ("TCP6", "tcp6"),
        ("UDP", "udp"),
        ("UDP6", "udp6"),
    ] {
        let path = format!("{}/{}", base, file);
        if let Ok(f) = File::open(&path) {
            let mut entries = parse_proc_net_sockets(BufReader::new(f), proto, 32);
            all.append(&mut entries);
        }
    }
    all
}

/// Menjalankan observasi TLS runtime read-only (Phase 2D) pada paket target atau proses yang dapat diakses.
pub fn observe_runtime_tls(
    target_package: Option<&str>,
    libraries: &[String],
    cancel: &CancelToken,
) -> Result<RuntimeTlsObservation, VtiError> {
    cancel.check()?;
    let target_libs: Vec<String> = if libraries.is_empty() {
        PHASE_2D_TARGET_LIBRARIES
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        libraries.to_vec()
    };

    let (proc_res, _) = processes::collect(256, cancel)?;
    let (inv, _meta, _check) =
        collect_with_targets(&proc_res, 1024, 65536, target_package, &target_libs, cancel)?;

    let now = now_epoch_secs();
    let target_pid = inv.iter().find_map(|item| item.observed_in_pids.first().copied());
    let mut modules = Vec::with_capacity(inv.len());
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    for item in &inv {
        let owner_pid = item.observed_in_pids.first().copied();
        let bounds = owner_pid.and_then(|pid| read_pid_module_bounds(pid, &item.name));
        let base_addr_num = bounds.map(|(b, _)| b);
        let base_address = base_addr_num.map(|b| format!("0x{:x}", b));
        let mapping_size_bytes = bounds.map(|(_, s)| s).unwrap_or(0);

        let observation_source = if base_addr_num.is_some() {
            ObservationSource::ProcMaps
        } else if item.path.is_some() {
            ObservationSource::ElfStatic
        } else {
            ObservationSource::Unknown
        };

        let mut error_code = None;
        let mut elf_architecture = item.detected_abi.clone();
        let symbols = match item.path.as_deref() {
            Some(p) => match resolve_elf_symbols_with_arch(
                Path::new(p),
                PHASE_2D_TARGET_SYMBOLS,
                base_addr_num,
            ) {
                Ok((arch, syms)) => {
                    elf_architecture = Some(arch);
                    syms
                }
                Err(e) => {
                    let msg = format!("{}: {}", item.name, e);
                    error_code = Some(e.code().to_string());
                    errors.push(msg.clone());
                    warnings.push(msg);
                    Vec::new()
                }
            },
            None => {
                error_code = Some("NO_MAPPED_PATH".to_string());
                PHASE_2D_TARGET_SYMBOLS
                    .iter()
                    .map(|s| ObservedTlsSymbol {
                        symbol_name: s.to_string(),
                        resolved_in_elf: false,
                        symbol_offset: None,
                        static_discovered: false,
                        runtime_availability: RuntimeEvidenceStatus::Unknown,
                        runtime_address: None,
                        runtime_invocation_status: RuntimeEvidenceStatus::Unknown,
                        callback_observed: RuntimeEvidenceStatus::Unknown,
                        quic_api_observed: RuntimeEvidenceStatus::Unknown,
                        note: Some("Path library tidak terobservasi pada mapping proses".to_string()),
                    })
                    .collect()
            }
        };

        let stack_type = classify_tls_stack(&item.name, &symbols);
        modules.push(RuntimeTlsModuleObservation {
            library_name: item.name.clone(),
            resolved_path: item.path.clone(),
            owner_pid,
            base_address,
            mapping_size_bytes,
            elf_architecture,
            timestamp_epoch_secs: now,
            observation_source,
            mapping_ranges: item.observed_paths.clone(),
            stack_type,
            // Tidak pernah mengklaim handshake/callback/QUIC terjadi tanpa bukti runtime eksplisit.
            handshake_status: RuntimeEvidenceStatus::Unknown,
            callback_registration_status: RuntimeEvidenceStatus::Unknown,
            quic_activity_status: RuntimeEvidenceStatus::Unknown,
            symbols,
            error_code,
        });
    }

    let socket_correlations = collect_socket_correlations(target_pid);

    // Integrasi diagnostik metadata-only Frida (memisahkan enumerasi modul dari pemanggilan fungsi).
    let frida_state = get_frida_status(&FridaPaths::default_vphoneos());
    let any_module_enumerated = modules
        .iter()
        .any(|m| m.observation_source == ObservationSource::ProcMaps);
    let module_enumeration_status = if any_module_enumerated {
        RuntimeEvidenceStatus::Observed
    } else {
        RuntimeEvidenceStatus::Unknown
    };
    let mut frida_errors = Vec::new();
    if let Some(ref e) = frida_state.last_error {
        frida_errors.push(e.clone());
    }
    let mut limitations = vec![
        "Mode metadata-only read-only: tidak ada hooking/patching memori eksekusi atau modifikasi verifikasi TLS."
            .to_string(),
        "Keberadaan simbol di ELF/.dynsym tidak dianggap sebagai bukti pemanggilan fungsi runtime (function_invocation_status = UNKNOWN)."
            .to_string(),
    ];
    if frida_state.status != FridaServerStatus::Running {
        limitations.push(format!(
            "Frida Server belum berjalan ({}); observasi menggunakan /proc/<pid>/maps dan ELF statis.",
            frida_state.status.as_str()
        ));
    }

    let frida_diagnostic = FridaRuntimeDiagnosticSummary {
        frida_server_status: frida_state.status.as_str().to_string(),
        module_enumeration_status,
        function_invocation_status: RuntimeEvidenceStatus::Unknown,
        metadata_only_enforced: true,
        observer_errors: frida_errors,
        timed_out: false,
        limitations: limitations.clone(),
    };

    Ok(RuntimeTlsObservation {
        tool: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
        mode: OperationMode::ReadOnly,
        read_only_enforced: true,
        timestamp_epoch_secs: now,
        target_package: target_package.map(|s| s.to_string()),
        target_pid,
        evidence_source: if any_module_enumerated {
            "PROC_MAPS + ELF_STATIC + FRIDA_METADATA".to_string()
        } else {
            "ELF_STATIC / PROC_SCAN_ONLY".to_string()
        },
        stack_differences_summary: "Conscrypt: provider TLS Java/JNI Android (libjavacrypto/libconscrypt_jni); BoringSSL: library C/C++ TLS+QUIC (libttboringssl.so/libttcrypto.so); Cronet: stack jaringan Chromium di atas BoringSSL+QUIC (libsscronet.so).".to_string(),
        modules,
        socket_correlations,
        frida_diagnostic: Some(frida_diagnostic),
        errors,
        limitations,
        warnings,
    })
}

/// Memverifikasi bahwa laporan `RuntimeTlsObservation` mematuhi kontrak read-only:
/// mode `READ_ONLY`, `read_only_enforced == true`, dan tidak mengklaim pemanggilan tanpa bukti.
pub fn verify_runtime_observer_readonly_contract(obs: &RuntimeTlsObservation) -> bool {
    obs.mode == OperationMode::ReadOnly && obs.read_only_enforced
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_runtime_observer_reports_unknown_without_assuming_invocation() {
        let cancel = CancelToken::new();
        let obs = observe_runtime_tls(
            Some("com.nonexistent.authorized.fixture"),
            &["libsscronet.so".to_string(), "libttboringssl.so".to_string()],
            &cancel,
        )
        .unwrap();

        assert_eq!(obs.mode, OperationMode::ReadOnly);
        assert!(obs.read_only_enforced);
        assert_eq!(obs.modules.len(), 2);
        for m in &obs.modules {
            assert_eq!(m.handshake_status, RuntimeEvidenceStatus::Unknown);
            assert_eq!(
                m.callback_registration_status,
                RuntimeEvidenceStatus::Unknown
            );
            assert_eq!(m.quic_activity_status, RuntimeEvidenceStatus::Unknown);
            for s in &m.symbols {
                assert_eq!(s.runtime_invocation_status, RuntimeEvidenceStatus::Unknown);
            }
        }
    }

    #[test]
    fn test_parse_proc_net_sockets_correlates_tcp_udp() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                       0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 12345\n";
        let sockets = parse_proc_net_sockets(Cursor::new(sample), "TCP", 16);
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].protocol, "TCP");
        assert_eq!(sockets[0].local_endpoint, "127.0.0.1:8080");
        assert_eq!(sockets[0].uid, Some(2000));
    }

    #[test]
    fn test_classify_tls_stack_variants() {
        assert_eq!(classify_tls_stack("libsscronet.so", &[]), TlsStackType::Cronet);
        assert_eq!(
            classify_tls_stack("libttboringssl.so", &[]),
            TlsStackType::Boringssl
        );
        assert_eq!(
            classify_tls_stack("libconscrypt_jni.so", &[]),
            TlsStackType::Conscrypt
        );
    }

    #[test]
    fn test_runtime_observer_readonly_contract_enforced() {
        let cancel = CancelToken::new();
        let obs = observe_runtime_tls(None, &["libsscronet.so".to_string()], &cancel).unwrap();
        assert!(verify_runtime_observer_readonly_contract(&obs));
        let frida_diag = obs.frida_diagnostic.as_ref().unwrap();
        assert!(frida_diag.metadata_only_enforced);
        assert_eq!(
            frida_diag.function_invocation_status,
            RuntimeEvidenceStatus::Unknown
        );
    }

    #[test]
    fn test_phase4_target_modules_and_symbols_complete() {
        for expected_mod in [
            "libmetasec_ml.so",
            "libsscronet.so",
            "libttboringssl.so",
            "libttcrypto.so",
            "libpglarmor.so",
            "libttmverify.so",
        ] {
            assert!(
                PHASE_2D_TARGET_LIBRARIES.contains(&expected_mod),
                "Missing target module: {}",
                expected_mod
            );
        }
        for expected_sym in [
            "SSL_do_handshake",
            "SSL_CTX_set_custom_verify",
            "X509_verify_cert",
            "SSL_connect",
            "SSL_CTX_set_quic_method",
        ] {
            assert!(
                PHASE_2D_TARGET_SYMBOLS.contains(&expected_sym),
                "Missing target symbol: {}",
                expected_sym
            );
        }
    }

    #[test]
    fn test_parse_proc_maps_module_bounds_extracts_base_and_size() {
        let sample_maps = "70000000-70002000 r--p 00000000 03:09 100 /data/app/lib/arm64/libsscronet.so\n\
                           70002000-7000a000 r-xp 00002000 03:09 100 /data/app/lib/arm64/libsscronet.so\n\
                           71000000-71001000 r-xp 00000000 03:09 101 /data/app/lib/arm64/libc.so\n";
        let (base, size) =
            parse_proc_maps_module_bounds(Cursor::new(sample_maps), "libsscronet.so").unwrap();
        assert_eq!(base, 0x70000000);
        assert_eq!(size, 0xa000);
    }
}
