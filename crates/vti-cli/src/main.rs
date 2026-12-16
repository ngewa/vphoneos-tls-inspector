//! CLI native ARM64 (`vti`) untuk VPhoneOS TLS Inspector (Phase 1 Read-Only).

use std::fs;
use std::path::Path;
use std::process;

use clap::{Parser, Subcommand, ValueEnum};
use vti_core::engine::{report_to_json, report_to_markdown, run_audit, TOOL_NAME, TOOL_VERSION};
use vti_core::frida::{
    collect_frida_diagnostics, discover_latest_frida_release, download_frida_artifact,
    get_frida_status, install_frida_binary, read_frida_logs, restart_frida_server,
    start_frida_server, stop_frida_server, FridaPaths, FRIDA_INSTALL_DIR,
};
use vti_core::models::{
    default_target_libraries, OperationMode, PatchAuthorization, PatchOperation,
    PatchOperationKind, PatchPlan, PatchTargetOwnership, PermissionMode, ScanConfig,
};
use vti_core::patch::{
    apply_patch_plan, create_patch_plan, read_audit_history, rollback_from_backup,
    validate_patch_plan,
};
use vti_core::probes::{environment, libraries, native_analysis, processes, runtime_tls};
use vti_core::sys::{now_epoch_secs, CancelToken};

#[derive(Parser)]
#[command(
    name = "vti",
    version = TOOL_VERSION,
    about = "VPhoneOS TLS Inspector (Phase 3 - Dual-Mode Read-Only & Controlled Patch CLI)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Tampilkan versi VPhoneOS TLS Inspector
    Version,

    /// Pindai metadata lingkungan Android, kernel, CPU, RAM, dan penyimpanan
    Environment {
        /// Output dalam format JSON
        #[arg(long)]
        json: bool,
    },

    /// Jalankan audit diagnostik penuh Phase 1 (read-only)
    Audit {
        /// Output dalam format JSON
        #[arg(long, conflicts_with = "markdown")]
        json: bool,
        /// Output dalam format Markdown
        #[arg(long, conflicts_with = "json")]
        markdown: bool,
        /// Gunakan mode ELEVATED (su read-only opsional, tidak otomatis saat startup)
        #[arg(long)]
        elevated: bool,
        /// Filter paket/proses opsional untuk observasi mapping library
        #[arg(long)]
        target_pkg: Option<String>,
        /// Daftar library .so target opsional (dapat diulang, default 5 library target)
        #[arg(long = "lib", value_name = "SO_NAME")]
        lib: Vec<String>,
        /// Batas maksimum proses yang dibaca
        #[arg(long, default_value_t = 256)]
        max_procs: usize,
        /// Batas keras maksimum baris mapping per proses (adaptive safety cap)
        #[arg(long, default_value_t = 65536)]
        max_maps: usize,
        /// Perkaya setiap library LOADED dengan analisis ELF detail (header, soname, needed, symbol table, versi)
        #[arg(long)]
        detailed: bool,
        /// Simpan output ke berkas tujuan
        #[arg(long)]
        out: Option<String>,
    },

    /// Amati proses yang dapat diakses di /proc
    Processes {
        /// Batas maksimum proses yang ditampilkan
        #[arg(long, default_value_t = 256)]
        max_procs: usize,
        /// Output dalam format JSON
        #[arg(long)]
        json: bool,
    },

    /// Inventarisasi mapping library native (.so) yang dapat diakses
    Libraries {
        /// Filter nama paket/proses opsional
        #[arg(long)]
        target_pkg: Option<String>,
        /// Daftar library .so target opsional (dapat diulang, default 5 library target)
        #[arg(long = "lib", value_name = "SO_NAME")]
        lib: Vec<String>,
        /// Batas keras baris mapping per proses (adaptive safety cap)
        #[arg(long, default_value_t = 65536)]
        max_maps: usize,
        /// Perkaya setiap library LOADED dengan analisis ELF detail (header, soname, needed, symbol table, versi)
        #[arg(long)]
        detailed: bool,
        /// Output dalam format JSON
        #[arg(long)]
        json: bool,
    },

    /// Buat laporan diagnostik lengkap dalam format JSON atau Markdown
    Report {
        /// Format laporan (json atau markdown)
        #[arg(long, value_enum)]
        format: ReportFormat,
        /// Simpan laporan ke berkas tujuan
        #[arg(long)]
        out: Option<String>,
        /// Filter nama paket/proses opsional
        #[arg(long)]
        target_pkg: Option<String>,
        /// Daftar library .so target opsional (dapat diulang, default 5 library target)
        #[arg(long = "lib", value_name = "SO_NAME")]
        lib: Vec<String>,
        /// Perkaya setiap library LOADED dengan analisis ELF detail (header, soname, needed, symbol table, versi)
        #[arg(long)]
        detailed: bool,
    },

    /// Tampilkan atau validasi mode operasi (READ_ONLY default vs CONTROLLED_PATCH)
    Mode {
        /// Mode yang diminta (default: read-only)
        #[arg(long, value_enum, default_value_t = CliOperationMode::ReadOnly)]
        mode: CliOperationMode,
        /// Konfirmasi eksplisit jika mengaktifkan CONTROLLED_PATCH
        #[arg(long)]
        confirm: bool,
    },

    /// Controlled Patch Engine (hanya untuk konfigurasi/test fixture milik sendiri yang diotorisasi)
    Patch {
        #[command(subcommand)]
        action: PatchCommands,
    },

    /// Runtime TLS Observer Phase 2D (100% Read-Only)
    Runtime {
        #[command(subcommand)]
        action: RuntimeCommands,
    },

    /// VPhoneOS Frida Server Manager (Phase 3.1)
    Frida {
        #[command(subcommand)]
        action: FridaCommands,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliOperationMode {
    ReadOnly,
    ControlledPatch,
}

impl From<CliOperationMode> for OperationMode {
    fn from(m: CliOperationMode) -> Self {
        match m {
            CliOperationMode::ReadOnly => OperationMode::ReadOnly,
            CliOperationMode::ControlledPatch => OperationMode::ControlledPatch,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliOwnership {
    UserOwnedConfig,
    AuthorizedTestFixture,
    ThirdPartyTarget,
}

impl From<CliOwnership> for PatchTargetOwnership {
    fn from(o: CliOwnership) -> Self {
        match o {
            CliOwnership::UserOwnedConfig => PatchTargetOwnership::UserOwnedConfig,
            CliOwnership::AuthorizedTestFixture => PatchTargetOwnership::AuthorizedTestFixture,
            CliOwnership::ThirdPartyTarget => PatchTargetOwnership::ThirdPartyTarget,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliPatchKind {
    ReplaceContent,
    SetConfigKey,
    AppendLine,
}

impl From<CliPatchKind> for PatchOperationKind {
    fn from(k: CliPatchKind) -> Self {
        match k {
            CliPatchKind::ReplaceContent => PatchOperationKind::ReplaceContent,
            CliPatchKind::SetConfigKey => PatchOperationKind::SetConfigKey,
            CliPatchKind::AppendLine => PatchOperationKind::AppendLine,
        }
    }
}

#[derive(Subcommand)]
enum PatchCommands {
    /// Buat PatchPlan tanpa memodifikasi berkas target (JSON)
    Plan {
        #[arg(long)]
        target: String,
        #[arg(long, value_enum, default_value_t = CliOwnership::UserOwnedConfig)]
        ownership: CliOwnership,
        #[arg(long, value_enum)]
        kind: CliPatchKind,
        #[arg(long, default_value = "Controlled config/fixture update")]
        description: String,
        #[arg(long)]
        pattern: Option<String>,
        #[arg(long)]
        replacement: Option<String>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        out: Option<String>,
    },
    /// Validasi PatchPlan dan otorisasi sebelum eksekusi (JSON)
    Validate {
        #[arg(long)]
        plan: String,
        #[arg(long, value_enum, default_value_t = CliOperationMode::ReadOnly)]
        mode: CliOperationMode,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value = "cli-user")]
        confirmed_by: String,
        #[arg(long, default_value = "authorized-local-config")]
        scope: String,
    },
    /// Terapkan PatchPlan secara atomik dengan otorisasi eksplisit & backup (JSON)
    Apply {
        #[arg(long)]
        plan: String,
        #[arg(long, value_enum, default_value_t = CliOperationMode::ReadOnly)]
        mode: CliOperationMode,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value = "cli-user")]
        confirmed_by: String,
        #[arg(long, default_value = "authorized-local-config")]
        scope: String,
        #[arg(long, default_value = ".vti_backups")]
        backup_dir: String,
        #[arg(long, default_value = ".vti_audit/audit_log.jsonl")]
        audit_log: String,
    },
    /// Rollback berkas target dari backup yang tervalidasi (JSON)
    Rollback {
        #[arg(long)]
        backup_id: String,
        #[arg(long, default_value = ".vti_backups")]
        backup_dir: String,
        #[arg(long, default_value = ".vti_audit/audit_log.jsonl")]
        audit_log: String,
    },
    /// Tampilkan riwayat audit trail Controlled Patch (JSON)
    History {
        #[arg(long, default_value = ".vti_audit/audit_log.jsonl")]
        audit_log: String,
    },
}

#[derive(Subcommand)]
enum RuntimeCommands {
    /// Amati modul TLS/QUIC, resolusi simbol ELF, dan korelasi soket secara read-only (JSON)
    Observe {
        #[arg(long)]
        target_pkg: Option<String>,
        #[arg(long = "lib", value_name = "SO_NAME")]
        lib: Vec<String>,
        #[arg(long)]
        out: Option<String>,
    },
}

#[derive(Subcommand)]
enum FridaCommands {
    /// Temukan metadata rilis resmi Frida Server terbaru (ARM64)
    Version,
    /// Periksa ABI VPhoneOS, API level, status root opsional, dan biner terinstal
    Check {
        #[arg(long)]
        elevated: bool,
        #[arg(long, default_value = FRIDA_INSTALL_DIR)]
        install_dir: String,
    },
    /// Unduh artefak Frida Server ARM64 dengan verifikasi SHA-256 wajib
    Download {
        #[arg(long)]
        url: String,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        out: String,
    },
    /// Instal biner Frida Server terverifikasi ke VPhoneOS (wajib --confirm)
    Install {
        #[arg(long)]
        src: String,
        #[arg(long)]
        sha256: String,
        #[arg(long, default_value = FRIDA_INSTALL_DIR)]
        install_dir: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        elevated: bool,
    },
    /// Jalankan Frida Server pada 127.0.0.1:27042 (wajib --confirm)
    Start {
        #[arg(long)]
        sha256: String,
        #[arg(long, default_value = FRIDA_INSTALL_DIR)]
        install_dir: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        elevated: bool,
    },
    /// Hentikan Frida Server secara bersih dengan PID identity guard
    Stop {
        #[arg(long, default_value = FRIDA_INSTALL_DIR)]
        install_dir: String,
        #[arg(long)]
        elevated: bool,
    },
    /// Restart Frida Server secara bersih (wajib --confirm)
    Restart {
        #[arg(long)]
        sha256: String,
        #[arg(long, default_value = FRIDA_INSTALL_DIR)]
        install_dir: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        elevated: bool,
    },
    /// Tampilkan status lifecycle Frida Server saat ini
    Status {
        #[arg(long, default_value = FRIDA_INSTALL_DIR)]
        install_dir: String,
    },
    /// Tampilkan log stdout/stderr Frida Server
    Logs {
        #[arg(long, default_value = FRIDA_INSTALL_DIR)]
        install_dir: String,
        #[arg(long, default_value_t = 50)]
        lines: usize,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Json,
    Markdown,
}

fn main() {
    let cli = Cli::parse();
    let cancel = CancelToken::new();

    match cli.command {
        Commands::Version => {
            println!("{} v{} (PHASE_3_DUAL_MODE_DEFAULT_READ_ONLY)", TOOL_NAME, TOOL_VERSION);
        }
        Commands::Environment { json } => {
            let (env_info, check) = environment::collect();
            if json {
                match serde_json::to_string_pretty(&serde_json::json!({
                    "environment": env_info,
                    "check": check
                })) {
                    Ok(s) => println!("{}", s),
                    Err(e) => {
                        eprintln!("Gagal serialisasi JSON: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                println!(
                    "[{}] {} — {}",
                    check.status.as_str(),
                    check.check_name,
                    check.summary
                );
                println!("  API Level : {}", env_info.android_api_level);
                println!("  Release   : {}", env_info.android_release);
                println!(
                    "  Model     : {} {}",
                    env_info.device_manufacturer, env_info.device_model
                );
                println!(
                    "  ABI/Arch  : {} / {}",
                    env_info.abi, env_info.cpu_architecture
                );
                println!("  Kernel    : {}", env_info.kernel_version);
            }
        }
        Commands::Audit {
            json,
            markdown,
            elevated,
            target_pkg,
            lib,
            max_procs,
            max_maps,
            detailed,
            out,
        } => {
            let cfg = ScanConfig {
                permission_mode: if elevated {
                    PermissionMode::Elevated
                } else {
                    PermissionMode::Standard
                },
                max_procs: max_procs.clamp(1, 4096),
                initial_scan_limit: 1024,
                max_maps: max_maps.clamp(128, 262144),
                target_package: target_pkg,
                target_libraries: if lib.is_empty() {
                    default_target_libraries()
                } else {
                    lib
                },
                detailed_native_analysis: detailed,
            };
            let report = match run_audit(&cfg, &cancel) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Audit gagal [{}]: {}", e.code(), e);
                    process::exit(1);
                }
            };

            let rendered = if markdown {
                report_to_markdown(&report)
            } else if json {
                match report_to_json(&report, true) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Gagal serialisasi JSON: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                format_human_audit(&report)
            };

            write_or_print(&rendered, out.as_deref());
        }
        Commands::Processes { max_procs, json } => {
            let (res, check) = match processes::collect(max_procs.clamp(1, 4096), &cancel) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error [{}]: {}", e.code(), e);
                    process::exit(1);
                }
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "check": check,
                        "processes": res
                    }))
                    .unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("[{}] {}", check.status.as_str(), check.summary);
                for p in res.processes.iter().take(40) {
                    println!(
                        "  PID {:>6} | UID {:>5} | {}",
                        p.pid,
                        p.uid
                            .map(|u| u.to_string())
                            .unwrap_or_else(|| "?".to_string()),
                        p.name
                    );
                }
            }
        }
        Commands::Libraries {
            target_pkg,
            lib,
            max_maps,
            detailed,
            json,
        } => {
            let (proc_res, _) = match processes::collect(256, &cancel) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error [{}]: {}", e.code(), e);
                    process::exit(1);
                }
            };
            let targets = if lib.is_empty() {
                default_target_libraries()
            } else {
                lib
            };
            let (mut inv, meta, check) = match libraries::collect_with_targets(
                &proc_res,
                1024,
                max_maps.clamp(128, 262144),
                target_pkg.as_deref(),
                &targets,
                &cancel,
            ) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error [{}]: {}", e.code(), e);
                    process::exit(1);
                }
            };
            if detailed {
                native_analysis::enrich_inventory_with_native_analysis(&mut inv);
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "check": check,
                        "maps_scan_metadata": meta,
                        "libraries": inv
                    }))
                    .unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("[{}] {}", check.status.as_str(), check.summary);
                if let Some(m) = meta {
                    println!(
                        "  Kelengkapan: {} (baris={}, batas={}, terpotong={})",
                        m.completion.as_str(),
                        m.scanned_lines,
                        m.scan_limit,
                        m.truncated
                    );
                }
                for item in &inv {
                    println!(
                        "  - {:20} | {:10} | {:25} | abi={} | map={} | {}",
                        item.name,
                        item.classification.as_str(),
                        item.evidence_category.as_str(),
                        item.detected_abi.as_deref().unwrap_or("-"),
                        item.mapping_count,
                        item.path.as_deref().unwrap_or("-")
                    );
                    if let Some(ref a) = item.native_analysis {
                        println!(
                            "      detail: {} / {} | pie={} | size={}B | soname={} | dynsym={} (sampel={}) | needed=[{}]",
                            a.elf_class,
                            a.machine,
                            a.is_pie,
                            a.file_size_bytes,
                            a.soname.as_deref().unwrap_or("-"),
                            a.dynsym_count,
                            a.exported_symbols_sample.len(),
                            a.needed_libraries.join(", ")
                        );
                        println!(
                            "      stack_hint={} | versi={} | bukti={}",
                            a.network_stack_hint
                                .map(|h| h.as_str())
                                .unwrap_or("TIDAK_TERIDENTIFIKASI"),
                            a.detected_version.as_deref().unwrap_or("-"),
                            a.version_evidence.as_deref().unwrap_or("-")
                        );
                    }
                }
            }
        }
        Commands::Report {
            format,
            out,
            target_pkg,
            lib,
            detailed,
        } => {
            let cfg = ScanConfig {
                target_package: target_pkg,
                target_libraries: if lib.is_empty() {
                    default_target_libraries()
                } else {
                    lib
                },
                detailed_native_analysis: detailed,
                ..ScanConfig::default()
            };
            let report = match run_audit(&cfg, &cancel) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Gagal membuat laporan [{}]: {}", e.code(), e);
                    process::exit(1);
                }
            };
            let rendered = match format {
                ReportFormat::Json => report_to_json(&report, true).unwrap_or_else(|e| {
                    eprintln!("Gagal serialisasi JSON: {}", e);
                    process::exit(1);
                }),
                ReportFormat::Markdown => report_to_markdown(&report),
            };
            write_or_print(&rendered, out.as_deref());
        }
        Commands::Mode { mode, confirm } => {
            let op_mode: OperationMode = mode.into();
            if op_mode == OperationMode::ControlledPatch && !confirm {
                let err_json = serde_json::json!({
                    "error": true,
                    "code": "UNAUTHORIZED_MODE",
                    "default_mode": "READ_ONLY",
                    "requested_mode": op_mode.as_str(),
                    "message": "CONTROLLED_PATCH memerlukan flag --confirm eksplisit"
                });
                println!("{}", serde_json::to_string_pretty(&err_json).unwrap());
                process::exit(2);
            }
            let payload = serde_json::json!({
                "default_mode": "READ_ONLY",
                "active_mode": op_mode.as_str(),
                "confirmed": confirm,
                "policy": {
                    "auto_patch_on_startup": false,
                    "third_party_tls_modification_allowed": false,
                    "requires_explicit_confirmation": true
                }
            });
            println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        }
        Commands::Patch { action } => match action {
            PatchCommands::Plan {
                target,
                ownership,
                kind,
                description,
                pattern,
                replacement,
                key,
                value,
                out,
            } => {
                let op = PatchOperation {
                    operation_id: "op_1".to_string(),
                    kind: kind.into(),
                    description,
                    target_pattern: pattern,
                    replacement,
                    config_key: key,
                    config_value: value,
                };
                match create_patch_plan(
                    OperationMode::ReadOnly,
                    Path::new(&target),
                    ownership.into(),
                    vec![op],
                ) {
                    Ok(plan) => {
                        let json = serde_json::to_string_pretty(&plan).unwrap();
                        write_or_print(&json, out.as_deref());
                    }
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(2);
                    }
                }
            }
            PatchCommands::Validate {
                plan,
                mode,
                confirm,
                confirmed_by,
                scope,
            } => {
                let plan_obj = load_plan_or_exit(&plan);
                let auth = PatchAuthorization {
                    authorization_id: format!("auth_{}", now_epoch_secs()),
                    mode: mode.into(),
                    user_confirmed: confirm,
                    ownership: plan_obj.ownership,
                    authorized_scope: scope,
                    confirmed_by,
                    issued_at_epoch_secs: now_epoch_secs(),
                };
                match validate_patch_plan(&plan_obj, &auth) {
                    Ok(()) => {
                        let out = serde_json::json!({
                            "valid": true,
                            "plan_id": plan_obj.plan_id,
                            "mode": auth.mode.as_str(),
                            "sha256_before": plan_obj.sha256_before,
                            "message": "PatchPlan dan otorisasi valid tanpa konflik"
                        });
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    }
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(2);
                    }
                }
            }
            PatchCommands::Apply {
                plan,
                mode,
                confirm,
                confirmed_by,
                scope,
                backup_dir,
                audit_log,
            } => {
                let plan_obj = load_plan_or_exit(&plan);
                let auth = PatchAuthorization {
                    authorization_id: format!("auth_{}", now_epoch_secs()),
                    mode: mode.into(),
                    user_confirmed: confirm,
                    ownership: plan_obj.ownership,
                    authorized_scope: scope,
                    confirmed_by,
                    issued_at_epoch_secs: now_epoch_secs(),
                };
                match apply_patch_plan(
                    &plan_obj,
                    &auth,
                    Path::new(&backup_dir),
                    Path::new(&audit_log),
                ) {
                    Ok(res) => {
                        println!("{}", serde_json::to_string_pretty(&res).unwrap());
                    }
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(2);
                    }
                }
            }
            PatchCommands::Rollback {
                backup_id,
                backup_dir,
                audit_log,
            } => match rollback_from_backup(
                Path::new(&backup_dir),
                &backup_id,
                Path::new(&audit_log),
            ) {
                Ok(res) => {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                }
                Err(e) => {
                    print_json_error(e.code(), &e.to_string());
                    process::exit(1);
                }
            },
            PatchCommands::History { audit_log } => {
                match read_audit_history(Path::new(&audit_log)) {
                    Ok(entries) => {
                        let payload = serde_json::json!({
                            "audit_log": audit_log,
                            "count": entries.len(),
                            "entries": entries
                        });
                        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                    }
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(1);
                    }
                }
            }
        },
        Commands::Runtime { action } => match action {
            RuntimeCommands::Observe {
                target_pkg,
                lib,
                out,
            } => match runtime_tls::observe_runtime_tls(target_pkg.as_deref(), &lib, &cancel) {
                Ok(obs) => {
                    let json = serde_json::to_string_pretty(&obs).unwrap();
                    write_or_print(&json, out.as_deref());
                }
                Err(e) => {
                    print_json_error(e.code(), &e.to_string());
                    process::exit(1);
                }
            },
        },
        Commands::Frida { action } => match action {
            FridaCommands::Version => match discover_latest_frida_release("arm64") {
                Ok(meta) => println!("{}", serde_json::to_string_pretty(&meta).unwrap()),
                Err(e) => {
                    print_json_error(e.code(), &e.to_string());
                    process::exit(1);
                }
            },
            FridaCommands::Check {
                elevated,
                install_dir,
            } => {
                let paths = FridaPaths::for_dir(Path::new(&install_dir));
                let diag = collect_frida_diagnostics(&paths, elevated);
                println!("{}", serde_json::to_string_pretty(&diag).unwrap());
            }
            FridaCommands::Download { url, sha256, out } => {
                match download_frida_artifact(&url, Path::new(&out), &sha256) {
                    Ok(res) => println!("{}", serde_json::to_string_pretty(&res).unwrap()),
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(2);
                    }
                }
            }
            FridaCommands::Install {
                src,
                sha256,
                install_dir,
                confirm,
                elevated,
            } => match install_frida_binary(
                Path::new(&src),
                &sha256,
                Path::new(&install_dir),
                confirm,
                elevated,
            ) {
                Ok(res) => println!("{}", serde_json::to_string_pretty(&res).unwrap()),
                Err(e) => {
                    print_json_error(e.code(), &e.to_string());
                    process::exit(2);
                }
            },
            FridaCommands::Start {
                sha256,
                install_dir,
                confirm,
                elevated,
            } => {
                let paths = FridaPaths::for_dir(Path::new(&install_dir));
                match start_frida_server(&paths, &sha256, confirm, elevated) {
                    Ok(st) => println!("{}", serde_json::to_string_pretty(&st).unwrap()),
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(2);
                    }
                }
            }
            FridaCommands::Stop {
                install_dir,
                elevated,
            } => {
                let paths = FridaPaths::for_dir(Path::new(&install_dir));
                match stop_frida_server(&paths, elevated) {
                    Ok(st) => println!("{}", serde_json::to_string_pretty(&st).unwrap()),
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(1);
                    }
                }
            }
            FridaCommands::Restart {
                sha256,
                install_dir,
                confirm,
                elevated,
            } => {
                let paths = FridaPaths::for_dir(Path::new(&install_dir));
                match restart_frida_server(&paths, &sha256, confirm, elevated) {
                    Ok(st) => println!("{}", serde_json::to_string_pretty(&st).unwrap()),
                    Err(e) => {
                        print_json_error(e.code(), &e.to_string());
                        process::exit(2);
                    }
                }
            }
            FridaCommands::Status { install_dir } => {
                let paths = FridaPaths::for_dir(Path::new(&install_dir));
                let st = get_frida_status(&paths);
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
            }
            FridaCommands::Logs { install_dir, lines } => {
                let paths = FridaPaths::for_dir(Path::new(&install_dir));
                let (stdout_log, stderr_log) = read_frida_logs(&paths, lines);
                let payload = serde_json::json!({
                    "install_dir": install_dir,
                    "stdout": stdout_log,
                    "stderr": stderr_log
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            }
        },
    }
}

fn print_json_error(code: &str, msg: &str) {
    let err = serde_json::json!({
        "error": true,
        "code": code,
        "message": msg
    });
    println!("{}", serde_json::to_string_pretty(&err).unwrap());
}

fn load_plan_or_exit(path: &str) -> PatchPlan {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            print_json_error("IO_ERROR", &format!("Gagal membaca PatchPlan '{}': {}", path, e));
            process::exit(1);
        }
    };
    match serde_json::from_str::<PatchPlan>(&raw) {
        Ok(p) => p,
        Err(e) => {
            print_json_error("PARSE_ERROR", &format!("PatchPlan JSON tidak valid: {}", e));
            process::exit(1);
        }
    }
}

fn write_or_print(content: &str, out_path: Option<&str>) {
    if let Some(path) = out_path {
        if let Err(e) = fs::write(path, format!("{}\n", content)) {
            eprintln!("Gagal menulis berkas ke {}: {}", path, e);
            process::exit(1);
        }
        println!("Output tersimpan di: {}", path);
    } else {
        println!("{}", content);
    }
}

fn format_human_audit(report: &vti_core::models::DiagnosticReport) -> String {
    let mut out = format!(
        "=== {} v{} ({}) ===\nMode: {:?} | Root: {} | SELinux: {}\n",
        report.tool,
        report.version,
        report.phase,
        report.permission_mode,
        report.root.capability_status.as_str(),
        report.selinux.as_str()
    );
    for c in &report.checks {
        out.push_str(&format!(
            "[{:7}] {} — {}\n",
            c.status.as_str(),
            c.check_name,
            c.summary
        ));
    }
    out.push_str(&format!(
        "Ringkasan: PASS={} WARN={} FAIL={} UNKNOWN={} SKIPPED={} | OVERALL={}",
        report.summary.pass,
        report.summary.warn,
        report.summary.fail,
        report.summary.unknown,
        report.summary.skipped,
        report.summary.overall_verdict
    ));
    out
}
