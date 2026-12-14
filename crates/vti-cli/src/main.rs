//! CLI native ARM64 (`vti`) untuk VPhoneOS TLS Inspector (Phase 1 Read-Only).

use std::fs;
use std::process;

use clap::{Parser, Subcommand, ValueEnum};
use vti_core::engine::{report_to_json, report_to_markdown, run_audit, TOOL_NAME, TOOL_VERSION};
use vti_core::models::{default_target_libraries, PermissionMode, ScanConfig};
use vti_core::probes::{environment, libraries, native_analysis, processes};
use vti_core::sys::CancelToken;

#[derive(Parser)]
#[command(
    name = "vti",
    version = TOOL_VERSION,
    about = "VPhoneOS TLS Inspector (Phase 1 - Read-Only Native CLI)"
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
            println!("{} v{} (PHASE_1_READ_ONLY)", TOOL_NAME, TOOL_VERSION);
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
