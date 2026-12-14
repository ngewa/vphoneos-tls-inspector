//! Probe lingkungan runtime Android/VPhoneOS (Phase 1 Read-Only).

use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

use crate::models::{Confidence, DiagnosticCheck, EnvironmentInfo, Verdict};
use crate::sys::{now_epoch_secs, read_file_bounded, read_lines_bounded, run_readonly_cmd};

pub fn parse_kernel_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "UNKNOWN".to_string();
    }
    let mut parts = trimmed.split_whitespace();
    if parts.next() == Some("Linux") && parts.next() == Some("version") {
        if let Some(ver) = parts.next() {
            return ver.to_string();
        }
    }
    trimmed.chars().take(120).collect()
}

pub fn parse_cpuinfo(lines: &[String]) -> usize {
    lines
        .iter()
        .filter(|l| {
            l.starts_with("processor\t")
                || l.starts_with("processor ")
                || l.starts_with("processor:")
        })
        .count()
}

pub fn parse_meminfo(lines: &[String]) -> (Option<u64>, Option<u64>) {
    let mut total = None;
    let mut avail = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let num = v
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
            match k.trim() {
                "MemTotal" => total = num,
                "MemAvailable" => avail = num,
                _ => {}
            }
        }
    }
    (total, avail)
}

pub fn parse_df_k(raw: &str) -> (Option<u64>, Option<u64>) {
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    if lines.next().is_none() {
        return (None, None);
    }
    if let Some(data) = lines.next() {
        let cols: Vec<&str> = data.split_whitespace().collect();
        if cols.len() >= 4 {
            return (cols[1].parse::<u64>().ok(), cols[3].parse::<u64>().ok());
        }
    }
    (None, None)
}

/// Mem-parsing output `getprop` tanpa argumen (`[key]: [value]`) menjadi peta key-value.
pub fn parse_getprop_all(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('[') else {
            continue;
        };
        let Some((key, val_part)) = rest.split_once("]: [") else {
            continue;
        };
        let Some(val) = val_part.strip_suffix(']') else {
            continue;
        };
        let val_trimmed = val.trim();
        if !key.is_empty() && !val_trimmed.is_empty() {
            map.insert(key.to_string(), val_trimmed.to_string());
        }
    }
    map
}

fn prop_or_unknown(key: &str) -> String {
    run_readonly_cmd("getprop", &[key])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "UNKNOWN".to_string())
}

fn lookup_prop(props: Option<&BTreeMap<String, String>>, key: &str) -> String {
    match props {
        Some(map) => map
            .get(key)
            .cloned()
            .unwrap_or_else(|| "UNKNOWN".to_string()),
        None => prop_or_unknown(key),
    }
}

pub fn collect() -> (EnvironmentInfo, DiagnosticCheck) {
    let arch = std::env::consts::ARCH.to_string();
    let all_props = run_readonly_cmd("getprop", &[])
        .ok()
        .map(|raw| parse_getprop_all(&raw))
        .filter(|m| !m.is_empty());
    let props_ref = all_props.as_ref();

    let api_level = lookup_prop(props_ref, "ro.build.version.sdk");
    let release = lookup_prop(props_ref, "ro.build.version.release");
    let manufacturer = lookup_prop(props_ref, "ro.product.manufacturer");
    let model = lookup_prop(props_ref, "ro.product.model");
    let fingerprint = lookup_prop(props_ref, "ro.build.fingerprint");
    let abi = lookup_prop(props_ref, "ro.product.cpu.abi");
    let abi_list = lookup_prop(props_ref, "ro.product.cpu.abilist");

    let kernel_version = read_file_bounded(Path::new("/proc/version"), 1024)
        .ok()
        .map(|s| parse_kernel_version(&s))
        .unwrap_or_else(|| "UNKNOWN".to_string());

    let cpu_cores = read_lines_bounded(Path::new("/proc/cpuinfo"), 512)
        .ok()
        .map(|l| parse_cpuinfo(&l));

    let (mem_total, mem_avail) = read_lines_bounded(Path::new("/proc/meminfo"), 64)
        .ok()
        .map(|l| parse_meminfo(&l))
        .unwrap_or((None, None));

    let storage_path = if Path::new("/data").exists() {
        "/data".to_string()
    } else {
        "/".to_string()
    };
    let (storage_total, storage_avail) = run_readonly_cmd("df", &["-k", &storage_path])
        .ok()
        .map(|s| parse_df_k(&s))
        .unwrap_or((None, None));

    let info = EnvironmentInfo {
        android_api_level: api_level.clone(),
        android_release: release.clone(),
        device_manufacturer: manufacturer,
        device_model: model,
        build_fingerprint: fingerprint,
        kernel_version: kernel_version.clone(),
        cpu_architecture: arch.clone(),
        abi: abi.clone(),
        abi_list,
        cpu_core_count: cpu_cores,
        mem_total_kib: mem_total,
        mem_available_kib: mem_avail,
        storage_path,
        storage_total_kib: storage_total,
        storage_available_kib: storage_avail,
        process_architecture: arch.clone(),
    };

    let mut limitations = Vec::new();
    if api_level == "UNKNOWN" {
        limitations.push("Properti Android (getprop) tidak tersedia".to_string());
    }
    if cpu_cores.is_none() || mem_total.is_none() {
        limitations.push("Sebagian statistik /proc tidak dapat dibaca".to_string());
    }

    let (status, confidence, summary) = if api_level != "UNKNOWN" && arch == "aarch64" {
        (
            Verdict::Pass,
            Confidence::High,
            format!(
                "Android {} (API {}), ABI {}, kernel {}",
                release, api_level, abi, kernel_version
            ),
        )
    } else if kernel_version != "UNKNOWN" {
        (
            Verdict::Warn,
            Confidence::Medium,
            format!(
                "Lingkungan terbaca sebagian: arsitektur {}, kernel {}, API {}",
                arch, kernel_version, api_level
            ),
        )
    } else {
        (
            Verdict::Unknown,
            Confidence::Low,
            "Data lingkungan sistem tidak dapat dibaca".to_string(),
        )
    };

    let mut evidence = BTreeMap::new();
    evidence.insert("environment".to_string(), json!(info));

    let check = DiagnosticCheck {
        check_id: "env_scanner".to_string(),
        check_name: "Pemindai Lingkungan Android & Sistem".to_string(),
        status,
        summary,
        evidence,
        error_details: None,
        timestamp_epoch_secs: now_epoch_secs(),
        confidence,
        permission_limitations: limitations,
    };

    (info, check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_environment_parsing() {
        assert_eq!(
            parse_kernel_version("Linux version 4.14.180-android (clang) #1"),
            "4.14.180-android"
        );
        assert_eq!(parse_kernel_version(""), "UNKNOWN");
        let mem = vec![
            "MemTotal: 8192000 kB".to_string(),
            "MemAvailable: 4096000 kB".to_string(),
        ];
        assert_eq!(parse_meminfo(&mem), (Some(8192000), Some(4096000)));
        let df =
            "Filesystem 1K-blocks Used Available Use% Mounted\n/dev/dm-0 1000 400 600 40% /data\n";
        assert_eq!(parse_df_k(df), (Some(1000), Some(600)));

        let getprop_out = "[ro.build.version.sdk]: [31]\n\
                           [ro.build.version.release]: [12]\n\
                           [ro.product.model]: [VPhoneOS [arm64]]\n\
                           [ro.empty.prop]: []\n\
                           malformed_line\n";
        let parsed = parse_getprop_all(getprop_out);
        assert_eq!(
            parsed.get("ro.build.version.sdk").map(String::as_str),
            Some("31")
        );
        assert_eq!(
            parsed.get("ro.build.version.release").map(String::as_str),
            Some("12")
        );
        assert_eq!(
            parsed.get("ro.product.model").map(String::as_str),
            Some("VPhoneOS [arm64]")
        );
        assert!(!parsed.contains_key("ro.empty.prop"));
    }
}
