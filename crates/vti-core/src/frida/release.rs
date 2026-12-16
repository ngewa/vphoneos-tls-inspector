//! Penemuan & parsing metadata rilis resmi Frida Server (GitHub Releases API).

use std::process::Command;

use crate::error::VtiError;
use crate::frida::models::{FridaReleaseAsset, FridaReleaseMetadata};

pub const FRIDA_RELEASES_API_URL: &str =
    "https://api.github.com/repos/frida/frida/releases/latest";

/// Mem-parsing JSON rilis GitHub dan memilih aset `frida-server-*-android-<target_arch>*`.
pub fn parse_github_release_json(
    json_str: &str,
    target_arch: &str,
) -> Result<FridaReleaseMetadata, VtiError> {
    let val: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|e| VtiError::Parse(format!("JSON rilis Frida tidak valid: {}", e)))?;

    let tag_name = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VtiError::Parse("Field tag_name tidak ditemukan pada rilis Frida".to_string()))?
        .to_string();

    let published_at = val
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let assets = val
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VtiError::Parse("Field assets tidak ditemukan pada rilis Frida".to_string()))?;

    let arch_needle = format!("android-{}", target_arch);
    let mut selected: Option<FridaReleaseAsset> = None;

    for asset in assets {
        let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.starts_with("frida-server-")
            && name.contains(&arch_needle)
            && (name.ends_with(".xz") || !name.contains('.'))
        {
            let download_url = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if download_url.is_empty() {
                continue;
            }
            let size_bytes = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let sha256_expected = asset
                .get("digest")
                .and_then(|v| v.as_str())
                .and_then(|d| d.strip_prefix("sha256:").or(Some(d)))
                .map(|s| s.to_ascii_lowercase());

            selected = Some(FridaReleaseAsset {
                name: name.to_string(),
                tag_name: tag_name.clone(),
                download_url,
                size_bytes,
                sha256_expected,
            });
            break;
        }
    }

    let asset = selected.ok_or_else(|| {
        VtiError::NotFound(format!(
            "Aset frida-server untuk android-{} tidak ditemukan pada rilis {}",
            target_arch, tag_name
        ))
    })?;

    Ok(FridaReleaseMetadata {
        tag_name,
        published_at,
        asset,
    })
}

/// Mengambil metadata rilis resmi Frida terbaru dari GitHub menggunakan `curl`.
pub fn discover_latest_frida_release(target_arch: &str) -> Result<FridaReleaseMetadata, VtiError> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: vphoneos-tls-inspector",
            FRIDA_RELEASES_API_URL,
        ])
        .output()
        .map_err(|e| VtiError::Io(format!("Gagal menjalankan curl: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(VtiError::Io(format!(
            "Gagal mengambil metadata rilis Frida (status={:?}): {}",
            output.status.code(),
            stderr.trim()
        )));
    }

    let body = String::from_utf8_lossy(&output.stdout);
    parse_github_release_json(&body, target_arch)
}
