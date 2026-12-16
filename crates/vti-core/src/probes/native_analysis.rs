//! Analisis statis read-only metadata ELF untuk library native target (Phase 3 — opsional, `--detailed`).
//!
//! Modul ini HANYA membaca byte berkas `.so` dari disk dan mem-parsing struktur ELF
//! (header, dynamic section, symbol table) serta memindai string ASCII tertanam untuk
//! mengidentifikasi versi (mis. pola `Cronet/<versi>`, `Chrome/<versi>`, atau marker `BoringSSL`).
//! Modul ini TIDAK PERNAH memuat (`dlopen`), mengeksekusi, menyuntik (inject), menambal (patch),
//! atau memodifikasi berkas apa pun — selaras dengan prinsip 100% read-only proyek ini.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use goblin::elf::Elf;

use crate::error::VtiError;
use crate::models::{NativeLibraryAnalysis, NetworkStackHint};

/// Batas maksimum ukuran berkas yang dibaca ke memori untuk analisis ELF (64 MiB) — sejalan
/// dengan batas yang sudah dipakai `sha256_file_bounded` di `sys.rs`.
pub const MAX_ANALYSIS_BYTES: usize = 64 * 1024 * 1024;

/// Jumlah maksimum simbol dinamis (exported) yang disertakan dalam sampel laporan.
const MAX_SYMBOL_SAMPLE: usize = 64;

/// Jumlah maksimum entri `DT_NEEDED` yang dilaporkan.
const MAX_NEEDED_LIBS: usize = 64;

/// Jumlah maksimum simbol TLS/Cronet/BoringSSL yang dilaporkan per library.
const MAX_TLS_SYMBOLS: usize = 32;

/// Memeriksa apakah nama simbol termasuk simbol Cronet, BoringSSL, atau verifikasi TLS/pinning.
fn is_interesting_tls_symbol(name: &str) -> bool {
    name.starts_with("Cronet_")
        || name.starts_with("SSL_CTX_set_custom_verify")
        || name.starts_with("SSL_set_custom_verify")
        || name.starts_with("SSL_CTX_set_verify")
        || name.starts_with("SSL_set_verify")
        || name.starts_with("SSL_CTX_set_cert_verify_callback")
        || name == "X509_verify_cert"
        || name == "SSL_get_verify_result"
        || name == "SSL_CTX_new"
        || name == "SSL_do_handshake"
        || name == "SSL_connect"
        || name == "SSL_CTX_set_quic_method"
        || name == "SSL_set_quic_use_legacy_codepoint"
        || name == "SSL_set_quic_transport_params"
        || name == "SSL_process_quic_post_handshake"
        || name == "SSL_provide_quic_data"
        || name.starts_with("boringssl_")
}

/// Jarak maksimum byte yang dipindai setelah marker string ditemukan (mencegah pembacaan biner acak).
const MAX_MARKER_LOOKAHEAD: usize = 64;

/// Membaca berkas secara terbatas (maks `max_bytes`) ke memori tanpa modifikasi apa pun.
fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, VtiError> {
    let mut file =
        File::open(path).map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    let len = file
        .metadata()
        .map(|m| m.len())
        .map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    if len as usize > max_bytes {
        return Err(VtiError::InvalidInput(format!(
            "Ukuran berkas {} ({} byte) melebihi batas analisis {} byte",
            path.display(),
            len,
            max_bytes
        )));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.read_to_end(&mut buf)
        .map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    Ok(buf)
}

/// Mencari pola `<prefix><digit>(.<digit>)*` (mis. `Cronet/128.0.6613.84`) dalam buffer dan
/// mengembalikan bagian versinya saja.
fn find_prefixed_version(haystack: &[u8], prefix: &[u8]) -> Option<String> {
    if prefix.is_empty() || haystack.len() < prefix.len() {
        return None;
    }
    let pos = haystack.windows(prefix.len()).position(|w| w == prefix)?;
    let start = pos + prefix.len();
    let mut end = start;
    while end < haystack.len()
        && end < start + 32
        && (haystack[end].is_ascii_digit() || haystack[end] == b'.')
    {
        end += 1;
    }
    // Buang karakter '.' di akhir (mis. dari "..." penutup string non-versi) agar hanya
    // token versi murni `<digit>(.<digit>)*` yang dilaporkan.
    while end > start && haystack[end - 1] == b'.' {
        end -= 1;
    }
    if end > start {
        Some(String::from_utf8_lossy(&haystack[start..end]).to_string())
    } else {
        None
    }
}

/// Mencari marker string literal (mis. `BoringSSL`) dan mengembalikan konteks ASCII cetak singkat
/// di sekitarnya (dibatasi `MAX_MARKER_LOOKAHEAD` byte) sebagai bukti, bukan klaim versi pasti.
fn find_string_marker(haystack: &[u8], marker: &[u8]) -> Option<String> {
    if marker.is_empty() || haystack.len() < marker.len() {
        return None;
    }
    let pos = haystack.windows(marker.len()).position(|w| w == marker)?;
    let end = (pos + MAX_MARKER_LOOKAHEAD).min(haystack.len());
    let slice = &haystack[pos..end];
    let printable_len = slice
        .iter()
        .position(|&b| !(0x20..=0x7e).contains(&b))
        .unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..printable_len])
        .trim()
        .to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Menganalisis satu berkas `.so` secara read-only: header ELF, dynamic section (soname/needed),
/// tabel simbol dinamis, serta pemindaian string versi tertanam untuk Cronet/Chromium/BoringSSL.
///
/// Tidak pernah memuat (`dlopen`) maupun mengeksekusi berkas — hanya `File::open` + `read_to_end`
/// diikuti parsing ELF murni di memori (`goblin`).
pub fn analyze_so_file(path: &Path) -> Result<NativeLibraryAnalysis, VtiError> {
    let bytes = read_bounded(path, MAX_ANALYSIS_BYTES)?;
    analyze_so_bytes(&bytes)
}

/// Varian `analyze_so_file` yang menerima byte secara langsung (memudahkan pengujian deterministik).
pub fn analyze_so_bytes(bytes: &[u8]) -> Result<NativeLibraryAnalysis, VtiError> {
    let elf =
        Elf::parse(bytes).map_err(|e| VtiError::Parse(format!("Gagal mem-parsing ELF: {}", e)))?;

    let elf_class = if elf.is_64 { "ELF64" } else { "ELF32" }.to_string();
    let machine = goblin::elf::header::machine_to_str(elf.header.e_machine).to_string();
    let is_pie = elf.header.e_type == goblin::elf::header::ET_DYN;
    let entry_point = if elf.header.e_entry != 0 {
        Some(elf.header.e_entry)
    } else {
        None
    };

    let soname = elf.soname.map(|s| s.to_string());
    let needed_libraries: Vec<String> = elf
        .libraries
        .iter()
        .take(MAX_NEEDED_LIBS)
        .map(|s| s.to_string())
        .collect();

    let dynsym_count = elf.dynsyms.len();
    let mut tls_symbols_detected: Vec<String> = elf
        .dynsyms
        .iter()
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .filter(|s| !s.is_empty() && is_interesting_tls_symbol(s))
        .map(|s| s.to_string())
        .collect();
    tls_symbols_detected.sort();
    tls_symbols_detected.dedup();
    tls_symbols_detected.truncate(MAX_TLS_SYMBOLS);

    let mut exported_symbols_sample: Vec<String> = elf
        .dynsyms
        .iter()
        .filter(|sym| sym.st_value != 0 && !sym.is_import())
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .take(MAX_SYMBOL_SAMPLE * 4)
        .collect();
    exported_symbols_sample.sort();
    exported_symbols_sample.dedup();
    exported_symbols_sample.truncate(MAX_SYMBOL_SAMPLE);

    let section_count = elf.section_headers.len();
    let file_size_bytes = bytes.len() as u64;

    let cronet_version = find_prefixed_version(bytes, b"Cronet/");
    let chromium_version = find_prefixed_version(bytes, b"Chrome/");
    let boringssl_marker = find_string_marker(bytes, b"BoringSSL");

    let has_boringssl_sym = tls_symbols_detected
        .iter()
        .any(|s| s == "SSL_CTX_set_custom_verify" || s == "SSL_set_custom_verify");
    let has_boringssl_soname = soname
        .as_deref()
        .map(|s| s.to_ascii_lowercase().contains("boringssl"))
        .unwrap_or(false);

    let (detected_version, version_evidence, network_stack_hint) = if let Some(v) = cronet_version {
        (
            Some(v.clone()),
            Some(format!("String tertanam \"Cronet/{}\" ditemukan", v)),
            Some(NetworkStackHint::Cronet),
        )
    } else if let Some(v) = chromium_version {
        (
            Some(v.clone()),
            Some(format!(
                "String tertanam \"Chrome/{}\" ditemukan (basis Chromium yang dipakai Cronet)",
                v
            )),
            Some(NetworkStackHint::Cronet),
        )
    } else if let Some(marker) = boringssl_marker {
        (
            None,
            Some(format!("String tertanam \"{}\" ditemukan", marker)),
            Some(NetworkStackHint::Boringssl),
        )
    } else if has_boringssl_sym || has_boringssl_soname {
        (
            None,
            Some("Simbol/SONAME khas BoringSSL terdeteksi (mis. SSL_CTX_set_custom_verify)".to_string()),
            Some(NetworkStackHint::Boringssl),
        )
    } else {
        (None, None, None)
    };

    Ok(NativeLibraryAnalysis {
        elf_class,
        machine,
        is_pie,
        entry_point,
        soname,
        needed_libraries,
        dynsym_count,
        exported_symbols_sample,
        section_count,
        file_size_bytes,
        detected_version,
        version_evidence,
        network_stack_hint,
        tls_symbols_detected,
    })
}

/// Memperkaya setiap item inventaris `LOADED` (dengan path primer non-`deleted` yang dapat dibaca)
/// menggunakan `analyze_so_file`. Kegagalan baca/parsing per-item TIDAK menggagalkan seluruh laporan
/// — item tersebut hanya dibiarkan tanpa `native_analysis` dan alasan kegagalan dicatat di `note`.
///
/// Hanya dipanggil secara eksplisit (mis. via flag CLI `--detailed`); tidak pernah dijalankan
/// otomatis sebagai bagian dari `audit`/`libraries` standar agar perilaku default tetap ringan & stabil.
pub fn enrich_inventory_with_native_analysis(
    inventory: &mut [crate::models::LibraryInventoryItem],
) {
    for item in inventory.iter_mut() {
        if item.classification != crate::models::LibraryClassification::Loaded {
            continue;
        }
        if item.is_deleted_mapping {
            continue;
        }
        let Some(path) = item.path.as_deref() else {
            continue;
        };
        match analyze_so_file(Path::new(path)) {
            Ok(analysis) => item.native_analysis = Some(analysis),
            Err(e) => {
                let suffix = format!(" [analisis detail gagal: {}]", e);
                item.note = Some(match item.note.take() {
                    Some(existing) => format!("{}{}", existing, suffix),
                    None => suffix.trim_start().to_string(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_prefixed_version_basic() {
        let data = b"junk...Cronet/128.0.6613.84...more";
        assert_eq!(
            find_prefixed_version(data, b"Cronet/").as_deref(),
            Some("128.0.6613.84")
        );
    }

    #[test]
    fn test_find_prefixed_version_absent() {
        let data = b"nothing relevant here";
        assert_eq!(find_prefixed_version(data, b"Cronet/"), None);
    }

    #[test]
    fn test_find_string_marker_basic() {
        let data = b"xx BoringSSL build abc123 \x00\x01trailing-binary";
        let found = find_string_marker(data, b"BoringSSL").unwrap();
        assert!(found.starts_with("BoringSSL"));
        assert!(!found.contains('\u{0}'));
    }

    #[test]
    fn test_analyze_so_bytes_rejects_non_elf() {
        let data = b"not an elf file at all";
        let res = analyze_so_bytes(data);
        assert!(res.is_err());
    }

    #[test]
    fn test_analyze_so_bytes_on_minimal_elf_with_cronet_marker() {
        // ELF header minimal ARM64 EXEC/DYN yang valid secara struktural untuk goblin::elf::Elf::parse,
        // diikuti string "Cronet/120.0.6099.43" sebagai data tertanam (bukan bagian section table resmi,
        // namun tetap terjangkau oleh pemindaian string byte-level yang dilakukan read-only di atas).
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // little-endian
        bytes[6] = 1; // EI_VERSION
                      // e_type (ET_DYN = 3) at offset 16 (u16 LE)
        bytes[16] = 3;
        bytes[17] = 0;
        // e_machine (EM_AARCH64 = 183) at offset 18 (u16 LE)
        bytes[18] = 183;
        bytes[19] = 0;
        // e_version at offset 20 (u32 LE) = 1
        bytes[20] = 1;
        // e_ehsize at offset 52 (u16 LE) = 64 (standard ELF64 header size)
        bytes[52] = 64;
        bytes.extend_from_slice(b"...Cronet/120.0.6099.43...");

        let res = analyze_so_bytes(&bytes);
        assert!(res.is_ok(), "parsing minimal ELF should succeed: {:?}", res);
        let analysis = res.unwrap();
        assert_eq!(analysis.elf_class, "ELF64");
        assert_eq!(analysis.machine, "AARCH64");
        assert!(analysis.is_pie);
        assert_eq!(analysis.detected_version.as_deref(), Some("120.0.6099.43"));
        assert_eq!(
            analysis.network_stack_hint,
            Some(crate::models::NetworkStackHint::Cronet)
        );
    }

    #[test]
    fn test_enrich_inventory_skips_non_loaded_and_missing_path() {
        use crate::models::{
            EvidenceCategory, LibraryClassification, LibraryInventoryItem, LibraryLoadStatus,
        };

        let mut inv = vec![
            LibraryInventoryItem {
                name: "libnotloaded.so".to_string(),
                path: None,
                load_status: LibraryLoadStatus::LoadStatusUnknown,
                classification: LibraryClassification::NotLoaded,
                observed_in_pids: vec![],
                sha256: None,
                note: None,
                evidence_category: EvidenceCategory::CompleteScanAbsence,
                mapping_count: 0,
                observed_paths: vec![],
                detected_abi: None,
                is_deleted_mapping: false,
                process_attributions: vec![],
                confidence_explanation: None,
                native_analysis: None,
            },
            LibraryInventoryItem {
                name: "libloadednopath.so".to_string(),
                path: None,
                load_status: LibraryLoadStatus::MappingObserved,
                classification: LibraryClassification::Loaded,
                observed_in_pids: vec![1],
                sha256: None,
                note: None,
                evidence_category: EvidenceCategory::MappingObserved,
                mapping_count: 1,
                observed_paths: vec![],
                detected_abi: None,
                is_deleted_mapping: false,
                process_attributions: vec![],
                confidence_explanation: None,
                native_analysis: None,
            },
            LibraryInventoryItem {
                name: "libloadedbadpath.so".to_string(),
                path: Some("/nonexistent_vti_native_analysis_probe.so".to_string()),
                load_status: LibraryLoadStatus::MappingObserved,
                classification: LibraryClassification::Loaded,
                observed_in_pids: vec![1],
                sha256: None,
                note: None,
                evidence_category: EvidenceCategory::MappingObserved,
                mapping_count: 1,
                observed_paths: vec![],
                detected_abi: None,
                is_deleted_mapping: false,
                process_attributions: vec![],
                confidence_explanation: None,
                native_analysis: None,
            },
        ];

        enrich_inventory_with_native_analysis(&mut inv);

        assert!(inv[0].native_analysis.is_none());
        assert!(inv[1].native_analysis.is_none());
        assert!(inv[2].native_analysis.is_none());
        assert!(inv[2]
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("analisis detail gagal"));
    }
}
