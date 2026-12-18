//! Phase 5 — TLS Deep Analysis (Static ELF Analysis & Stack Fingerprinting).
//!
//! Menganalisis struktur ELF secara statis dan read-only: header, program header, section/segment,
//! `DT_NEEDED`, klasifikasi simbol impor/ekspor, relokasi, Build ID (`NT_GNU_BUILD_ID`),
//! SHA-256, metadata kompiler (`.comment`), serta klasifikasi stack TLS dengan skor keyakinan.
//!
//! Prinsip wajib: Kehadiran simbol verifikasi TLS TIDAK PERNAH menyimpulkan pinning aktif.

use std::path::Path;

use goblin::elf::{header, program_header, section_header, Elf};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::VtiError;
use crate::probes::native_analysis::MAX_ANALYSIS_BYTES;

/// Daftar 6 library target utama analisis mendalam Phase 5.
pub const PHASE5_TARGET_LIBRARIES: &[&str] = &[
    "libsscronet.so",
    "libttboringssl.so",
    "libttcrypto.so",
    "libssl.so",
    "libcrypto.so",
    "libmetasec_ml.so",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ElfSymbolResolutionKind {
    DefinedFunction,
    DefinedObject,
    ImportedFunction,
    ImportedObject,
    WeakSymbol,
    Undefined,
    NotFound,
    InvalidOrUnresolved,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedSymbolResolution {
    pub symbol_name: String,
    pub resolution_kind: ElfSymbolResolutionKind,
    pub st_shndx: usize,
    pub st_value: u64,
    pub st_size: u64,
    pub st_info: u8,
    pub st_other: u8,
    pub symbol_table_section: String,
    pub valid_local_address: bool,
    pub relocation_evidence: Option<String>,
    pub dependency_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfidenceDimensions {
    pub stack_presence_confidence: f32,
    pub stack_usage_confidence: f32,
    pub pinning_evidence_confidence: f32,
    pub proxy_bypass_evidence_confidence: f32,
    pub quic_usage_confidence: f32,
}

/// Mengklasifikasikan simbol ELF secara akurat berdasarkan `st_shndx`, `st_value`, `st_info`,
/// dan tabel relokasi (tidak pernah menganggap `st_value == 0` sebagai alamat fungsi valid).
pub fn resolve_elf_symbol_detailed(elf: &Elf, target_name: &str) -> DetailedSymbolResolution {
    use goblin::elf::sym::{STB_WEAK, STT_FUNC, STT_OBJECT};

    let mut matched: Option<(usize, goblin::elf::Sym, &'static str)> = None;
    for (idx, sym) in elf.dynsyms.iter().enumerate() {
        if elf.dynstrtab.get_at(sym.st_name) == Some(target_name) {
            matched = Some((idx, sym, ".dynsym"));
            break;
        }
    }
    if matched.is_none() {
        for (idx, sym) in elf.syms.iter().enumerate() {
            if elf.strtab.get_at(sym.st_name) == Some(target_name) {
                matched = Some((idx, sym, ".symtab"));
                break;
            }
        }
    }

    let Some((sym_idx, sym, table_sec)) = matched else {
        return DetailedSymbolResolution {
            symbol_name: target_name.to_string(),
            resolution_kind: ElfSymbolResolutionKind::NotFound,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
            st_info: 0,
            st_other: 0,
            symbol_table_section: "NONE".to_string(),
            valid_local_address: false,
            relocation_evidence: None,
            dependency_hint: None,
        };
    };

    let sym_type = sym.st_type();
    let sym_bind = sym.st_bind();
    let has_reloc = table_sec == ".dynsym"
        && elf
            .pltrelocs
            .iter()
            .chain(elf.dynrelas.iter())
            .any(|r| r.r_sym == sym_idx);
    let reloc_note = if has_reloc {
        Some(format!("Relocation entry ditemukan untuk sym_idx={}", sym_idx))
    } else {
        None
    };

    let (kind, valid_local) = if sym.st_shndx == 0 {
        // SHN_UNDEF
        if sym_bind == STB_WEAK && sym.st_value == 0 {
            (ElfSymbolResolutionKind::WeakSymbol, false)
        } else if sym_type == STT_FUNC {
            (ElfSymbolResolutionKind::ImportedFunction, false)
        } else if sym_type == STT_OBJECT {
            (ElfSymbolResolutionKind::ImportedObject, false)
        } else {
            (ElfSymbolResolutionKind::Undefined, false)
        }
    } else if sym.st_value == 0 {
        (ElfSymbolResolutionKind::InvalidOrUnresolved, false)
    } else if sym_bind == STB_WEAK {
        (ElfSymbolResolutionKind::WeakSymbol, true)
    } else if sym_type == STT_FUNC {
        (ElfSymbolResolutionKind::DefinedFunction, true)
    } else if sym_type == STT_OBJECT {
        (ElfSymbolResolutionKind::DefinedObject, true)
    } else {
        (ElfSymbolResolutionKind::InvalidOrUnresolved, false)
    };

    let dep_hint = if !valid_local && !elf.libraries.is_empty() {
        Some(format!("DT_NEEDED: {}", elf.libraries.join(", ")))
    } else {
        None
    };

    DetailedSymbolResolution {
        symbol_name: target_name.to_string(),
        resolution_kind: kind,
        st_shndx: sym.st_shndx,
        st_value: sym.st_value,
        st_size: sym.st_size,
        st_info: sym.st_info,
        st_other: sym.st_other,
        symbol_table_section: table_sec.to_string(),
        valid_local_address: valid_local,
        relocation_evidence: reloc_note,
        dependency_hint: dep_hint,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TlsStackClass {
    Cronet,
    BoringSsl,
    OpenSsl,
    AndroidConscrypt,
    CustomTls,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceProvenance {
    pub source: String,
    pub observation: String,
    pub weight: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsStackFingerprint {
    pub classification: TlsStackClass,
    pub confidence_score: f32,
    pub confidence_label: String,
    pub provenance: Vec<EvidenceProvenance>,
    pub pinning_inferred_from_symbols: bool,
    pub pinning_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfHeaderSummary {
    pub elf_class: String,
    pub endianness: String,
    pub machine: String,
    pub elf_type: String,
    pub is_pie: bool,
    pub entry_point: Option<u64>,
    pub program_header_count: usize,
    pub section_header_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramHeaderItem {
    pub p_type: String,
    pub flags: String,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInventoryItem {
    pub name: String,
    pub sh_type: String,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolClassificationSummary {
    pub total_dynsyms: usize,
    pub imported_count: usize,
    pub exported_count: usize,
    pub imported_tls_symbols: Vec<String>,
    pub exported_tls_symbols: Vec<String>,
    pub imported_sample: Vec<String>,
    pub exported_sample: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelocationInventory {
    pub plt_reloc_count: usize,
    pub dyn_reloc_count: usize,
    pub relr_reloc_count: usize,
    pub sample_reloc_symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepElfAnalysis {
    pub library_name: String,
    pub file_path: Option<String>,
    pub file_size_bytes: u64,
    pub sha256: String,
    pub build_id: Option<String>,
    pub soname: Option<String>,
    pub dt_needed: Vec<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
    pub compiler_metadata: Vec<String>,
    pub embedded_markers: Vec<String>,
    pub elf_header: ElfHeaderSummary,
    pub program_headers: Vec<ProgramHeaderItem>,
    pub sections: Vec<SectionInventoryItem>,
    pub symbols: SymbolClassificationSummary,
    pub relocations: RelocationInventory,
    pub tls_fingerprint: TlsStackFingerprint,
}

fn is_tls_related_symbol(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    name.starts_with("Cronet_")
        || name.starts_with("SSL_")
        || name.starts_with("TLS_")
        || name.starts_with("X509_")
        || name.starts_with("BIO_")
        || name.starts_with("EVP_")
        || name.starts_with("boringssl_")
        || lower.contains("conscrypt")
        || lower.contains("NativeCrypto")
}

fn format_ph_flags(flags: u32) -> String {
    let r = if flags & program_header::PF_R != 0 { 'R' } else { '-' };
    let w = if flags & program_header::PF_W != 0 { 'W' } else { '-' };
    let x = if flags & program_header::PF_X != 0 { 'X' } else { '-' };
    format!("{}{}{}", r, w, x)
}

fn extract_gnu_build_id(elf: &Elf, bytes: &[u8]) -> Option<String> {
    if let Some(notes) = elf.iter_note_headers(bytes) {
        for note in notes.flatten() {
            if note.n_type == 3 && !note.desc.is_empty() {
                return Some(note.desc.iter().map(|b| format!("{:02x}", b)).collect());
            }
        }
    }
    if let Some(notes) = elf.iter_note_sections(bytes, Some(".note.gnu.build-id")) {
        for note in notes.flatten() {
            if note.n_type == 3 && !note.desc.is_empty() {
                return Some(note.desc.iter().map(|b| format!("{:02x}", b)).collect());
            }
        }
    }
    None
}

fn extract_comment_metadata(elf: &Elf, bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        if name == ".comment" && sh.sh_size > 0 {
            let start = sh.sh_offset as usize;
            let end = start.saturating_add(sh.sh_size as usize).min(bytes.len());
            if start < end {
                for raw in bytes[start..end].split(|&b| b == 0) {
                    let s = String::from_utf8_lossy(raw).trim().to_string();
                    if !s.is_empty() && s.is_ascii() {
                        out.push(s);
                    }
                }
            }
        }
    }
    out.truncate(16);
    out
}

fn scan_embedded_tls_markers(bytes: &[u8]) -> Vec<String> {
    const NEEDLES: &[&[u8]] = &[
        b"Cronet/",
        b"Chrome/",
        b"BoringSSL",
        b"OpenSSL ",
        b"Conscrypt",
        b"ttboringssl",
        b"sscronet",
        b"metasec",
    ];
    let mut found = Vec::new();
    for needle in NEEDLES {
        if let Some(pos) = bytes.windows(needle.len()).position(|w| w == *needle) {
            let end = (pos + 48).min(bytes.len());
            let slice = &bytes[pos..end];
            let len = slice
                .iter()
                .position(|&b| !(0x20..=0x7e).contains(&b))
                .unwrap_or(slice.len());
            let text = String::from_utf8_lossy(&slice[..len]).trim().to_string();
            if !text.is_empty() {
                found.push(text);
            }
        }
    }
    found
}

fn classify_tls_stack(
    library_name: &str,
    soname: Option<&str>,
    dt_needed: &[String],
    symbols: &SymbolClassificationSummary,
    markers: &[String],
) -> TlsStackFingerprint {
    let mut provenance: Vec<EvidenceProvenance> = Vec::new();
    let lower_name = library_name.to_ascii_lowercase();
    let lower_soname = soname.unwrap_or("").to_ascii_lowercase();
    let all_syms: Vec<&str> = symbols
        .exported_tls_symbols
        .iter()
        .chain(symbols.imported_tls_symbols.iter())
        .map(|s| s.as_str())
        .collect();

    let mut cronet_score = 0.0f32;
    let mut boring_score = 0.0f32;
    let mut openssl_score = 0.0f32;
    let mut conscrypt_score = 0.0f32;
    let mut custom_score = 0.0f32;

    if lower_name.contains("cronet") || lower_soname.contains("cronet") {
        cronet_score += 0.45;
        provenance.push(EvidenceProvenance {
            source: "ELF_IDENTITY".to_string(),
            observation: format!("Nama/SONAME library merujuk Cronet ('{}')", library_name),
            weight: 0.45,
        });
    }
    if markers.iter().any(|m| m.starts_with("Cronet/") || m.starts_with("Chrome/")) {
        cronet_score += 0.40;
        provenance.push(EvidenceProvenance {
            source: "EMBEDDED_STRING".to_string(),
            observation: "Marker versi Cronet/Chrome ditemukan di binary".to_string(),
            weight: 0.40,
        });
    }
    if all_syms.iter().any(|s| s.starts_with("Cronet_")) {
        cronet_score += 0.25;
        provenance.push(EvidenceProvenance {
            source: "DYNAMIC_SYMBOLS".to_string(),
            observation: "Simbol Cronet_* terdeteksi pada tabel simbol dinamis".to_string(),
            weight: 0.25,
        });
    }

    if lower_name.contains("boringssl")
        || lower_soname.contains("boringssl")
        || markers.iter().any(|m| m.contains("BoringSSL"))
    {
        boring_score += 0.50;
        provenance.push(EvidenceProvenance {
            source: "EMBEDDED_STRING".to_string(),
            observation: "Identitas atau marker BoringSSL ditemukan".to_string(),
            weight: 0.50,
        });
    }
    if all_syms
        .iter()
        .any(|s| *s == "SSL_CTX_set_custom_verify" || *s == "SSL_set_custom_verify")
    {
        boring_score += 0.35;
        provenance.push(EvidenceProvenance {
            source: "DYNAMIC_SYMBOLS".to_string(),
            observation: "Simbol khas BoringSSL (SSL_CTX_set_custom_verify) ditemukan".to_string(),
            weight: 0.35,
        });
    }

    if markers.iter().any(|m| m.contains("OpenSSL ")) {
        openssl_score += 0.55;
        provenance.push(EvidenceProvenance {
            source: "EMBEDDED_STRING".to_string(),
            observation: "Marker string OpenSSL ditemukan".to_string(),
            weight: 0.55,
        });
    } else if (lower_name == "libssl.so" || lower_name == "libcrypto.so")
        && all_syms.iter().any(|s| s.starts_with("SSL_") || s.starts_with("EVP_"))
    {
        openssl_score += 0.45;
        provenance.push(EvidenceProvenance {
            source: "DYNAMIC_SYMBOLS".to_string(),
            observation: "Simbol SSL_/EVP_ pada libssl/libcrypto".to_string(),
            weight: 0.45,
        });
    }

    if lower_name.contains("conscrypt")
        || markers.iter().any(|m| m.contains("Conscrypt"))
        || all_syms.iter().any(|s| s.to_ascii_lowercase().contains("conscrypt"))
    {
        conscrypt_score += 0.65;
        provenance.push(EvidenceProvenance {
            source: "CONSCRYPT_EVIDENCE".to_string(),
            observation: "Marker atau simbol Android Conscrypt ditemukan".to_string(),
            weight: 0.65,
        });
    }

    if lower_name.contains("metasec") || lower_name.contains("ttcrypto") {
        custom_score += 0.55;
        provenance.push(EvidenceProvenance {
            source: "CUSTOM_MODULE".to_string(),
            observation: format!("Modul kustom/vendor terdeteksi ('{}')", library_name),
            weight: 0.55,
        });
    } else if dt_needed.iter().any(|d| d.contains("ttboringssl") || d.contains("ttcrypto")) {
        custom_score += 0.30;
        provenance.push(EvidenceProvenance {
            source: "DT_NEEDED".to_string(),
            observation: "Ketergantungan DT_NEEDED ke library kustom ttboringssl/ttcrypto".to_string(),
            weight: 0.30,
        });
    }

    let candidates = [
        (TlsStackClass::Cronet, cronet_score),
        (TlsStackClass::BoringSsl, boring_score),
        (TlsStackClass::OpenSsl, openssl_score),
        (TlsStackClass::AndroidConscrypt, conscrypt_score),
        (TlsStackClass::CustomTls, custom_score),
    ];
    let (best_class, best_score) = candidates
        .into_iter()
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .unwrap_or((TlsStackClass::Unknown, 0.0));

    let clamped = best_score.clamp(0.0, 0.99);
    let (classification, confidence_score, confidence_label) = if clamped < 0.25 {
        (TlsStackClass::Unknown, 0.0, "UNKNOWN".to_string())
    } else if clamped >= 0.75 {
        (best_class, clamped, "HIGH".to_string())
    } else if clamped >= 0.45 {
        (best_class, clamped, "MEDIUM".to_string())
    } else {
        (best_class, clamped, "LOW".to_string())
    };

    TlsStackFingerprint {
        classification,
        confidence_score,
        confidence_label,
        provenance,
        pinning_inferred_from_symbols: false,
        pinning_note:
            "Kehadiran simbol verifikasi TLS tidak menyimpulkan certificate pinning aktif tanpa bukti runtime."
                .to_string(),
    }
}

/// Menganalisis berkas `.so` dari disk secara read-only untuk Phase 5.
pub fn deep_analyze_elf_file(path: &Path) -> Result<DeepElfAnalysis, VtiError> {
    let bytes = std::fs::read(path).map_err(|e| VtiError::from_io(&path.display().to_string(), e))?;
    if bytes.len() > MAX_ANALYSIS_BYTES {
        return Err(VtiError::InvalidInput(format!(
            "Ukuran berkas {} ({} byte) melebihi batas analisis {} byte",
            path.display(),
            bytes.len(),
            MAX_ANALYSIS_BYTES
        )));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown.so");
    deep_analyze_elf_bytes(name, Some(&path.display().to_string()), &bytes)
}

/// Analisis ELF mendalam dari buffer byte (deterministik, cocok untuk unit test).
pub fn deep_analyze_elf_bytes(
    library_name: &str,
    file_path: Option<&str>,
    bytes: &[u8],
) -> Result<DeepElfAnalysis, VtiError> {
    let elf =
        Elf::parse(bytes).map_err(|e| VtiError::Parse(format!("Gagal mem-parsing ELF: {}", e)))?;

    let sha256 = format!("{:x}", Sha256::digest(bytes));
    let build_id = extract_gnu_build_id(&elf, bytes);
    let soname = elf.soname.map(|s| s.to_string());
    let dt_needed: Vec<String> = elf.libraries.iter().take(64).map(|s| s.to_string()).collect();
    let rpath: Vec<String> = elf.rpaths.iter().map(|s| s.to_string()).collect();
    let runpath: Vec<String> = elf.runpaths.iter().map(|s| s.to_string()).collect();

    let elf_header = ElfHeaderSummary {
        elf_class: if elf.is_64 { "ELF64" } else { "ELF32" }.to_string(),
        endianness: if elf.little_endian { "LITTLE_ENDIAN" } else { "BIG_ENDIAN" }.to_string(),
        machine: header::machine_to_str(elf.header.e_machine).to_string(),
        elf_type: header::et_to_str(elf.header.e_type).to_string(),
        is_pie: elf.header.e_type == header::ET_DYN,
        entry_point: (elf.header.e_entry != 0).then_some(elf.header.e_entry),
        program_header_count: elf.program_headers.len(),
        section_header_count: elf.section_headers.len(),
    };

    let program_headers: Vec<ProgramHeaderItem> = elf
        .program_headers
        .iter()
        .take(32)
        .map(|ph| ProgramHeaderItem {
            p_type: program_header::pt_to_str(ph.p_type).to_string(),
            flags: format_ph_flags(ph.p_flags),
            offset: ph.p_offset,
            vaddr: ph.p_vaddr,
            filesz: ph.p_filesz,
            memsz: ph.p_memsz,
            align: ph.p_align,
        })
        .collect();

    let sections: Vec<SectionInventoryItem> = elf
        .section_headers
        .iter()
        .take(64)
        .map(|sh| SectionInventoryItem {
            name: elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string(),
            sh_type: section_header::sht_to_str(sh.sh_type).to_string(),
            flags: sh.sh_flags,
            addr: sh.sh_addr,
            offset: sh.sh_offset,
            size: sh.sh_size,
        })
        .collect();

    let mut imported_count = 0usize;
    let mut exported_count = 0usize;
    let mut imported_tls = Vec::new();
    let mut exported_tls = Vec::new();
    let mut imported_sample = Vec::new();
    let mut exported_sample = Vec::new();

    for sym in elf.dynsyms.iter() {
        let name = elf.dynstrtab.get_at(sym.st_name).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        if sym.is_import() || sym.st_value == 0 {
            imported_count += 1;
            if is_tls_related_symbol(name) && imported_tls.len() < 48 {
                imported_tls.push(name.to_string());
            } else if imported_sample.len() < 32 {
                imported_sample.push(name.to_string());
            }
        } else {
            exported_count += 1;
            if is_tls_related_symbol(name) && exported_tls.len() < 48 {
                exported_tls.push(name.to_string());
            } else if exported_sample.len() < 32 {
                exported_sample.push(name.to_string());
            }
        }
    }

    imported_tls.sort();
    imported_tls.dedup();
    exported_tls.sort();
    exported_tls.dedup();

    let symbols = SymbolClassificationSummary {
        total_dynsyms: elf.dynsyms.len(),
        imported_count,
        exported_count,
        imported_tls_symbols: imported_tls,
        exported_tls_symbols: exported_tls,
        imported_sample,
        exported_sample,
    };

    let mut sample_reloc_symbols = Vec::new();
    for reloc in elf.pltrelocs.iter().chain(elf.dynrelas.iter()) {
        if let Some(sym) = elf.dynsyms.get(reloc.r_sym) {
            if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                if !name.is_empty() && sample_reloc_symbols.len() < 32 {
                    sample_reloc_symbols.push(name.to_string());
                }
            }
        }
    }
    sample_reloc_symbols.sort();
    sample_reloc_symbols.dedup();

    let relocations = RelocationInventory {
        plt_reloc_count: elf.pltrelocs.len(),
        dyn_reloc_count: elf.dynrelas.len(),
        relr_reloc_count: elf.dynrels.len(),
        sample_reloc_symbols,
    };

    let compiler_metadata = extract_comment_metadata(&elf, bytes);
    let embedded_markers = scan_embedded_tls_markers(bytes);
    let tls_fingerprint =
        classify_tls_stack(library_name, soname.as_deref(), &dt_needed, &symbols, &embedded_markers);

    Ok(DeepElfAnalysis {
        library_name: library_name.to_string(),
        file_path: file_path.map(|s| s.to_string()),
        file_size_bytes: bytes.len() as u64,
        sha256,
        build_id,
        soname,
        dt_needed,
        rpath,
        runpath,
        compiler_metadata,
        embedded_markers,
        elf_header,
        program_headers,
        sections,
        symbols,
        relocations,
        tls_fingerprint,
    })
}
