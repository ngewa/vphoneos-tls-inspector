# Phase 2E — Pre-Implementation Performance & Reliability Audit

- **Target Repo:** `/storage/emulated/0/MT2/apks/vphoneos-tls-inspector`
- **Baseline Phase:** Phase 2D (`PHASE_2C_READ_ONLY` report tag, `vti` binary `614,440` bytes)
- **Postur:** Strictly read-only diagnostic inspector; tidak ada modifikasi source code pada tahap audit ini.

## 1. Ringkasan Temuan Utama (Hotspots)

Berdasarkan inspeksi kode `crates/vti-core/src/probes/{environment.rs,processes.rs,libraries.rs}` dan `crates/vti-core/src/engine.rs` serta profiling langsung di VPhoneOS (`127.0.0.1:6556`):

### A. Bottleneck Terbesar: `probes/environment.rs` (~848 ms dari total ~950–1040 ms)
- `environment::collect()` memanggil `prop_or_unknown(...)` sebanyak **7 kali** (`ro.build.version.sdk`, `ro.build.version.release`, `ro.product.manufacturer`, `ro.product.model`, `ro.build.fingerprint`, `ro.product.cpu.abi`, `ro.product.cpu.abilist`), yang masing-masing melakukan `Command::new("getprop")` (7 subprocess spawn) ditambah 1 subprocess `df -k` (total **8 subprocess spawn**).
- Di VPhoneOS, `vti environment` saja memakan **0.848 s**, yang menyumbang **~80–90%** dari total waktu eksekusi `vti audit` (`0.770–1.042 s` warm)!
- **Rekomendasi P0:** Ganti 7 pemanggilan `getprop <key>` menjadi **1 kali** `getprop` tanpa argumen (atau baca `/system/build.prop` jika tersedia, dengan fallback `getprop`), lalu parse key-value dalam memori. Ini diperkirakan memangkas ~600–700 ms dari setiap `vti audit` / `vti environment`.

### B. Alokasi & Parsing Berulang di `probes/libraries.rs` (`vti libraries`: ~349 ms)
1. **Validasi baris ganda pada hot loop (`scan_maps_reader`, baris 254 & 256):**
   - `scan_maps_reader` memanggil `is_valid_maps_line(trimmed)` pada setiap baris, lalu memanggil `extract_so_mapping_from_line(trimmed)` yang kembali memanggil `is_valid_maps_line(trimmed)` untuk setiap baris `.so` / `(deleted)`.
2. **Alokasi per-baris di `extract_so_mapping_from_line` (baris 114–117):**
   - Memanggil `trimmed.split_whitespace().collect::<Vec<&str>>()` dan `parts[5..].join(" ")` lalu `normalize_so_path(&raw_path)` yang mengalokasikan `Vec` + 2 `String` per baris `.so`.
   - Dapat dioptimalkan dengan iterasi `split_whitespace()` hingga kolom ke-6 dan slicing sisa string tanpa `Vec<&str>` (zero-alloc path slice sebelum normalisasi, dan hanya alokasi jika `//` perlu dinormalisasi).
3. **Redundansi `so_set` vs `mapping_counts` & `clone()` berulang (baris 215–216, 256–261):**
   - `so_set: BTreeSet<String>` menduplikasi key yang sudah ada di `mapping_counts: BTreeMap<String, usize>`.
   - `mapping_counts.entry(so.clone()).or_insert(0)` melakukan `String::clone()` pada setiap segmen mapping (mis. `libc.so` yang memiliki 24 segmen melakukan 24x clone). Menggunakan `if let Some(c) = mapping_counts.get_mut(&so)` lebih dulu menghindari clone pada segmen berulang.
4. **Agregasi seluruh `.so` sebelum filter target (`collect_with_targets`, baris 575–634):**
   - `collect_with_targets` memproses **semua** `.so` unik dari `/proc/<pid>/maps` (ratusan library sistem) ke dalam `mapped_by_lib_name` (lengkap dengan `detect_abi_from_path` yang mengalokasikan `to_ascii_lowercase()`, `BTreeSet`, dan `ProcessLibraryAttribution`), padahal baris 662–663 hanya memeriksa `effective_targets` (default 5 library).
   - **Rekomendasi P1:** Filter nama file `.so` terhadap `effective_targets` (setelah `rfind('/')`) **sebelum** mengalokasikan `AggregatedLibEvidence` dan menjalankan `detect_abi_from_path`.
5. **Batas panjang per-baris di `scan_maps_reader` (baris 223):**
   - `reader.read_line(&mut buf)` tidak memiliki batas byte per-baris; baris korup tanpa `\n` secara teoretis dapat tumbuh tanpa batas. Disarankan pembacaan baris dengan batas aman per-baris (mis. 8 KiB).

### C. Pembacaan `/proc` di `probes/processes.rs` (`vti processes`: ~140 ms)
1. **`parse_cmdline` (baris 18–30):**
   - Mengalokasikan `Vec<&str>` dan `String` penuh dari `raw.split('\0')` sebelum memotong dengan `.chars().take(160)`. Dapat dibangun langsung ke satu `String` dengan kapasitas terbatas 160 karakter.
2. **Pembacaan `status` (baris 243–247):**
   - `observe_lines_bounded(&base.join("status"), 32, true)` mengalokasikan `Vec<String>` hingga 32 baris per proses (hingga `max_procs = 256`), padahal hanya baris `Uid:` yang dibutuhkan. Pembacaan streaming hingga `Uid:` ditemukan menghindari alokasi `Vec<String>`.
3. **Iterasi penuh `/proc` setelah `processes.len() >= max_procs`:**
   - Tetap membuka `cmdline` (dan `comm` jika kosong) untuk menghitung `accessible_count` / `permission_denied_count` secara akurat. Perilaku ini disengaja untuk akurasi statistik Phase 2B dan sudah dibatasi `512 B` / `128 B`.

### D. Observasi Lapisan Android UI (Non-`vti-core`)
- Seperti dicatat pada audit `android-ui` (#8/#10), `InspectorViewModel.kt::startAuditScan` memanggil `nativeRunAudit` lalu `nativeExportMarkdown`, yang menjalankan `run_audit` dua kali berturut-turut. Optimasi sisi JNI/Kotlin (opsional di luar `vti-core`) dapat mengekspor Markdown dari JSON/state yang sudah ada.
