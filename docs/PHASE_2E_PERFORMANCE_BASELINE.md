# Phase 2E — Performance & Stability Baseline

- **Tanggal Pengukuran:** 2026-12-14
- **Perangkat Target:** VPhoneOS Android 12 (API 31, `Enforcing`) via ADB `127.0.0.1:6556`
- **Target App:** `com.worldance.drama` (PID aktif `18558`, `119`–`120` direktori PID di `/proc`)
- **Biner CLI:** `/data/local/tmp/vti` (`614,440` bytes, release build dari source Phase 2D)
- **Alat Ukur:** `/system/bin/time -v` pada VPhoneOS; `cargo test --workspace` dan `resource.getrusage(RUSAGE_CHILDREN)` pada host Termux `aarch64`.

## 1. Hasil Pengukuran Baseline (VPhoneOS `127.0.0.1:6556`)

### A. CLI Startup (`vti version`, 5 run berturut-turut)
| Run | Real Time (s) |
| --- | ---: |
| 1 | 0.061476 |
| 2 | 0.096396 |
| 3 | 0.058518 |
| 4 | 0.179439 |
| 5 | 0.102066 |
| **Min / Median / Max** | **0.0585 s / 0.0964 s / 0.1794 s** |

### B. Full Audit — Active Target JSON, Standard Mode (`vti audit --target-pkg com.worldance.drama --json`, 5 run)
| Run | Real Time (s) | Output Size (bytes) |
| --- | ---: | ---: |
| 1 (cold) | 1.728047 | 37,433 |
| 2 | 0.970142 | 37,433 |
| 3 | 0.769578 | 37,433 |
| 4 | 1.042289 | 37,433 |
| 5 | 0.951978 | 37,433 |
| **Min / Median / Max** | **0.7696 s / 0.9701 s / 1.7280 s** | **37,433 (konsisten 100%)** |

- **Metrik Pemindaian Teramati (dari output JSON):**
  - `total_pid_dirs_seen`: `119`
  - `accessible_count`: `119` (`permission_denied_count`: `0`, `disappeared_count`: `0`)
  - `maps_scan_metadata.scanned_lines`: `4,832` baris (`scan_limit`: `8,192`, `completion`: `EOF`)
  - `libraries`: 2 proses dipindai, 3 dari 5 library target `LOADED` (`libsscronet.so`, `libttboringssl.so`, `libmetasec_ml.so`), 2 `NOT_LOADED`.

### C. Full Audit — Active Target Markdown, Standard Mode (`vti audit --target-pkg com.worldance.drama --markdown`, 5 run)
| Run | Real Time (s) | Output Size (bytes) |
| --- | ---: | ---: |
| 1 | 0.822823 | 2,583 |
| 2 | 0.785007 | 2,583 |
| 3 | 0.739131 | 2,583 |
| 4 | 0.785271 | 2,583 |
| 5 | 0.794415 | 2,583 |
| **Min / Median / Max** | **0.7391 s / 0.7853 s / 0.8228 s** | **2,583 (konsisten 100%)** |

### D. Full Audit — Active Target JSON, Elevated Mode (`vti audit --elevated --target-pkg com.worldance.drama --json`, 3 run)
| Run | Real Time (s) | Output Size (bytes) |
| --- | ---: | ---: |
| 1 | 0.864533 | 37,765 |
| 2 | 1.410772 | 38,644 |
| 3 | 1.285844 | 38,835 |
| **Min / Median / Max** | **0.8645 s / 1.2858 s / 1.4108 s** | **37,765–38,835** |

### E. Full Audit — Inactive Target JSON, Standard Mode (`vti audit --target-pkg com.worldance.drama.inactive_probe --json`, 3 run)
| Run | Real Time (s) | Output Size (bytes) |
| --- | ---: | ---: |
| 1 | 0.752188 | 36,095 |
| 2 | 0.846642 | 35,560 |
| 3 | 0.649281 | 35,560 |
| **Min / Median / Max** | **0.6493 s / 0.7522 s / 0.8466 s** | **35,560–36,095** |

### F. Breakdown Subcommand (`vti <cmd>`, 1 run per subcommand)
| Subcommand | Real Time (s) | Kontribusi Perkiraan |
| --- | ---: | --- |
| `vti environment` | **0.848192** | **~85% waktu audit** (8 subprocess: 7x `getprop` + 1x `df -k`) |
| `vti processes` | **0.139693** | ~14% waktu audit (`119` PID `/proc` scan) |
| `vti libraries --target-pkg com.worldance.drama` | **0.348641** | Mencakup `processes::collect` (~0.14s) + `maps` scan `4,832` baris + SHA-256 3 `.so` (~0.21s) |

## 2. Peak RSS & Unit Test Baseline

- **VPhoneOS `/system/bin/time -v`:** Seluruh metrik `Max RSS (KiB)` dilaporkan `0` oleh kernel/toybox VPhoneOS (keterbatasan `getrusage` di lingkungan VPhoneOS).
- **Host Termux `aarch64` (`resource.getrusage(RUSAGE_CHILDREN)` pada biner release `vti`):**
  - `vti version`: `12,920 KiB` (~12.6 MiB)
  - `vti audit --json`: `12,920 KiB` (~12.6 MiB)
- **Deterministic Unit & Stress Tests (`cargo test --workspace` di Termux):**
  - `vti-core`: **31 passed, 0 failed, 0 ignored** dalam **0.25 s** (`vti-cli`: 0, `vti-android`: 0).

## 3. Rekomendasi Optimasi Berbasis Bukti (Untuk Implementasi Phase 2E)

1. **[P0 — Dampak Terbesar (~600–700 ms)] Batch `getprop` di `probes/environment.rs`:**
   - Ganti 7 pemanggilan `run_readonly_cmd("getprop", &[key])` menjadi 1x `getprop` tanpa argumen dan parse `[key]: [value]` di memori.
2. **[P1 — Alokasi & CPU di `probes/libraries.rs`]:**
   - Filter `.so` terhadap `effective_targets` di `collect_with_targets` sebelum membangun `AggregatedLibEvidence` dan menjalankan `detect_abi_from_path`.
   - Hilangkan pemanggilan ganda `is_valid_maps_line`, hindari `Vec<&str>` + `join(" ")` di `extract_so_mapping_from_line`, gabungkan `so_set` ke `mapping_counts.keys()`, dan tambahkan batas byte per-baris di `scan_maps_reader`.
3. **[P2 — Alokasi di `probes/processes.rs`]:**
   - Stream `/proc/<pid>/status` hingga menemukan `Uid:` tanpa mengalokasikan `Vec<String>` 32 baris.
   - Bangun string `parse_cmdline` langsung hingga 160 karakter tanpa intermediate `Vec<&str>`.
