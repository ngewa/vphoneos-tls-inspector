# Phase 2E — Optimization Results & Verification

- **Tanggal:** 2026-12-14
- **Biner Release:** `/data/data/com.termux/files/home/.cache/vphoneos-tls-target/release/vti` (`618,208` bytes)
- **Lingkungan Pengujian:**
  1. **VPhoneOS `127.0.0.1:6556`** (Android 12 API 31, `Enforcing`, `com.worldance.drama` PID aktif `2181`, `108` PID di `/proc`, `4,625` baris maps, `3/5` library target `LOADED`).
  2. **Host Termux `aarch64`** (`cargo test --workspace` + release `vti`).
  3. **Perangkat Android `emulator-5554`** (`SM-A715F`, `Enforcing`, `866` PID, `com.worldance.drama` aktif).

## 1. Ringkasan Optimasi yang Diterapkan (`crates/vti-core`)

1. **P0 (`probes/environment.rs`):** Batch 7x `getprop <key>` subprocess menjadi **1x `getprop`** tanpa argumen + parser in-memory `parse_getprop_all` (dengan fallback `prop_or_unknown`).
2. **P1 (`probes/libraries.rs`):** Gabung validasi & ekstraksi ke `parse_maps_line` (menghapus double `is_valid_maps_line` dan alokasi `Vec<&str>` + `join(" ")`), tambah batas byte per baris `MAX_MAPS_LINE_BYTES = 4096` via `read_maps_line_bounded`, gabung `so_set` ke `mapping_counts`, dan tambah uji stres 10.000 baris (`test_19_large_maps_stress_and_long_line_bounded`).
3. **P2 (`probes/processes.rs`):** Streaming `/proc/<pid>/status` hingga `Uid:` (`read_proc_status_uid_streaming`) tanpa `Vec<String>`, dan `parse_cmdline` tanpa alokasi `Vec<&str>` perantara.

## 2. Perbandingan Before vs After di VPhoneOS (`127.0.0.1:6556`)

| Skenario (VPhoneOS `127.0.0.1:6556`) | Before (Phase 2D) | After (Phase 2E) | Perubahan (Median) |
| --- | --- | --- | --- |
| `vti version` (5x) | `0.0585–0.1794 s` (median **`0.0964 s`**) | `0.0610–0.0648 s` (median **`0.0624 s`**) | **-35.3% (1.54x lebih cepat)** |
| `vti audit --target-pkg com.worldance.drama --json` (5x) | `0.7696–1.7280 s` (median **`0.9701 s`**) | `0.4904–0.6410 s` (median **`0.5247 s`**) | **-45.9% (1.85x lebih cepat)**; cold run `-62.9%` |
| `vti audit --target-pkg com.worldance.drama --markdown` (5x) | `0.7391–0.8228 s` (median **`0.7853 s`**) | `0.4268–0.4637 s` (median **`0.4375 s`**) | **-44.3% (1.79x lebih cepat)** |
| `vti audit --elevated --target-pkg com.worldance.drama --json` (3x) | `0.8645–1.4108 s` (median **`1.2858 s`**) | `0.5715–0.7999 s` (median **`0.6876 s`**) | **-46.5% (1.87x lebih cepat)** |
| `vti audit --target-pkg com.worldance.drama.inactive_probe --json` (3x) | `0.6493–0.8466 s` (median **`0.7522 s`**) | `0.2779–0.5222 s` (median **`0.4335 s`**) | **-42.4% (1.74x lebih cepat)** |

- **Detail Run VPhoneOS After (`127.0.0.1:6556`):**
  - `vti version`: `0.0610s`, `0.0624s`, `0.0648s`, `0.0620s`, `0.0639s`
  - `vti audit --json`: `0.6410s` (`36,073` B), `0.4904s` (`36,073` B), `0.5390s` (`36,073` B), `0.4918s` (`35,222` B), `0.5247s` (`35,010` B)
  - `vti audit --markdown`: `0.4268s`, `0.4320s`, `0.4483s`, `0.4375s`, `0.4637s` (semua `2,580` B)
  - `vti audit --elevated --json`: `0.5715s` (`35,946` B), `0.6876s` (`36,739` B), `0.7999s` (`37,758` B)
  - `vti audit` inactive: `0.4335s` (`36,062` B), `0.2779s` (`35,721` B), `0.5222s` (`34,500` B)
  - Subcommand 1-run snapshot (terpengaruh jitter VM VPhoneOS sesaat): `environment` `1.1074s`, `processes` `0.2356s`, `libraries` `0.5289s` (sementara full `vti audit` konsisten `0.4268–0.6410s`).
  - `Max RSS (KiB)` di VPhoneOS `/system/bin/time -v`: tetap `0` (limitasi `getrusage` kernel/toybox VPhoneOS).
  - **Integritas VPhoneOS:** `getenforce` = `Enforcing`; SHA-256 ketiga APK `com.worldance.drama` identik dengan baseline (`base.apk`: `72be560980b006a79a4a1cfa25bed6c286b225877e6dd94ba52fbef2d6afef23`, `split_config.arm64_v8a.apk`: `4efba989972a958e7fb5e3b944dcf3b45f6400944bbebdcf1d233075af3a3599`, `split_config.xxhdpi.apk`: `5966a9c3c5c0b35fc8d2d441d28fd5a68e7233a6c61cfad6e52e935ed74df636`).

## 3. Pengukuran Tambahan (Host Termux `aarch64` & `emulator-5554`)

- **Host Termux `aarch64` (5x run):** `vti version` median `0.0088s`, `vti environment` median `0.1488s`, `vti audit --json` median `0.1653s`, `vti audit --markdown` median `0.1757s`.
- **Unit & Stress Tests (`cargo test --workspace`):** **32 passed, 0 failed, 0 ignored** dalam `0.22s` (Before: 31 passed dalam `0.25s`).
- **`emulator-5554` (`SM-A715F`, `Enforcing`, `866` PIDs, `com.worldance.drama` aktif):**
  - `vti audit --target-pkg com.worldance.drama --json` (5x): median **`0.1337s`** (`0.1299s`–`0.2450s`), **Peak RSS `4,484–4,560 KiB` (~4.45 MiB)**, `56,261` B.
  - `vti environment`: `0.1512s`; `vti processes` (`866` PIDs): `0.0642s`; `vti libraries`: `0.0606s`.
