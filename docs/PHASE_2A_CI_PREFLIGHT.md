# Preflight CI & Kesiapan Integrasi Android Phase 2A (`PHASE_2A_CI_PREFLIGHT.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Branch:** `main` (berdasarkan commit `439d429`)  
**Mode:** Read-Only Audit Only

---

## 1. Status Repository
- **Staged changes**: Kosong (belum ada `git add`).
- **Modified (10 berkas)**:
  - `android/app/src/main/java/com/vphoneos/tlsinspector/MainActivity.kt`
  - `crates/vti-android/src/lib.rs`
  - `crates/vti-cli/src/main.rs`
  - `crates/vti-core/src/engine.rs`
  - `crates/vti-core/src/models.rs`
  - `crates/vti-core/src/probes/libraries.rs`
  - `crates/vti-core/src/probes/{environment.rs,processes.rs,root.rs,selinux.rs}` (perapian format `cargo fmt --all`)
- **Untracked**:
  - `docs/PHASE_1C_*.md`, `docs/PHASE_1D_*.md`, `docs/PHASE_2A_*.md`
  - `Report/` (`vti_report*.md` hasil ekspor uji lokal di VPhoneOS)

## 2. Verifikasi Ruang Lingkup Phase 2A
Seluruh perubahan kode sumber termasuk dalam ruang lingkup Phase 2A:
- Adaptive `/proc/<pid>/maps` reader (`scan_maps_reader`, `scan_pid_maps_adaptive`).
- Metadata kelengkapan (`MapsScanMetadata`, `ScanCompletion`).
- Klasifikasi berbasis bukti ketat (`LOADED`, `NOT_LOADED`, `UNKNOWN`).
- Integrasi `vti-cli`, `vti-android` (JNI), `MainActivity.kt` (`LibrariesScreen`), serta ekspor JSON & Markdown.
- Tidak ada perubahan di luar ruang lingkup atau modifikasi fitur bypass/Phase 2B.

## 3. Hasil Validasi Lokal
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warning)
- `cargo test --workspace`: **PASS** (**20 passed, 0 failed**)

## 4. Kesiapan CI Android (`.github/workflows/android-build.yml`)
- Workflow mengompilasi `vti-android` (`aarch64-linux-android`) segar dari source terbaru, menghapus dan menyalin ulang `libvti_android.so` ke `android/app/src/main/jniLibs/arm64-v8a/libvti_android.so`, memverifikasi ELF & simbol JNI, menjalankan `gradle --no-daemon --stacktrace assembleDebug` (Gradle 8.7 + AGP 8.5.2 + Temurin JDK 17 + `compileSdk 34`), serta mengunggah `vti-inspector-debug.apk`.
- Catatan: APK Phase 2A **belum** dibangun sampai workflow CI dijalankan setelah otorisasi push.

## 5. Audit Keamanan
- Tidak ada kredensial, PAT, private key, atau keystore pada berkas proyek.
- Tidak ada biner `.so`, `.apk`, `/dist/`, atau `/target/` yang akan ter-commit (terjaga oleh `.gitignore`).
- Tidak ada bypass SSL pinning, Frida, ptrace, maupun modifikasi APK target.

## 6. Blocker yang Teridentifikasi
- Menunggu otorisasi eksplisit untuk `git add`, `git commit`, `git push`, dan eksekusi workflow GitHub Actions agar `vti-inspector-debug.apk` versi Phase 2A dapat dibangun dan diuji di VPhoneOS.

## 7. Berkas yang Dimaksudkan untuk Commit & Pesan Commit
- **Berkas untuk commit**:
  - `crates/vti-core/src/models.rs`
  - `crates/vti-core/src/probes/libraries.rs`
  - `crates/vti-core/src/probes/{environment.rs,processes.rs,root.rs,selinux.rs}`
  - `crates/vti-core/src/engine.rs`
  - `crates/vti-cli/src/main.rs`
  - `crates/vti-android/src/lib.rs`
  - `android/app/src/main/java/com/vphoneos/tlsinspector/MainActivity.kt`
  - `docs/PHASE_1C_*.md`, `docs/PHASE_1D_*.md`, `docs/PHASE_2A_*.md`
  *(Direktori `Report/` dapat dibiarkan lokal atau ditambahkan jika diinginkan sebagai bukti laporan.)*
- **Rekomendasi Pesan Commit**: `Phase 2A: adaptive maps scanner, completeness metadata, and Compose UI integration`

## 8. Verdict Akhir Preflight
**READY** — Seluruh kode, format, clippy, unit test (`20/20`), keamanan, dan konfigurasi CI siap untuk commit, push, dan build APK Phase 2A di GitHub Actions setelah otorisasi diberikan.
