# Hasil CI & Version Bump Phase 2A (`PHASE_2A_CI_RESULTS.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2A — Authorized Commit, Version Bump & GitHub CI

---

## 1. Informasi Version Bump (`android/app/build.gradle.kts`)
- **Versi Sebelumnya**: `versionCode = 1`, `versionName = "0.1.0"`
- **Versi Baru**: `versionCode = 2`, `versionName = "0.2.0"`

## 2. Git Commit & Push
- **Commit Message**: `Phase 2A: adaptive maps scanner, completeness metadata, and Compose UI integration`
- **Local Commit SHA**: `986d532606a0f5b67026195173e386ff5173b9ed`
- **Remote Commit SHA (`origin main`)**: `986d532606a0f5b67026195173e386ff5173b9ed` (cocok)
- **Push Result**: **PASS** (`cd2d01f..986d532 main -> main`)

## 3. Hasil Validasi Pra-Commit & Eksekusi GitHub Actions
- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS**
- `cargo test --workspace`: **PASS** (`20 passed, 0 failed`)
- **GitHub Actions Run ID**: `49214126432`
- **URL Run**: `https://github.com/ngewa/vphoneos-tls-inspector/actions/runs/49214126432`
- **Job Status**: `Build ARM64 Rust Core, CLI, JNI & Android Debug APK` (`ID 151400466002`) — **PASS** (`1m48s`)

## 4. Verifikasi Artefak APK (`artifacts/vti-inspector-debug.apk`)
Bundle `vphoneos-tls-inspector-phase1b` diunduh ke `artifacts/` dan diverifikasi:
- **Ukuran File APK**: `16007539` bytes
- **SHA-256 APK**: `07586840c69aa35520cefa3cc40f15767c617e31919712bfe995b53b7db43c68` (`sha256sum -c SHA256SUMS.txt` -> `OK`)
- **Package Name**: `com.vphoneos.tlsinspector`
- **`versionCode`**: `2`
- **`versionName`**: `0.2.0`
- **Supported ABI**: `arm64-v8a` (`native-code: 'arm64-v8a'`)
- **Kehadiran JNI Library**: `lib/arm64-v8a/libvti_android.so` (`396696` bytes, SHA-256: `802f01086da037c00695de77f3ac9a614899b9a12f9c3cc4f51851922db395a1`)
- **CLI Binary (`artifacts/vti`)**: `585920` bytes, SHA-256: `194f98a3d42824cff8163f823a4de588c78b215bfef0e93646d9d8b7bb74f6d1`

## 5. Instruksi Instalasi & Validasi Runtime VPhoneOS (Menunggu Otorisasi)
*(Target aplikasi `com.worldance.drama` tidak dimodifikasi.)*
```sh
adb -s 127.0.0.1:6556 uninstall com.vphoneos.tlsinspector
adb -s 127.0.0.1:6556 install /storage/emulated/0/MT2/apks/vphoneos-tls-inspector/artifacts/vti-inspector-debug.apk
adb -s 127.0.0.1:6556 shell am start -W -n com.vphoneos.tlsinspector/.MainActivity
```
- **Sisa Validasi**: Instalasi & uji runtime GUI untuk build `v0.2.0` (`versionCode=2`) di VPhoneOS `127.0.0.1:6556`.
