# VPhoneOS TLS Inspector (Phase 1 — Read-Only)

Toolkit diagnostik native Android ARM64 (`aarch64-linux-android`) berbasis **Rust (`vti-core`, `vti-cli`, `vti-android`)** dan **Kotlin Jetpack Compose** untuk menginspeksi lingkungan runtime Android/VPhoneOS, status root opsional, SELinux, proses (`/proc`), serta inventaris metadata library native (`libsscronet.so`, `libttboringssl.so`, `libmetasec_ml.so`, `libpglarmor.so`, `libttmverify.so`) secara **100% read-only**.

## Struktur Proyek

- `crates/vti-core/` — Core diagnostik, model data, verdict engine, serialisasi JSON & Markdown.
- `crates/vti-cli/` — Biner CLI native ARM64 (`vti`).
- `crates/vti-android/` — Bridge JNI (`libvti_android.so`).
- `android/` — Proyek Android Jetpack Compose Material 3 (8 layar berbahasa Indonesia).
- `dist/` — Artefak biner ARM64 hasil build (`dist/vti` dan `dist/libvti_android.so`).
- `docs/PHASE_1_READINESS_AUDIT.md` — Audit kesiapan pra-implementasi.

## Perintah CLI (`vti`)

```sh
vti version
vti environment
vti audit [--json | --markdown] [--elevated] [--target-pkg <PKG>] [--out <PATH>]
vti processes [--max-procs <N>] [--json]
vti libraries [--target-pkg <PKG>] [--max-maps <N>] [--json]
vti report --format json|markdown [--out <PATH>]
```
