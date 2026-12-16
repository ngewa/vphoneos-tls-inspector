# VPhoneOS TLS Inspector (Phase 3 — Dual-Mode)

Toolkit diagnostik native Android ARM64 (`aarch64-linux-android`) berbasis **Rust (`vti-core`, `vti-cli`, `vti-android`)** dan **Kotlin Jetpack Compose** dengan dua mode operasi terpisah:

1. **`READ_ONLY` (Default)** — Menginspeksi lingkungan runtime Android/VPhoneOS, status root opsional, SELinux, proses (`/proc`), inventaris metadata library native, serta **Runtime TLS Observer (Phase 2D)** secara **100% read-only**.
2. **`CONTROLLED_PATCH`** — Mode modifikasi terbatas dengan otorisasi eksplisit, backup tervalidasi SHA-256, atomic write, conflict detection, rollback, dan audit trail JSON, khusus untuk konfigurasi dan test fixture milik sendiri yang diotorisasi.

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
vti mode [--mode read-only|controlled-patch] [--confirm]
vti patch plan --target <PATH> --kind <set-config-key|replace-content|append-line> [options]
vti patch validate --plan <PLAN_JSON> --mode controlled-patch --confirm
vti patch apply --plan <PLAN_JSON> --mode controlled-patch --confirm
vti patch rollback --backup-id <ID>
vti patch history
vti runtime observe [--target-pkg <PKG>] [--lib <SO_NAME>]
```
