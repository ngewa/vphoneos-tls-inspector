# Arsitektur VPhoneOS TLS Inspector (Phase 3 — Dual-Mode)

## Gambaran Umum

Seluruh logika diagnostik, model data, mesin verdict, dan serialisasi laporan terpusat di **`vti-core`**. Baik CLI (`vti`) maupun aplikasi Android Jetpack Compose (`MainActivity` + `InspectorViewModel`) memanggil inti yang sama tanpa duplikasi logika.

```
+-----------------------------------+      +------------------------------------+
|        vti-cli (bin: vti)         |      |   Android GUI (Jetpack Compose)    |
|  clap CLI + stdout/file exporter  |      |  8 Layar Material 3 + ViewModel    |
+-----------------+-----------------+      +-----------------+------------------+
                  |                                          | (JNI)
                  |                                +---------v----------+
                  |                                |    vti-android     |
                  |                                | libvti_android.so  |
                  |                                +---------+----------+
                  |                                          |
                  +--------------------+---------------------+
                                       |
                             +---------v----------+
                             |      vti-core      |
                             | - models & error   |
                             | - engine & verdict |
                             | - probes (5 modul) |
                             | - JSON & Markdown  |
                             +--------------------+
```

## Modul Workspace Rust
1. `crates/vti-core`:
   - `models.rs`: `DiagnosticReport`, `EnvironmentInfo`, `RootInfo`, `SelinuxState`, `ProcessObserverResult`, `LibraryInventoryItem` (`FILE_FOUND`, `MAPPING_OBSERVED`, `LOAD_STATUS_UNKNOWN`, `ACCESS_DENIED`), `Verdict` (`PASS`, `WARN`, `FAIL`, `UNKNOWN`, `SKIPPED`).
   - `probes/`: `environment.rs`, `root.rs`, `selinux.rs`, `processes.rs`, `libraries.rs`.
   - `engine.rs`: Orkestrasi pemindaian dengan `CancelToken`, agregasi verdict (bukti hilang tidak pernah dianggap `FAIL`), serta ekspor JSON (`serde_json`) dan Markdown.
2. `crates/vti-cli`: Antarmuka CLI `vti` (`version`, `environment`, `audit`, `processes`, `libraries`, `report`, `mode`, `patch`, `runtime`).
3. `crates/vti-android`: Library `cdylib` `libvti_android.so` dengan entry point JNI `VtiBridge` (termasuk bridge Phase 3 untuk Patch Engine & Runtime TLS Observer).

## Kebijakan Dua Mode (Phase 3)
- `READ_ONLY` selalu menjadi default; seluruh fitur Phase 1, Phase 2, dan Runtime TLS Observer (Phase 2D) tetap read-only.
- `CONTROLLED_PATCH` hanya aktif dengan otorisasi & konfirmasi eksplisit, terbatas pada konfigurasi dan test fixture milik sendiri (`USER_OWNED_CONFIG` / `AUTHORIZED_TEST_FIXTURE`), serta menolak binary/APK pihak ketiga dan modifikasi verifikasi TLS/pinning. Lihat `docs/PHASE_3_ARCHITECTURE.md` dan `docs/PHASE_3_SECURITY_MODEL.md`.
