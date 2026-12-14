# Arsitektur VPhoneOS TLS Inspector (Phase 1 — Read-Only)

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
2. `crates/vti-cli`: Antarmuka CLI `vti` (`version`, `environment`, `audit`, `processes`, `libraries`, `report`).
3. `crates/vti-android`: Library `cdylib` `libvti_android.so` dengan entry point JNI `VtiBridge`.
