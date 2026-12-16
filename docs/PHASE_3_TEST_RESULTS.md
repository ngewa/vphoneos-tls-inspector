# Phase 3 Test & Build Results

Tanggal pengujian: `2026-12-16`
Versi Workspace Rust: `0.3.0` (`Cargo.toml`)
Versi Android: `versionCode = 8`, `versionName = "1.3.0"` (`android/app/build.gradle.kts`)

---

## 1. Unit Test Workspace Rust (`cargo test --workspace`)

Perintah:
```sh
CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target \
  cargo test --workspace --manifest-path /storage/emulated/0/MT2/apks/vphoneos-tls-inspector/Cargo.toml
```

Hasil Teramati (setelah version bump):
- `vti-core`: **50 passed; 0 failed; 0 ignored** (40 test Phase 1/2 + 10 test baru Phase 3).
- `vti-cli`: **0 tests** (kompilasi bersih).
- `vti-android`: **0 tests** (kompilasi bersih).

Cakupan 10 Unit Test Baru Phase 3:
1. `patch::tests::test_default_operation_mode_is_read_only` — **PASS**
2. `patch::tests::test_patch_plan_does_not_modify_target_file` — **PASS**
3. `patch::tests::test_reject_operation_without_authorization_or_read_only` — **PASS**
4. `patch::tests::test_reject_policy_violations_third_party_binary_and_tls_bypass` — **PASS**
5. `patch::tests::test_conflict_detection_when_file_changes_after_plan` — **PASS**
6. `patch::tests::test_hash_mismatch_on_corrupted_backup_blocks_rollback` — **PASS**
7. `patch::tests::test_backup_atomic_write_rollback_and_audit_trail_sanitization` — **PASS**
8. `probes::runtime_tls::tests::test_runtime_observer_reports_unknown_without_assuming_invocation` — **PASS**
9. `probes::runtime_tls::tests::test_parse_proc_net_sockets_correlates_tcp_udp` — **PASS**
10. `probes::runtime_tls::tests::test_classify_tls_stack_variants` — **PASS**

---

## 2. Hasil Build CLI & Android

| Target | Perintah | Status | Catatan Teramati |
| :--- | :--- | :--- | :--- |
| Rust Debug (`vti-core`, `vti-cli`, `vti-android`) | `cargo build --workspace` | **PASS** | Selesai dalam 4.00s; `vti` CLI smoke test (`version`, `mode`, `runtime observe`) PASS. |
| Rust Release (`lto = true`, `codegen-units = 1`) | `cargo build --workspace --release` | **TIMEOUT (>45s)** | Melebihi batas timeout 45s per-command di lingkungan Termux ini; kompilasi penuh release disarankan via CI GitHub Actions atau tanpa batas 45s. |
| Android APK (`assembleDebug`) | `gradle assembleDebug` | **BLOCKED (Not Available Locally)** | `gradle` dan `ANDROID_HOME` (`NO_GRADLE`, `NO_ANDROID_SDK`) tidak tersedia di host Termux; kompilasi APK dijalankan melalui GitHub Actions (`.github/workflows/android-build.yml`). |
