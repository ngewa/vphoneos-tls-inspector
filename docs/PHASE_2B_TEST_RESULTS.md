# Hasil Pengujian Phase 2B (`PHASE_2B_TEST_RESULTS.md`)

**Proyek:** `vphoneos-tls-inspector`  
**Fase:** Phase 2B — Process & Permission Reliability  
**Target Build:** `CARGO_TARGET_DIR=/data/data/com.termux/files/home/.cache/vphoneos-tls-target`  
**Mode:** Strictly Read-Only

---

## 1. Ringkasan Verifikasi Statis & Unit Test

| Perintah | Status | Detail Hasil |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | **PASS** | Exit code `0`, tidak ada penyimpangan format. |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Exit code `0`, `0` warning di seluruh workspace (`vti-core`, `vti-cli`, `vti-android`). |
| `cargo test --workspace` | **PASS** | Total **26 passed; 0 failed; 0 ignored** (seluruhnya di `vti-core`; `0` test di `vti-cli`, `0` test di `vti-android`, `0` doc-test). |
| `cargo build --release --package vti-cli` | **PASS** | Exit code `0` (`34.51s`), menghasilkan biner `/data/data/com.termux/files/home/.cache/vphoneos-tls-target/release/vti` (`592600` bytes). |

---

## 2. Daftar Unit Test `vti-core` (26/26 PASS)

1. `engine::tests::test_standard_elevated_classification_consistency` — **ok**
2. `engine::tests::test_json_and_markdown_serialization` — **ok**
3. `engine::tests::test_verdict_aggregation_missing_evidence_not_fail` — **ok**
4. `probes::environment::tests::test_environment_parsing` — **ok**
5. `probes::libraries::tests::test_01_mapping_found_in_first_chunk` — **ok**
6. `probes::libraries::tests::test_02_mapping_found_after_initial_scan_limit` — **ok**
7. `probes::libraries::tests::test_03_complete_eof_no_matching_mapping_gives_not_loaded` — **ok**
8. `probes::libraries::tests::test_04_safety_cap_reached_before_eof_gives_unknown` — **ok**
9. `probes::libraries::tests::test_05_permission_denied` — **ok**
10. `probes::libraries::tests::test_06_process_disappears_during_scanning` — **ok**
11. `probes::libraries::tests::test_07_empty_maps_file` — **ok**
12. `probes::libraries::tests::test_08_malformed_maps_entries` — **ok**
13. `probes::libraries::tests::test_09_adaptive_expansion_reaches_eof` — **ok**
14. `probes::libraries::tests::test_10_adaptive_expansion_reaches_safety_cap` — **ok**
15. `probes::libraries::tests::test_11_process_identity_mismatch` — **ok**
16. `probes::libraries::tests::test_12_legacy_classify_target_status_preserved` — **ok**
17. `probes::libraries::tests::test_13_pid_reuse_guard_invalidates_mappings` — **ok**
18. `probes::libraries::tests::test_14_process_disappears_before_post_check` — **ok**
19. `probes::processes::tests::test_parse_proc_stat_start_time_handles_spaces_and_parens` — **ok**
20. `probes::processes::tests::test_classify_process_discovery_all_states` — **ok**
21. `probes::processes::tests::test_process_cmdline_and_cancel` — **ok**
22. `probes::root::tests::test_root_capability_all_states` — **ok**
23. `probes::root::tests::test_root_classification` — **ok**
24. `probes::selinux::tests::test_selinux_classification` — **ok**
25. `sys::tests::test_cancel_token` — **ok**
26. `sys::tests::test_classify_io_error_and_observe_missing_file` — **ok**

---

## 3. Kesimpulan QA Statis

Seluruh gerbang kualitas Rust (`fmt`, `clippy -D warnings`, `test`, dan `build --release`) lulus tanpa error maupun warning, dan seluruh skenario baru Phase 2B (deteksi *PID reuse* melalui field ke-22 `/proc/<pid>/stat`, klasifikasi `ProcessDiscoveryStatus`, `ObserverAccessStatus`, serta `RootCapabilityStatus`) terverifikasi deterministik.
