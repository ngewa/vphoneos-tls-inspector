# Phase 10 — Pre-Implementation Audit (`PHASE_10_PRE_IMPLEMENTATION_AUDIT.md`)

## 1. Baseline & Versioning Audit

- **Cargo Workspace (`Cargo.toml`)**: `0.6.0`
- **Android App (`android/app/build.gradle.kts`)**: `versionCode = 27`, `versionName = "1.9.2"`
- **Existing Phases**: Phases 1–9 implemented; `cargo test --workspace` passes (60 `vti-core` unit tests + 4 integration tests).

## 2. Root Cause of `symbol_offset = 0x0` Treated as Found Symbol

In `crates/vti-core/src/probes/runtime_tls.rs` (lines 132–156):
- `elf.dynsyms` contains **both** defined exports (`st_shndx != SHN_UNDEF`, `st_value > 0`) **and** undefined dynamic imports (`st_shndx == SHN_UNDEF`, `st_value == 0`).
- The existing loop matched `name == sym_target` without checking `st_shndx`, `st_value`, `st_info` (`STT_FUNC` / `STT_OBJECT` / `STB_WEAK`), or relocations:
  - `found_offset = Some(0)` caused `static_discovered = true`, `resolved_in_elf = true`, and `runtime_availability = Observed` even when `symbol_offset` was `"0x0"`.
- **Fix**: Classify every symbol into `DEFINED_FUNCTION`, `DEFINED_OBJECT`, `IMPORTED_FUNCTION`, `IMPORTED_OBJECT`, `WEAK_SYMBOL`, `UNDEFINED`, `NOT_FOUND`, or `INVALID_OR_UNRESOLVED` using `st_shndx`, `st_value`, `st_size`, `st_info`, `st_other`, `.dynsym` vs `.symtab`, and relocation tables (`pltrelocs`, `dynrelas`). Never treat `symbol_offset = 0x0` as a valid local function address.

## 3. Difference Between Analyzed ELF Count & Mapped Runtime Modules

- `collect_deep_elf_for_target` (`crates/vti-android/src/lib.rs`) filters `audit.libraries` by `LibraryClassification::Loaded` and silently drops any module whose `primary_path` is `None` or unreadable (`EACCES`).
- `runtime_tls::observe_runtime_tls` emits a `RuntimeTlsModuleObservation` for every target library in the list regardless of whether it is mapped or readable.
- **Fix**: Explicitly track `elf_analyzed_count`, `runtime_modules_mapped_count`, and skipped/unreadable reasons in Phase 10 & Report V3.

## 4. Confidence Dimensions & Epistemic Hygiene

- Current `TlsStackFingerprint` and `CorrelatedFinding` use a single scalar `confidence`.
- **Fix**: Separate confidence into 5 explicit dimensions:
  1. `stack_presence_confidence`
  2. `stack_usage_confidence`
  3. `pinning_evidence_confidence`
  4. `proxy_bypass_evidence_confidence`
  5. `quic_usage_confidence`
- Library or symbol presence never inflates runtime usage or pinning confidence. Pinning is `CONFIRMED` only with direct runtime/validation evidence; otherwise `INFERRED` or `UNKNOWN`.

## 5. Android API & Permission Limitations

- Non-root app processes (`u0_aXXX`) cannot read `/proc/<other_pid>/fd`, `/proc/<other_pid>/maps`, or `/proc/<other_pid>/net` when `hidepid` / SELinux restricts cross-app `/proc` access.
- `logcat -d` from an app process on Android 4.1+ only sees the app's own UID logs unless `READ_LOGS` (privileged/ADB) or optional `su` is explicitly enabled.
- `/data/misc/user/0/cacerts-added` may be unreadable without elevated access; missing evidence must remain `UNKNOWN`, never promoted to `PASS` or `FAIL`.
