# Pre-Implementation Audit — VPhoneOS TLS Inspector (Phases 5–9)

## 1. Baseline Repository Audit (Stage A)

- **Workspace Version**: `0.5.5` (`Cargo.toml`)
- **Android Version**: `versionCode = 24`, `versionName = "1.8.2"` (`android/app/build.gradle.kts`)
- **Baseline Tests**: `cargo test -p vti-core` — **60 passed, 0 failed** (`vti-cli` & `vti-android` compile cleanly).

### Existing Capabilities (Phases 1–4)
1. **Phase 1–2 (`probes/`, `engine.rs`, `models.rs`)**:
   - Read-only Android environment, SELinux, root (`su` opt-in), process discovery (`/proc`), `/proc/<pid>/maps` library inventory, basic ELF header/symbol metadata (`native_analysis.rs`), Frida port/process detection, and Markdown/JSON report export.
2. **Phase 3 (`patch/`)**:
   - Dual-mode (`READ_ONLY` default, `CONTROLLED_PATCH` opt-in with explicit `PatchAuthorization`), target policy guard (forbids `.so`/`.apk`, `/system/`, third-party packages, and TLS verification/pinning keywords), pre-patch SHA-256 conflict detection, backup (`backup.rs`), atomic writes (`executor.rs`), rollback (`rollback.rs`), and sanitized JSONL audit trail (`audit.rs`).
3. **Phase 4 (`probes/runtime_tls.rs`, `frida/`)**:
   - Runtime TLS observer targeting `libsscronet.so`, `libttboringssl.so`, `libttcrypto.so`, `libssl.so`, `libcrypto.so`, `libmetasec_ml.so`, `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` socket correlation, and Frida server manager.

## 2. Gaps Identified for Phases 5–9

| Phase | Gap in Current Baseline | Target Module |
| :--- | :--- | :--- |
| **Phase 5** | `native_analysis.rs` only extracts basic header, `DT_NEEDED`, and a small symbol sample; lacks program headers, section/segment inventory, import/export classification, relocations, `NT_GNU_BUILD_ID`, SHA-256, `.comment` compiler metadata, and provenance-backed TLS stack scoring (`Cronet`, `BoringSSL`, `OpenSSL`, `Conscrypt`, `Custom`, `Unknown`). | `crates/vti-core/src/tls_deep.rs` |
| **Phase 6** | No cross-source correlation engine combining static ELF, runtime `/proc` mappings, runtime TLS observer, Android network/VPN/proxy/DNS/trust-store/Reqable probes into an Evidence Graph with supporting/contradicting/unknown observations. | `crates/vti-core/src/correlation.rs` |
| **Phase 7** | `patch/` handles single-file manual plans; lacks automated diagnostic-driven remediation proposals with `SAFE` / `REVIEW_REQUIRED` / `BLOCKED` risk tiers, preflight audit, dry-run diff preview, post-apply verification, and automatic rollback on verification failure. | `crates/vti-core/src/patch/remediation.rs` |
| **Phase 8** | No before/after verification engine comparing config, CA trust, proxy reachability, DNS resolution, TLS handshake, runtime observer, and connectivity (`PASS`, `PARTIAL_PASS`, `WARN`, `FAIL`, `UNKNOWN`). | `crates/vti-core/src/verification.rs` |
| **Phase 9** | Existing report covers Phase 1–2; lacks unified 15-section Diagnostic Report (JSON + Markdown) and corresponding Android Compose UI screens. | `crates/vti-core/src/report_v2.rs` + Android UI |

## 3. Security & Policy Invariants

- `OperationMode::ReadOnly` remains the strict default on startup.
- Symbol presence (`SSL_CTX_set_custom_verify`, etc.) **never** infers active certificate pinning on its own.
- `UNKNOWN` findings are **never** promoted to `PASS` or `FAIL` without supporting evidence.
- Automated remediation **never** modifies third-party APKs, `.so` binaries, or TLS certificate/pinning verification logic.
- A successful configuration file write **never** implies HTTPS inspection is working (Phase 8 verification required).
