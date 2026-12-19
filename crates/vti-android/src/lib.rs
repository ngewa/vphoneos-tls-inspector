//! Bridge JNI Android (`libvti_android.so`) yang memanggil `vti-core` secara langsung.

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use vti_core::correlation::{collect_network_diagnostics_snapshot, correlate_evidence};
use vti_core::engine::{report_to_json, report_to_markdown, run_audit, TOOL_NAME, TOOL_VERSION};
use vti_core::frida::{
    collect_frida_diagnostics, discover_latest_frida_release, download_and_prepare_official_frida,
    download_frida_artifact, get_frida_status, install_frida_binary, parse_github_release_json,
    parse_optional_devkit_json, prepare_downloaded_frida_artifact, read_frida_logs,
    restart_frida_server, start_frida_server, stop_frida_server, FridaPaths, FRIDA_INSTALL_DIR,
};
use vti_core::frida_client::{
    build_diagnostic_report_v4, render_diagnostic_report_v4_markdown,
    validate_agent_script_readonly, EvidencePipeline, FridaAttachSession, FridaClientConfig,
    FridaDbusClient, FridaServerInfo, READONLY_DIAGNOSTIC_AGENT_JS,
};
use vti_core::models::{
    OperationMode, PatchAuthorization, PatchOperation, PatchOperationKind, PatchPlan,
    PatchTargetOwnership, PermissionMode, ScanConfig,
};
use vti_core::patch::{
    append_audit_entry, apply_patch_plan, config_key_operation, create_patch_plan,
    create_remediation_proposal, execute_remediation_proposal, list_backups, read_audit_history,
    rollback_from_backup, validate_patch_plan, RemediationTargetCategory,
};
use vti_core::phase10::{
    build_diagnostic_report_v3, collect_sanitized_tls_logcat, observe_process_sockets,
    render_diagnostic_report_v3_markdown, BaselineValidation, BrowserControlValidation,
    ReqableActiveValidation, ReqableValidationMatrix, TargetAppValidation, TriStateEvidence,
};
use vti_core::probes::{environment, net_processes, runtime_tls};
use vti_core::report_v2::{
    build_diagnostic_report_v2, render_diagnostic_report_v2_markdown, RollbackSummaryInfo,
};
use vti_core::sys::{now_epoch_secs, CancelToken};
use vti_core::tls_deep::{deep_analyze_elf_file, PHASE5_TARGET_LIBRARIES};
use vti_core::verification::verify_post_remediation;

static ACTIVE_CANCEL: OnceLock<Mutex<CancelToken>> = OnceLock::new();

fn cancel_slot() -> &'static Mutex<CancelToken> {
    ACTIVE_CANCEL.get_or_init(|| Mutex::new(CancelToken::new()))
}

fn reset_and_get_token() -> CancelToken {
    let token = CancelToken::new();
    if let Ok(mut guard) = cancel_slot().lock() {
        *guard = token.clone();
    }
    token
}

fn to_jstring(env: &mut JNIEnv, text: &str) -> jstring {
    match env.new_string(text) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn error_json(code: &str, msg: &str) -> String {
    serde_json::json!({
        "error": true,
        "code": code,
        "message": msg
    })
    .to_string()
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeGetVersion(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let ver = format!("{} v{} (PHASE_3_DUAL_MODE)", TOOL_NAME, TOOL_VERSION);
    to_jstring(&mut env, &ver)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRunEnvironment(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let (env_info, check) = environment::collect();
    let payload = serde_json::json!({
        "environment": env_info,
        "check": check
    });
    to_jstring(&mut env, &payload.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRunAudit(
    mut env: JNIEnv,
    _class: JClass,
    elevated: jni::sys::jboolean,
    target_pkg: JString,
) -> jstring {
    let pkg_filter: Option<String> = if target_pkg.is_null() {
        None
    } else {
        env.get_string(&target_pkg)
            .ok()
            .map(|s| s.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let cfg = ScanConfig {
        permission_mode: if elevated != 0 {
            PermissionMode::Elevated
        } else {
            PermissionMode::Standard
        },
        target_package: pkg_filter,
        detailed_native_analysis: true,
        ..ScanConfig::default()
    };

    let token = reset_and_get_token();
    let out = match run_audit(&cfg, &token) {
        Ok(report) => {
            report_to_json(&report, true).unwrap_or_else(|e| error_json(e.code(), &e.to_string()))
        }
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeExportMarkdown(
    mut env: JNIEnv,
    _class: JClass,
    elevated: jni::sys::jboolean,
    target_pkg: JString,
) -> jstring {
    let pkg_filter: Option<String> = if target_pkg.is_null() {
        None
    } else {
        env.get_string(&target_pkg)
            .ok()
            .map(|s| s.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let cfg = ScanConfig {
        permission_mode: if elevated != 0 {
            PermissionMode::Elevated
        } else {
            PermissionMode::Standard
        },
        target_package: pkg_filter,
        detailed_native_analysis: true,
        ..ScanConfig::default()
    };

    let token = reset_and_get_token();
    let out = match run_audit(&cfg, &token) {
        Ok(report) => report_to_markdown(&report),
        Err(e) => format!("# Error [{}]\n\n{}", e.code(), e),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeCancelScan(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(guard) = cancel_slot().lock() {
        guard.cancel();
    }
}

fn jstr_to_string(env: &mut JNIEnv, s: &JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(s)
        .map(|v| v.to_string_lossy().trim().to_string())
        .unwrap_or_default()
}

fn parse_mode(s: &str) -> OperationMode {
    if s.eq_ignore_ascii_case("CONTROLLED_PATCH") {
        OperationMode::ControlledPatch
    } else {
        OperationMode::ReadOnly
    }
}

fn parse_ownership(s: &str) -> PatchTargetOwnership {
    match s.to_ascii_uppercase().as_str() {
        "USER_OWNED_CONFIG" => PatchTargetOwnership::UserOwnedConfig,
        "AUTHORIZED_TEST_FIXTURE" => PatchTargetOwnership::AuthorizedTestFixture,
        _ => PatchTargetOwnership::ThirdPartyTarget,
    }
}

fn parse_patch_kind(s: &str) -> PatchOperationKind {
    match s.to_ascii_uppercase().as_str() {
        "SET_CONFIG_KEY" => PatchOperationKind::SetConfigKey,
        "APPEND_LINE" => PatchOperationKind::AppendLine,
        _ => PatchOperationKind::ReplaceContent,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeGetOperationModeInfo(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let payload = serde_json::json!({
        "default_mode": OperationMode::ReadOnly.as_str(),
        "available_modes": ["READ_ONLY", "CONTROLLED_PATCH"],
        "auto_patch_on_startup": false,
        "requires_explicit_confirmation": true
    });
    to_jstring(&mut env, &payload.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeCreatePatchPlan(
    mut env: JNIEnv,
    _class: JClass,
    target_path: JString,
    ownership: JString,
    kind: JString,
    description: JString,
    pattern: JString,
    replacement: JString,
    config_key: JString,
    config_value: JString,
) -> jstring {
    let t_path = jstr_to_string(&mut env, &target_path);
    let own = parse_ownership(&jstr_to_string(&mut env, &ownership));
    let k = parse_patch_kind(&jstr_to_string(&mut env, &kind));
    let desc = jstr_to_string(&mut env, &description);
    let pat = Some(jstr_to_string(&mut env, &pattern)).filter(|s| !s.is_empty());
    let rep = Some(jstr_to_string(&mut env, &replacement)).filter(|s| !s.is_empty());
    let ck = Some(jstr_to_string(&mut env, &config_key)).filter(|s| !s.is_empty());
    let cv = Some(jstr_to_string(&mut env, &config_value)).filter(|s| !s.is_empty());

    let op = PatchOperation {
        operation_id: "op_1".to_string(),
        kind: k,
        description: if desc.is_empty() {
            "Controlled patch operation".to_string()
        } else {
            desc
        },
        target_pattern: pat,
        replacement: rep,
        config_key: ck,
        config_value: cv,
    };

    let out = match create_patch_plan(OperationMode::ReadOnly, Path::new(&t_path), own, vec![op]) {
        Ok(plan) => serde_json::to_string_pretty(&plan)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeValidatePatchPlan(
    mut env: JNIEnv,
    _class: JClass,
    plan_json: JString,
    mode: JString,
    user_confirmed: jni::sys::jboolean,
    confirmed_by: JString,
    scope: JString,
) -> jstring {
    let p_raw = jstr_to_string(&mut env, &plan_json);
    let m = parse_mode(&jstr_to_string(&mut env, &mode));
    let cb = jstr_to_string(&mut env, &confirmed_by);
    let sc = jstr_to_string(&mut env, &scope);

    let out = match serde_json::from_str::<PatchPlan>(&p_raw) {
        Ok(plan) => {
            let auth = PatchAuthorization {
                authorization_id: format!("auth_{}", now_epoch_secs()),
                mode: m,
                user_confirmed: user_confirmed != 0,
                ownership: plan.ownership,
                authorized_scope: sc,
                confirmed_by: cb,
                issued_at_epoch_secs: now_epoch_secs(),
            };
            match validate_patch_plan(&plan, &auth) {
                Ok(()) => serde_json::json!({
                    "valid": true,
                    "plan_id": plan.plan_id,
                    "sha256_before": plan.sha256_before
                })
                .to_string(),
                Err(e) => error_json(e.code(), &e.to_string()),
            }
        }
        Err(e) => error_json("PARSE_ERROR", &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeApplyPatchPlan(
    mut env: JNIEnv,
    _class: JClass,
    plan_json: JString,
    mode: JString,
    user_confirmed: jni::sys::jboolean,
    confirmed_by: JString,
    scope: JString,
    backup_dir: JString,
    audit_log_path: JString,
) -> jstring {
    let p_raw = jstr_to_string(&mut env, &plan_json);
    let m = parse_mode(&jstr_to_string(&mut env, &mode));
    let cb = jstr_to_string(&mut env, &confirmed_by);
    let sc = jstr_to_string(&mut env, &scope);
    let b_dir = jstr_to_string(&mut env, &backup_dir);
    let a_log = jstr_to_string(&mut env, &audit_log_path);

    let out = match serde_json::from_str::<PatchPlan>(&p_raw) {
        Ok(plan) => {
            let auth = PatchAuthorization {
                authorization_id: format!("auth_{}", now_epoch_secs()),
                mode: m,
                user_confirmed: user_confirmed != 0,
                ownership: plan.ownership,
                authorized_scope: sc,
                confirmed_by: cb,
                issued_at_epoch_secs: now_epoch_secs(),
            };
            match apply_patch_plan(&plan, &auth, Path::new(&b_dir), Path::new(&a_log)) {
                Ok(res) => serde_json::to_string_pretty(&res)
                    .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
                Err(e) => error_json(e.code(), &e.to_string()),
            }
        }
        Err(e) => error_json("PARSE_ERROR", &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRollbackPatch(
    mut env: JNIEnv,
    _class: JClass,
    backup_dir: JString,
    backup_id: JString,
    audit_log_path: JString,
) -> jstring {
    let b_dir = jstr_to_string(&mut env, &backup_dir);
    let b_id = jstr_to_string(&mut env, &backup_id);
    let a_log = jstr_to_string(&mut env, &audit_log_path);
    let out = match rollback_from_backup(Path::new(&b_dir), &b_id, Path::new(&a_log)) {
        Ok(res) => serde_json::to_string_pretty(&res)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeListBackups(
    mut env: JNIEnv,
    _class: JClass,
    backup_dir: JString,
) -> jstring {
    let b_dir = jstr_to_string(&mut env, &backup_dir);
    let out = match list_backups(Path::new(&b_dir)) {
        Ok(list) => serde_json::to_string_pretty(&list)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeReadAuditHistory(
    mut env: JNIEnv,
    _class: JClass,
    audit_log_path: JString,
) -> jstring {
    let a_log = jstr_to_string(&mut env, &audit_log_path);
    let out = match read_audit_history(Path::new(&a_log)) {
        Ok(entries) => serde_json::to_string_pretty(&entries)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeObserveRuntimeTls(
    mut env: JNIEnv,
    _class: JClass,
    target_pkg: JString,
) -> jstring {
    let pkg = jstr_to_string(&mut env, &target_pkg);
    let pkg_opt = if pkg.is_empty() { None } else { Some(pkg.as_str()) };
    let token = CancelToken::new();
    let out = match runtime_tls::observe_runtime_tls(pkg_opt, &[], &token) {
        Ok(obs) => serde_json::to_string_pretty(&obs)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

// ============================================================================
// PHASE 3.1: FRIDA SERVER MANAGER JNI BRIDGE (FridaBridge)
// ============================================================================

fn frida_paths_from_jstr(env: &mut JNIEnv, install_dir: &JString) -> FridaPaths {
    let dir = jstr_to_string(env, install_dir);
    if dir.is_empty() {
        FridaPaths::for_dir(Path::new(FRIDA_INSTALL_DIR))
    } else {
        FridaPaths::for_dir(Path::new(&dir))
    }
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeCheckEnvironment(
    mut env: JNIEnv,
    _class: JClass,
    install_dir: JString,
    check_root: jni::sys::jboolean,
) -> jstring {
    let paths = frida_paths_from_jstr(&mut env, &install_dir);
    let diag = collect_frida_diagnostics(&paths, check_root != 0);
    let out = serde_json::to_string_pretty(&diag)
        .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeDiscoverLatestRelease(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let out = match discover_latest_frida_release("arm64") {
        Ok(meta) => serde_json::to_string_pretty(&meta)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeDownloadArtifact(
    mut env: JNIEnv,
    _class: JClass,
    url: JString,
    dest_path: JString,
    expected_sha256: JString,
) -> jstring {
    let u = jstr_to_string(&mut env, &url);
    let d = jstr_to_string(&mut env, &dest_path);
    let sha = jstr_to_string(&mut env, &expected_sha256);
    let out = match download_frida_artifact(&u, Path::new(&d), &sha) {
        Ok(res) => serde_json::to_string_pretty(&res)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeInstallBinary(
    mut env: JNIEnv,
    _class: JClass,
    src_path: JString,
    expected_sha256: JString,
    install_dir: JString,
    user_confirmed: jni::sys::jboolean,
    use_root: jni::sys::jboolean,
) -> jstring {
    let s = jstr_to_string(&mut env, &src_path);
    let sha = jstr_to_string(&mut env, &expected_sha256);
    let paths = frida_paths_from_jstr(&mut env, &install_dir);
    let out = match install_frida_binary(
        Path::new(&s),
        &sha,
        &paths.install_dir,
        user_confirmed != 0,
        use_root != 0,
    ) {
        Ok(res) => serde_json::to_string_pretty(&res)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeStartServer(
    mut env: JNIEnv,
    _class: JClass,
    install_dir: JString,
    expected_sha256: JString,
    user_confirmed: jni::sys::jboolean,
    use_root: jni::sys::jboolean,
) -> jstring {
    let paths = frida_paths_from_jstr(&mut env, &install_dir);
    let sha = jstr_to_string(&mut env, &expected_sha256);
    let out = match start_frida_server(&paths, &sha, user_confirmed != 0, use_root != 0) {
        Ok(st) => serde_json::to_string_pretty(&st)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeStopServer(
    mut env: JNIEnv,
    _class: JClass,
    install_dir: JString,
    use_root: jni::sys::jboolean,
) -> jstring {
    let paths = frida_paths_from_jstr(&mut env, &install_dir);
    let out = match stop_frida_server(&paths, use_root != 0) {
        Ok(st) => serde_json::to_string_pretty(&st)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeRestartServer(
    mut env: JNIEnv,
    _class: JClass,
    install_dir: JString,
    expected_sha256: JString,
    user_confirmed: jni::sys::jboolean,
    use_root: jni::sys::jboolean,
) -> jstring {
    let paths = frida_paths_from_jstr(&mut env, &install_dir);
    let sha = jstr_to_string(&mut env, &expected_sha256);
    let out = match restart_frida_server(&paths, &sha, user_confirmed != 0, use_root != 0) {
        Ok(st) => serde_json::to_string_pretty(&st)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeGetStatus(
    mut env: JNIEnv,
    _class: JClass,
    install_dir: JString,
) -> jstring {
    let paths = frida_paths_from_jstr(&mut env, &install_dir);
    let st = get_frida_status(&paths);
    let out = serde_json::to_string_pretty(&st)
        .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeReadLogs(
    mut env: JNIEnv,
    _class: JClass,
    install_dir: JString,
    max_lines: jni::sys::jint,
) -> jstring {
    let paths = frida_paths_from_jstr(&mut env, &install_dir);
    let (stdout_log, stderr_log) = read_frida_logs(&paths, max_lines.max(1) as usize);
    let payload = serde_json::json!({
        "stdout": stdout_log,
        "stderr": stderr_log
    });
    to_jstring(&mut env, &payload.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeDownloadLatestOfficial(
    mut env: JNIEnv,
    _class: JClass,
    dest_bin_path: JString,
) -> jstring {
    let dest = jstr_to_string(&mut env, &dest_bin_path);
    let out = match discover_latest_frida_release("arm64") {
        Ok(meta) => match download_and_prepare_official_frida(
            &meta.asset.download_url,
            Path::new(&dest),
            meta.asset.sha256_expected.as_deref(),
        ) {
            Ok(dl) => serde_json::json!({
                "tag_name": meta.tag_name,
                "asset_name": meta.asset.name,
                "download_url": meta.asset.download_url,
                "downloaded_path": dl.downloaded_path,
                "sha256_actual": dl.sha256_actual,
                "size_bytes": dl.size_bytes,
                "verified": dl.verified
            })
            .to_string(),
            Err(e) => error_json(e.code(), &e.to_string()),
        },
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeParseReleaseJson(
    mut env: JNIEnv,
    _class: JClass,
    json_str: JString,
) -> jstring {
    let raw = jstr_to_string(&mut env, &json_str);
    let out = match parse_github_release_json(&raw, "arm64") {
        Ok(meta) => serde_json::to_string_pretty(&meta)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativePrepareDownloadedArtifact(
    mut env: JNIEnv,
    _class: JClass,
    downloaded_path: JString,
    dest_bin_path: JString,
    expected_sha256: JString,
) -> jstring {
    let dl_path = jstr_to_string(&mut env, &downloaded_path);
    let dest = jstr_to_string(&mut env, &dest_bin_path);
    let sha = jstr_to_string(&mut env, &expected_sha256);
    let sha_trimmed = sha.trim();
    let sha_opt = if sha_trimmed.is_empty() || sha_trimmed.eq_ignore_ascii_case("null") {
        None
    } else {
        Some(sha_trimmed)
    };
    let out = match prepare_downloaded_frida_artifact(Path::new(&dl_path), Path::new(&dest), sha_opt)
    {
        Ok(res) => serde_json::to_string_pretty(&res)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeAppendAuditEntry(
    mut env: JNIEnv,
    _class: JClass,
    audit_log_path: JString,
    action: JString,
    mode: JString,
    target_path: JString,
    plan_id: JString,
    status: JString,
    details: JString,
) -> jstring {
    let a_log = jstr_to_string(&mut env, &audit_log_path);
    let act = jstr_to_string(&mut env, &action);
    let m = parse_mode(&jstr_to_string(&mut env, &mode));
    let tp = Some(jstr_to_string(&mut env, &target_path)).filter(|s| !s.is_empty());
    let pid = Some(jstr_to_string(&mut env, &plan_id)).filter(|s| !s.is_empty());
    let st = jstr_to_string(&mut env, &status);
    let det = jstr_to_string(&mut env, &details);

    let out = match append_audit_entry(
        Path::new(&a_log),
        &act,
        m,
        tp.as_deref(),
        pid.as_deref(),
        None,
        None,
        None,
        &st,
        &det,
    ) {
        Ok(entry) => serde_json::to_string_pretty(&entry)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

fn collect_deep_elf_for_target(target_pkg: &str) -> (vti_core::models::EnvironmentInfo, Vec<vti_core::models::LibraryInventoryItem>, Vec<vti_core::tls_deep::DeepElfAnalysis>) {
    let mut cfg = ScanConfig::default();
    if !target_pkg.trim().is_empty() {
        cfg.target_package = Some(target_pkg.trim().to_string());
    }
    cfg.target_libraries = PHASE5_TARGET_LIBRARIES.iter().map(|s| s.to_string()).collect();
    let cancel = CancelToken::new();
    let audit = match run_audit(&cfg, &cancel) {
        Ok(r) => r,
        Err(_) => {
            let (env_info, _) = environment::collect();
            return (env_info, Vec::new(), Vec::new());
        }
    };
    let mut out = Vec::new();
    for item in &audit.libraries {
        if item.classification == vti_core::models::LibraryClassification::Loaded {
            if let Some(path) = &item.path {
                if let Ok(deep) = deep_analyze_elf_file(Path::new(path)) {
                    out.push(deep);
                }
            }
        }
    }
    (audit.environment, audit.libraries, out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeDeepAnalyzeTarget(
    mut env: JNIEnv,
    _class: JClass,
    target_pkg: JString,
) -> jstring {
    let pkg = jstr_to_string(&mut env, &target_pkg);
    let (_, _, analyses) = collect_deep_elf_for_target(&pkg);
    let out = serde_json::to_string_pretty(&analyses)
        .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeCorrelateEvidence(
    mut env: JNIEnv,
    _class: JClass,
    target_pkg: JString,
    reqable_outcome: JString,
) -> jstring {
    let pkg = jstr_to_string(&mut env, &target_pkg);
    let reqable = Some(jstr_to_string(&mut env, &reqable_outcome)).filter(|s| !s.trim().is_empty());
    let (_, _, analyses) = collect_deep_elf_for_target(&pkg);
    let token = CancelToken::new();
    let rt = runtime_tls::observe_runtime_tls(
        if pkg.trim().is_empty() { None } else { Some(pkg.trim()) },
        &[],
        &token,
    )
    .ok();
    let net = collect_network_diagnostics_snapshot(reqable);
    let report = correlate_evidence(
        if pkg.trim().is_empty() { "all-accessible" } else { pkg.trim() },
        &analyses,
        rt.as_ref(),
        &net,
    );
    let out = serde_json::to_string_pretty(&report)
        .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRunDiagnosticReportV2(
    mut env: JNIEnv,
    _class: JClass,
    target_pkg: JString,
    reqable_outcome: JString,
    as_markdown: jni::sys::jboolean,
) -> jstring {
    let pkg = jstr_to_string(&mut env, &target_pkg);
    let pkg_label = if pkg.trim().is_empty() { "all-accessible".to_string() } else { pkg.trim().to_string() };
    let reqable = Some(jstr_to_string(&mut env, &reqable_outcome)).filter(|s| !s.trim().is_empty());

    let (env_info, inv_items, analyses) = collect_deep_elf_for_target(&pkg);
    let token = CancelToken::new();
    let rt = runtime_tls::observe_runtime_tls(
        if pkg.trim().is_empty() { None } else { Some(pkg.trim()) },
        &[],
        &token,
    )
    .ok();
    let net = collect_network_diagnostics_snapshot(reqable);
    let corr = correlate_evidence(&pkg_label, &analyses, rt.as_ref(), &net);
    let verify = verify_post_remediation("", "", &net, &net, None, None, rt.as_ref());

    let report = build_diagnostic_report_v2(
        &pkg_label,
        env_info,
        inv_items,
        analyses,
        rt,
        &corr,
        Vec::new(),
        Vec::new(),
        RollbackSummaryInfo {
            available_backups: 0,
            auto_rolled_back: false,
            last_backup_id: None,
        },
        Some(verify),
    );

    let out = if as_markdown != 0 {
        render_diagnostic_report_v2_markdown(&report)
    } else {
        serde_json::to_string_pretty(&report)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()))
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeDryRunRemediation(
    mut env: JNIEnv,
    _class: JClass,
    target_path: JString,
    category: JString,
    ownership: JString,
    config_key: JString,
    config_value: JString,
    audit_log_path: JString,
) -> jstring {
    let path_str = jstr_to_string(&mut env, &target_path);
    let cat_str = jstr_to_string(&mut env, &category);
    let own_str = jstr_to_string(&mut env, &ownership);
    let key = jstr_to_string(&mut env, &config_key);
    let val = jstr_to_string(&mut env, &config_value);
    let a_log = jstr_to_string(&mut env, &audit_log_path);

    let cat = match cat_str.as_str() {
        "USER_OWNED_APP_CONFIG" => RemediationTargetCategory::UserOwnedAppConfig,
        "AUTHORIZED_TEST_FIXTURE" => RemediationTargetCategory::AuthorizedTestFixture,
        "DIAGNOSTIC_CONFIG_FILE" => RemediationTargetCategory::DiagnosticConfigFile,
        "ANDROID_CA_TRUST_CONFIG" => RemediationTargetCategory::AndroidCaTrustConfig,
        "VPN_PROXY_CONFIG" => RemediationTargetCategory::VpnProxyConfig,
        "DNS_CONFIG" => RemediationTargetCategory::DnsConfig,
        "INSPECTOR_OWNED_CONFIG" => RemediationTargetCategory::InspectorOwnedConfig,
        _ => RemediationTargetCategory::ForbiddenThirdPartyTarget,
    };

    let op = config_key_operation("rem_op_1", "Update config key via Remediation Engine", &key, &val);
    let proposal = create_remediation_proposal(
        "rem_prop_1",
        "Automated Diagnostic Config Remediation",
        cat,
        Path::new(&path_str),
        parse_ownership(&own_str),
        &format!("Set {}={} pada {}", key, val, path_str),
        vec![op],
    );
    let auth = PatchAuthorization {
        authorization_id: "dryrun_auth".to_string(),
        mode: OperationMode::ReadOnly,
        user_confirmed: false,
        ownership: parse_ownership(&own_str),
        authorized_scope: "dry-run-preview".to_string(),
        confirmed_by: "android-ui".to_string(),
        issued_at_epoch_secs: now_epoch_secs(),
    };

    let out = match execute_remediation_proposal(
        &proposal,
        &auth,
        true,
        false,
        Path::new("/tmp"),
        Path::new(&a_log),
        |_| true,
    ) {
        Ok(res) => serde_json::json!({ "proposal": proposal, "outcome": res }).to_string(),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

fn tri_state_from_jint(v: jni::sys::jint) -> TriStateEvidence {
    match v {
        1 => TriStateEvidence::True,
        0 => TriStateEvidence::False,
        _ => TriStateEvidence::Unknown,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeRunPhase10ReportV3(
    mut env: JNIEnv,
    _class: JClass,
    target_pkg: JString,
    browser_visible: jni::sys::jint,
    target_visible: jni::sys::jint,
    target_tls_ok: jni::sys::jint,
    target_decrypted: jni::sys::jint,
    as_markdown: jni::sys::jboolean,
) -> jstring {
    let pkg = jstr_to_string(&mut env, &target_pkg);
    let pkg_label = if pkg.trim().is_empty() {
        "all-accessible".to_string()
    } else {
        pkg.trim().to_string()
    };

    let (_, _, analyses) = collect_deep_elf_for_target(&pkg);
    let token = CancelToken::new();
    let rt = runtime_tls::observe_runtime_tls(
        if pkg.trim().is_empty() { None } else { Some(pkg.trim()) },
        &[],
        &token,
    )
    .ok();
    let net = collect_network_diagnostics_snapshot(None);

    let pid = rt.as_ref().and_then(|r| r.target_pid).unwrap_or_else(std::process::id);
    let mod_names: Vec<String> = analyses.iter().map(|a| a.library_name.clone()).collect();
    let sockets = observe_process_sockets(Path::new("/proc"), pid, &pkg_label, &mod_names);
    let logcat = collect_sanitized_tls_logcat(rt.as_ref().and_then(|r| r.target_pid));

    let matrix = ReqableValidationMatrix {
        baseline_without_reqable: BaselineValidation {
            app_connectivity: TriStateEvidence::Unknown,
            dns_resolution: if net.dns_servers.is_empty() {
                TriStateEvidence::Unknown
            } else {
                TriStateEvidence::True
            },
            tcp_udp_connections_observed: sockets.len(),
            tls_outcome: TriStateEvidence::Unknown,
        },
        reqable_active: ReqableActiveValidation {
            vpn_state: if net.vpn_interfaces.is_empty() {
                TriStateEvidence::False
            } else {
                TriStateEvidence::True
            },
            proxy_state: if net.http_proxy.is_some() {
                TriStateEvidence::True
            } else {
                TriStateEvidence::False
            },
            proxy_reachability: match net.proxy_reachable {
                Some(true) => TriStateEvidence::True,
                Some(false) => TriStateEvidence::False,
                None => TriStateEvidence::Unknown,
            },
            ca_trust_state: match net.user_ca_cert_count {
                Some(n) if n > 0 => TriStateEvidence::True,
                Some(_) => TriStateEvidence::False,
                None => TriStateEvidence::Unknown,
            },
            dns_state: if net.dns_servers.is_empty() {
                TriStateEvidence::Unknown
            } else {
                TriStateEvidence::True
            },
            request_capture_result: tri_state_from_jint(target_visible),
        },
        browser_control: BrowserControlValidation {
            https_request_tested: browser_visible >= 0,
            visible_in_reqable: tri_state_from_jint(browser_visible),
            certificate_verified: TriStateEvidence::Unknown,
        },
        target_application: TargetAppValidation {
            https_request_tested: target_visible >= 0 || target_tls_ok >= 0,
            connection_visible_in_reqable: tri_state_from_jint(target_visible),
            tls_succeeded: tri_state_from_jint(target_tls_ok),
            request_decrypted: tri_state_from_jint(target_decrypted),
        },
        notes: vec![
            "Kegagalan saat Reqable aktif tidak otomatis menyimpulkan certificate pinning.".to_string(),
        ],
    };

    let report = build_diagnostic_report_v3(&pkg_label, &analyses, rt.as_ref(), &net, &sockets, matrix, logcat);
    let out = if as_markdown != 0 {
        render_diagnostic_report_v3_markdown(&report)
    } else {
        serde_json::to_string_pretty(&report)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()))
    };
    to_jstring(&mut env, &out)
}

#[derive(Default)]
struct FridaRuntimeHolder {
    client: Option<FridaDbusClient>,
    server_info: Option<FridaServerInfo>,
    session: Option<FridaAttachSession>,
    pipeline: EvidencePipeline,
}

static FRIDA_RUNTIME: OnceLock<Mutex<FridaRuntimeHolder>> = OnceLock::new();

fn frida_runtime_slot() -> &'static Mutex<FridaRuntimeHolder> {
    FRIDA_RUNTIME.get_or_init(|| Mutex::new(FridaRuntimeHolder::default()))
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientConnect(
    mut env: JNIEnv,
    _class: JClass,
    endpoint: JString,
) -> jstring {
    let ep = jstr_to_string(&mut env, &endpoint);
    let cfg = FridaClientConfig {
        endpoint: if ep.trim().is_empty() {
            vti_core::frida_client::DEFAULT_FRIDA_LOOPBACK.to_string()
        } else {
            ep.trim().to_string()
        },
        ..FridaClientConfig::default()
    };
    let cancel = CancelToken::new();
    let out = match FridaDbusClient::connect(&cfg, &cancel) {
        Ok(mut client) => match client.query_server_info(&cancel) {
            Ok(info) => {
                if let Ok(mut guard) = frida_runtime_slot().lock() {
                    guard.client = Some(client);
                    guard.server_info = Some(info.clone());
                }
                serde_json::to_string_pretty(&info)
                    .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()))
            }
            Err(e) => error_json(e.code(), &e.to_string()),
        },
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientDisconnect(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let cancel = CancelToken::new();
    if let Ok(mut guard) = frida_runtime_slot().lock() {
        let mut session_opt = guard.session.take();
        if let (Some(ref mut client), Some(ref mut sess)) = (&mut guard.client, &mut session_opt) {
            let _ = client.detach_session(sess, &cancel);
        }
        guard.client = None;
        guard.server_info = None;
    }
    to_jstring(&mut env, "{\"connected\":false}")
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientEnumerateProcesses(
    mut env: JNIEnv,
    _class: JClass,
    endpoint: JString,
) -> jstring {
    let ep = jstr_to_string(&mut env, &endpoint);
    let cancel = CancelToken::new();
    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        if guard.client.is_none() {
            let cfg = FridaClientConfig {
                endpoint: if ep.trim().is_empty() {
                    vti_core::frida_client::DEFAULT_FRIDA_LOOPBACK.to_string()
                } else {
                    ep.trim().to_string()
                },
                ..FridaClientConfig::default()
            };
            match FridaDbusClient::connect(&cfg, &cancel) {
                Ok(c) => guard.client = Some(c),
                Err(e) => return to_jstring(&mut env, &error_json(e.code(), &e.to_string())),
            }
        }
        match guard.client.as_mut().unwrap().enumerate_processes(&cancel) {
            Ok(list) => serde_json::to_string_pretty(&list)
                .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
            Err(e) => error_json(e.code(), &e.to_string()),
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientAttachAndLoad(
    mut env: JNIEnv,
    _class: JClass,
    endpoint: JString,
    pid: jni::sys::jint,
    package_name: JString,
) -> jstring {
    let ep = jstr_to_string(&mut env, &endpoint);
    let pkg = jstr_to_string(&mut env, &package_name);
    let cancel = CancelToken::new();

    if let Err(e) = validate_agent_script_readonly(READONLY_DIAGNOSTIC_AGENT_JS) {
        return to_jstring(&mut env, &error_json(e.code(), &e.to_string()));
    }

    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        if guard.client.is_none() {
            let cfg = FridaClientConfig {
                endpoint: if ep.trim().is_empty() {
                    vti_core::frida_client::DEFAULT_FRIDA_LOOPBACK.to_string()
                } else {
                    ep.trim().to_string()
                },
                ..FridaClientConfig::default()
            };
            match FridaDbusClient::connect(&cfg, &cancel) {
                Ok(c) => guard.client = Some(c),
                Err(e) => return to_jstring(&mut env, &error_json(e.code(), &e.to_string())),
            }
        }
        let client = guard.client.as_mut().unwrap();
        match client.attach_process(pid.max(0) as u32, &pkg, &cancel) {
            Ok(mut session) => {
                let _ = client.load_readonly_script(&mut session, READONLY_DIAGNOSTIC_AGENT_JS, &cancel);
                let json = serde_json::to_string_pretty(&session)
                    .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
                guard.session = Some(session);
                json
            }
            Err(e) => error_json(e.code(), &e.to_string()),
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientDetach(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let cancel = CancelToken::new();
    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        let mut sess_opt = guard.session.take();
        if let (Some(ref mut client), Some(ref mut sess)) = (&mut guard.client, &mut sess_opt) {
            match client.detach_session(sess, &cancel) {
                Ok(_) => serde_json::to_string_pretty(sess)
                    .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
                Err(e) => error_json(e.code(), &e.to_string()),
            }
        } else {
            "{\"active\":false,\"message\":\"Tidak ada session aktif\"}".to_string()
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientBuildReportV4(
    mut env: JNIEnv,
    _class: JClass,
    target_pkg: JString,
    as_markdown: jni::sys::jboolean,
) -> jstring {
    let pkg = jstr_to_string(&mut env, &target_pkg);
    let pkg_label = if pkg.trim().is_empty() {
        "com.worldance.drama".to_string()
    } else {
        pkg.trim().to_string()
    };

    let out = if let Ok(guard) = frida_runtime_slot().lock() {
        let report = build_diagnostic_report_v4(
            &pkg_label,
            guard.server_info.clone(),
            guard.session.as_ref(),
            &guard.pipeline,
            None,
        );
        if as_markdown != 0 {
            render_diagnostic_report_v4_markdown(&report)
        } else {
            serde_json::to_string_pretty(&report)
                .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()))
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeListNetworkProcesses(
    mut env: JNIEnv,
    _class: JClass,
    use_root: jni::sys::jboolean,
) -> jstring {
    let entries = net_processes::collect_net_processes(Path::new("/proc"), use_root != 0);
    let out = serde_json::to_string_pretty(&entries)
        .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeKillNetworkProcess(
    mut env: JNIEnv,
    _class: JClass,
    pid: jni::sys::jint,
    expected_name: JString,
    force_kill: jni::sys::jboolean,
    use_root: jni::sys::jboolean,
    user_confirmed: jni::sys::jboolean,
) -> jstring {
    let name = jstr_to_string(&mut env, &expected_name);
    let out = match net_processes::kill_network_process(
        Path::new("/proc"),
        pid.max(0) as u32,
        &name,
        force_kill != 0,
        use_root != 0,
        user_confirmed != 0,
    ) {
        Ok(res) => serde_json::to_string_pretty(&res)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeCheckTargetAppRunning(
    mut env: JNIEnv,
    _class: JClass,
    package_name: JString,
    use_root: jni::sys::jboolean,
) -> jstring {
    let pkg = jstr_to_string(&mut env, &package_name);
    let st = net_processes::check_target_package_running(Path::new("/proc"), &pkg, use_root != 0);
    let out = serde_json::to_string_pretty(&st)
        .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_FridaBridge_nativeParseOptionalDevkitJson(
    mut env: JNIEnv,
    _class: JClass,
    json_str: JString,
    devkit_kind: JString,
) -> jstring {
    let raw = jstr_to_string(&mut env, &json_str);
    let kind = jstr_to_string(&mut env, &devkit_kind);
    let out = match parse_optional_devkit_json(&raw, &kind, "arm64") {
        Ok(meta) => serde_json::to_string_pretty(&meta)
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
        Err(e) => error_json(e.code(), &e.to_string()),
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientEnumerateApplications(
    mut env: JNIEnv,
    _class: JClass,
    endpoint: JString,
) -> jstring {
    let ep = jstr_to_string(&mut env, &endpoint);
    let cancel = CancelToken::new();
    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        if guard.client.is_none() {
            let cfg = FridaClientConfig {
                endpoint: if ep.trim().is_empty() {
                    vti_core::frida_client::DEFAULT_FRIDA_LOOPBACK.to_string()
                } else {
                    ep.trim().to_string()
                },
                ..FridaClientConfig::default()
            };
            match FridaDbusClient::connect(&cfg, &cancel) {
                Ok(c) => guard.client = Some(c),
                Err(e) => return to_jstring(&mut env, &error_json(e.code(), &e.to_string())),
            }
        }
        match guard.client.as_mut().unwrap().enumerate_applications(&cancel) {
            Ok(list) => serde_json::to_string_pretty(&list)
                .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
            Err(e) => error_json(e.code(), &e.to_string()),
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientGetFrontmost(
    mut env: JNIEnv,
    _class: JClass,
    endpoint: JString,
) -> jstring {
    let ep = jstr_to_string(&mut env, &endpoint);
    let cancel = CancelToken::new();
    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        if guard.client.is_none() {
            let cfg = FridaClientConfig {
                endpoint: if ep.trim().is_empty() {
                    vti_core::frida_client::DEFAULT_FRIDA_LOOPBACK.to_string()
                } else {
                    ep.trim().to_string()
                },
                ..FridaClientConfig::default()
            };
            match FridaDbusClient::connect(&cfg, &cancel) {
                Ok(c) => guard.client = Some(c),
                Err(e) => return to_jstring(&mut env, &error_json(e.code(), &e.to_string())),
            }
        }
        match guard.client.as_mut().unwrap().get_frontmost_application(&cancel) {
            Ok(app) => serde_json::to_string_pretty(&app)
                .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string())),
            Err(e) => error_json(e.code(), &e.to_string()),
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientSpawnAndAttach(
    mut env: JNIEnv,
    _class: JClass,
    endpoint: JString,
    package_name: JString,
) -> jstring {
    let ep = jstr_to_string(&mut env, &endpoint);
    let pkg = jstr_to_string(&mut env, &package_name);
    let cancel = CancelToken::new();

    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        if guard.client.is_none() {
            let cfg = FridaClientConfig {
                endpoint: if ep.trim().is_empty() {
                    vti_core::frida_client::DEFAULT_FRIDA_LOOPBACK.to_string()
                } else {
                    ep.trim().to_string()
                },
                ..FridaClientConfig::default()
            };
            match FridaDbusClient::connect(&cfg, &cancel) {
                Ok(c) => guard.client = Some(c),
                Err(e) => return to_jstring(&mut env, &error_json(e.code(), &e.to_string())),
            }
        }
        let client = guard.client.as_mut().unwrap();
        match client.spawn_process(&pkg, &cancel) {
            Ok(pid) => match client.attach_process(pid, &pkg, &cancel) {
                Ok(mut session) => {
                    let _ = client.load_readonly_script(&mut session, READONLY_DIAGNOSTIC_AGENT_JS, &cancel);
                    let _ = client.resume_process(pid, &cancel);
                    let json = serde_json::to_string_pretty(&session)
                        .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()));
                    guard.session = Some(session);
                    json
                }
                Err(e) => error_json(e.code(), &e.to_string()),
            },
            Err(e) => error_json(e.code(), &e.to_string()),
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientKill(
    mut env: JNIEnv,
    _class: JClass,
    endpoint: JString,
    pid: jni::sys::jint,
) -> jstring {
    let ep = jstr_to_string(&mut env, &endpoint);
    let cancel = CancelToken::new();
    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        if guard.client.is_none() {
            let cfg = FridaClientConfig {
                endpoint: if ep.trim().is_empty() {
                    vti_core::frida_client::DEFAULT_FRIDA_LOOPBACK.to_string()
                } else {
                    ep.trim().to_string()
                },
                ..FridaClientConfig::default()
            };
            match FridaDbusClient::connect(&cfg, &cancel) {
                Ok(c) => guard.client = Some(c),
                Err(e) => return to_jstring(&mut env, &error_json(e.code(), &e.to_string())),
            }
        }
        match guard.client.as_mut().unwrap().kill_process(pid.max(0) as u32, &cancel) {
            Ok(_) => serde_json::json!({"killed": true, "pid": pid}).to_string(),
            Err(e) => error_json(e.code(), &e.to_string()),
        }
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_vphoneos_tlsinspector_jni_VtiBridge_nativeFridaClientPollEvents(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let out = if let Ok(mut guard) = frida_runtime_slot().lock() {
        let pkg = guard
            .session
            .as_ref()
            .map(|s| s.package_name.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let events = guard
            .client
            .as_mut()
            .map(|c| c.poll_agent_events(24))
            .unwrap_or_default();
        for ev in &events {
            guard.pipeline.ingest_agent_event(&pkg, ev);
        }
        serde_json::to_string_pretty(guard.pipeline.all_records())
            .unwrap_or_else(|e| error_json("PARSE_ERROR", &e.to_string()))
    } else {
        error_json("LOCK_ERROR", "Gagal mengunci state Frida runtime")
    };
    to_jstring(&mut env, &out)
}
