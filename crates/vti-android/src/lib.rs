//! Bridge JNI Android (`libvti_android.so`) yang memanggil `vti-core` secara langsung.

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use vti_core::engine::{report_to_json, report_to_markdown, run_audit, TOOL_NAME, TOOL_VERSION};
use vti_core::models::{
    OperationMode, PatchAuthorization, PatchOperation, PatchOperationKind, PatchPlan,
    PatchTargetOwnership, PermissionMode, ScanConfig,
};
use vti_core::patch::{
    apply_patch_plan, create_patch_plan, list_backups, read_audit_history, rollback_from_backup,
    validate_patch_plan,
};
use vti_core::probes::{environment, runtime_tls};
use vti_core::sys::{now_epoch_secs, CancelToken};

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
