//! Bridge JNI Android (`libvti_android.so`) yang memanggil `vti-core` secara langsung.

use std::sync::{Mutex, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use vti_core::engine::{report_to_json, report_to_markdown, run_audit, TOOL_NAME, TOOL_VERSION};
use vti_core::models::{PermissionMode, ScanConfig};
use vti_core::probes::environment;
use vti_core::sys::CancelToken;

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
    let ver = format!("{} v{} (PHASE_1_READ_ONLY)", TOOL_NAME, TOOL_VERSION);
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
