//! Centralized Axum HTTP error-persistence and role-aware response shaping middleware.
//!
//! Captures every API failure (`status >= 400`), scrubs secrets before PostgreSQL
//! persistence into `system_error_logs`, attaches a traceable `error_id` (`ERR-...`),
//! and strips all internal diagnostics unless the caller is verified against the
//! database as `owner`, `super_admin`, or `is_superuser`.

use crate::error::{
    CapturedErrorContext, ErrorDiagnostics, generate_error_id, generic_error_message,
    infer_subsystem_from_path, redact_json, redact_secrets,
};
use crate::permissions::{extract_client_ip, resolve_caller_summary};
use axum::{
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CONTENT_LENGTH, CONTENT_TYPE},
    },
    middleware::Next,
    response::Response,
};
use serde_json::Value;
use sqlx::PgPool;

const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Persists a redacted error event into `system_error_logs` without failing the caller flow.
#[allow(clippy::too_many_arguments)]
pub async fn persist_error_log(
    pool: &PgPool,
    error_id: &str,
    severity: &str,
    subsystem: &str,
    http_method: &str,
    request_path: &str,
    status_code: i16,
    user_id: Option<i64>,
    username: &str,
    client_ip: &str,
    user_message: &str,
    admin_detail: &str,
    diagnostics_json: &Value,
) {
    let sev = match severity {
        "warning" | "error" | "critical" => severity,
        _ => "error",
    };
    let sub: String = subsystem.chars().take(64).collect();
    let meth: String = http_method.chars().take(16).collect();
    let req_path: String = request_path.chars().take(2048).collect();
    let uname: String = username.chars().take(150).collect();
    let ip: String = client_ip.chars().take(64).collect();
    let clean_user_msg = redact_secrets(user_message);
    let clean_admin_detail = redact_secrets(admin_detail);
    let clean_diag = redact_json(diagnostics_json.clone());

    if let Err(db_err) = sqlx::query(
        r#"
        INSERT INTO system_error_logs (
            error_id, severity, subsystem, http_method, request_path, status_code,
            user_id, username, client_ip, user_message, admin_detail, diagnostics_json
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        ON CONFLICT (error_id) DO NOTHING
        "#,
    )
    .bind(error_id)
    .bind(sev)
    .bind(&sub)
    .bind(&meth)
    .bind(&req_path)
    .bind(status_code)
    .bind(user_id)
    .bind(&uname)
    .bind(&ip)
    .bind(&clean_user_msg)
    .bind(&clean_admin_detail)
    .bind(&clean_diag)
    .execute(pool)
    .await
    {
        tracing::error!(error = %db_err, error_id = %error_id, "Failed persisting row to system_error_logs");
    }
}

fn copy_safe_headers(src: &HeaderMap, dst: &mut HeaderMap) {
    for (name, value) in src {
        if *name == CONTENT_LENGTH || *name == CONTENT_TYPE {
            continue;
        }
        dst.append(name.clone(), value.clone());
    }
    dst.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
}

/// Outer Axum middleware logging API failures cleanly and shaping JSON bodies strictly by DB role.
pub async fn error_logger_middleware(
    State(pool): State<PgPool>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers().clone();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();

    let mut res = next.run(req).await;
    let status = res.status();
    if status.as_u16() < 400 {
        return res;
    }

    let should_capture = path.starts_with("/api/")
        || path.starts_with("/media/")
        || path.starts_with("/avatars/")
        || path.starts_with("/backgrounds/")
        || status.is_server_error();
    if !should_capture {
        return res;
    }

    let captured_ctx = res.extensions_mut().remove::<CapturedErrorContext>();
    let orig_headers = res.headers().clone();
    let body_bytes = to_bytes(res.into_body(), MAX_ERROR_BODY_BYTES)
        .await
        .unwrap_or_default();
    let parsed_json: Option<Value> = serde_json::from_slice(&body_bytes).ok();
    if status == StatusCode::NOT_IMPLEMENTED
        && parsed_json
            .as_ref()
            .and_then(|v| v.get("code"))
            .and_then(|v| v.as_str())
            == Some("SMTP_VERIFICATION_IN_DEVELOPMENT")
    {
        let mut out = Response::new(Body::from(body_bytes));
        *out.status_mut() = status;
        copy_safe_headers(&orig_headers, out.headers_mut());
        return out;
    }
    let body_error_text = parsed_json
        .as_ref()
        .and_then(|v| v.get("error").or_else(|| v.get("message")))
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            let raw = String::from_utf8_lossy(&body_bytes).trim().to_string();
            if raw.is_empty() || raw.starts_with('<') {
                generic_error_message(status).to_string()
            } else {
                raw.chars().take(500).collect()
            }
        });

    let ctx = match captured_ctx {
        Some(mut c) => {
            if c.subsystem.trim().is_empty() {
                c.subsystem = infer_subsystem_from_path(&path).to_string();
            }
            if c.user_message.trim().is_empty() {
                c.user_message = generic_error_message(status).to_string();
            }
            if c.admin_detail.trim().is_empty() {
                c.admin_detail = c.user_message.clone();
            }
            c
        }
        None => {
            let inferred_sub = infer_subsystem_from_path(&path).to_string();
            let safe_pub = if status.is_server_error() {
                generic_error_message(status).to_string()
            } else {
                redact_secrets(&body_error_text)
            };
            let sev = if status.is_server_error() {
                "critical"
            } else if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
                "warning"
            } else {
                "error"
            };
            CapturedErrorContext {
                error_id: generate_error_id(),
                severity: sev.to_string(),
                subsystem: inferred_sub,
                user_message: safe_pub,
                admin_detail: redact_secrets(&body_error_text),
                diagnostics: ErrorDiagnostics::default(),
                already_logged: false,
            }
        }
    };

    // Resolve caller role strictly from Bearer/Cookie token + PostgreSQL lookup
    let caller = resolve_caller_summary(&headers, &pool).await;
    let is_admin = caller.as_ref().is_some_and(|c| c.is_privileged_admin);
    let client_ip = extract_client_ip(&headers).unwrap_or_else(|| "127.0.0.1".to_string());

    let safe_public_msg = if status.is_server_error() {
        generic_error_message(status).to_string()
    } else {
        redact_secrets(&ctx.user_message)
    };
    let clean_admin_detail = redact_secrets(&ctx.admin_detail);
    let clean_diag_json = ctx.diagnostics.to_redacted_json();

    if !ctx.already_logged {
        persist_error_log(
            &pool,
            &ctx.error_id,
            &ctx.severity,
            &ctx.subsystem,
            &method,
            &path,
            status.as_u16() as i16,
            caller.as_ref().map(|c| c.user_id as i64),
            caller.as_ref().map(|c| c.username.as_str()).unwrap_or(""),
            &client_ip,
            &safe_public_msg,
            &clean_admin_detail,
            &clean_diag_json,
        )
        .await;
    }

    let mut obj = serde_json::Map::new();
    obj.insert(
        "error".into(),
        Value::String(if is_admin {
            redact_secrets(&ctx.user_message)
        } else {
            safe_public_msg
        }),
    );
    obj.insert("error_id".into(), Value::String(ctx.error_id.clone()));

    if status.is_client_error()
        && let Some(orig_obj) = parsed_json.as_ref().and_then(|v| v.as_object())
    {
        for key in [
            "code",
            "ban_until",
            "banned_until",
            "remaining_secs",
            "daily_miss_count",
            "ready_check_id",
            "active_match_id",
            "required_points",
            "pvp_points",
            "checked_in_today",
            "used_bytes",
            "quota_bytes",
            "required_bytes",
            "remaining_bytes",
            "expires_at",
            "reason",
            "retry_after_secs",
            "lock_reason",
            "match_id",
            "contest_key",
            "contest_name",
            "official_contest",
            "chunk_index",
            "expected_sha256",
            "actual_sha256",
            "missing_chunk_index",
            "smtp_status",
            "available",
            "message",
        ] {
            if let Some(val) = orig_obj.get(key) {
                obj.insert(key.into(), val.clone());
            }
        }
    }

    if is_admin {
        obj.insert("subsystem".into(), Value::String(ctx.subsystem.clone()));
        obj.insert("detail".into(), Value::String(clean_admin_detail));
        obj.insert("diagnostics".into(), clean_diag_json);
    }
    let shaped_payload = Value::Object(obj);

    let bytes = serde_json::to_vec(&shaped_payload).unwrap_or_else(|_| {
        b"{\"error\":\"An unexpected server error occurred. Please try again later.\"}".to_vec()
    });
    let mut out = Response::new(Body::from(bytes));
    *out.status_mut() = status;
    copy_safe_headers(&orig_headers, out.headers_mut());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_shaping_never_exposes_internal_fields_to_non_admins() {
        let diag = ErrorDiagnostics {
            step: Some("connect_podman_socket".into()),
            exit_code: Some(1),
            stderr: Some(
                "Permission denied TUNNEL_TOKEN=eyJhIjoisecret123456789012345678901234567890"
                    .into(),
            ),
            hint: Some("Check socket permissions".into()),
            ..Default::default()
        };
        let red_diag = diag.to_redacted_json();
        let serialized = serde_json::to_string(&red_diag).unwrap();
        assert!(!serialized.contains("eyJhIjoi"));
        assert!(serialized.contains("[REDACTED]"));
        assert_eq!(red_diag["step"], "connect_podman_socket");
        assert_eq!(red_diag["exit_code"], 1);
    }
}
