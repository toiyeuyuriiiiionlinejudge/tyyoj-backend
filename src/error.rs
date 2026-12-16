//! Centralized HTTP error sanitization, secret scrubbing, structured admin
//! diagnostics (`AppError`), and bounded pagination utilities for Axum routes.

use axum::{
    Json,
    extract::{FromRequest, Request, rejection::JsonRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fmt;

/// Maps standard HTTP status codes to safe, generic user-facing error messages.
pub fn generic_error_message(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "Invalid request. Please check your input and try again.",
        StatusCode::UNAUTHORIZED => "Please sign in to access this feature.",
        StatusCode::FORBIDDEN => "You do not have permission to perform this action.",
        StatusCode::NOT_FOUND => "The requested resource could not be found.",
        StatusCode::CONFLICT => "The requested operation conflicts with existing state.",
        StatusCode::UNPROCESSABLE_ENTITY => {
            "Submitted data could not be processed. Please review your input."
        }
        StatusCode::TOO_MANY_REQUESTS => {
            "Too many requests. Please wait a moment before trying again."
        }
        StatusCode::BAD_GATEWAY => "A backend service operation failed. Please try again later.",
        StatusCode::INTERNAL_SERVER_ERROR | StatusCode::SERVICE_UNAVAILABLE => {
            "An unexpected server error occurred. Please try again later."
        }
        _ if status.is_server_error() => {
            "An unexpected server error occurred. Please try again later."
        }
        _ => "Invalid request. Please check your input and try again.",
    }
}

/// Generates a unique collision-resistant reference identifier (`ERR-YYYYMMDD-XXXXXX`).
pub fn generate_error_id() -> String {
    let date_part = Utc::now().format("%Y%m%d");
    let rand_part = rand::random::<u32>() & 0x00FF_FFFF;
    format!("ERR-{}-{:06X}", date_part, rand_part)
}

/// Infers canonical subsystem name (`'auth' | 'cloudflared' | ...`) from an API path.
pub fn infer_subsystem_from_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/cloudflared") {
        "cloudflared"
    } else if lower.contains("/auth")
        || lower.contains("/login")
        || lower.contains("/register")
        || lower.contains("/2fa")
        || lower.contains("/webauthn")
        || lower.contains("/password")
    {
        "auth"
    } else if lower.contains("/judge") {
        "judge"
    } else if lower.contains("/submission")
        || lower.contains("/submit")
        || lower.contains("/rejudge")
    {
        "submission"
    } else if lower.contains("/problem") {
        "problem"
    } else if lower.contains("/contest") {
        "contest"
    } else if lower.contains("/media")
        || lower.contains("/avatar")
        || lower.contains("/background")
        || lower.contains("/camo")
        || lower.contains("/upload")
    {
        "media"
    } else if lower.contains("/ide") {
        "ide"
    } else if lower.contains("/admin") {
        "admin"
    } else {
        "http"
    }
}

/// Structured diagnostic metadata captured for privileged administrators and persisted to DB.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ErrorDiagnostics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra: Option<Value>,
}

impl ErrorDiagnostics {
    /// Converts structured diagnostics into a secret-redacted JSON object.
    pub fn to_redacted_json(&self) -> Value {
        let mut map = Map::new();
        if let Some(ref s) = self.step
            && !s.trim().is_empty()
        {
            map.insert("step".into(), Value::String(redact_secrets(s)));
        }
        if let Some(code) = self.exit_code {
            map.insert("exit_code".into(), Value::Number(code.into()));
        }
        if let Some(ref s) = self.stderr
            && !s.trim().is_empty()
        {
            map.insert("stderr".into(), Value::String(redact_secrets(s)));
        }
        if let Some(ref s) = self.stdout
            && !s.trim().is_empty()
        {
            map.insert("stdout".into(), Value::String(redact_secrets(s)));
        }
        if let Some(ref h) = self.hint
            && !h.trim().is_empty()
        {
            map.insert("hint".into(), Value::String(redact_secrets(h)));
        }
        if let Some(ref r) = self.request_id
            && !r.trim().is_empty()
        {
            map.insert("request_id".into(), Value::String(r.clone()));
        }
        if let Some(ref ext) = self.extra {
            map.insert("extra".into(), redact_json(ext.clone()));
        }
        Value::Object(map)
    }
}

/// Extension attached to Axum responses so `error_logger_middleware` can persist
/// full technical diagnostics and enforce strict role-based response shaping.
#[derive(Debug, Clone)]
pub struct CapturedErrorContext {
    pub error_id: String,
    pub severity: String,
    pub subsystem: String,
    pub user_message: String,
    pub admin_detail: String,
    pub diagnostics: ErrorDiagnostics,
    pub already_logged: bool,
}

/// Rich application error carrying separate safe user messaging and full
/// secret-redacted administrator diagnostics.
#[derive(Debug, Clone)]
pub struct AppError {
    pub status: StatusCode,
    pub severity: String,
    pub subsystem: String,
    pub user_message: String,
    pub admin_detail: String,
    pub diagnostics: ErrorDiagnostics,
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{} {}] {}: {}",
            self.status.as_u16(),
            self.subsystem,
            self.user_message,
            self.admin_detail
        )
    }
}

impl AppError {
    /// Creates an [`AppError`] with full admin detail and structured diagnostics.
    pub fn with_diagnostics(
        status: StatusCode,
        subsystem: impl Into<String>,
        user_message: impl Into<String>,
        admin_detail: impl Into<String>,
        diagnostics: ErrorDiagnostics,
    ) -> Self {
        let severity = if status.as_u16() >= 500 {
            "critical".to_string()
        } else if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::FORBIDDEN {
            "warning".to_string()
        } else {
            "error".to_string()
        };
        Self {
            status,
            severity,
            subsystem: subsystem.into(),
            user_message: user_message.into(),
            admin_detail: admin_detail.into(),
            diagnostics,
        }
    }

    /// Overrides the error severity (`"warning" | "error" | "critical"`).
    pub fn severity(mut self, severity: &str) -> Self {
        let s = severity.trim().to_ascii_lowercase();
        if matches!(s.as_str(), "warning" | "error" | "critical") {
            self.severity = s;
        }
        self
    }

    /// Builds a 500 Internal Server Error carrying captured technical cause & step hint.
    pub fn internal(
        subsystem: impl Into<String>,
        admin_detail: impl fmt::Display,
        step: Option<&str>,
        hint: Option<&str>,
    ) -> Self {
        Self::with_diagnostics(
            StatusCode::INTERNAL_SERVER_ERROR,
            subsystem,
            generic_error_message(StatusCode::INTERNAL_SERVER_ERROR),
            admin_detail.to_string(),
            ErrorDiagnostics {
                step: step.map(ToString::to_string),
                hint: hint.map(ToString::to_string),
                ..Default::default()
            },
        )
    }

    /// Builds a 400 Bad Request with separate user summary and admin root cause.
    pub fn bad_request(
        subsystem: impl Into<String>,
        user_message: impl Into<String>,
        admin_detail: impl fmt::Display,
    ) -> Self {
        Self::with_diagnostics(
            StatusCode::BAD_REQUEST,
            subsystem,
            user_message,
            admin_detail.to_string(),
            ErrorDiagnostics::default(),
        )
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let error_id = generate_error_id();
        let safe_user = redact_secrets(&self.user_message);
        let redacted_detail = redact_secrets(&self.admin_detail);
        tracing::error!(
            error_id = %error_id,
            status = %self.status,
            subsystem = %self.subsystem,
            admin_detail = %redacted_detail,
            "API AppError"
        );
        // Response initially contains only safe public shape; middleware upgrades
        // it with `detail` + `diagnostics` exclusively for DB-verified privileged admins.
        let mut res = (
            self.status,
            Json(json!({
                "error": safe_user,
                "error_id": error_id,
            })),
        )
            .into_response();
        res.extensions_mut().insert(CapturedErrorContext {
            error_id,
            severity: self.severity,
            subsystem: self.subsystem,
            user_message: safe_user,
            admin_detail: redacted_detail,
            diagnostics: self.diagnostics,
            already_logged: false,
        });
        res
    }
}

fn is_url_scheme_start(s: &str, idx: usize) -> Option<&'static str> {
    let rest = &s[idx..];
    for scheme in [
        "postgres://",
        "postgresql://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
        "http://",
        "https://",
    ] {
        if rest
            .as_bytes()
            .get(..scheme.len())
            .is_some_and(|b| b.eq_ignore_ascii_case(scheme.as_bytes()))
        {
            return Some(scheme);
        }
    }
    None
}

fn scrub_credential_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if let Some(scheme) = is_url_scheme_start(input, i) {
            let after_scheme = i + scheme.len();
            let tail = &input[after_scheme..];
            let authority_end = tail
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | '>' | ']')
                })
                .unwrap_or(tail.len());
            let authority_and_path = &tail[..authority_end];
            let host_part_end = authority_and_path
                .find('/')
                .unwrap_or(authority_and_path.len());
            let authority = &authority_and_path[..host_part_end];
            if let Some(at_pos) = authority.rfind('@') {
                out.push_str(&input[i..after_scheme]);
                out.push_str("[REDACTED]@");
                out.push_str(&authority[at_pos + 1..]);
                i = after_scheme + host_part_end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_pem_blocks(input: &str) -> String {
    let mut current = input.to_string();
    loop {
        let lower = current.to_ascii_lowercase();
        let Some(start) = lower.find("-----begin ") else {
            break;
        };
        let Some(end_rel) = lower[start..].find("-----end ") else {
            current.replace_range(start.., "[REDACTED]");
            break;
        };
        let end_header_start = start + end_rel;
        let finish = current[end_header_start..]
            .find("-----")
            .and_then(|_after_begin_dashes| {
                let rem = &current[end_header_start + 9..];
                rem.find("-----").map(|k| end_header_start + 9 + k + 5)
            })
            .unwrap_or(current.len());
        current.replace_range(start..finish, "[REDACTED]");
    }
    current
}

fn is_sensitive_key_name(key: &str) -> bool {
    let clean = key
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | ' '))
        .to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "tunnel_token"
            | "tunnel_token_encrypted"
            | "credentials_json"
            | "credentials_json_encrypted"
            | "password"
            | "passwd"
            | "pwd"
            | "pg_password"
            | "tyyoj_pg_password"
            | "redis_password"
            | "rediscli_auth"
            | "initial_owner_password"
            | "jwt_secret"
            | "session_secret"
            | "tyyoj_session_secret"
            | "tyyoj_bridge_auth_key"
            | "tyyoj_cloudflared_encryption_key"
            | "cloudflared_encryption_key"
            | "tyyoj_internal_broadcast_secret"
            | "auth_key"
            | "api_key"
            | "token"
            | "access_token"
            | "refresh_token"
            | "bearer_token"
            | "ide_runner_secret"
            | "bridge_hmac_secret"
            | "secret"
            | "secret_key"
            | "encryption_key"
            | "camo_key"
            | "cookie"
            | "set-cookie"
            | "x-internal-secret"
            | "x-tyyoj-internal-key"
            | "x-ide-runner-secret"
    )
}

fn scrub_sensitive_kv_and_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        // Check Authorization: Bearer/Token <secret>
        if input.is_char_boundary(i) {
            let slice = &input[i..];
            let matched_auth_hdr = if slice
                .as_bytes()
                .get(..21)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"authorization: bearer"))
            {
                Some(21)
            } else if slice
                .as_bytes()
                .get(..20)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"authorization: token"))
            {
                Some(20)
            } else {
                None
            };
            if let Some(prefix_len) = matched_auth_hdr {
                out.push_str(&slice[..prefix_len]);
                let rest = &slice[prefix_len..];
                let ws_len = rest.len() - rest.trim_start_matches([' ', '\t']).len();
                out.push_str(&rest[..ws_len]);
                let val = &rest[ws_len..];
                let val_end = val
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ',' | ')'))
                    .unwrap_or(val.len());
                if val_end > 0 {
                    out.push_str("[REDACTED]");
                    i += prefix_len + ws_len + val_end;
                    continue;
                }
            }

            // Check Cookie: ... / Set-Cookie: ...
            let matched_cookie = if slice
                .as_bytes()
                .get(..11)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"set-cookie:"))
            {
                Some(11)
            } else if slice
                .as_bytes()
                .get(..7)
                .is_some_and(|b| b.eq_ignore_ascii_case(b"cookie:"))
            {
                Some(7)
            } else {
                None
            };
            if let Some(prefix_len) = matched_cookie {
                out.push_str(&slice[..prefix_len]);
                let rest = &slice[prefix_len..];
                let end = rest.find(['\n', '\r']).unwrap_or(rest.len());
                out.push_str(" [REDACTED]");
                i += prefix_len + end;
                continue;
            }
        }

        // Check delimiter `=` or `:` preceded by a sensitive key name
        let b = bytes[i];
        if (b == b'=' || b == b':') && !out.is_empty() {
            // Walk back over whitespace / closing quote in `out` to find key token
            let trimmed_out = out.trim_end_matches([' ', '\t']);
            let key_token_start = trimmed_out
                .rfind(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '"' | '\''))
                .map(|p| {
                    let ch_len = trimmed_out[p..]
                        .chars()
                        .next()
                        .map(|c| c.len_utf8())
                        .unwrap_or(1);
                    p + ch_len
                })
                .unwrap_or(0);
            let candidate_key = &trimmed_out[key_token_start..];
            if is_sensitive_key_name(candidate_key) {
                out.push(b as char);
                let after = &input[i + 1..];
                let ws_len = after.len() - after.trim_start_matches([' ', '\t']).len();
                out.push_str(&after[..ws_len]);
                let val = &after[ws_len..];
                if let Some(quote) = val.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    out.push(quote);
                    let inner = &val[1..];
                    let end_q = inner.find(quote).unwrap_or(inner.len());
                    if end_q > 0 && inner[..end_q] != *"[REDACTED]" {
                        out.push_str("[REDACTED]");
                    } else if end_q > 0 {
                        out.push_str(&inner[..end_q]);
                    }
                    let advance = 1 + ws_len + 1 + end_q;
                    if end_q < inner.len() {
                        out.push(quote);
                        i += advance + 1;
                    } else {
                        i += advance;
                    }
                    continue;
                } else {
                    let val_end = val
                        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | '}'))
                        .unwrap_or(val.len());
                    if val_end > 0 {
                        out.push_str("[REDACTED]");
                        i += 1 + ws_len + val_end;
                        continue;
                    }
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_sensitive_token_literal(tok: &str) -> bool {
    let is_tyyoj_api_tok = tok.starts_with("tyyoj_")
        && tok.len() >= 22
        && tok[6..].chars().all(|c| c.is_ascii_hexdigit());
    let is_long_hex_secret = tok.len() >= 48 && tok.chars().all(|c| c.is_ascii_hexdigit());
    let is_jwt_or_cf_token = (tok.starts_with("eyJ") && tok.len() >= 36)
        || (tok.len() >= 60
            && !tok.contains('/')
            && tok.chars().any(|c| c.is_ascii_uppercase())
            && (tok.chars().any(|c| c.is_ascii_digit()) || tok.contains('=') || tok.contains('+')));
    is_tyyoj_api_tok || is_long_hex_secret || is_jwt_or_cf_token
}

fn scrub_token_literals(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let ch = input[i..].chars().next().unwrap();
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '+' | '/' | '=') {
            let end_rel = input[i..]
                .find(|c: char| {
                    !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '=' | '.'))
                })
                .unwrap_or(input.len() - i);
            let tok = &input[i..i + end_rel];

            let is_bearer_standalone = tok.eq_ignore_ascii_case("Bearer");

            if is_sensitive_token_literal(tok) {
                out.push_str("[REDACTED]");
                i += end_rel;
                continue;
            }
            if let Some((lhs, rhs)) = tok.split_once('=')
                && !rhs.is_empty()
                && !rhs.chars().all(|c| c == '=')
                && is_sensitive_token_literal(rhs)
            {
                out.push_str(lhs);
                out.push_str("=[REDACTED]");
                i += end_rel;
                continue;
            }
            if is_bearer_standalone {
                out.push_str(tok);
                let after = &input[i + end_rel..];
                let ws_len = after.len() - after.trim_start_matches([' ', '\t']).len();
                if ws_len > 0 {
                    let val = &after[ws_len..];
                    let val_end = val
                        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')'))
                        .unwrap_or(val.len());
                    if val_end >= 8 {
                        out.push_str(&after[..ws_len]);
                        out.push_str("[REDACTED]");
                        i += end_rel + ws_len + val_end;
                        continue;
                    }
                }
            }
            out.push_str(tok);
            i += end_rel;
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Redacts secrets, credentials, tokens, cookies, PEM keys, and long base64
/// tunnel tokens cleanly before persisting logs or returning admin diagnostics.
pub fn redact_secrets(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let s1 = scrub_pem_blocks(raw);
    let s2 = scrub_credential_urls(&s1);
    let s3 = scrub_sensitive_kv_and_headers(&s2);
    scrub_token_literals(&s3)
}

/// Recursively scrubs sensitive fields inside a JSON `Value`.
pub fn redact_json(val: Value) -> Value {
    match val {
        Value::String(s) => Value::String(redact_secrets(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(redact_json).collect()),
        Value::Object(map) => {
            let mut next = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key_name(&k) {
                    next.insert(k, Value::String("[REDACTED]".to_string()));
                } else {
                    next.insert(k, redact_json(v));
                }
            }
            Value::Object(next)
        }
        other => other,
    }
}

/// Logs internal error details server-side via `tracing::error!` and returns
/// a sanitized JSON `{ "error": ..., "error_id": ... }` tuple while attaching
/// captured admin context for privileged responses and DB persistence.
pub fn sanitized_error(status: StatusCode, internal_log: impl std::fmt::Display) -> Response {
    let error_id = generate_error_id();
    let user_msg = generic_error_message(status);
    let admin_detail = redact_secrets(&internal_log.to_string());
    tracing::error!(error_id = %error_id, status = %status, internal_detail = %admin_detail, "API Error");
    let mut res = (
        status,
        Json(json!({
            "error": user_msg,
            "error_id": error_id,
        })),
    )
        .into_response();
    let severity = if status.is_server_error() {
        "critical"
    } else if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
        "warning"
    } else {
        "error"
    };
    res.extensions_mut().insert(CapturedErrorContext {
        error_id,
        severity: severity.to_string(),
        subsystem: String::new(),
        user_message: user_msg.to_string(),
        admin_detail,
        diagnostics: ErrorDiagnostics::default(),
        already_logged: false,
    });
    res
}

/// Alias kept for call sites expecting an Axum [`Response`] directly.
pub fn err_resp(status: StatusCode, internal_log: impl std::fmt::Display) -> Response {
    sanitized_error(status, internal_log)
}

/// Builds a JSON `{ "error": msg, "error_id": ... }` [`Response`] with context tracking.
pub fn json_error_msg(status: StatusCode, msg: &str) -> Response {
    let error_id = generate_error_id();
    let safe_public = if status.is_server_error() {
        generic_error_message(status).to_string()
    } else {
        redact_secrets(msg)
    };
    let admin_detail = redact_secrets(msg);
    let mut res = (
        status,
        Json(json!({
            "error": safe_public,
            "error_id": error_id,
        })),
    )
        .into_response();
    let severity = if status.is_server_error() {
        "critical"
    } else if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
        "warning"
    } else {
        "error"
    };
    res.extensions_mut().insert(CapturedErrorContext {
        error_id,
        severity: severity.to_string(),
        subsystem: String::new(),
        user_message: safe_public,
        admin_detail,
        diagnostics: ErrorDiagnostics::default(),
        already_logged: false,
    });
    res
}

/// Shorthand for a `400 Bad Request` JSON validation error response.
pub fn bad_req(msg: &str) -> Response {
    json_error_msg(StatusCode::BAD_REQUEST, msg)
}

/// Shorthand for a `403 Forbidden` JSON authorization error response.
pub fn forbidden(msg: &str) -> Response {
    json_error_msg(StatusCode::FORBIDDEN, msg)
}

/// Shorthand for a `404 Not Found` JSON error response.
pub fn not_found(msg: &str) -> Response {
    json_error_msg(StatusCode::NOT_FOUND, msg)
}

/// Deserializes an explicit JSON `null` as `Some(None)` while preserving
/// omitted fields as `None`, enabling partial PATCH-style nullable updates.
pub fn deserialize_double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// Computes normalized `(page, limit, offset)` pagination bounds.
pub fn pagination_bounds(
    page: Option<i64>,
    limit: Option<i64>,
    default_limit: i64,
    max_limit: i64,
) -> (i64, i64, i64) {
    let resolved_page = page.unwrap_or(1).max(1);
    let resolved_limit = limit.unwrap_or(default_limit).clamp(1, max_limit);
    let offset = (resolved_page - 1) * resolved_limit;
    (resolved_page, resolved_limit, offset)
}

/// Wrapper around Axum's `Json` extractor that suppresses Serde parse details
/// for non-admins and records diagnostics cleanly.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppJson<T>(pub T);

impl<S, T> FromRequest<S> for AppJson<T>
where
    axum::Json<T>: FromRequest<S, Rejection = JsonRejection>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(AppJson(value)),
            Err(rejection) => {
                let status = rejection.status();
                Err(sanitized_error(status, rejection))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secrets_masks_tokens_urls_passwords_and_pem_keys() {
        let sample = concat!(
            "TUNNEL_TOKEN=eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWYxMiIsInMiOiJzdXBlcl9zZWNyZXRfdmFsdWUifQ== ",
            "Authorization: Bearer tyyoj_0123456789abcdef0123456789abcdef ",
            "Cookie: tyyoj_session=secret_cookie_val; foo=bar\n",
            "db=postgres://tyyoj:VerySecretPass123@postgres:5432/tyyoj ",
            "redis=redis://:RedisPass999@redis:6379/0 ",
            "password=\"MyPass!99\" JWT_SECRET=superjwtsecretvalue123 token=custom_opaque_tok custom=tyyoj_fedcba9876543210fedcba9876543210 ",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE...\n-----END RSA PRIVATE KEY-----"
        );
        let scrubbed = redact_secrets(sample);
        for leaked in [
            "eyJhIjoi",
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
            "custom_opaque_tok",
            "secret_cookie_val",
            "VerySecretPass123",
            "RedisPass999",
            "MyPass!99",
            "superjwtsecretvalue123",
            "MIIEowIBAAKCAQE",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "Expected secret '{}' to be redacted in: {}",
                leaked,
                scrubbed
            );
        }
        assert!(scrubbed.contains("postgres://[REDACTED]@postgres:5432/tyyoj"));
        assert!(scrubbed.contains("redis://[REDACTED]@redis:6379/0"));
        assert!(scrubbed.contains("[REDACTED]"));
    }

    #[test]
    fn redact_secrets_preserves_harmless_paths_and_error_ids() {
        let raw = "ERR-20261204-8F3A1C failed at /var/problems/aplusb: exit code 1";
        assert_eq!(redact_secrets(raw), raw);
    }

    #[test]
    fn redact_secrets_handles_multibyte_utf8_diagnostics_without_panicking() {
        let gcc_diag = "check.cpp: In function ‘int main()’:\ncheck.cpp:2:14: error: ‘broken_token’ was not declared; Lỗi=thử\n";
        let scrubbed = redact_secrets(gcc_diag);
        assert!(scrubbed.contains("‘broken_token’"));
        assert!(scrubbed.contains("Lỗi=thử"));
    }

    #[test]
    fn error_id_format_matches_spec() {
        let eid = generate_error_id();
        assert!(eid.starts_with("ERR-"));
        assert_eq!(eid.len(), 19);
    }
}
