//! Centralized database error logging endpoints (`/api/v2/admin/logs*`)
//! strictly restricted to verified `owner` and `super_admin` accounts, plus
//! write-only client error reporting (`/api/v2/client-errors`).

use crate::error::{
    AppError, ErrorDiagnostics, generate_error_id, pagination_bounds, redact_json, redact_secrets,
};
use crate::middleware::error_logger::persist_error_log;
use crate::permissions::{AuthUser, RequireGlobalAdmin, extract_client_ip};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, QueryBuilder, Row};

/// Query parameters for filtering paginated admin error logs.
#[derive(Debug, Default, Deserialize)]
pub struct AdminLogsQuery {
    pub q: Option<String>,
    pub severity: Option<String>,
    pub subsystem: Option<String>,
    pub status_min: Option<i16>,
    pub status_max: Option<i16>,
    pub resolved: Option<String>,
    pub user_id: Option<i64>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

/// Optional body for `POST /api/v2/admin/logs/:id/resolve`.
#[derive(Debug, Default, Deserialize)]
pub struct ResolveErrorLogPayload {
    pub is_resolved: Option<bool>,
}

/// Parameters for `DELETE /api/v2/admin/logs/prune`.
#[derive(Debug, Default, Deserialize)]
pub struct PruneErrorLogsQuery {
    pub older_than_days: Option<i32>,
    pub resolved_only: Option<bool>,
}

/// Payload accepted on write-only `POST /api/v2/client-errors`.
#[derive(Debug, Deserialize)]
pub struct ClientErrorPayload {
    pub severity: Option<String>,
    pub subsystem: Option<String>,
    pub path: Option<String>,
    pub user_message: String,
    pub detail: Option<String>,
    pub context: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct SystemErrorLogDto {
    pub id: i64,
    pub error_id: String,
    pub severity: String,
    pub subsystem: String,
    pub http_method: String,
    pub request_path: String,
    pub status_code: i16,
    pub user_id: Option<i64>,
    pub username: String,
    pub client_ip: String,
    pub user_message: String,
    pub admin_detail: String,
    pub diagnostics_json: Value,
    pub is_resolved: bool,
    pub resolved_by: Option<i64>,
    pub resolved_by_username: Option<String>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn row_to_dto(row: &sqlx::postgres::PgRow) -> SystemErrorLogDto {
    SystemErrorLogDto {
        id: row.get("id"),
        error_id: row.get("error_id"),
        severity: row.get("severity"),
        subsystem: row.get("subsystem"),
        http_method: row.get("http_method"),
        request_path: row.get("request_path"),
        status_code: row.get("status_code"),
        user_id: row.get("user_id"),
        username: row.get("username"),
        client_ip: row.get("client_ip"),
        user_message: row.get("user_message"),
        admin_detail: row.get("admin_detail"),
        diagnostics_json: row.get("diagnostics_json"),
        is_resolved: row.get("is_resolved"),
        resolved_by: row.get("resolved_by"),
        resolved_by_username: row.try_get("resolved_by_username").ok().flatten(),
        resolved_at: row.get("resolved_at"),
        created_at: row.get("created_at"),
    }
}

fn normalize_severity_filter(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    match raw
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
    {
        None => Ok(None),
        Some(s) => {
            let lower = s.to_ascii_lowercase();
            if matches!(lower.as_str(), "warning" | "error" | "critical") {
                Ok(Some(lower))
            } else {
                Err("Invalid severity filter. Allowed: warning, error, critical.")
            }
        }
    }
}

fn normalize_subsystem_filter(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    match raw
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
    {
        None => Ok(None),
        Some(s) => {
            let lower = s.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "auth"
                    | "cloudflared"
                    | "judge"
                    | "submission"
                    | "problem"
                    | "contest"
                    | "media"
                    | "ide"
                    | "admin"
                    | "database"
                    | "http"
                    | "system"
            ) {
                Ok(Some(lower))
            } else {
                Err("Invalid subsystem filter.")
            }
        }
    }
}

struct LogFilterParams<'a> {
    search_pat: &'a Option<String>,
    severity: &'a Option<String>,
    subsystem: &'a Option<String>,
    status_min: Option<i16>,
    status_max: Option<i16>,
    resolved: &'a str,
    user_id: Option<i64>,
}

fn push_filters<'a>(qb: &mut QueryBuilder<'a, sqlx::Postgres>, filters: &LogFilterParams<'a>) {
    qb.push(" WHERE 1=1");
    if let Some(pat) = filters.search_pat {
        qb.push(" AND (sel.error_id ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR sel.request_path ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR sel.user_message ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR sel.admin_detail ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR sel.username ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\')");
    }
    if let Some(sev) = filters.severity {
        qb.push(" AND sel.severity = ").push_bind(sev.as_str());
    }
    if let Some(sub) = filters.subsystem {
        qb.push(" AND sel.subsystem = ").push_bind(sub.as_str());
    }
    if let Some(min_s) = filters.status_min {
        qb.push(" AND sel.status_code >= ").push_bind(min_s);
    }
    if let Some(max_s) = filters.status_max {
        qb.push(" AND sel.status_code <= ").push_bind(max_s);
    }
    match filters.resolved {
        "open" => {
            qb.push(" AND sel.is_resolved = FALSE");
        }
        "resolved" => {
            qb.push(" AND sel.is_resolved = TRUE");
        }
        _ => {}
    }
    if let Some(uid) = filters.user_id {
        qb.push(" AND sel.user_id = ").push_bind(uid);
    }
}

/// `POST /api/v2/client-errors`: Write-only endpoint recording authenticated frontend runtime failures.
pub async fn record_client_error(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<ClientErrorPayload>,
) -> impl IntoResponse {
    let trimmed_msg = payload.user_message.trim();
    if trimmed_msg.is_empty() {
        return AppError::bad_request(
            "system",
            "user_message cannot be empty",
            "Empty client error report",
        )
        .into_response();
    }
    let severity = match payload
        .severity
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("warning") => "warning",
        Some("critical") => "critical",
        _ => "error",
    };
    let subsystem = normalize_subsystem_filter(payload.subsystem.as_deref())
        .ok()
        .flatten()
        .unwrap_or_else(|| "system".to_string());
    let req_path: String = payload
        .path
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(512)
        .collect();
    let user_msg: String = trimmed_msg.chars().take(1000).collect();
    let admin_detail: String = payload
        .detail
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&user_msg)
        .chars()
        .take(8000)
        .collect();
    let diag = ErrorDiagnostics {
        step: Some("frontend_client_report".to_string()),
        extra: payload.context.map(redact_json),
        ..Default::default()
    };
    let diag_val = diag.to_redacted_json();
    let error_id = generate_error_id();
    let client_ip = extract_client_ip(&headers).unwrap_or_else(|| "127.0.0.1".to_string());

    persist_error_log(
        &pool,
        &error_id,
        severity,
        &subsystem,
        "CLIENT",
        &req_path,
        0,
        Some(user.id as i64),
        &user.username,
        &client_ip,
        &redact_secrets(&user_msg),
        &redact_secrets(&admin_detail),
        &diag_val,
    )
    .await;

    (
        StatusCode::CREATED,
        Json(json!({
            "status": "recorded",
            "error_id": error_id,
        })),
    )
        .into_response()
}

/// `GET /api/v2/admin/logs`: Paginated system error logs strictly for `owner` and `super_admin`.
pub async fn list_admin_logs(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Query(query): Query<AdminLogsQuery>,
) -> impl IntoResponse {
    let severity = match normalize_severity_filter(query.severity.as_deref()) {
        Ok(v) => v,
        Err(msg) => return AppError::bad_request("admin", msg, msg).into_response(),
    };
    let subsystem = match normalize_subsystem_filter(query.subsystem.as_deref()) {
        Ok(v) => v,
        Err(msg) => return AppError::bad_request("admin", msg, msg).into_response(),
    };
    let resolved_mode = query
        .resolved
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .filter(|s| matches!(s.as_str(), "all" | "open" | "resolved"))
        .unwrap_or_else(|| "all".to_string());

    let search_pat = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like_pattern(s)));

    let (page, per_page, offset) = pagination_bounds(query.page, query.per_page, 25, 100);

    let filters = LogFilterParams {
        search_pat: &search_pat,
        severity: &severity,
        subsystem: &subsystem,
        status_min: query.status_min,
        status_max: query.status_max,
        resolved: &resolved_mode,
        user_id: query.user_id,
    };

    let mut count_qb =
        QueryBuilder::<sqlx::Postgres>::new("SELECT COUNT(*)::bigint FROM system_error_logs sel");
    push_filters(&mut count_qb, &filters);
    let total: i64 = match count_qb.build_query_scalar().fetch_one(&pool).await {
        Ok(v) => v,
        Err(e) => {
            return AppError::internal(
                "database",
                format!("Failed counting system_error_logs: {}", e),
                Some("count_system_error_logs"),
                Some("Verify system_error_logs migration was applied."),
            )
            .into_response();
        }
    };

    let mut data_qb = QueryBuilder::<sqlx::Postgres>::new(
        r#"
        SELECT sel.id, sel.error_id, sel.severity, sel.subsystem, sel.http_method, sel.request_path,
               sel.status_code, sel.user_id, sel.username, sel.client_ip, sel.user_message,
               sel.admin_detail, sel.diagnostics_json, sel.is_resolved, sel.resolved_by,
               ru.username AS resolved_by_username, sel.resolved_at, sel.created_at
        FROM system_error_logs sel
        LEFT JOIN users ru ON ru.id = sel.resolved_by
        "#,
    );
    push_filters(&mut data_qb, &filters);
    data_qb
        .push(" ORDER BY sel.created_at DESC, sel.id DESC LIMIT ")
        .push_bind(per_page)
        .push(" OFFSET ")
        .push_bind(offset);

    let rows = match data_qb.build().fetch_all(&pool).await {
        Ok(r) => r,
        Err(e) => {
            return AppError::internal(
                "database",
                format!("Failed fetching system_error_logs: {}", e),
                Some("fetch_system_error_logs"),
                None,
            )
            .into_response();
        }
    };

    let summary_row = sqlx::query(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE is_resolved = FALSE)::bigint AS total_open,
            COUNT(*) FILTER (WHERE severity = 'critical' AND created_at >= NOW() - INTERVAL '24 hours')::bigint AS critical_24h,
            COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours')::bigint AS errors_24h
        FROM system_error_logs
        "#,
    )
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let (total_open, critical_24h, errors_24h) = match summary_row {
        Some(r) => (
            r.get::<i64, _>("total_open"),
            r.get::<i64, _>("critical_24h"),
            r.get::<i64, _>("errors_24h"),
        ),
        None => (0, 0, 0),
    };

    let items: Vec<SystemErrorLogDto> = rows.iter().map(row_to_dto).collect();
    let total_pages = if total == 0 {
        1
    } else {
        (total + per_page - 1) / per_page
    };

    Json(json!({
        "status": "success",
        "data": items,
        "summary": {
            "total_open": total_open,
            "critical_24h": critical_24h,
            "errors_24h": errors_24h,
        },
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "total_pages": total_pages,
        }
    }))
    .into_response()
}

/// `GET /api/v2/admin/logs/:id`: Fetches full detail for a single error log record.
pub async fn get_admin_log_detail(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT sel.id, sel.error_id, sel.severity, sel.subsystem, sel.http_method, sel.request_path,
               sel.status_code, sel.user_id, sel.username, sel.client_ip, sel.user_message,
               sel.admin_detail, sel.diagnostics_json, sel.is_resolved, sel.resolved_by,
               ru.username AS resolved_by_username, sel.resolved_at, sel.created_at
        FROM system_error_logs sel
        LEFT JOIN users ru ON ru.id = sel.resolved_by
        WHERE sel.id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(r)) => Json(json!({
            "status": "success",
            "data": row_to_dto(&r),
        }))
        .into_response(),
        Ok(None) => AppError::with_diagnostics(
            StatusCode::NOT_FOUND,
            "admin",
            "The requested log entry could not be found.",
            format!("system_error_logs row id={} not found", id),
            ErrorDiagnostics::default(),
        )
        .into_response(),
        Err(e) => AppError::internal(
            "database",
            format!("Failed fetching error log {}: {}", id, e),
            Some("get_admin_log_detail"),
            None,
        )
        .into_response(),
    }
}

/// `POST /api/v2/admin/logs/:id/resolve`: Marks a log entry as resolved or reopened.
pub async fn resolve_admin_log(
    RequireGlobalAdmin(admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Path(id): Path<i64>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let next_resolved = if body.is_empty() {
        true
    } else {
        serde_json::from_slice::<ResolveErrorLogPayload>(&body)
            .ok()
            .and_then(|p| p.is_resolved)
            .unwrap_or(true)
    };

    let updated = sqlx::query(
        r#"
        UPDATE system_error_logs
        SET is_resolved = $2,
            resolved_by = CASE WHEN $2 THEN $3 ELSE NULL END,
            resolved_at = CASE WHEN $2 THEN NOW() ELSE NULL END
        WHERE id = $1
        RETURNING id
        "#,
    )
    .bind(id)
    .bind(next_resolved)
    .bind(admin.id as i64)
    .fetch_optional(&pool)
    .await;

    match updated {
        Ok(Some(_)) => get_admin_log_detail(RequireGlobalAdmin(admin), State(pool), Path(id))
            .await
            .into_response(),
        Ok(None) => AppError::with_diagnostics(
            StatusCode::NOT_FOUND,
            "admin",
            "The requested log entry could not be found.",
            format!("system_error_logs row id={} not found", id),
            ErrorDiagnostics::default(),
        )
        .into_response(),
        Err(e) => AppError::internal(
            "database",
            format!("Failed resolving error log {}: {}", id, e),
            Some("resolve_admin_log"),
            None,
        )
        .into_response(),
    }
}

/// `DELETE /api/v2/admin/logs/prune`: Deletes resolved or aged logs older than N days (default 30).
pub async fn prune_admin_logs(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Query(query): Query<PruneErrorLogsQuery>,
) -> impl IntoResponse {
    let days = query.older_than_days.unwrap_or(30).clamp(1, 3650);
    let resolved_only = query.resolved_only.unwrap_or(false);

    let res = sqlx::query(
        r#"
        DELETE FROM system_error_logs
        WHERE (created_at < NOW() - make_interval(days => $1) AND ($2::boolean = FALSE OR is_resolved = TRUE))
           OR ($2::boolean = TRUE AND is_resolved = TRUE)
        "#,
    )
    .bind(days)
    .bind(resolved_only)
    .execute(&pool)
    .await;

    match res {
        Ok(done) => Json(json!({
            "status": "success",
            "deleted_count": done.rows_affected(),
            "older_than_days": days,
            "resolved_only": resolved_only,
        }))
        .into_response(),
        Err(e) => AppError::internal(
            "database",
            format!("Failed pruning system_error_logs: {}", e),
            Some("prune_admin_logs"),
            None,
        )
        .into_response(),
    }
}
