//! Administrative control plane routes (`/api/admin/*`, `/api/v2/admin/*`):
//! site config, user/tier management, judge controls, blog/problem/contest curation.

use super::problem_meta::{
    create_full_problem, fetch_problem_roles, update_full_problem, FullProblemPayload,
};
use crate::permissions::{AuthUser, RequireStaff};
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

// In-memory site config (with media_base_url backed by PostgreSQL misc_config)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteConfig {
    pub site_name: String,
    pub site_code: String,
    pub default_time_limit: f64,
    pub default_memory_limit: i64,
    pub registration_open: bool,
    pub submissions_open: bool,
    pub theme_default: String,
    pub max_submission_size_kb: i64,
    #[serde(default)]
    pub media_base_url: Option<String>,
}

static SITE_CONFIG: LazyLock<Mutex<SiteConfig>> = LazyLock::new(|| {
    Mutex::new(SiteConfig {
        site_name: "Toi Yêu Yuri Online Judge".to_string(),
        site_code: "TYYOJ".to_string(),
        default_time_limit: 2.0,
        default_memory_limit: 256,
        registration_open: true,
        submissions_open: true,
        theme_default: "system".to_string(),
        max_submission_size_kb: 64,
        media_base_url: Some(String::new()),
    })
});

#[derive(Debug, Deserialize)]
pub struct ImpersonatePayload {
    pub target_username: String,
}

#[derive(Debug, Deserialize)]
pub struct BanUserPayload {
    pub username: String,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MuteUserPayload {
    pub username: String,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdminUserLookupQuery {
    pub search: Option<String>,
}


#[derive(Debug, Deserialize)]
pub struct AdminBlogPayload {
    pub title: String,
    pub content: String,
    pub slug: Option<String>,
    pub is_pinned: Option<bool>,
    pub organization_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AdminPermissionsPayload {
    pub permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdminJudgePayload {
    pub name: String,
    #[serde(default)]
    pub auth_key: Option<String>,
    pub description: Option<String>,
    #[serde(default)]
    pub is_blocked: Option<bool>,
    #[serde(default, alias = "languages")]
    pub supported_languages: Option<Vec<String>>,
    #[serde(default)]
    pub grading_slots: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAdminJudgePayload {
    pub description: Option<String>,
    pub is_blocked: Option<bool>,
    #[serde(default, alias = "languages")]
    pub supported_languages: Option<Vec<String>>,
    pub grading_slots: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct AdminTicketReplyPayload {
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAdminTierPayload {
    pub admin_tier: String,
    pub media_quota_bytes: Option<i64>,
    #[serde(default)]
    pub use_default_quota: bool,
}

pub fn router(pool: PgPool) -> Router {
    Router::new()
        // Stats & System
        .route("/stats", get(get_admin_stats))
        .route("/system", get(system_info))
        // Impersonation
        .route("/impersonate", post(impersonate))
        .route("/stop-impersonate", post(stop_impersonate))
        // Submissions
        .route("/submissions", get(list_admin_submissions))
        .route("/submission/{id}/rejudge", post(rejudge))
        .route("/submission/{id}/abort", post(abort))
        .route("/rejudge/{id}", post(rejudge))
        .route("/abort/{id}", post(abort))
        // Users & Roles
        .route("/users", get(list_admin_users))
        .route("/users/lookup", get(lookup_admin_users))
        .route("/user/{username}/toggle-staff", post(toggle_staff))
        .route("/user/{username}/ban", post(ban_user_by_param))
        .route("/user/{username}/mute", post(mute_user_by_param))
        .route("/user/{username}/permissions", post(update_user_permissions))
        .route("/user/{username}/tier", put(update_user_tier).post(update_user_tier))
        .route("/users/{username}/tier", put(update_user_tier).post(update_user_tier))
        .route("/ban", post(ban_user))
        .route("/mute", post(mute_user))
        // Media Library & Base URL Config
        .route("/media", get(super::media::list_media_files))
        .route("/media/", get(super::media::list_media_files))
        .route(
            "/media/upload",
            post(super::media::upload_media).layer(DefaultBodyLimit::max(260 * 1024 * 1024)),
        )
        .route(
            "/media/base-url",
            get(super::media::get_media_base_url_handler)
                .put(super::media::update_media_base_url_handler),
        )
        .route("/media/{id}", delete(super::media::delete_media_file))
        // Problems CRUD
        .route("/problem-groups", get(list_problem_groups))
        .route("/problems", get(list_admin_problems).post(create_admin_problem).put(update_admin_problem_by_body))
        .route("/problem/{code}", get(get_admin_problem).put(update_admin_problem).delete(delete_admin_problem))
        .route("/problems/{code}", get(get_admin_problem).put(update_admin_problem).delete(delete_admin_problem))
        // Problem Test Data & Archives (role-guarded inside handlers for edit_own_problem / edit_all_problem)
        .route("/problems/{code}/data", get(super::problem_data::get_problem_data).put(super::problem_data::save_problem_data))
        .route("/problem/{code}/data", get(super::problem_data::get_problem_data).put(super::problem_data::save_problem_data))
        .route("/problems/{code}/data/download", get(super::problem_data::download_problem_zip))
        .route("/problem/{code}/data/download", get(super::problem_data::download_problem_zip))
        .route(
            "/problems/{code}/data/upload",
            post(super::problem_data::upload_problem_data_zip)
                .layer(axum::extract::DefaultBodyLimit::max(260 * 1024 * 1024)),
        )
        .route(
            "/problem/{code}/data/upload",
            post(super::problem_data::upload_problem_data_zip)
                .layer(axum::extract::DefaultBodyLimit::max(260 * 1024 * 1024)),
        )
        .route(
            "/problems/{code}/data/build-zip",
            post(super::problem_data::build_problem_data_zip)
                .layer(axum::extract::DefaultBodyLimit::max(260 * 1024 * 1024)),
        )
        .route(
            "/problem/{code}/data/build-zip",
            post(super::problem_data::build_problem_data_zip)
                .layer(axum::extract::DefaultBodyLimit::max(260 * 1024 * 1024)),
        )
        // Contests CRUD & Contest Actions
        .route(
            "/contests",
            get(super::contests::list_admin_contests).post(super::contests::create_admin_contest),
        )
        .route("/contests/recover", post(super::contests::recover_admin_contests))
        .route("/contests/rate-all", post(super::contests::rate_all_contests))
        .route(
            "/contests/{key}",
            get(super::contests::get_admin_contest)
                .put(super::contests::update_admin_contest)
                .delete(super::contests::delete_admin_contest),
        )
        .route(
            "/contest/{key}",
            get(super::contests::get_admin_contest)
                .put(super::contests::update_admin_contest)
                .delete(super::contests::delete_admin_contest),
        )
        .route(
            "/contests/{key}/rate",
            post(super::contests::rate_contest_public),
        )
        .route(
            "/contest/{key}/rate",
            post(super::contests::rate_contest_public),
        )
        .route("/contests/{key}/clone", post(super::contests::clone_contest))
        .route("/contest/{key}/clone", post(super::contests::clone_contest))
        .route(
            "/contests/{key}/make-problems-public",
            post(super::contests::make_problems_public),
        )
        .route(
            "/contest/{key}/make-problems-public",
            post(super::contests::make_problems_public),
        )
        .route(
            "/contests/{key}/download-data",
            get(super::contests::download_contest_data),
        )
        .route(
            "/contest/{key}/download-data",
            get(super::contests::download_contest_data),
        )
        .route(
            "/contests/{key}/announcements",
            post(super::contests::create_contest_announcement),
        )
        .route(
            "/contest/{key}/announcements",
            post(super::contests::create_contest_announcement),
        )
        // Organizations CRUD
        .route(
            "/organizations",
            get(super::organizations::list_admin_organizations)
                .post(super::organizations::create_admin_organization),
        )
        .route(
            "/organizations/{slug}",
            get(super::organizations::get_admin_organization)
                .put(super::organizations::update_admin_organization)
                .delete(super::organizations::delete_admin_organization),
        )
        .route(
            "/organization/{slug}",
            get(super::organizations::get_admin_organization)
                .put(super::organizations::update_admin_organization)
                .delete(super::organizations::delete_admin_organization),
        )
        // Blogs CRUD
        .route("/blogs", get(list_admin_blogs).post(create_admin_blog))
        .route("/blog/{id}", put(update_admin_blog).delete(delete_admin_blog))
        .route("/blogs/{id}", put(update_admin_blog).delete(delete_admin_blog))
        // Judges & Languages
        .route("/judges", get(list_judges).post(create_admin_judge))
        .route("/judges/{id}", put(update_admin_judge).delete(delete_admin_judge))
        .route("/judges/{id}/regenerate-key", post(regenerate_judge_key))
        .route("/judge/{name}/toggle-block", post(toggle_block_judge))
        .route("/languages", get(list_admin_languages))
        // Tickets & Config
        .route("/tickets", get(list_admin_tickets))
        .route("/ticket/{id}/reply", post(reply_admin_ticket))
        .route("/tickets/{id}/reply", post(reply_admin_ticket))
        .route("/ticket/{id}/close", post(close_admin_ticket))
        .route("/config", get(get_admin_config).put(update_admin_config))
        .route(
            "/cloudflared",
            get(super::cloudflared::get_cloudflared_config)
                .put(super::cloudflared::update_cloudflared_config),
        )
        .route(
            "/cloudflared/restart",
            post(super::cloudflared::restart_cloudflared),
        )
        .route(
            "/cloudflared/logs",
            get(super::cloudflared::get_cloudflared_logs),
        )
        .with_state(pool)
}

// -------------------------------------------------------------
// 1. STATS & ANALYTICS
// -------------------------------------------------------------
async fn get_admin_stats(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let users_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let active_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT user_id) FROM submissions WHERE submitted_at >= NOW() - INTERVAL '24 hours'",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let banned_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_banned = TRUE")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let muted_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_muted = TRUE")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let problems_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM problems")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let contests_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM contests WHERE deleted_at IS NULL")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let organizations_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organizations")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let blogs_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM blogs")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let tickets_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tickets WHERE status = 'open'")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let judges_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM judge_judge")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    // Verdict distribution
    let verdict_rows = sqlx::query("SELECT verdict, COUNT(*) as cnt FROM submissions GROUP BY verdict")
        .fetch_all(&pool)
        .await
        .unwrap_or_default();

    let mut verdicts = HashMap::new();
    for v in &["AC", "WA", "TLE", "MLE", "RTE", "CE", "OLE", "QU", "CI", "AB"] {
        verdicts.insert(v.to_string(), 0i64);
    }
    for row in verdict_rows {
        let v: String = row.get("verdict");
        let cnt: i64 = row.get("cnt");
        verdicts.insert(v, cnt);
    }

    // 14-day daily submission volume
    let activity_rows = sqlx::query(
        r#"
        SELECT to_char(d::date, 'YYYY-MM-DD') AS day, COALESCE(COUNT(s.id), 0) AS cnt
        FROM generate_series(CURRENT_DATE - INTERVAL '13 days', CURRENT_DATE, '1 day'::interval) d
        LEFT JOIN submissions s ON s.submitted_at::date = d::date
        GROUP BY d::date
        ORDER BY d::date ASC
        "#,
    )
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let activity: Vec<_> = activity_rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "date": r.get::<String, _>("day"),
                "count": r.get::<i64, _>("cnt"),
            })
        })
        .collect();

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "kpi": {
                "users_count": users_count,
                "active_users_24h": active_24h,
                "banned_count": banned_count,
                "muted_count": muted_count,
                "problems_count": problems_count,
                "contests_count": contests_count,
                "organizations_count": organizations_count,
                "blogs_count": blogs_count,
                "tickets_count": tickets_count,
                "judges_count": judges_count,
            },
            "verdicts": verdicts,
            "activity": activity,
        }
    }))
    .into_response()
}

// -------------------------------------------------------------
// 2. PROBLEMS MANAGEMENT (wpadmin-level)
// -------------------------------------------------------------
fn map_admin_problem_row(p: &sqlx::postgres::PgRow) -> serde_json::Value {
    serde_json::json!({
        "id": p.get::<i32, _>("id"),
        "code": p.get::<String, _>("code"),
        "name": p.get::<String, _>("name"),
        "description": p.get::<String, _>("description"),
        "time_limit": p.get::<f64, _>("time_limit"),
        "memory_limit": p.get::<i32, _>("memory_limit"),
        "points": p.get::<i32, _>("points"),
        "is_public": p.get::<bool, _>("is_public"),
        "difficulty": p.get::<i16, _>("difficulty"),
        "is_manually_managed": p.get::<bool, _>("is_manually_managed"),
        "publish_date": p.get::<chrono::DateTime<chrono::Utc>, _>("publish_date"),
        "is_organization_private": p.get::<bool, _>("is_organization_private"),
        "organization_id": p.get::<Option<i64>, _>("organization_id"),
        "submission_source_visibility": p.get::<String, _>("submission_source_visibility"),
        "testcase_visibility": p.get::<String, _>("testcase_visibility"),
        "testcase_result_visibility": p.get::<String, _>("testcase_result_visibility"),
        "allow_view_feedback": p.get::<bool, _>("allow_view_feedback"),
        "allow_full_markdown": p.get::<bool, _>("allow_full_markdown"),
        "allow_source_access": p.get::<bool, _>("allow_source_access"),
        "pdf_url": p.get::<String, _>("pdf_url"),
        "source": p.get::<String, _>("source"),
        "license": p.get::<String, _>("license"),
        "partial_points": p.get::<bool, _>("partial_points"),
        "short_circuit": p.get::<bool, _>("short_circuit"),
        "problem_group": p.get::<String, _>("problem_group"),
        "problem_types": p.get::<Vec<String>, _>("problem_types"),
        "problem_tags": p.get::<Vec<String>, _>("problem_tags"),
        "allowed_languages": p.get::<Vec<String>, _>("allowed_languages"),
        "authors": p.get::<Vec<String>, _>("authors"),
        "curators": p.get::<Vec<String>, _>("curators"),
        "testers": p.get::<Vec<String>, _>("testers"),
        "banned_users": p.get::<Vec<String>, _>("banned_users"),
        "author": p.get::<Option<String>, _>("author").unwrap_or_else(|| "admin".into()),
        "created_at": p.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
    })
}

async fn list_admin_problems(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT p.id, p.code, p.name, p.description, p.time_limit, p.memory_limit, p.points,
               p.is_public, p.difficulty, p.is_manually_managed, p.publish_date,
               p.is_organization_private, p.organization_id::bigint AS organization_id,
               p.submission_source_visibility, p.testcase_visibility, p.testcase_result_visibility,
               p.allow_view_feedback, p.allow_full_markdown, p.allow_source_access,
               p.pdf_url, p.source, p.license, p.partial_points, p.short_circuit,
               p.problem_group, p.problem_types, p.problem_tags, p.allowed_languages,
               p.created_at, u.username AS author,
               ARRAY(SELECT u2.username FROM problem_authors pa JOIN users u2 ON pa.user_id = u2.id WHERE pa.problem_id = p.id ORDER BY u2.username) AS authors,
               ARRAY(SELECT u2.username FROM problem_curators pc JOIN users u2 ON pc.user_id = u2.id WHERE pc.problem_id = p.id ORDER BY u2.username) AS curators,
               ARRAY(SELECT u2.username FROM problem_testers pt JOIN users u2 ON pt.user_id = u2.id WHERE pt.problem_id = p.id ORDER BY u2.username) AS testers,
               ARRAY(SELECT u2.username FROM problem_banned_users pb JOIN users u2 ON pb.user_id = u2.id WHERE pb.problem_id = p.id ORDER BY u2.username) AS banned_users
        FROM problems p
        LEFT JOIN users u ON p.author_id = u.id
        ORDER BY p.id DESC
        LIMIT 200
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(probs) => {
            let data: Vec<_> = probs.iter().map(map_admin_problem_row).collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn get_admin_problem(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT p.id, p.code, p.name, p.description, p.time_limit, p.memory_limit, p.points,
               p.is_public, p.difficulty, p.is_manually_managed, p.publish_date,
               p.is_organization_private, p.organization_id::bigint AS organization_id,
               p.submission_source_visibility, p.testcase_visibility, p.testcase_result_visibility,
               p.allow_view_feedback, p.allow_full_markdown, p.allow_source_access,
               p.pdf_url, p.source, p.license, p.partial_points, p.short_circuit,
               p.problem_group, p.problem_types, p.problem_tags, p.allowed_languages,
               p.created_at, u.username AS author,
               ARRAY(SELECT u2.username FROM problem_authors pa JOIN users u2 ON pa.user_id = u2.id WHERE pa.problem_id = p.id ORDER BY u2.username) AS authors,
               ARRAY(SELECT u2.username FROM problem_curators pc JOIN users u2 ON pc.user_id = u2.id WHERE pc.problem_id = p.id ORDER BY u2.username) AS curators,
               ARRAY(SELECT u2.username FROM problem_testers pt JOIN users u2 ON pt.user_id = u2.id WHERE pt.problem_id = p.id ORDER BY u2.username) AS testers,
               ARRAY(SELECT u2.username FROM problem_banned_users pb JOIN users u2 ON pb.user_id = u2.id WHERE pb.problem_id = p.id ORDER BY u2.username) AS banned_users
        FROM problems p
        LEFT JOIN users u ON p.author_id = u.id
        WHERE p.code = $1
        "#,
    )
    .bind(&code)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(p)) => Json(serde_json::json!({
            "status": "success",
            "data": map_admin_problem_row(&p)
        }))
        .into_response(),
        Ok(None) => crate::error::sanitized_error(StatusCode::NOT_FOUND, "Admin problem not found").into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn create_admin_problem(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    match create_full_problem(&pool, staff.id, payload).await {
        Ok((id, code)) => {
            let roles = fetch_problem_roles(&pool, id).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Problem {} created successfully", code),
                "id": id,
                "code": code,
                "roles": roles
            }))
            .into_response()
        }
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn update_admin_problem(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    match update_full_problem(&pool, &code, payload).await {
        Ok(id) => {
            let roles = fetch_problem_roles(&pool, id).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Problem {} updated successfully", code),
                "id": id,
                "code": code,
                "roles": roles
            }))
            .into_response()
        }
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn update_admin_problem_by_body(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    let code = match payload.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => c.to_string(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Problem code is required for update." })),
            )
                .into_response();
        }
    };
    match update_full_problem(&pool, &code, payload).await {
        Ok(id) => Json(serde_json::json!({
            "status": "success",
            "message": format!("Problem {} updated successfully", code),
            "id": id,
            "code": code
        }))
        .into_response(),
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn lookup_admin_users(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    Query(query): Query<AdminUserLookupQuery>,
) -> impl IntoResponse {
    let pattern = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));

    let rows = sqlx::query(
        r#"
        SELECT id, username, email, is_staff, is_superuser
        FROM users
        WHERE ($1::text IS NULL OR username ILIKE $1 ESCAPE '\' OR email ILIKE $1 ESCAPE '\')
        ORDER BY username ASC
        LIMIT 100
        "#,
    )
    .bind(pattern)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(users) => {
            let data: Vec<_> = users
                .into_iter()
                .map(|u| {
                    serde_json::json!({
                        "id": u.get::<i32, _>("id"),
                        "username": u.get::<String, _>("username"),
                        "email": u.get::<String, _>("email"),
                        "is_staff": u.get::<bool, _>("is_staff"),
                        "is_superuser": u.get::<bool, _>("is_superuser"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn list_problem_groups(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query("SELECT id, name, description FROM problem_groups ORDER BY name ASC")
        .fetch_all(&pool)
        .await;

    match rows {
        Ok(groups) => {
            let data: Vec<_> = groups
                .into_iter()
                .map(|g| {
                    serde_json::json!({
                        "id": g.get::<i32, _>("id"),
                        "name": g.get::<String, _>("name"),
                        "description": g.get::<String, _>("description"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn delete_admin_problem(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let res = sqlx::query("DELETE FROM problems WHERE code = $1")
        .bind(&code)
        .execute(&pool)
        .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => {
            crate::utils::redis_cache::invalidate_problem_cache(&code).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Problem {} deleted successfully", code)
            }))
            .into_response()
        }
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Problem not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// -------------------------------------------------------------
// 3. CONTESTS MANAGEMENT (delegated to api::contests)
// -------------------------------------------------------------

// -------------------------------------------------------------
// 4. ORGANIZATIONS MANAGEMENT (delegated to api::organizations)
// -------------------------------------------------------------

// -------------------------------------------------------------
// 5. BLOGS MANAGEMENT
// -------------------------------------------------------------
async fn list_admin_blogs(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT b.id, b.slug, b.title, b.content, b.is_pinned, b.created_at, u.username as author
        FROM blogs b
        JOIN users u ON b.user_id = u.id
        ORDER BY b.id DESC
        LIMIT 100
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(blogs) => {
            let data: Vec<_> = blogs
                .into_iter()
                .map(|b| {
                    serde_json::json!({
                        "id": b.get::<i32, _>("id"),
                        "slug": b.get::<Option<String>, _>("slug"),
                        "title": b.get::<String, _>("title"),
                        "content": b.get::<String, _>("content"),
                        "is_pinned": b.get::<bool, _>("is_pinned"),
                        "author": b.get::<String, _>("author"),
                        "created_at": b.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn create_admin_blog(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminBlogPayload>,
) -> impl IntoResponse {
    let clean_title = match crate::utils::sanitize::reject_and_sanitize_title(&payload.title) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let clean_content = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.content) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let res = sqlx::query(
        r#"
        INSERT INTO blogs (user_id, title, content, slug, is_pinned, organization_id)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id
        "#,
    )
    .bind(staff.id)
    .bind(&clean_title)
    .bind(&clean_content)
    .bind(&payload.slug)
    .bind(payload.is_pinned.unwrap_or(false))
    .bind(payload.organization_id.map(|id| id as i32))
    .fetch_one(&pool)
    .await;

    match res {
        Ok(r) => {
            let id: i32 = r.get("id");
            Json(serde_json::json!({
                "status": "success",
                "message": "Blog post created successfully",
                "id": id
            }))
            .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::BAD_REQUEST, e)
            .into_response(),
    }
}

async fn update_admin_blog(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminBlogPayload>,
) -> impl IntoResponse {
    let clean_title = match crate::utils::sanitize::reject_and_sanitize_title(&payload.title) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let clean_content = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.content) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let res = sqlx::query(
        r#"
        UPDATE blogs
        SET title = COALESCE(NULLIF($2, ''), title),
            content = COALESCE(NULLIF($3, ''), content),
            slug = COALESCE($4, slug),
            is_pinned = COALESCE($5, is_pinned),
            organization_id = COALESCE($6, organization_id)
        WHERE id = $1
        RETURNING id
        "#,
    )
    .bind(id)
    .bind(&clean_title)
    .bind(&clean_content)
    .bind(&payload.slug)
    .bind(payload.is_pinned)
    .bind(payload.organization_id.map(|id| id as i32))
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(_)) => Json(serde_json::json!({
            "status": "success",
            "message": format!("Blog post {} updated successfully", id)
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Blog post not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn delete_admin_blog(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    let res = sqlx::query("DELETE FROM blogs WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => Json(serde_json::json!({
            "status": "success",
            "message": format!("Blog post {} deleted successfully", id)
        }))
        .into_response(),
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Blog post not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// -------------------------------------------------------------
// 6. SUBMISSIONS MANAGEMENT
// -------------------------------------------------------------
async fn list_admin_submissions(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT s.id, s.user_id, u.username, s.problem_id, p.code as problem_code,
               s.contest_id, s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        JOIN problems p ON s.problem_id = p.id
        ORDER BY s.id DESC
        LIMIT 200
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(subs) => {
            let data: Vec<_> = subs
                .into_iter()
                .map(|s| {
                    serde_json::json!({
                        "id": s.get::<i32, _>("id"),
                        "user_id": s.get::<i32, _>("user_id"),
                        "username": s.get::<String, _>("username"),
                        "problem_id": s.get::<i32, _>("problem_id"),
                        "problem_code": s.get::<String, _>("problem_code"),
                        "contest_id": s.get::<Option<i32>, _>("contest_id"),
                        "language": s.get::<String, _>("language"),
                        "verdict": s.get::<String, _>("verdict"),
                        "points": s.get::<f64, _>("points"),
                        "time_taken": s.get::<f64, _>("time_taken"),
                        "memory_taken": s.get::<i32, _>("memory_taken"),
                        "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// -------------------------------------------------------------
// 7. USERS & ROLES MANAGEMENT
// -------------------------------------------------------------
async fn list_admin_users(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT u.id, u.username, u.email, u.is_active, u.is_staff, u.is_superuser,
               u.is_banned, u.is_muted, u.date_joined,
               COALESCE(u.admin_tier, 'none') AS admin_tier,
               u.media_quota_bytes,
               COALESCE((SELECT SUM(m.file_size)::bigint FROM media_files m WHERE m.uploader_id = u.id), 0)::bigint AS media_used_bytes,
               COALESCE(array_agg(p.codename) FILTER (WHERE p.codename IS NOT NULL), '{}') as permissions
        FROM users u
        LEFT JOIN user_permissions up ON u.id = up.user_id
        LEFT JOIN permissions p ON up.permission_id = p.id
        GROUP BY u.id
        ORDER BY u.id ASC
        LIMIT 200
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(users) => {
            let data: Vec<_> = users
                .into_iter()
                .map(|u| {
                    let admin_tier: String = u.get("admin_tier");
                    let db_quota: Option<i64> = u.get("media_quota_bytes");
                    let is_staff: bool = u.get("is_staff");
                    let is_superuser: bool = u.get("is_superuser");
                    let effective_quota = super::media::effective_quota_for_user(
                        &admin_tier,
                        db_quota,
                        is_staff,
                        is_superuser,
                    );
                    serde_json::json!({
                        "id": u.get::<i32, _>("id"),
                        "username": u.get::<String, _>("username"),
                        "email": u.get::<String, _>("email"),
                        "is_active": u.get::<bool, _>("is_active"),
                        "is_staff": is_staff,
                        "is_superuser": is_superuser,
                        "is_banned": u.get::<bool, _>("is_banned"),
                        "is_muted": u.get::<bool, _>("is_muted"),
                        "admin_tier": admin_tier,
                        "media_quota_bytes": effective_quota,
                        "media_used_bytes": u.get::<i64, _>("media_used_bytes"),
                        "date_joined": u.get::<chrono::DateTime<chrono::Utc>, _>("date_joined"),
                        "permissions": u.get::<Vec<String>, _>("permissions"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn update_user_tier(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateAdminTierPayload>,
) -> impl IntoResponse {
    if !staff.is_owner() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Non-owner denied admin tier assignment",
        )
        .into_response();
    }

    let tier = payload.admin_tier.trim().to_ascii_lowercase();
    if !matches!(
        tier.as_str(),
        "owner" | "super_admin" | "content_admin" | "curator" | "none"
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid admin_tier. Allowed: owner, super_admin, content_admin, curator, none" })),
        )
            .into_response();
    }

    let target = sqlx::query("SELECT id, admin_tier FROM users WHERE username = $1")
        .bind(&username)
        .fetch_optional(&pool)
        .await;

    let (target_id, current_tier) = match target {
        Ok(Some(r)) => (r.get::<i32, _>("id"), r.get::<String, _>("admin_tier")),
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Target user not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if current_tier == "owner" && tier != "owner" {
        let owner_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE admin_tier = 'owner'")
                .fetch_one(&pool)
                .await
                .unwrap_or(1);
        if owner_count <= 1 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Cannot demote the sole owner account." })),
            )
                .into_response();
        }
    }

    let quota_bytes: Option<i64> = if tier == "owner" {
        None
    } else if payload.use_default_quota || payload.media_quota_bytes.is_none() {
        super::media::default_quota_for_tier(&tier)
    } else {
        match payload.media_quota_bytes {
            Some(q) if q < 0 => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "media_quota_bytes must be non-negative." })),
                )
                    .into_response();
            }
            Some(q) => Some(q),
            None => super::media::default_quota_for_tier(&tier),
        }
    };

    let (is_staff, is_superuser) = match tier.as_str() {
        "owner" => (true, true),
        "super_admin" | "content_admin" | "curator" => (true, false),
        _ => (false, false),
    };

    if let Err(e) = sqlx::query(
        r#"
        UPDATE users
        SET admin_tier = $2,
            media_quota_bytes = $3,
            is_staff = $4,
            is_superuser = $5
        WHERE id = $1
        "#,
    )
    .bind(target_id)
    .bind(&tier)
    .bind(quota_bytes)
    .bind(is_staff)
    .bind(is_superuser)
    .execute(&pool)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'update_admin_tier', 'user', $2, $3)",
    )
    .bind(staff.id)
    .bind(target_id)
    .bind(serde_json::json!({
        "username": username,
        "admin_tier": tier,
        "media_quota_bytes": quota_bytes,
    }))
    .execute(&pool)
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Updated admin tier for {} to {}", username, tier),
        "data": {
            "username": username,
            "admin_tier": tier,
            "media_quota_bytes": quota_bytes,
            "is_staff": is_staff,
            "is_superuser": is_superuser,
        }
    }))
    .into_response()
}

async fn toggle_staff(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if !staff.is_superuser && !staff.is_owner() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Superuser permission required to toggle staff status" })),
        )
            .into_response();
    }

    let target_tier: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(admin_tier, 'none') FROM users WHERE username = $1")
            .bind(&username)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();
    if target_tier.as_deref() == Some("owner") {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Cannot toggle staff status of owner account",
        )
        .into_response();
    }

    let res = sqlx::query(
        "UPDATE users SET is_staff = NOT is_staff WHERE username = $1 AND is_superuser = FALSE AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING is_staff",
    )
    .bind(&username)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let is_staff: bool = r.get("is_staff");
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Staff status for {} updated to {}", username, is_staff),
                "is_staff": is_staff
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found or is superuser" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn ban_user_by_param(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if !staff.has_perm("ban_user") && !staff.is_superuser {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'ban_user' required" })),
        )
            .into_response();
    }

    let res = sqlx::query(
        "UPDATE users SET is_banned = NOT is_banned WHERE username = $1 AND is_staff = FALSE AND is_superuser = FALSE AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id, is_banned",
    )
    .bind(&username)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let target_id: i32 = r.get("id");
            let is_banned: bool = r.get("is_banned");

            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'toggle_ban', 'user', $2, $3)",
            )
            .bind(staff.id)
            .bind(target_id)
            .bind(serde_json::json!({ "username": username, "is_banned": is_banned }))
            .execute(&pool)
            .await;

            Json(serde_json::json!({
                "status": "success",
                "message": format!("User {} ban status updated to {}", username, is_banned),
                "is_banned": is_banned
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Cannot change ban status (user not found or is staff/admin)" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn mute_user_by_param(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if !staff.has_perm("mute_user") && !staff.is_superuser {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'mute_user' required" })),
        )
            .into_response();
    }

    let target_tier: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(admin_tier, 'none') FROM users WHERE username = $1")
            .bind(&username)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();
    if target_tier.as_deref() == Some("owner") && !staff.is_owner() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Non-owner denied muting owner",
        )
        .into_response();
    }

    let res = sqlx::query(
        "UPDATE users SET is_muted = NOT is_muted WHERE username = $1 AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id, is_muted",
    )
    .bind(&username)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let target_id: i32 = r.get("id");
            let is_muted: bool = r.get("is_muted");

            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'toggle_mute', 'user', $2, $3)",
            )
            .bind(staff.id)
            .bind(target_id)
            .bind(serde_json::json!({ "username": username, "is_muted": is_muted }))
            .execute(&pool)
            .await;

            Json(serde_json::json!({
                "status": "success",
                "message": format!("User {} mute status updated to {}", username, is_muted),
                "is_muted": is_muted
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn update_user_permissions(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminPermissionsPayload>,
) -> impl IntoResponse {
    if !staff.is_superuser && !staff.is_owner() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Superuser permission required to modify permissions" })),
        )
            .into_response();
    }

    let user_row = sqlx::query("SELECT id, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE username = $1")
        .bind(&username)
        .fetch_optional(&pool)
        .await;

    let (target_id, target_tier) = match user_row {
        Ok(Some(r)) => (r.get::<i32, _>("id"), r.get::<String, _>("admin_tier")),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "User not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    if target_tier == "owner" && !staff.is_owner() {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Lower admin cannot modify owner permissions",
        )
        .into_response();
    }

    // Remove existing permissions
    let _ = sqlx::query("DELETE FROM user_permissions WHERE user_id = $1")
        .bind(target_id)
        .execute(&pool)
        .await;

    // Insert new permissions
    for code in &payload.permissions {
        let _ = sqlx::query(
            r#"
            INSERT INTO user_permissions (user_id, permission_id)
            SELECT $1, p.id FROM permissions p WHERE p.codename = $2
            ON CONFLICT DO NOTHING
            "#,
        )
        .bind(target_id)
        .bind(code)
        .execute(&pool)
        .await;
    }

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Permissions updated for user {}", username),
        "permissions": payload.permissions
    }))
    .into_response()
}

// -------------------------------------------------------------
// 8. JUDGES & LANGUAGES MANAGEMENT
// -------------------------------------------------------------
const ALLOWED_JUDGE_LANGUAGES: &[&str] = &["CPP14", "C11", "PAS", "PP", "PY3", "JAVA"];

fn can_view_judges(user: &AuthUser) -> bool {
    user.is_superuser
        || user.is_staff
        || matches!(user.admin_tier.as_str(), "owner" | "super_admin")
        || user.has_perm("view_judge")
        || user.has_perm("add_judge")
        || user.has_perm("change_judge")
        || user.has_perm("delete_judge")
}

fn can_manage_judge(user: &AuthUser, perm: &str) -> bool {
    user.is_superuser
        || matches!(user.admin_tier.as_str(), "owner" | "super_admin")
        || user.has_perm(perm)
}

fn validate_judge_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 64 {
        return Err("Judge name must be between 3 and 64 characters.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Judge name may only contain ASCII letters, digits, hyphens, and underscores.");
    }
    Ok(trimmed.to_string())
}

fn normalize_judge_languages(input: Option<Vec<String>>) -> Result<Vec<String>, &'static str> {
    let Some(langs) = input else {
        return Ok(ALLOWED_JUDGE_LANGUAGES
            .iter()
            .map(|s| (*s).to_string())
            .collect());
    };
    let mut out = Vec::new();
    for raw in langs {
        let up = raw.trim().to_ascii_uppercase();
        if !ALLOWED_JUDGE_LANGUAGES.contains(&up.as_str()) {
            return Err(
                "Invalid supported language. Allowed values: CPP14, C11, PAS, PP, PY3, JAVA.",
            );
        }
        if !out.contains(&up) {
            out.push(up);
        }
    }
    if out.is_empty() {
        return Err("At least one supported language must be enabled for the judge.");
    }
    Ok(out)
}

/// Generates a 64-character OS CSPRNG plaintext judge key, its SHA-256 digest,
/// an 8-character identification prefix, and a safe non-secret reference string.
fn generate_judge_credentials() -> (String, String, String, String) {
    use rand::{rngs::OsRng, RngCore};
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let plaintext = hex::encode(bytes);
    let hash = tyyoj_shared::safety::sha256_hex(plaintext.as_bytes());
    let prefix = plaintext[..8].to_string();
    let masked_ref = format!("sha256:{}", &hash[..24]);
    (plaintext, hash, prefix, masked_ref)
}

fn build_judge_snippets(name: &str, auth_key: &str) -> (String, String) {
    let judge_yml = format!(
        "name: \"{}\"\nbridge_host: \"tyyoj-backend\"\nbridge_port: 9999\nauth_key: \"{}\"\nproblems_dir: \"/var/problems\"\n",
        name, auth_key
    );
    let podman_command = format!(
        "podman run -d --name {} \\\n  --cap-add=SYS_PTRACE --cap-add=SYS_ADMIN --security-opt seccomp=unconfined \\\n  -e TYYOJ_JUDGE_NAME=\"{}\" \\\n  -e TYYOJ_BRIDGE_HOST=\"127.0.0.1\" \\\n  -e TYYOJ_BRIDGE_PORT=\"9999\" \\\n  -e TYYOJ_BRIDGE_AUTH_KEY=\"{}\" \\\n  -v problems_data:/var/problems:ro \\\n  tyyoj-judge:latest",
        name, name, auth_key
    );
    (judge_yml, podman_command)
}

fn judge_row_to_json(j: &sqlx::postgres::PgRow) -> serde_json::Value {
    serde_json::json!({
        "id": j.get::<i32, _>("id"),
        "name": j.get::<String, _>("name"),
        "is_blocked": j.get::<bool, _>("is_blocked"),
        "online": j.get::<bool, _>("online"),
        "ping_ms": j.get::<f64, _>("ping_ms"),
        "load": j.get::<f64, _>("load"),
        "description": j.get::<String, _>("description"),
        "grading_slots": j.get::<i32, _>("grading_slots"),
        "languages": j.get::<serde_json::Value, _>("languages"),
        "key_prefix": j.get::<String, _>("key_prefix"),
    })
}

async fn list_judges(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if !can_view_judges(&user) {
        return crate::error::forbidden("Insufficient permissions to view judge servers.");
    }

    let rows = sqlx::query(
        r#"
        SELECT id, name, is_blocked, online, ping_ms, load, description,
               grading_slots, languages, COALESCE(auth_key_prefix, '') AS key_prefix
        FROM judge_judge
        ORDER BY id ASC
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(judges) => {
            let data: Vec<_> = judges.iter().map(judge_row_to_json).collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn create_admin_judge(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminJudgePayload>,
) -> impl IntoResponse {
    if !can_manage_judge(&user, "add_judge") {
        return crate::error::forbidden("Permission 'add_judge' required to create judge servers.");
    }

    let name = match validate_judge_name(&payload.name) {
        Ok(n) => n,
        Err(msg) => return crate::error::bad_req(msg),
    };
    let langs = match normalize_judge_languages(payload.supported_languages) {
        Ok(l) => l,
        Err(msg) => return crate::error::bad_req(msg),
    };
    let raw_desc = payload
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("TYYOJ Sandbox Judge");
    let description = match crate::utils::sanitize::reject_and_sanitize_title(raw_desc) {
        Ok(d) if !d.is_empty() => d,
        Ok(_) => "TYYOJ Sandbox Judge".to_string(),
        Err(err) => return err.into_response(),
    };
    let is_blocked = payload.is_blocked.unwrap_or(false);
    let grading_slots = payload.grading_slots.unwrap_or(2).clamp(1, 64);

    let exists = sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM judge_judge WHERE name = $1)")
        .bind(&name)
        .fetch_one(&pool)
        .await
        .unwrap_or(false);
    if exists {
        return crate::error::json_error_msg(
            StatusCode::CONFLICT,
            "A judge server with this name already exists.",
        );
    }

    let _ = &payload.auth_key;
    let (plaintext_key, key_hash, key_prefix, masked_ref) = generate_judge_credentials();
    let langs_json = serde_json::json!(langs);

    let res = sqlx::query(
        r#"
        INSERT INTO judge_judge (
            name, auth_key, auth_key_hash, auth_key_prefix,
            is_blocked, description, grading_slots, languages
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING id, name, is_blocked, online, ping_ms, load, description,
                  grading_slots, languages, COALESCE(auth_key_prefix, '') AS key_prefix
        "#,
    )
    .bind(&name)
    .bind(&masked_ref)
    .bind(&key_hash)
    .bind(&key_prefix)
    .bind(is_blocked)
    .bind(&description)
    .bind(grading_slots)
    .bind(&langs_json)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(r) => {
            let judge = judge_row_to_json(&r);
            let id: i32 = r.get("id");
            let (judge_yml, podman_command) = build_judge_snippets(&name, &plaintext_key);
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "message": format!("Judge {} created successfully", name),
                    "id": id,
                    "judge": judge,
                    "auth_key": plaintext_key,
                    "judge_yml": judge_yml,
                    "podman_command": podman_command,
                })),
            )
                .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn update_admin_judge(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateAdminJudgePayload>,
) -> impl IntoResponse {
    if !can_manage_judge(&user, "change_judge") {
        return crate::error::forbidden("Permission 'change_judge' required to update judges.");
    }

    let description = match payload.description {
        Some(ref raw) => match crate::utils::sanitize::reject_and_sanitize_title(raw) {
            Ok(clean) => Some(clean),
            Err(err) => return err.into_response(),
        },
        None => None,
    };
    let langs_json = match payload.supported_languages {
        Some(list) => match normalize_judge_languages(Some(list)) {
            Ok(valid) => Some(serde_json::json!(valid)),
            Err(msg) => return crate::error::bad_req(msg),
        },
        None => None,
    };
    let slots = payload.grading_slots.map(|v| v.clamp(1, 64));

    let res = sqlx::query(
        r#"
        UPDATE judge_judge
        SET description = COALESCE($2, description),
            is_blocked = COALESCE($3, is_blocked),
            languages = COALESCE($4, languages),
            grading_slots = COALESCE($5, grading_slots)
        WHERE id = $1
        RETURNING id, name, is_blocked, online, ping_ms, load, description,
                  grading_slots, languages, COALESCE(auth_key_prefix, '') AS key_prefix
        "#,
    )
    .bind(id)
    .bind(description)
    .bind(payload.is_blocked)
    .bind(langs_json)
    .bind(slots)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(row)) => {
            let name: String = row.get("name");
            let blocked: bool = row.get("is_blocked");
            if blocked && let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
                dispatcher.disconnect_judge(&name);
            }
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Judge {} updated", name),
                "judge": judge_row_to_json(&row),
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn regenerate_judge_key(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !can_manage_judge(&user, "change_judge") {
        return crate::error::forbidden("Permission 'change_judge' required to rotate keys.");
    }

    let (plaintext_key, key_hash, key_prefix, masked_ref) = generate_judge_credentials();
    let res = sqlx::query(
        r#"
        UPDATE judge_judge
        SET auth_key = $2,
            auth_key_hash = $3,
            auth_key_prefix = $4
        WHERE id = $1
        RETURNING name
        "#,
    )
    .bind(id)
    .bind(&masked_ref)
    .bind(&key_hash)
    .bind(&key_prefix)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(row)) => {
            let name: String = row.get("name");
            if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
                dispatcher.disconnect_judge(&name);
            }
            let (judge_yml, podman_command) = build_judge_snippets(&name, &plaintext_key);
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Authentication key rotated for judge {}", name),
                "id": id,
                "name": name,
                "auth_key": plaintext_key,
                "key_prefix": key_prefix,
                "judge_yml": judge_yml,
                "podman_command": podman_command,
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn delete_admin_judge(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !can_manage_judge(&user, "delete_judge") {
        return crate::error::forbidden("Permission 'delete_judge' required to delete judges.");
    }

    let res = sqlx::query("DELETE FROM judge_judge WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_optional(&pool)
        .await;

    match res {
        Ok(Some(row)) => {
            let name: String = row.get("name");
            if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
                dispatcher.disconnect_judge(&name);
            }
            crate::realtime::emit_judge_status_snapshot(&pool, None, None).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Judge {} deleted", name),
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn toggle_block_judge(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if !can_manage_judge(&user, "change_judge") {
        return crate::error::forbidden("Permission 'change_judge' required to block/unblock judges.");
    }

    let res = sqlx::query(
        "UPDATE judge_judge SET is_blocked = NOT is_blocked WHERE name = $1 RETURNING is_blocked",
    )
    .bind(&name)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let is_blocked: bool = r.get("is_blocked");
            if is_blocked && let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
                dispatcher.disconnect_judge(&name);
            }
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Judge {} block status updated to {}", name, is_blocked),
                "is_blocked": is_blocked
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn list_admin_languages(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query("SELECT id, key, name, short_name, common_name, ace_mode FROM languages ORDER BY id ASC")
        .fetch_all(&pool)
        .await;

    match rows {
        Ok(langs) => {
            let data: Vec<_> = langs
                .into_iter()
                .map(|l| {
                    serde_json::json!({
                        "id": l.get::<i32, _>("id"),
                        "key": l.get::<String, _>("key"),
                        "name": l.get::<String, _>("name"),
                        "short_name": l.get::<String, _>("short_name"),
                        "common_name": l.get::<String, _>("common_name"),
                        "ace_mode": l.get::<String, _>("ace_mode"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// -------------------------------------------------------------
// 9. TICKETS & CONFIG MANAGEMENT
// -------------------------------------------------------------
async fn list_admin_tickets(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query(
        r#"
        SELECT t.id, t.user_id, u.username, t.title, t.status, t.created_at,
               (SELECT COUNT(*) FROM ticket_messages tm WHERE tm.ticket_id = t.id) as message_count
        FROM tickets t
        JOIN users u ON t.user_id = u.id
        ORDER BY t.id DESC
        LIMIT 100
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(tickets) => {
            let data: Vec<_> = tickets
                .into_iter()
                .map(|t| {
                    serde_json::json!({
                        "id": t.get::<i32, _>("id"),
                        "user_id": t.get::<i32, _>("user_id"),
                        "username": t.get::<String, _>("username"),
                        "title": t.get::<String, _>("title"),
                        "status": t.get::<String, _>("status"),
                        "message_count": t.get::<i64, _>("message_count"),
                        "created_at": t.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn reply_admin_ticket(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminTicketReplyPayload>,
) -> impl IntoResponse {
    let clean_msg = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.message) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let res = sqlx::query(
        "INSERT INTO ticket_messages (ticket_id, user_id, message) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(id)
    .bind(staff.id)
    .bind(&clean_msg)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(r) => {
            let msg_id: i32 = r.get("id");
            Json(serde_json::json!({
                "status": "success",
                "message": "Reply posted successfully",
                "id": msg_id
            }))
            .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn close_admin_ticket(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    let res = sqlx::query("UPDATE tickets SET status = 'closed' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => Json(serde_json::json!({
            "status": "success",
            "message": format!("Ticket {} closed", id)
        }))
        .into_response(),
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Ticket not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn get_admin_config(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let mut cfg = SITE_CONFIG.lock().unwrap().clone();
    cfg.media_base_url = Some(super::media::get_media_base_url(&pool).await);
    Json(serde_json::json!({
        "status": "success",
        "data": cfg
    }))
    .into_response()
}

async fn update_admin_config(
    RequireStaff(staff): RequireStaff,
    State(pool): State<PgPool>,
    crate::error::AppJson(mut payload): crate::error::AppJson<SiteConfig>,
) -> impl IntoResponse {
    let current_db_url = super::media::get_media_base_url(&pool).await;
    if let Some(ref requested_url) = payload.media_base_url {
        let trimmed = requested_url.trim().trim_end_matches('/').to_string();
        if trimmed != current_db_url {
            if !staff.is_owner() {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Non-owner denied media_base_url update in config",
                )
                .into_response();
            }
            let validated = match super::media::validate_media_base_url(&trimmed) {
                Ok(v) => v,
                Err(msg) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": msg })),
                    )
                        .into_response();
                }
            };
            if let Err(e) = sqlx::query(
                r#"
                INSERT INTO misc_config (key, value, updated_at)
                VALUES ('media_base_url', $1, NOW())
                ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
                "#,
            )
            .bind(&validated)
            .execute(&pool)
            .await
            {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
            payload.media_base_url = Some(validated);
        }
    } else {
        payload.media_base_url = Some(current_db_url);
    }

    let mut cfg = SITE_CONFIG.lock().unwrap();
    *cfg = payload.clone();
    Json(serde_json::json!({
        "status": "success",
        "message": "Configuration updated successfully",
        "data": payload
    }))
    .into_response()
}

// -------------------------------------------------------------
// IMPERSONATION, REJUDGE, ABORT, BAN, MUTE
// -------------------------------------------------------------
async fn impersonate(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: axum::http::HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<ImpersonatePayload>,
) -> axum::response::Response {
    if !user.has_perm("impersonate_user") && !user.is_superuser {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission 'impersonate_user' required",
        )
        .into_response();
    }

    let target = sqlx::query(
        "SELECT id, username, email, is_staff, is_superuser, is_active, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE username = $1",
    )
    .bind(&payload.target_username)
    .fetch_optional(&pool)
    .await;

    match target {
        Ok(Some(u)) => {
            let target_is_staff: bool = u.get("is_staff");
            let target_is_superuser: bool = u.get("is_superuser");
            let target_tier: String = u.get("admin_tier");
            let target_is_active: bool = u.get("is_active");

            if target_is_staff || target_is_superuser || target_tier != "none" {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Security violation: Impersonating staff or superusers is strictly prohibited",
                )
                .into_response();
            }
            if !target_is_active {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Cannot impersonate inactive user",
                )
                .into_response();
            }

            let target_id: i32 = u.get("id");
            let target_username: String = u.get("username");
            let imp_token = crate::auth::generate_api_token();
            if let Err(e) = sqlx::query(
                "INSERT INTO user_tokens (user_id, token, name) VALUES ($1, $2, $3)",
            )
            .bind(target_id)
            .bind(&imp_token)
            .bind(format!("Impersonated by {}", user.username))
            .execute(&pool)
            .await
            {
                tracing::error!("Failed to create impersonation token: {}", e);
                return crate::error::sanitized_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Impersonation session creation failed",
                )
                .into_response();
            }

            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'impersonate_start', 'user', $2, $3)",
            )
            .bind(user.id)
            .bind(target_id)
            .bind(serde_json::json!({
                "impersonator": user.username,
                "target": target_username,
            }))
            .execute(&pool)
            .await;

            let mut resp = Json(serde_json::json!({
                "status": "success",
                "message": format!("Now impersonating user {}", target_username),
                "token": imp_token,
                "impersonated_user": {
                    "id": target_id,
                    "username": target_username,
                    "email": u.get::<String, _>("email"),
                    "is_staff": false,
                    "is_superuser": false
                }
            }))
            .into_response();
            let is_https = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.eq_ignore_ascii_case("https"))
                .unwrap_or(false);
            let secure_attr = if is_https { "; Secure" } else { "" };
            let cookie = format!(
                "tyyoj_session={}; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600{}",
                imp_token, secure_attr
            );
            if let Ok(hv) = axum::http::HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(axum::http::header::SET_COOKIE, hv);
            }
            resp
        }
        Ok(None) => crate::error::sanitized_error(StatusCode::NOT_FOUND, "Target user not found")
            .into_response(),
        Err(e) => {
            tracing::error!("Impersonate lookup error: {}", e);
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Impersonate failed")
                .into_response()
        }
    }
}

async fn stop_impersonate(
    user: AuthUser,
    State(pool): State<PgPool>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    if let Some(tok) = crate::permissions::extract_token_from_headers(&headers) {
        let _ = sqlx::query(
            "DELETE FROM user_tokens WHERE token = $1 AND name LIKE 'Impersonated by %'",
        )
        .bind(&tok)
        .execute(&pool)
        .await;
    }
    let _ = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'impersonate_stop', 'user', $1, $2)",
    )
    .bind(user.id)
    .bind(serde_json::json!({ "user": user.username }))
    .execute(&pool)
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Impersonation session ended"
    }))
    .into_response()
}

async fn rejudge(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !user.has_perm("rejudge_submission") && !user.is_superuser {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'rejudge_submission' required" })),
        )
            .into_response();
    }

    let result = if let Ok(Some(lock_ts)) = sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
        "SELECT c.contest_lock FROM submissions s JOIN contests c ON c.id = s.contest_id WHERE s.id = $1 AND c.deleted_at IS NULL",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    .map(|r| r.flatten())
    && chrono::Utc::now() >= lock_ts
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Contest submissions are locked against rejudging after contest_lock." })),
        )
            .into_response();
    } else {
        sqlx::query(
            "UPDATE submissions SET verdict = 'QU', points = 0.0, time_taken = 0.0, memory_taken = 0 WHERE id = $1",
        )
        .bind(id)
        .execute(&pool)
        .await
    };

    match result {
        Ok(res) if res.rows_affected() > 0 => {
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'rejudge_submission', 'submission', $2, $3)",
            )
            .bind(user.id)
            .bind(id)
            .bind(serde_json::json!({ "rejudged_by": user.username }))
            .execute(&pool)
            .await;

            crate::realtime::emit_submission_by_id(&pool, id).await;

            Json(serde_json::json!({
                "status": "success",
                "message": format!("Submission {} queued for rejudging", id)
            }))
            .into_response()
        }
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn abort(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !user.has_perm("abort_submission") && !user.is_superuser {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'abort_submission' required" })),
        )
            .into_response();
    }

    let result = sqlx::query("UPDATE submissions SET verdict = 'AB' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;

    match result {
        Ok(res) if res.rows_affected() > 0 => {
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'abort_submission', 'submission', $2, $3)",
            )
            .bind(user.id)
            .bind(id)
            .bind(serde_json::json!({ "aborted_by": user.username }))
            .execute(&pool)
            .await;

            crate::realtime::emit_submission_by_id(&pool, id).await;

            Json(serde_json::json!({
                "status": "success",
                "message": format!("Submission {} aborted", id)
            }))
            .into_response()
        }
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn ban_user(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<BanUserPayload>,
) -> impl IntoResponse {
    if !user.has_perm("ban_user") && !user.is_superuser {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'ban_user' required" })),
        )
            .into_response();
    }

    let result = sqlx::query(
        "UPDATE users SET is_banned = TRUE WHERE username = $1 AND is_staff = FALSE AND is_superuser = FALSE AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id",
    )
    .bind(&payload.username)
    .fetch_optional(&pool)
    .await;

    match result {
        Ok(Some(row)) => {
            let target_id: i32 = row.get("id");
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'ban_user', 'user', $2, $3)",
            )
            .bind(user.id)
            .bind(target_id)
            .bind(serde_json::json!({
                "banned_user": payload.username,
                "reason": payload.reason.unwrap_or_else(|| "Violating site rules".into())
            }))
            .execute(&pool)
            .await;

            Json(serde_json::json!({
                "status": "success",
                "message": format!("User {} has been banned", payload.username)
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Cannot ban user (user not found or is staff/admin)" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn mute_user(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<MuteUserPayload>,
) -> impl IntoResponse {
    if !user.has_perm("mute_user") && !user.is_superuser {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'mute_user' required" })),
        )
            .into_response();
    }

    let result = sqlx::query(
        "UPDATE users SET is_muted = TRUE WHERE username = $1 AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id",
    )
    .bind(&payload.username)
    .fetch_optional(&pool)
    .await;

    match result {
        Ok(Some(row)) => {
            let target_id: i32 = row.get("id");
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'mute_user', 'user', $2, $3)",
            )
            .bind(user.id)
            .bind(target_id)
            .bind(serde_json::json!({
                "muted_user": payload.username,
                "reason": payload.reason.unwrap_or_else(|| "Spam/inappropriate content".into())
            }))
            .execute(&pool)
            .await;

            Json(serde_json::json!({
                "status": "success",
                "message": format!("User {} has been muted", payload.username)
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn system_info(RequireStaff(_staff): RequireStaff) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "online",
        "service": "tyyoj-backend",
        "version": "0.1.0",
        "runtime": "Rust 1.100.0 (edition 2024)",
        "database": "PostgreSQL 17.x",
        "sandbox": "Podman 5.4.2 (OOM/seccomp/cgroup)",
        "realtime": "Socket.IO 4.8"
    }))
    .into_response()
}
