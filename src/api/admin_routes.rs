//! Administrative control plane routes (`/api/admin/*`, `/api/v2/admin/*`):
//! site config, user/tier management, judge controls, blog/problem/contest curation.

use super::problem_meta::{
    FullProblemPayload, create_full_problem, fetch_problem_roles, update_full_problem,
};
use crate::permissions::{AuthUser, RequireGlobalAdmin, RequireStaff, extract_client_ip};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post, put},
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
    #[serde(default)]
    pub base_url: Option<String>,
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
        base_url: Some(String::new()),
    })
});

/// Returns a clone of the current in-memory [`SiteConfig`] snapshot.
pub fn get_site_config_in_memory() -> SiteConfig {
    SITE_CONFIG
        .lock()
        .map(|cfg| cfg.clone())
        .unwrap_or_else(|_| SiteConfig {
            site_name: "Toi Yêu Yuri Online Judge".to_string(),
            site_code: "TYYOJ".to_string(),
            default_time_limit: 2.0,
            default_memory_limit: 256,
            registration_open: true,
            submissions_open: true,
            theme_default: "system".to_string(),
            max_submission_size_kb: 64,
            media_base_url: Some(String::new()),
            base_url: Some(String::new()),
        })
}

/// Overwrites the in-memory [`SiteConfig`] snapshot (used by config updates and audit reverts).
pub fn set_site_config_in_memory(next: SiteConfig) {
    if let Ok(mut cfg) = SITE_CONFIG.lock() {
        *cfg = next;
    }
}

/// Returns the configured platform display name (`SITE_CONFIG.site_name`).
pub fn current_site_name() -> String {
    SITE_CONFIG
        .lock()
        .map(|cfg| {
            let trimmed = cfg.site_name.trim();
            if trimmed.is_empty() {
                "Toi Yêu Yuri Online Judge".to_string()
            } else {
                trimmed.to_string()
            }
        })
        .unwrap_or_else(|_| "Toi Yêu Yuri Online Judge".to_string())
}

/// Resolves the dynamic system `BASE_URL` stored in `misc_config('base_url')`,
/// falling back to `BASE_URL` / `TYYOJ_PUBLIC_URL` env or `http://localhost:7729`.
pub async fn get_dynamic_base_url(pool: &PgPool) -> (String, String) {
    let db_val: String = sqlx::query_scalar("SELECT value FROM misc_config WHERE key = 'base_url'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let trimmed_db = db_val.trim().trim_end_matches('/').to_string();
    if !trimmed_db.is_empty() {
        return (trimmed_db.clone(), trimmed_db);
    }
    (String::new(), crate::branding::resolve_env_public_base_url())
}

fn validate_system_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    crate::utils::sanitize::reject_script_injection(trimmed).map_err(|e| e.message.to_string())?;
    tyyoj_shared::safety::validate_http_base_url(trimmed)
        .map_err(|msg| msg.replace("Media Base URL", "Base URL"))
}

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
    #[serde(default)]
    pub concurrency: Option<i32>,
    #[serde(default)]
    pub memory_limit_mb: Option<i32>,
    #[serde(default)]
    pub cpu_limit: Option<f64>,
    #[serde(default)]
    pub pids_limit: Option<i32>,
    #[serde(default)]
    pub start_immediately: Option<bool>,
    #[serde(default)]
    pub auto_start_container: Option<bool>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub container_name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ProvisionJudgeContainerPayload {
    #[serde(default)]
    pub auth_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAdminJudgePayload {
    pub description: Option<String>,
    pub is_blocked: Option<bool>,
    #[serde(default, alias = "languages")]
    pub supported_languages: Option<Vec<String>>,
    pub grading_slots: Option<i32>,
    #[serde(default)]
    pub concurrency: Option<i32>,
    #[serde(default)]
    pub memory_limit_mb: Option<i32>,
    #[serde(default)]
    pub cpu_limit: Option<f64>,
    #[serde(default)]
    pub pids_limit: Option<i32>,
    #[serde(default)]
    pub recreate_container: Option<bool>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub container_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateJudgeAutoStartPayload {
    pub auto_start: bool,
    #[serde(default)]
    pub container_name: Option<String>,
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
        .route(
            "/users",
            get(super::admin_users::list_admin_users).post(super::admin_users::create_admin_user),
        )
        .route("/users/lookup", get(lookup_admin_users))
        .route(
            "/users/{id}",
            get(super::admin_users::get_admin_user)
                .put(super::admin_users::update_admin_user)
                .delete(super::admin_users::delete_admin_user),
        )
        .route(
            "/users/{id}/password",
            post(super::admin_users::reset_admin_user_password),
        )
        .route(
            "/users/{id}/reset-2fa",
            post(super::admin_users::reset_admin_user_2fa),
        )
        .route(
            "/users/{id}/webauthn/{cred_id}",
            delete(super::admin_users::revoke_admin_user_webauthn),
        )
        .route(
            "/users/{id}/avatar",
            delete(super::admin_users::clear_admin_user_avatar),
        )
        .route(
            "/users/{id}/verified",
            put(super::admin_users::set_admin_user_verified)
                .post(super::admin_users::set_admin_user_verified),
        )
        .route(
            "/user/{id}/verified",
            put(super::admin_users::set_admin_user_verified)
                .post(super::admin_users::set_admin_user_verified),
        )
        .route(
            "/groups",
            get(super::admin_users::list_admin_groups).post(super::admin_users::create_admin_group),
        )
        .route("/user/{username}/toggle-staff", post(toggle_staff))
        .route("/user/{username}/ban", post(ban_user_by_param))
        .route("/user/{username}/mute", post(mute_user_by_param))
        .route(
            "/user/{username}/permissions",
            post(update_user_permissions),
        )
        .route(
            "/user/{username}/tier",
            put(update_user_tier).post(update_user_tier),
        )
        .route(
            "/users/{username}/tier",
            put(update_user_tier).post(update_user_tier),
        )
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
        .route(
            "/problem-groups",
            get(list_problem_groups).post(create_group),
        )
        .route("/problem-groups/{id}", put(update_group))
        .route(
            "/problems",
            get(list_admin_problems)
                .post(create_admin_problem)
                .put(update_admin_problem_by_body),
        )
        .route(
            "/problem/{code}",
            get(get_admin_problem)
                .put(update_admin_problem)
                .delete(delete_admin_problem),
        )
        .route(
            "/problems/{code}",
            get(get_admin_problem)
                .put(update_admin_problem)
                .delete(delete_admin_problem),
        )
        // Problem Test Data & Archives (role-guarded inside handlers for edit_own_problem / edit_all_problem)
        .route(
            "/problems/{code}/data",
            get(super::problem_data::get_problem_data).put(super::problem_data::save_problem_data),
        )
        .route(
            "/problem/{code}/data",
            get(super::problem_data::get_problem_data).put(super::problem_data::save_problem_data),
        )
        .route(
            "/problems/{code}/data/download",
            get(super::problem_data::download_problem_zip),
        )
        .route(
            "/problem/{code}/data/download",
            get(super::problem_data::download_problem_zip),
        )
        .route("/problems/{code}/rejudge", post(rejudge_problem))
        .route("/problem/{code}/rejudge", post(rejudge_problem))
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
        .route(
            "/problems/{code}/checker",
            post(super::problem_data::upload_problem_checker)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route(
            "/problem/{code}/checker",
            post(super::problem_data::upload_problem_checker)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        // Contests CRUD & Contest Actions
        .route(
            "/contests",
            get(super::contests::list_admin_contests).post(super::contests::create_admin_contest),
        )
        .route(
            "/contests/recover",
            post(super::contests::recover_admin_contests),
        )
        .route(
            "/contests/rate-all",
            post(super::contests::rate_all_contests),
        )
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
        .route(
            "/contests/{key}/clone",
            post(super::contests::clone_contest),
        )
        .route("/contest/{key}/clone", post(super::contests::clone_contest))
        .route(
            "/contests/{key}/rejudge",
            post(super::contests::rejudge_contest),
        )
        .route(
            "/contest/{key}/rejudge",
            post(super::contests::rejudge_contest),
        )
        .route(
            "/contests/{key}/system-test",
            post(super::contests::run_contest_system_test),
        )
        .route(
            "/contest/{key}/system-test",
            post(super::contests::run_contest_system_test),
        )
        .route(
            "/contests/{key}/system-test/status",
            get(super::contests::get_contest_system_test_status),
        )
        .route(
            "/contest/{key}/system-test/status",
            get(super::contests::get_contest_system_test_status),
        )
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
        // Blogs & Tags Studio CRUD
        .route(
            "/blogs",
            get(super::blog::list_admin_blogs).post(super::blog::create_admin_blog),
        )
        .route(
            "/blog/{id}",
            get(super::blog::get_admin_blog)
                .put(super::blog::update_admin_blog)
                .delete(super::blog::delete_admin_blog),
        )
        .route(
            "/blogs/{id}",
            get(super::blog::get_admin_blog)
                .put(super::blog::update_admin_blog)
                .delete(super::blog::delete_admin_blog),
        )
        .route(
            "/blog-tags",
            get(super::blog::list_blog_tags).post(super::blog::create_admin_blog_tag),
        )
        .route(
            "/blog-tags/{id}",
            delete(super::blog::delete_admin_blog_tag),
        )
        // Judges & Languages
        .route("/judges", get(list_judges).post(create_admin_judge))
        .route("/judges/containers", get(list_judge_containers))
        .route(
            "/judges/{id}",
            put(update_admin_judge)
                .patch(update_admin_judge)
                .delete(delete_admin_judge),
        )
        .route(
            "/judges/{id}/auto-start",
            put(update_judge_auto_start).patch(update_judge_auto_start),
        )
        .route("/judges/{id}/start", post(start_admin_judge))
        .route(
            "/judges/{id}/stop",
            post(super::managed_runners::stop_admin_judge),
        )
        .route(
            "/judges/{id}/restart",
            post(super::managed_runners::restart_admin_judge),
        )
        .route(
            "/judges/{id}/recreate",
            post(super::managed_runners::recreate_admin_judge),
        )
        .route("/judges/{id}/regenerate-key", post(regenerate_judge_key))
        .route(
            "/judges/{id}/provision-container",
            post(provision_judge_container_handler),
        )
        .route(
            "/judge/{id}/provision-container",
            post(provision_judge_container_handler),
        )
        .route("/judge/{name}/toggle-block", post(toggle_block_judge))
        .route(
            "/ide-runners",
            get(super::managed_runners::list_ide_runners)
                .post(super::managed_runners::create_ide_runner),
        )
        .route(
            "/ide-runners/{id}",
            put(super::managed_runners::update_ide_runner)
                .patch(super::managed_runners::update_ide_runner)
                .delete(super::managed_runners::delete_ide_runner),
        )
        .route(
            "/ide-runners/{id}/start",
            post(super::managed_runners::start_ide_runner),
        )
        .route(
            "/ide-runners/{id}/stop",
            post(super::managed_runners::stop_ide_runner),
        )
        .route(
            "/ide-runners/{id}/restart",
            post(super::managed_runners::restart_ide_runner),
        )
        .route(
            "/ide-runners/{id}/recreate",
            post(super::managed_runners::recreate_ide_runner),
        )
        .route(
            "/ide-runners/{id}/toggle-block",
            post(super::managed_runners::toggle_block_ide_runner),
        )
        .route(
            "/containers/reconcile",
            post(super::managed_runners::reconcile_managed_containers_handler),
        )
        .route("/languages", get(list_admin_languages))
        // Tickets & Config
        .route("/tickets", get(list_admin_tickets))
        .route("/ticket/{id}/reply", post(reply_admin_ticket))
        .route("/tickets/{id}/reply", post(reply_admin_ticket))
        .route("/ticket/{id}/close", post(close_admin_ticket))
        .route("/config", get(get_admin_config).put(update_admin_config))
        .route(
            "/settings",
            get(get_admin_settings).put(update_admin_settings),
        )
        .route(
            "/checkin/overview",
            get(super::pvp::get_admin_checkin_overview),
        )
        .route(
            "/checkin/settings",
            put(super::pvp::update_admin_checkin_settings),
        )
        .route(
            "/checkin/users/{user_id}/adjust",
            post(super::pvp::adjust_admin_user_checkin),
        )
        .route("/pvp/overview", get(super::pvp::get_admin_pvp_overview))
        .route(
            "/pvp/settings",
            get(super::pvp::get_admin_pvp_settings).put(super::pvp::update_admin_pvp_settings),
        )
        .route(
            "/pvp/matches/{match_id}/cancel",
            post(super::pvp::cancel_admin_pvp_match),
        )
        .route(
            "/pvp/users/{user_id}/adjust",
            post(super::pvp::adjust_admin_user_pvp),
        )
        .route("/chat/overview", get(super::chat::admin_chat_overview))
        .route(
            "/chat/settings",
            put(super::chat::admin_update_chat_settings),
        )
        .route("/chat/messages", get(super::chat::admin_list_chat_messages))
        .route(
            "/chat/mutes",
            get(super::chat::admin_list_chat_mutes).post(super::chat::admin_create_chat_mute),
        )
        .route(
            "/chat/mutes/{mute_id}/lift",
            post(super::chat::admin_lift_chat_mute),
        )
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
        // System Error Logs (strictly owner / super_admin)
        .route("/logs", get(super::system_logs::list_admin_logs))
        .route("/logs/prune", delete(super::system_logs::prune_admin_logs))
        .route("/logs/{id}", get(super::system_logs::get_admin_log_detail))
        .route(
            "/logs/{id}/resolve",
            post(super::system_logs::resolve_admin_log),
        )
        // Immutable Admin Audit Logs, Diff Preview & Safe Revert (strictly owner / super_admin)
        .route("/audit-logs", get(super::audit_logs::list_audit_logs))
        .route(
            "/audit-logs/{id}",
            get(super::audit_logs::get_audit_log_detail),
        )
        .route(
            "/audit-logs/{id}/revert-preview",
            get(super::audit_logs::get_audit_revert_preview),
        )
        .route(
            "/audit-logs/{id}/revert",
            post(super::audit_logs::revert_audit_log),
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

    let contests_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM contests WHERE deleted_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap_or(0);

    let organizations_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organizations")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    let blogs_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM blogs WHERE deleted_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap_or(0);

    let tickets_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tickets WHERE status = 'open'")
            .fetch_one(&pool)
            .await
            .unwrap_or(0);

    let judges_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM judge_judge")
        .fetch_one(&pool)
        .await
        .unwrap_or(0);

    // Verdict distribution
    let verdict_rows =
        sqlx::query("SELECT verdict, COUNT(*) as cnt FROM submissions GROUP BY verdict")
            .fetch_all(&pool)
            .await
            .unwrap_or_default();

    let mut verdicts = HashMap::new();
    for v in &[
        "AC", "WA", "TLE", "MLE", "RTE", "CE", "OLE", "QU", "CI", "AB",
    ] {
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
    let difficulty_rating =
        super::problem_meta::normalize_db_difficulty_rating(p.get("difficulty_rating"));
    let is_public: bool = p.get("is_public");
    let is_organization_private: bool = p.get("is_organization_private");
    let publish_date: chrono::DateTime<chrono::Utc> = p.get("publish_date");
    let (visibility_status, effective_public, publish_in_seconds) =
        super::problem_meta::visibility_summary(
            is_public,
            is_organization_private,
            publish_date,
            chrono::Utc::now(),
        );
    serde_json::json!({
        "id": p.get::<i32, _>("id"),
        "uid":p.get::<String,_>("uid"),"code": p.get::<String, _>("code"),
        "name": p.get::<String, _>("name"),
        "description": p.get::<String, _>("description"),
        "time_limit": p.get::<f64, _>("time_limit"),
        "memory_limit": p.get::<i32, _>("memory_limit"),
        "points": p.get::<i32, _>("points"),
        "is_public": is_public,
        "visibility_status": visibility_status,
        "effective_public": effective_public,
        "publish_in_seconds": publish_in_seconds,
        "difficulty_rating": difficulty_rating,
        "difficulty_tier": tyyoj_shared::difficulty::difficulty_tier_opt(difficulty_rating),
        "is_manually_managed": p.get::<bool, _>("is_manually_managed"),
        "publish_date": publish_date,
        "is_organization_private": is_organization_private,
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

fn has_admin_tier(user: &AuthUser) -> bool {
    user.is_superuser || user.admin_tier == "owner" || user.admin_tier == "super_admin"
}

fn can_create_admin_problem(user: &AuthUser) -> bool {
    has_admin_tier(user) || user.has_perm("edit_all_problem") || user.has_perm("edit_own_problem")
}

async fn list_admin_problems(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let can_see_all = has_admin_tier(&user)
        || user.has_perm("see_private_problem")
        || user.has_perm("edit_all_problem");
    if !can_see_all && !can_create_admin_problem(&user) {
        let has_role = sqlx::query_scalar::<_, bool>(
            r#"
            SELECT (
                EXISTS(SELECT 1 FROM problems WHERE author_id = $1)
                OR EXISTS(SELECT 1 FROM problem_authors WHERE user_id = $1)
                OR EXISTS(SELECT 1 FROM problem_curators WHERE user_id = $1)
                OR EXISTS(SELECT 1 FROM organization_admins WHERE user_id = $1)
                OR EXISTS(SELECT 1 FROM organization_members WHERE user_id = $1 AND is_admin = TRUE)
            )
            "#,
        )
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .unwrap_or(false);
        if !has_role {
            return crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "Insufficient permissions to list admin problems",
            )
            .into_response();
        }
    }

    let rows = sqlx::query(
        r#"
        SELECT p.id, p.uid, p.code, p.name, p.description, p.time_limit, p.memory_limit, p.points,
               p.is_public, p.difficulty_rating, p.is_manually_managed, p.publish_date,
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
        WHERE (
            $1 = TRUE
            OR p.author_id = $2
            OR EXISTS(SELECT 1 FROM problem_authors pa2 WHERE pa2.problem_id = p.id AND pa2.user_id = $2)
            OR EXISTS(SELECT 1 FROM problem_curators pc2 WHERE pc2.problem_id = p.id AND pc2.user_id = $2)
            OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = p.organization_id AND oa.user_id = $2)
            OR EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id AND om.user_id = $2 AND om.is_admin = TRUE)
        )
        ORDER BY p.id DESC
        LIMIT 200
        "#,
    )
    .bind(can_see_all)
    .bind(user.id)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(probs) => {
            let data: Vec<_> = probs.iter().map(map_admin_problem_row).collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn get_admin_problem(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT p.id, p.uid, p.code, p.name, p.description, p.time_limit, p.memory_limit, p.points,
               p.is_public, p.difficulty_rating, p.is_manually_managed, p.publish_date,
               p.is_organization_private, p.organization_id::bigint AS organization_id,
               p.author_id,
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
        Ok(Some(p)) => {
            let prob_id: i32 = p.get("id");
            let author_id: Option<i32> = p.get("author_id");
            let can_access = has_admin_tier(&user)
                || user.has_perm("see_private_problem")
                || super::problem_meta::can_user_edit_problem(&pool, prob_id, author_id, &user)
                    .await;
            if !can_access {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Permission denied to view admin problem",
                )
                .into_response();
            }
            Json(serde_json::json!({
                "status": "success",
                "data": map_admin_problem_row(&p)
            }))
            .into_response()
        }
        Ok(None) => crate::error::sanitized_error(StatusCode::NOT_FOUND, "Admin problem not found")
            .into_response(),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn create_admin_problem(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    if let Some(Some(target_org_id)) = payload.organization_id
        && !super::organizations::is_org_admin_user(&pool, target_org_id as i32, &user).await
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Organization admin privileges required to create an organization problem",
        )
        .into_response();
    } else if payload.organization_id.flatten().is_none() && !can_create_admin_problem(&user) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Insufficient permissions to create problems",
        )
        .into_response();
    }

    match create_full_problem(&pool, user.id, payload).await {
        Ok(saved) => {
            let roles = fetch_problem_roles(&pool, saved.id).await;
            let after_snap = super::audit_logs::snapshot_problem(&pool, &saved.code).await;
            let label = after_snap
                .as_ref()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .filter(|n| !n.is_empty())
                .map(|n| format!("{} — {}", saved.code, n))
                .unwrap_or_else(|| saved.code.clone());
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "create",
                    "problem",
                    saved.code.clone(),
                    label,
                    format!("Created problem {}", saved.code),
                )
                .with_snapshots(None, after_snap, true),
            )
            .await;
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "message": format!("Problem {} created successfully", saved.code),
                    "id": saved.id,
                    "code": saved.code,"uid":saved.uid,
                    "difficulty_rating": saved.difficulty_rating,
                    "difficulty_tier": saved.difficulty_tier,
                    "publish_date": saved.publish_date,
                    "visibility_status": saved.visibility_status,
                    "effective_public": saved.effective_public,
                    "publish_in_seconds": saved.publish_in_seconds,
                    "roles": roles
                })),
            )
                .into_response()
        }
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn update_admin_problem(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    if let Some(Some(target_org_id)) = payload.organization_id
        && !super::organizations::is_org_admin_user(&pool, target_org_id as i32, &user).await
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Organization admin privileges required to assign problem to organization",
        )
        .into_response();
    }

    let prob = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(&code)
        .fetch_optional(&pool)
        .await;
    match prob {
        Ok(Some(row)) => {
            let prob_id: i32 = row.get("id");
            let author_id: Option<i32> = row.get("author_id");
            if !super::problem_meta::can_user_edit_problem(&pool, prob_id, author_id, &user).await {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Permission denied to edit problem",
                )
                .into_response();
            }
        }
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Admin problem not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    }

    let before_snap = super::audit_logs::snapshot_problem(&pool, &code).await;
    match update_full_problem(&pool, &code, &user, payload).await {
        Ok(saved) => {
            let roles = fetch_problem_roles(&pool, saved.id).await;
            let after_snap = super::audit_logs::snapshot_problem(&pool, &saved.code).await;
            let label = after_snap
                .as_ref()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .filter(|n| !n.is_empty())
                .map(|n| format!("{} — {}", saved.code, n))
                .unwrap_or_else(|| saved.code.clone());
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "problem",
                    saved.code.clone(),
                    label,
                    format!("Updated problem {}", saved.code),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Problem {} updated successfully", saved.code),
                "id": saved.id,
                "code": saved.code,"uid":saved.uid,
                "difficulty_rating": saved.difficulty_rating,
                "difficulty_tier": saved.difficulty_tier,
                "publish_date": saved.publish_date,
                "visibility_status": saved.visibility_status,
                "effective_public": saved.effective_public,
                "publish_in_seconds": saved.publish_in_seconds,
                "roles": roles
            }))
            .into_response()
        }
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn update_admin_problem_by_body(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    if let Some(Some(target_org_id)) = payload.organization_id
        && !super::organizations::is_org_admin_user(&pool, target_org_id as i32, &user).await
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Organization admin privileges required to assign problem to organization",
        )
        .into_response();
    }

    let code = match payload
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => c.to_string(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Problem code is required for update." })),
            )
                .into_response();
        }
    };

    let prob = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(&code)
        .fetch_optional(&pool)
        .await;
    match prob {
        Ok(Some(row)) => {
            let prob_id: i32 = row.get("id");
            let author_id: Option<i32> = row.get("author_id");
            if !super::problem_meta::can_user_edit_problem(&pool, prob_id, author_id, &user).await {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Permission denied to edit problem",
                )
                .into_response();
            }
        }
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Admin problem not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    }

    let before_snap = super::audit_logs::snapshot_problem(&pool, &code).await;
    match update_full_problem(&pool, &code, &user, payload).await {
        Ok(saved) => {
            let after_snap = super::audit_logs::snapshot_problem(&pool, &saved.code).await;
            let label = after_snap
                .as_ref()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .filter(|n| !n.is_empty())
                .map(|n| format!("{} — {}", saved.code, n))
                .unwrap_or_else(|| saved.code.clone());
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "problem",
                    saved.code.clone(),
                    label,
                    format!("Updated problem {}", saved.code),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Problem {} updated successfully", saved.code),
                "id": saved.id,
                "code": saved.code,"uid":saved.uid,
                "difficulty_rating": saved.difficulty_rating,
                "difficulty_tier": saved.difficulty_tier,
                "publish_date": saved.publish_date,
                "visibility_status": saved.visibility_status,
                "effective_public": saved.effective_public,
                "publish_in_seconds": saved.publish_in_seconds,
            }))
            .into_response()
        }
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn lookup_admin_users(
    user: AuthUser,
    State(pool): State<PgPool>,
    Query(query): Query<AdminUserLookupQuery>,
) -> impl IntoResponse {
    let can_view_email = has_admin_tier(&user) || user.has_perm("view_user");
    let can_lookup = can_view_email
        || user.has_perm("edit_all_problem")
        || user.has_perm("edit_own_problem")
        || user.has_perm("edit_all_contest")
        || user.has_perm("edit_own_contest");
    if !can_lookup {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Insufficient permissions to look up users",
        )
        .into_response();
    }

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
        WHERE ($1::text IS NULL OR username ILIKE $1 ESCAPE '\' OR ($2 = TRUE AND email ILIKE $1 ESCAPE '\'))
        ORDER BY username ASC
        LIMIT 100
        "#,
    )
    .bind(pattern)
    .bind(can_view_email)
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
                        "email": if can_view_email { u.get::<String, _>("email") } else { String::new() },
                        "is_staff": u.get::<bool, _>("is_staff"),
                        "is_superuser": u.get::<bool, _>("is_superuser"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn list_problem_groups(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query("SELECT id, groupid, name, description,shortname,(SELECT count(*) FROM problems WHERE problem_group_id=g.id) AS problem_count FROM problem_groups g ORDER BY name ASC")
        .fetch_all(&pool)
        .await;

    match rows {
        Ok(groups) => {
            let data: Vec<_> = groups
                .into_iter()
                .map(|g| {
                    serde_json::json!({
                        "id": g.get::<i32, _>("id"),
                        "groupid": g.get::<String, _>("groupid"),
                        "name": g.get::<String, _>("name"),
                        "description": g.get::<String, _>("description"),"shortname":g.get::<String,_>("shortname"),"problem_count":g.get::<i64,_>("problem_count"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn delete_admin_problem(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(&code)
        .fetch_optional(&pool)
        .await;

    let (prob_id, author_id) = match row {
        Ok(Some(r)) => (r.get::<i32, _>("id"), r.get::<Option<i32>, _>("author_id")),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Problem not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let can_delete = has_admin_tier(&user)
        || user.has_perm("delete_problem")
        || user.has_perm("edit_all_problem")
        || (author_id == Some(user.id)
            && super::problem_meta::can_user_edit_problem(&pool, prob_id, author_id, &user).await);
    if !can_delete {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission denied to delete this problem",
        )
        .into_response();
    }

    let before_snap = super::audit_logs::snapshot_problem(&pool, &code).await;
    let res = sqlx::query("DELETE FROM problems WHERE code = $1")
        .bind(&code)
        .execute(&pool)
        .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => {
            crate::utils::redis_cache::invalidate_problem_cache(&code).await;
            let label = before_snap
                .as_ref()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .filter(|n| !n.is_empty())
                .map(|n| format!("{} — {}", code, n))
                .unwrap_or_else(|| code.clone());
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "delete",
                    "problem",
                    code.clone(),
                    label,
                    format!("Deleted problem {}", code),
                )
                .with_snapshots(before_snap, None, true),
            )
            .await;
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

// -------------------------------------------------------------
// 3. CONTESTS MANAGEMENT (delegated to api::contests)
// -------------------------------------------------------------

// -------------------------------------------------------------
// 4. ORGANIZATIONS MANAGEMENT (delegated to api::organizations)
// -------------------------------------------------------------

// -------------------------------------------------------------
// 5. BLOGS MANAGEMENT (delegated to `crate::api::blog`)
// -------------------------------------------------------------

// -------------------------------------------------------------
// 6. SUBMISSIONS MANAGEMENT
// -------------------------------------------------------------
async fn list_admin_submissions(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if !has_admin_tier(&user) && !user.has_perm("view_all_submission") {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission 'view_all_submission' required",
        )
        .into_response();
    }
    let rows = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.user_id, u.username, s.problem_id, p.code as problem_code,
               s.contest_id, s.language, s.verdict, s.points, s.time_taken, s.memory_taken,
               s.grading_phase, s.pretest_passed, s.include_pretest_points, s.is_virtual,
               s.submitted_at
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
                    let public_id: String = s.get("public_id");
                    let short_id = public_id.get(..7).unwrap_or(public_id.as_str()).to_string();
                    serde_json::json!({
                        "id": s.get::<i32, _>("id"),
                        "public_id": public_id,
                        "short_id": short_id,
                        "user_id": s.get::<i32, _>("user_id"),
                        "username": s.get::<String, _>("username"),
                        "problem_id": s.get::<i32, _>("problem_id"),
                        "problem_code": s.get::<String, _>("problem_code"),
                        "problem": s.get::<String, _>("problem_code"),
                        "contest_id": s.get::<Option<i32>, _>("contest_id"),
                        "language": s.get::<String, _>("language"),
                        "verdict": s.get::<String, _>("verdict"),
                        "grading_phase": s.get::<String, _>("grading_phase"),
                        "pretest_passed": s.get::<Option<bool>, _>("pretest_passed"),
                        "include_pretest_points": s.get::<bool, _>("include_pretest_points"),
                        "is_virtual": s.get::<bool, _>("is_virtual"),
                        "points": s.get::<f64, _>("points"),
                        "time_taken": s.get::<f64, _>("time_taken"),
                        "memory_taken": s.get::<i32, _>("memory_taken"),
                        "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

// -------------------------------------------------------------
// 7. USERS & ROLES MANAGEMENT
// -------------------------------------------------------------
async fn audit_user_mutation(
    pool: &PgPool,
    actor: &AuthUser,
    headers: &HeaderMap,
    target_id: i32,
    username: &str,
    summary: String,
    before_snap: Option<serde_json::Value>,
) {
    crate::realtime::spawn_emit(
        "problem_access_changed",
        vec![format!("user:{target_id}")],
        serde_json::json!({}),
    );
    let after_snap = super::audit_logs::snapshot_user_by_id(pool, target_id).await;
    crate::audit::record_admin_audit_best_effort(
        pool,
        crate::audit::AuditLogInput::for_actor(
            actor,
            Some(headers),
            "update",
            "user",
            target_id.to_string(),
            username.to_string(),
            summary,
        )
        .with_snapshots(before_snap, after_snap, true),
    )
    .await;
}

async fn update_user_tier(
    RequireStaff(staff): RequireStaff,
    headers: HeaderMap,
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

    let before_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;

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

    audit_user_mutation(
        &pool,
        &staff,
        &headers,
        target_id,
        &username,
        format!("Updated admin tier for {} to {}", username, tier),
        before_snap,
    )
    .await;

    let verified_row =
        sqlx::query("SELECT is_verified, storage_quota_bytes FROM users WHERE id = $1")
            .bind(target_id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();
    let is_verified = verified_row
        .as_ref()
        .map(|r| r.get::<bool, _>("is_verified"))
        .unwrap_or(false);
    let storage_ov = verified_row
        .as_ref()
        .and_then(|r| r.get::<Option<i64>, _>("storage_quota_bytes"));
    let configured_verified_quota = super::media::get_verified_storage_quota_bytes(&pool).await;
    let effective_quota = super::media::effective_storage_quota_for_user(
        &tier,
        storage_ov,
        quota_bytes,
        is_staff,
        is_superuser,
        is_verified,
        configured_verified_quota,
    );

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Updated admin tier for {} to {}", username, tier),
        "data": {
            "username": username,
            "admin_tier": tier,
            "media_quota_bytes": effective_quota,
            "is_staff": is_staff,
            "is_superuser": is_superuser,
        }
    }))
    .into_response()
}

async fn toggle_staff(
    staff: AuthUser,
    headers: HeaderMap,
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

    let (target_uid, username) = match super::entity_lookup::resolve_user_ident(&pool, &username).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "User not found or is superuser" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let target_tier: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(admin_tier, 'none') FROM users WHERE id = $1")
            .bind(target_uid)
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

    let before_snap = super::audit_logs::snapshot_user_by_username(&pool, &username).await;
    let res = sqlx::query(
        "UPDATE users SET is_staff = NOT is_staff WHERE id = $1 AND is_superuser = FALSE AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id, is_staff",
    )
    .bind(target_uid)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let target_id: i32 = r.get("id");
            let is_staff: bool = r.get("is_staff");
            audit_user_mutation(
                &pool,
                &staff,
                &headers,
                target_id,
                &username,
                format!("Toggled staff flag for {} to {}", username, is_staff),
                before_snap,
            )
            .await;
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn ban_user_by_param(
    staff: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if !staff.has_perm("ban_user") && !has_admin_tier(&staff) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'ban_user' required" })),
        )
            .into_response();
    }

    let (target_uid, username) = match super::entity_lookup::resolve_user_ident(&pool, &username).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Cannot change ban status (user not found or is staff/admin)" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let before_snap = super::audit_logs::snapshot_user_by_username(&pool, &username).await;
    let res = sqlx::query(
        "UPDATE users SET is_banned = NOT is_banned WHERE id = $1 AND is_staff = FALSE AND is_superuser = FALSE AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id, is_banned",
    )
    .bind(target_uid)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let target_id: i32 = r.get("id");
            let is_banned: bool = r.get("is_banned");
            if is_banned {
                super::admin_users::revoke_all_user_sessions(&pool, target_id).await;
            }
            crate::utils::redis_cache::invalidate_rankings_cache().await;

            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'toggle_ban', 'user', $2, $3)",
            )
            .bind(staff.id)
            .bind(target_id)
            .bind(serde_json::json!({ "username": username, "is_banned": is_banned }))
            .execute(&pool)
            .await;

            audit_user_mutation(
                &pool,
                &staff,
                &headers,
                target_id,
                &username,
                format!("Toggled ban for {} to {}", username, is_banned),
                before_snap,
            )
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
    staff: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if !staff.has_perm("mute_user") && !has_admin_tier(&staff) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'mute_user' required" })),
        )
            .into_response();
    }

    let (target_uid, username) = match super::entity_lookup::resolve_user_ident(&pool, &username).await {
        Ok(Some(v)) => v,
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
    let target_tier: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(admin_tier, 'none') FROM users WHERE id = $1")
            .bind(target_uid)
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

    let before_snap = super::audit_logs::snapshot_user_by_username(&pool, &username).await;
    let res = sqlx::query(
        "UPDATE users SET is_muted = NOT is_muted WHERE id = $1 AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id, is_muted",
    )
    .bind(&username)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let target_id: i32 = r.get("id");
            let is_muted: bool = r.get("is_muted");
            let _ = sqlx::query("UPDATE profiles SET comment_mute = $2 WHERE user_id = $1")
                .bind(target_id)
                .bind(is_muted)
                .execute(&pool)
                .await;

            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'toggle_mute', 'user', $2, $3)",
            )
            .bind(staff.id)
            .bind(target_id)
            .bind(serde_json::json!({ "username": username, "is_muted": is_muted }))
            .execute(&pool)
            .await;

            audit_user_mutation(
                &pool,
                &staff,
                &headers,
                target_id,
                &username,
                format!("Toggled mute for {} to {}", username, is_muted),
                before_snap,
            )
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn update_user_permissions(
    staff: AuthUser,
    headers: HeaderMap,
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

    let user_row = sqlx::query(
        "SELECT id, COALESCE(admin_tier, 'none') AS admin_tier FROM users WHERE username = $1",
    )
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

    let before_snap = super::audit_logs::snapshot_user_by_id(&pool, target_id).await;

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

    audit_user_mutation(
        &pool,
        &staff,
        &headers,
        target_id,
        &username,
        format!(
            "Updated {} permission(s) for user {}",
            payload.permissions.len(),
            username
        ),
        before_snap,
    )
    .await;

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
const ALLOWED_JUDGE_LANGUAGES: &[&str] =
    &["CPP14", "cpp_themis", "C11", "PAS", "PP", "PY3", "JAVA"];

fn is_privileged_judge_operator(user: &AuthUser) -> bool {
    user.is_superuser || matches!(user.admin_tier.as_str(), "owner" | "super_admin")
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
        let canonical = if raw.trim().eq_ignore_ascii_case("cpp_themis") {
            "cpp_themis".to_string()
        } else {
            raw.trim().to_ascii_uppercase()
        };
        if !ALLOWED_JUDGE_LANGUAGES.contains(&canonical.as_str()) {
            return Err(
                "Invalid supported language. Allowed values: CPP14, cpp_themis, C11, PAS, PP, PY3, JAVA.",
            );
        }
        if !out.contains(&canonical) {
            out.push(canonical);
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
    use rand::{RngCore, rngs::OsRng};
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let plaintext = hex::encode(bytes);
    let hash = tyyoj_shared::safety::sha256_hex(plaintext.as_bytes());
    let prefix = plaintext[..8].to_string();
    let masked_ref = format!("sha256:{}", &hash[..24]);
    (plaintext, hash, prefix, masked_ref)
}

async fn provision_judge_sync(
    name: &str,
    auth_key: &str,
    auto_start: bool,
) -> (String, super::podman_util::JudgeProvisionOutcome) {
    let name_owned = name.to_string();
    let key_owned = auth_key.to_string();
    tokio::task::spawn_blocking(move || {
        super::podman_util::inspect_and_provision_judge(&name_owned, &key_owned, auto_start)
    })
    .await
    .unwrap_or_else(|e| {
        let (yml, cmd) = super::podman_util::build_judge_snippets_with_volume(
            name,
            auth_key,
            "problems_data",
            "9999",
        );
        (
            yml,
            super::podman_util::JudgeProvisionOutcome {
                container_provisioned: false,
                container_name: super::podman_util::judge_container_name(name),
                container_error: Some(format!("Provisioning worker failed: {}", e)),
                podman_command: cmd,
            },
        )
    })
}

macro_rules! judge_admin_cols {
    () => {
        "id, name, is_blocked, online, ping_ms, load, description, grading_slots, \
         concurrency, memory_limit_mb, cpu_limit, pids_limit, managed_container, \
         desired_state, COALESCE(image_ref, 'localhost/tyyoj-judge:latest') AS image_ref, \
         languages, COALESCE(auth_key_prefix, '') AS key_prefix, auto_start, \
         COALESCE(container_name, '') AS container_name, auto_start_disabled_by_crash, \
         last_auto_start_at, last_crash_at, \
         COALESCE(last_crash_reason, '') AS last_crash_reason, \
         COALESCE(last_crash_error_id, '') AS last_crash_error_id"
    };
}

fn judge_row_to_json(j: &sqlx::postgres::PgRow) -> serde_json::Value {
    let name: String = j.get("name");
    let cname: String = j.get("container_name");
    let online: bool = j.get("online");
    let effective = super::judge_watchdog::resolve_effective_container_name(&cname, &name);
    let (disabled_by_crash, last_crash_at, last_crash_reason, last_crash_error_id) =
        super::judge_watchdog::sanitize_crash_fields_for_online(
            online,
            j.get::<bool, _>("auto_start_disabled_by_crash"),
            j.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_crash_at"),
            j.get::<String, _>("last_crash_reason"),
            j.get::<String, _>("last_crash_error_id"),
        );
    serde_json::json!({
        "id": j.get::<i32, _>("id"),
        "name": name,
        "is_blocked": j.get::<bool, _>("is_blocked"),
        "online": online,
        "ping_ms": j.get::<f64, _>("ping_ms"),
        "load": j.get::<f64, _>("load"),
        "description": j.get::<String, _>("description"),
        "grading_slots": j.get::<i32, _>("grading_slots"),
        "concurrency": j.get::<i32, _>("concurrency"),
        "memory_limit_mb": j.get::<i32, _>("memory_limit_mb"),
        "cpu_limit": j.get::<f64, _>("cpu_limit"),
        "pids_limit": j.get::<i32, _>("pids_limit"),
        "managed_container": j.get::<bool, _>("managed_container"),
        "desired_state": j.get::<String, _>("desired_state"),
        "image_ref": j.get::<String, _>("image_ref"),
        "languages": j.get::<serde_json::Value, _>("languages"),
        "key_prefix": j.get::<String, _>("key_prefix"),
        "auto_start": j.get::<bool, _>("auto_start"),
        "container_name": cname,
        "effective_container_name": effective,
        "auto_start_disabled_by_crash": disabled_by_crash,
        "last_auto_start_at": j.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_auto_start_at"),
        "last_crash_at": last_crash_at,
        "last_crash_reason": last_crash_reason,
        "last_crash_error_id": last_crash_error_id,
    })
}

async fn list_judge_containers(user: AuthUser) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to list Podman judge containers.",
        );
    }

    let cli_bin = super::podman_util::podman_bin();
    match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        super::podman_socket::list_all_containers(&cli_bin),
    )
    .await
    {
        Ok(Ok(all_containers)) => {
            let judges: Vec<_> = all_containers
                .into_iter()
                .filter(super::podman_socket::is_judge_container_summary)
                .map(|c| {
                    serde_json::json!({
                        "name": c.name,
                        "state": c.state,
                        "status": c.status,
                        "image": c.image,
                    })
                })
                .collect();
            Json(serde_json::json!({
                "status": "success",
                "reachable": true,
                "data": judges,
            }))
            .into_response()
        }
        Ok(Err(err)) => Json(serde_json::json!({
            "status": "success",
            "reachable": false,
            "error": err.user_summary,
            "data": [],
        }))
        .into_response(),
        Err(_) => Json(serde_json::json!({
            "status": "success",
            "reachable": false,
            "error": "Timed out querying Podman container inventory.",
            "data": [],
        }))
        .into_response(),
    }
}

async fn list_judges(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to view judge diagnostics and controls.",
        );
    }

    super::judge_watchdog::reconcile_online_judge_crash_states(&pool).await;

    let rows = sqlx::query(concat!(
        "SELECT ",
        judge_admin_cols!(),
        " FROM judge_judge ORDER BY id ASC"
    ))
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(judges) => {
            let cli_bin = super::podman_util::podman_bin();
            let runtime_reachable = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                super::podman_socket::verify_podman_runtime_available(&cli_bin),
            )
            .await
            .is_ok_and(|res| res.is_ok());
            let inventory = if runtime_reachable {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    super::podman_socket::list_all_containers(&cli_bin),
                )
                .await
                .ok()
                .and_then(|res| res.ok())
                .unwrap_or_default()
            } else {
                Vec::new()
            };

            let mut resolved_targets: Vec<String> = Vec::with_capacity(judges.len());
            let mut set = tokio::task::JoinSet::new();
            for (idx, row) in judges.iter().enumerate() {
                let cname: String = row.get("container_name");
                let jname: String = row.get("name");
                let (mut target, avail, matched) =
                    super::judge_watchdog::resolve_container_name_with_inventory(
                        &cname, &jname, &inventory,
                    );
                if !matched && cname.trim().is_empty() && !avail.is_empty() {
                    let jtrim = jname.trim();
                    for candidate in &avail {
                        if let Ok(Some(env_jname)) = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            super::podman_socket::inspect_container_judge_env(&cli_bin, candidate),
                        )
                        .await
                            && env_jname == jtrim
                        {
                            target = candidate.clone();
                            break;
                        }
                    }
                }
                resolved_targets.push(target.clone());
                set.spawn(async move {
                    let snap = super::judge_watchdog::inspect_judge_runtime_best_effort(
                        &target,
                        runtime_reachable,
                    )
                    .await;
                    (idx, snap)
                });
            }

            let mut snapshots: Vec<Option<super::judge_watchdog::JudgeRuntimeSnapshot>> =
                vec![None; judges.len()];
            while let Some(Ok((idx, snap))) = set.join_next().await {
                snapshots[idx] = Some(snap);
            }

            let data: Vec<_> = judges
                .iter()
                .enumerate()
                .map(|(idx, row)| {
                    let mut obj = judge_row_to_json(row);
                    if let Some(map) = obj.as_object_mut() {
                        map.insert(
                            "effective_container_name".into(),
                            serde_json::json!(resolved_targets[idx]),
                        );
                        if let Some(snap) = &snapshots[idx] {
                            map.insert("container_runtime".into(), serde_json::json!(snap));
                        }
                    }
                    obj
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn create_admin_judge(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminJudgePayload>,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to create judge servers.",
        );
    }

    let name = match validate_judge_name(&payload.name) {
        Ok(n) => n,
        Err(msg) => return crate::error::bad_req(msg),
    };
    let langs = match normalize_judge_languages(payload.supported_languages) {
        Ok(l) => l,
        Err(msg) => return crate::error::bad_req(msg),
    };
    let container_name = match payload.container_name {
        Some(ref raw) => match super::judge_watchdog::validate_container_name(raw) {
            Ok(valid) => valid,
            Err(msg) => return crate::error::bad_req(msg),
        },
        None => String::new(),
    };
    let auto_start_watchdog = payload.auto_start.unwrap_or(true);
    let start_immediately = payload
        .start_immediately
        .or(payload.auto_start_container)
        .unwrap_or(true);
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
    let (concurrency, memory_limit_mb, cpu_limit, pids_limit) =
        super::managed_runners::clamp_judge_resources(
            payload.concurrency.or(payload.grading_slots),
            payload.memory_limit_mb,
            payload.cpu_limit,
            payload.pids_limit,
        );
    let grading_slots = concurrency;
    let desired_state = if start_immediately && !is_blocked {
        "running"
    } else {
        "stopped"
    };
    let effective_cname = if container_name.is_empty() {
        super::podman_util::judge_container_name(&name)
    } else {
        container_name.clone()
    };
    let image_ref = super::managed_runners::default_judge_image();

    let exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM judge_judge WHERE name = $1)")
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

    let res = sqlx::query(concat!(
        "INSERT INTO judge_judge (",
        " name, auth_key, auth_key_hash, auth_key_prefix,",
        " is_blocked, description, grading_slots, concurrency, memory_limit_mb,",
        " cpu_limit, pids_limit, managed_container, desired_state, image_ref,",
        " languages, auto_start, container_name",
        ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, TRUE, $12, $13, $14, $15, $16) RETURNING ",
        judge_admin_cols!()
    ))
    .bind(&name)
    .bind(&masked_ref)
    .bind(&key_hash)
    .bind(&key_prefix)
    .bind(is_blocked)
    .bind(&description)
    .bind(grading_slots)
    .bind(concurrency)
    .bind(memory_limit_mb)
    .bind(cpu_limit)
    .bind(pids_limit)
    .bind(desired_state)
    .bind(&image_ref)
    .bind(&langs_json)
    .bind(auto_start_watchdog)
    .bind(&effective_cname)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(r) => {
            let mut judge = judge_row_to_json(&r);
            let id: i32 = r.get("id");
            let cli_bin = super::podman_util::podman_bin();
            let spec = super::managed_runners::build_judge_container_spec(
                &cli_bin,
                id,
                &name,
                &effective_cname,
                &plaintext_key,
                &image_ref,
                super::managed_runners::WorkerLimits {
                    concurrency,
                    memory_limit_mb,
                    cpu_limit,
                    pids_limit,
                },
            )
            .await;
            let (container_provisioned, container_error) =
                match super::podman_socket::provision_managed_container(
                    &cli_bin,
                    &spec,
                    start_immediately && !is_blocked,
                )
                .await
                {
                    Ok(()) => (true, None),
                    Err(err) => (false, Some(err.admin_detail)),
                };
            let (_, snippet_outcome) = provision_judge_sync(&name, &plaintext_key, false).await;
            let (judge_yml, podman_command) = (
                format!(
                    "name: \"{}\"\nbridge_host: \"tyyoj-backend\"\nbridge_port: 9999\nauth_key: \"{}\"\nproblems_dir: \"/var/problems\"\n",
                    name, plaintext_key
                ),
                snippet_outcome.podman_command,
            );
            if let Some(map) = judge.as_object_mut() {
                map.insert("container_name".into(), serde_json::json!(effective_cname));
                map.insert(
                    "effective_container_name".into(),
                    serde_json::json!(effective_cname),
                );
            }
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            let after_snap = super::audit_logs::snapshot_judge_by_id(&pool, id).await;
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "create",
                    "judge",
                    id.to_string(),
                    name.clone(),
                    format!("Created judge server {} ({}MB / {:.1} CPU)", name, memory_limit_mb, cpu_limit),
                )
                .with_snapshots(None, after_snap, true),
            )
            .await;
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
                    "container_provisioned": container_provisioned,
                    "container_name": effective_cname,
                    "container_error": container_error,
                })),
            )
                .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn update_admin_judge(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateAdminJudgePayload>,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to update judges.",
        );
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
    let valid_container_name = match payload.container_name {
        Some(ref raw) => match super::judge_watchdog::validate_container_name(raw) {
            Ok(valid) => Some(valid),
            Err(msg) => return crate::error::bad_req(msg),
        },
        None => None,
    };
    let req_concurrency = payload.concurrency.or(payload.grading_slots);
    let slots = req_concurrency.map(|v| v.clamp(1, 32));
    let mem_mb = payload.memory_limit_mb.map(|v| v.clamp(256, 65536));
    let cpu = payload.cpu_limit.map(|v| v.clamp(0.5, 64.0));
    let pids = payload.pids_limit.map(|v| v.clamp(64, 4096));
    let before_snap = super::audit_logs::snapshot_judge_by_id(&pool, id).await;

    let res = sqlx::query(concat!(
        "UPDATE judge_judge SET ",
        " description = COALESCE($2, description),",
        " is_blocked = COALESCE($3, is_blocked),",
        " languages = COALESCE($4, languages),",
        " grading_slots = COALESCE($5, grading_slots),",
        " concurrency = COALESCE($5, concurrency),",
        " memory_limit_mb = COALESCE($6, memory_limit_mb),",
        " cpu_limit = COALESCE($7, cpu_limit),",
        " pids_limit = COALESCE($8, pids_limit),",
        " auto_start = COALESCE($9, auto_start),",
        " container_name = COALESCE($10, container_name),",
        " auto_start_disabled_by_crash = CASE",
        "     WHEN ($9 = TRUE) OR ($10 IS NOT NULL AND auto_start = TRUE) THEN FALSE",
        "     ELSE auto_start_disabled_by_crash",
        " END,",
        " last_crash_at = CASE",
        "     WHEN ($9 = TRUE) OR ($10 IS NOT NULL AND auto_start = TRUE) THEN NULL",
        "     ELSE last_crash_at",
        " END,",
        " last_crash_reason = CASE",
        "     WHEN ($9 = TRUE) OR ($10 IS NOT NULL AND auto_start = TRUE) THEN ''",
        "     ELSE last_crash_reason",
        " END,",
        " last_crash_error_id = CASE",
        "     WHEN ($9 = TRUE) OR ($10 IS NOT NULL AND auto_start = TRUE) THEN ''",
        "     ELSE last_crash_error_id",
        " END",
        " WHERE id = $1 RETURNING ",
        judge_admin_cols!()
    ))
    .bind(id)
    .bind(description)
    .bind(payload.is_blocked)
    .bind(langs_json)
    .bind(slots)
    .bind(mem_mb)
    .bind(cpu)
    .bind(pids)
    .bind(payload.auto_start)
    .bind(valid_container_name)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(row)) => {
            let name: String = row.get("name");
            let blocked: bool = row.get("is_blocked");
            let managed: bool = row.get("managed_container");
            let desired_state: String = row.get("desired_state");
            if blocked && let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
                dispatcher.disconnect_judge(&name);
            }
            let limits_updated = slots.is_some()
                || mem_mb.is_some()
                || cpu.is_some()
                || pids.is_some()
                || payload.recreate_container.unwrap_or(false);
            if managed && limits_updated && desired_state == "running" && !blocked {
                let _ = super::managed_runners::recreate_admin_judge(
                    user.clone(),
                    headers.clone(),
                    State(pool.clone()),
                    Path(id),
                )
                .await;
            }
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            let after_snap = super::audit_logs::snapshot_judge_by_id(&pool, id).await;
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "judge",
                    id.to_string(),
                    name.clone(),
                    format!("Updated judge server {}", name),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Judge {} updated", name),
                "judge": judge_row_to_json(&row),
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn update_judge_auto_start(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateJudgeAutoStartPayload>,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to configure judge auto-start.",
        );
    }

    let valid_container_name = match payload.container_name {
        Some(ref raw) => match super::judge_watchdog::validate_container_name(raw) {
            Ok(valid) => Some(valid),
            Err(msg) => return crate::error::bad_req(msg),
        },
        None => None,
    };

    let before_snap = super::audit_logs::snapshot_judge_by_id(&pool, id).await;
    let res = sqlx::query(concat!(
        "UPDATE judge_judge SET ",
        " auto_start = $2,",
        " container_name = COALESCE($3, container_name),",
        " auto_start_disabled_by_crash = CASE",
        "     WHEN $2 = TRUE THEN FALSE",
        "     ELSE auto_start_disabled_by_crash",
        " END,",
        " last_crash_at = CASE",
        "     WHEN $2 = TRUE THEN NULL",
        "     ELSE last_crash_at",
        " END,",
        " last_crash_reason = CASE",
        "     WHEN $2 = TRUE THEN ''",
        "     ELSE last_crash_reason",
        " END,",
        " last_crash_error_id = CASE",
        "     WHEN $2 = TRUE THEN ''",
        "     ELSE last_crash_error_id",
        " END",
        " WHERE id = $1 RETURNING ",
        judge_admin_cols!()
    ))
    .bind(id)
    .bind(payload.auto_start)
    .bind(valid_container_name)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(row)) => {
            let name: String = row.get("name");
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            let after_snap = super::audit_logs::snapshot_judge_by_id(&pool, id).await;
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "judge",
                    id.to_string(),
                    name.clone(),
                    format!("Set auto-start={} for judge {}", payload.auto_start, name),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": if payload.auto_start {
                    format!("Auto-start enabled for judge {}", name)
                } else {
                    format!("Auto-start disabled for judge {}", name)
                },
                "judge": judge_row_to_json(&row),
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn start_admin_judge(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to start judge containers.",
        );
    }

    let row = match sqlx::query(
        "SELECT name, COALESCE(container_name, '') AS container_name, is_blocked FROM judge_judge WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("Judge not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let name: String = row.get("name");
    let container_name: String = row.get("container_name");
    let is_blocked: bool = row.get("is_blocked");
    if is_blocked {
        return crate::error::bad_req("Judge is currently blocked; unblock it before starting.");
    }

    let _ = sqlx::query("UPDATE judge_judge SET desired_state = 'running' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;

    let Some(_guard) = super::judge_watchdog::JudgeAttemptGuard::try_acquire(id) else {
        return crate::error::json_error_msg(
            StatusCode::CONFLICT,
            "A startup or verification attempt is already in progress for this judge.",
        );
    };

    let client_ip = extract_client_ip(&headers).unwrap_or_else(|| "127.0.0.1".to_string());
    let actor = super::judge_watchdog::StartTriggerActor::manual(
        i64::from(user.id),
        &user.username,
        &client_ip,
    );
    let cfg = super::judge_watchdog::WatchdogConfig::from_env();
    let outcome = super::judge_watchdog::execute_judge_start_and_verify(
        &pool,
        id,
        &name,
        &container_name,
        actor,
        cfg,
    )
    .await;
    super::judge_watchdog::crash_outcome_into_response(outcome)
}

async fn regenerate_judge_key(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to rotate judge keys.",
        );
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
            let name_for_check = name.clone();
            let had_container = tokio::task::spawn_blocking(move || {
                super::podman_util::judge_container_exists(&name_for_check)
            })
            .await
            .unwrap_or(false);
            let (judge_yml, outcome) =
                provision_judge_sync(&name, &plaintext_key, had_container).await;
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "judge",
                    id.to_string(),
                    name.clone(),
                    format!("Rotated authentication key for judge {}", name),
                )
                .with_snapshots(None, None, false)
                .with_metadata(serde_json::json!({
                    "event": "auth_key_rotated",
                    "key_prefix": key_prefix,
                })),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Authentication key rotated for judge {}", name),
                "id": id,
                "name": name,
                "auth_key": plaintext_key,
                "key_prefix": key_prefix,
                "judge_yml": judge_yml,
                "podman_command": outcome.podman_command,
                "container_provisioned": outcome.container_provisioned,
                "container_name": outcome.container_name,
                "container_error": outcome.container_error,
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn provision_judge_container_handler(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to provision judge containers.",
        );
    }

    let payload: ProvisionJudgeContainerPayload = if body.trim_ascii().is_empty() {
        ProvisionJudgeContainerPayload::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(_) => return crate::error::bad_req("Invalid JSON body."),
        }
    };

    let row = match sqlx::query(
        "SELECT name, COALESCE(auth_key_hash, '') AS auth_key_hash FROM judge_judge WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("Judge not found"),
        Err(e) => {
            return crate::error::AppError::internal(
                "judge",
                format!("Failed querying judge_judge id={}: {}", id, e),
                Some("load_judge_for_provision"),
                Some("Verify PostgreSQL connection and judge_judge schema."),
            )
            .into_response();
        }
    };

    let name: String = row.get("name");
    let stored_hash: String = row.get("auth_key_hash");
    let provided_key = payload
        .auth_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (active_key, key_rotated, rotated_prefix) = if let Some(candidate) = provided_key {
        let candidate_hash = tyyoj_shared::safety::sha256_hex(candidate.as_bytes());
        if stored_hash.is_empty() || candidate_hash != stored_hash {
            return crate::error::bad_req("Provided auth_key does not match this judge server.");
        }
        (candidate, false, None)
    } else {
        let (plaintext_key, key_hash, key_prefix, masked_ref) = generate_judge_credentials();
        if let Err(e) = sqlx::query(
            r#"
            UPDATE judge_judge
            SET auth_key = $2,
                auth_key_hash = $3,
                auth_key_prefix = $4
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(&masked_ref)
        .bind(&key_hash)
        .bind(&key_prefix)
        .execute(&pool)
        .await
        {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
        if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
            dispatcher.disconnect_judge(&name);
        }
        crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
        (plaintext_key, true, Some(key_prefix))
    };

    let (judge_yml, outcome) = provision_judge_sync(&name, &active_key, true).await;
    let mut resp = serde_json::json!({
        "status": "success",
        "message": if outcome.container_provisioned {
            format!("Container {} started successfully", outcome.container_name)
        } else {
            format!("Container provisioning requires manual start for {}", outcome.container_name)
        },
        "id": id,
        "name": name,
        "key_rotated": key_rotated,
        "judge_yml": judge_yml,
        "podman_command": outcome.podman_command,
        "container_provisioned": outcome.container_provisioned,
        "container_name": outcome.container_name,
        "container_error": outcome.container_error,
    });
    if key_rotated && let Some(obj) = resp.as_object_mut() {
        obj.insert("auth_key".to_string(), serde_json::json!(active_key));
        if let Some(prefix) = rotated_prefix {
            obj.insert("key_prefix".to_string(), serde_json::json!(prefix));
        }
    }
    Json(resp).into_response()
}

async fn delete_admin_judge(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    Query(q): Query<super::managed_runners::DeleteQuery>,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to delete judges.",
        );
    }

    let existing = match sqlx::query(
        "SELECT name, COALESCE(container_name, '') AS container_name, online FROM judge_judge WHERE id = $1",
    )
        .bind(id)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("Judge not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let target_name: String = existing.get("name");
    let stored_cname: String = existing.get("container_name");
    let db_online: bool = existing.get("online");
    let force = q.force.unwrap_or(false);
    let is_live_online = match crate::bridge::get_judge_dispatcher() {
        Some(d) => d.is_judge_online(&target_name),
        None => db_online,
    };
    if is_live_online && !force {
        return crate::error::json_error_msg(
            StatusCode::CONFLICT,
            "Cannot delete an online judge server. Stop the judge first (or pass force=true).",
        );
    }

    let before_snap = super::audit_logs::snapshot_judge_by_id(&pool, id).await;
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
            let effective_cname = if stored_cname.trim().is_empty() {
                super::podman_util::judge_container_name(&name)
            } else {
                stored_cname
            };
            let cli_bin = super::podman_util::podman_bin();
            let container_removed = super::podman_socket::stop_and_remove_container(
                &cli_bin,
                &effective_cname,
            )
            .await
            .is_ok();
            crate::realtime::emit_judge_status_snapshot(&pool, None, None).await;
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "delete",
                    "judge",
                    id.to_string(),
                    name.clone(),
                    format!("Deleted judge server {}", name),
                )
                .with_snapshots(before_snap, None, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Judge {} deleted", name),
                "container_removed": container_removed,
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn toggle_block_judge(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if !is_privileged_judge_operator(&user) {
        return crate::error::forbidden(
            "Owner or super_admin privileges required to block or unblock judges.",
        );
    }

    let before_snap = super::audit_logs::snapshot_judge_by_name(&pool, &name).await;
    let res = sqlx::query(
        "UPDATE judge_judge SET is_blocked = NOT is_blocked WHERE name = $1 RETURNING id, is_blocked",
    )
    .bind(&name)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(r)) => {
            let jid: i32 = r.get("id");
            let is_blocked: bool = r.get("is_blocked");
            if is_blocked && let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
                dispatcher.disconnect_judge(&name);
            }
            crate::realtime::emit_judge_status_snapshot(&pool, Some(&name), None).await;
            let after_snap = super::audit_logs::snapshot_judge_by_id(&pool, jid).await;
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "judge",
                    jid.to_string(),
                    name.clone(),
                    format!("Toggled block={} for judge {}", is_blocked, name),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Judge {} block status updated to {}", name, is_blocked),
                "is_blocked": is_blocked
            }))
            .into_response()
        }
        Ok(None) => crate::error::not_found("Judge not found"),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn list_admin_languages(
    RequireStaff(_staff): RequireStaff,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let rows = sqlx::query(
        "SELECT id, key, name, short_name, common_name, ace_mode FROM languages ORDER BY id ASC",
    )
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
                        "enabled": true,
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

// -------------------------------------------------------------
// 9. TICKETS & CONFIG MANAGEMENT
// -------------------------------------------------------------
async fn list_admin_tickets(staff: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if !has_admin_tier(&staff) && !staff.has_perm("view_ticket") && !staff.has_perm("manage_ticket")
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission 'view_ticket' required",
        )
        .into_response();
    }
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn reply_admin_ticket(
    staff: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminTicketReplyPayload>,
) -> impl IntoResponse {
    if !has_admin_tier(&staff)
        && !staff.has_perm("reply_ticket")
        && !staff.has_perm("manage_ticket")
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission 'reply_ticket' required",
        )
        .into_response();
    }
    let exists =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM tickets WHERE id = $1)")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap_or(false);
    if !exists {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Ticket not found" })),
        )
            .into_response();
    }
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn close_admin_ticket(
    staff: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    if !has_admin_tier(&staff)
        && !staff.has_perm("manage_ticket")
        && !staff.has_perm("reply_ticket")
    {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission 'manage_ticket' required",
        )
        .into_response();
    }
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

/// Reads the persisted `allow_registration` flag from `misc_config`, falling back
/// to the in-memory [`SITE_CONFIG`] value (`true` by default) when unset or on DB error.
pub async fn is_registration_open(pool: &PgPool) -> bool {
    let row: Result<Option<String>, _> =
        sqlx::query_scalar("SELECT value FROM misc_config WHERE key = 'allow_registration'")
            .fetch_optional(pool)
            .await;
    match row {
        Ok(Some(val)) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "false" | "0" | "no" | "off"
        ),
        _ => SITE_CONFIG
            .lock()
            .map(|c| c.registration_open)
            .unwrap_or(true),
    }
}

async fn get_admin_config(staff: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if !has_admin_tier(&staff) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Owner or super_admin tier required to read site config",
        )
        .into_response();
    }
    let mut cfg = SITE_CONFIG.lock().unwrap().clone();
    cfg.registration_open = is_registration_open(&pool).await;
    cfg.media_base_url = Some(super::media::get_media_base_url(&pool).await);
    let (_configured_base, effective_base) = get_dynamic_base_url(&pool).await;
    cfg.base_url = Some(effective_base);
    Json(serde_json::json!({
        "status": "success",
        "data": cfg
    }))
    .into_response()
}

async fn update_admin_config(
    staff: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(mut payload): crate::error::AppJson<SiteConfig>,
) -> impl IntoResponse {
    if !has_admin_tier(&staff) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Owner or super_admin tier required to update site config",
        )
        .into_response();
    }
    let before_snap = super::audit_logs::snapshot_site_settings(&pool).await;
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

    if let Some(ref req_base) = payload.base_url {
        let validated_base = match validate_system_base_url(req_base) {
            Ok(v) => v,
            Err(msg) => {
                return crate::error::AppError::bad_request("admin", &msg, &msg).into_response();
            }
        };
        if let Err(e) = sqlx::query(
            r#"
            INSERT INTO misc_config (key, value, updated_at)
            VALUES ('base_url', $1, NOW())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
            "#,
        )
        .bind(&validated_base)
        .execute(&pool)
        .await
        {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
        let (_cfg_b, effective_b) = get_dynamic_base_url(&pool).await;
        payload.base_url = Some(effective_b);
    } else {
        let (_cfg_b, effective_b) = get_dynamic_base_url(&pool).await;
        payload.base_url = Some(effective_b);
    }

    let allow_reg_val = if payload.registration_open {
        "true"
    } else {
        "false"
    };
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO misc_config (key, value, updated_at)
        VALUES ('allow_registration', $1, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        "#,
    )
    .bind(allow_reg_val)
    .execute(&pool)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    {
        let mut cfg = SITE_CONFIG.lock().unwrap();
        *cfg = payload.clone();
    }
    crate::branding::invalidate_branding_cache();
    let after_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &staff,
            Some(&headers),
            "update",
            "site_settings",
            "global",
            "Platform Settings",
            "Updated site configuration",
        )
        .with_snapshots(Some(before_snap), Some(after_snap), true),
    )
    .await;
    Json(serde_json::json!({
        "status": "success",
        "message": "Configuration updated successfully",
        "data": payload
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminSettingsUpdatePayload {
    pub base_url: Option<String>,
    pub site_name: Option<String>,
    pub site_code: Option<String>,
    pub default_time_limit: Option<f64>,
    pub default_memory_limit: Option<i64>,
    pub registration_open: Option<bool>,
    pub submissions_open: Option<bool>,
    pub theme_default: Option<String>,
    pub max_submission_size_kb: Option<i64>,
}

/// `GET /api/v2/admin/settings`: Returns site-wide settings including dynamic `BASE_URL`.
async fn get_admin_settings(
    _admin: RequireGlobalAdmin,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let mut cfg = SITE_CONFIG.lock().unwrap().clone();
    cfg.registration_open = is_registration_open(&pool).await;
    cfg.media_base_url = Some(super::media::get_media_base_url(&pool).await);
    let (configured_base_url, base_url) = get_dynamic_base_url(&pool).await;
    let verified_storage_quota_bytes = super::media::get_verified_storage_quota_bytes(&pool).await;
    let smtp_verification_status = super::media::get_smtp_verification_status(&pool).await;
    Json(serde_json::json!({
        "status": "success",
        "data": {
            "base_url": base_url,
            "configured_base_url": configured_base_url,
            "site_name": cfg.site_name,
            "site_code": cfg.site_code,
            "default_time_limit": cfg.default_time_limit,
            "default_memory_limit": cfg.default_memory_limit,
            "registration_open": cfg.registration_open,
            "submissions_open": cfg.submissions_open,
            "theme_default": cfg.theme_default,
            "max_submission_size_kb": cfg.max_submission_size_kb,
            "media_base_url": cfg.media_base_url,
            "verified_storage_quota_bytes": verified_storage_quota_bytes,
            "smtp_verification_status": smtp_verification_status,
        }
    }))
    .into_response()
}

/// `PUT /api/v2/admin/settings`: Validates & persists global settings (`base_url`, limits, flags).
async fn update_admin_settings(
    RequireGlobalAdmin(admin): RequireGlobalAdmin,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<AdminSettingsUpdatePayload>,
) -> impl IntoResponse {
    let before_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    if let Some(ref raw_base) = payload.base_url {
        let validated = match validate_system_base_url(raw_base) {
            Ok(v) => v,
            Err(msg) => {
                return crate::error::AppError::bad_request("admin", &msg, &msg).into_response();
            }
        };
        if let Err(e) = sqlx::query(
            r#"
            INSERT INTO misc_config (key, value, updated_at)
            VALUES ('base_url', $1, NOW())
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
    }

    if let Some(reg_open) = payload.registration_open
        && let Err(e) = sqlx::query(
            r#"
            INSERT INTO misc_config (key, value, updated_at)
            VALUES ('allow_registration', $1, NOW())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
            "#,
        )
        .bind(if reg_open { "true" } else { "false" })
        .execute(&pool)
        .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    {
        let mut cfg = SITE_CONFIG.lock().unwrap();
        if let Some(name) = payload
            .site_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cfg.site_name = name.to_string();
        }
        if let Some(code) = payload
            .site_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cfg.site_code = code.to_string();
        }
        if let Some(tl) = payload.default_time_limit
            && tl.is_finite()
            && tl > 0.0
        {
            cfg.default_time_limit = tl;
        }
        if let Some(ml) = payload.default_memory_limit
            && ml > 0
        {
            cfg.default_memory_limit = ml;
        }
        if let Some(reg) = payload.registration_open {
            cfg.registration_open = reg;
        }
        if let Some(sub) = payload.submissions_open {
            cfg.submissions_open = sub;
        }
        if let Some(theme) = payload
            .theme_default
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cfg.theme_default = theme.to_string();
        }
        if let Some(sz) = payload.max_submission_size_kb
            && sz > 0
        {
            cfg.max_submission_size_kb = sz;
        }
    }

    let (configured_base_url, base_url) = get_dynamic_base_url(&pool).await;
    let reg_open = is_registration_open(&pool).await;
    let media_base = super::media::get_media_base_url(&pool).await;
    let snapshot = {
        let mut cfg = SITE_CONFIG.lock().unwrap();
        cfg.base_url = Some(base_url.clone());
        cfg.registration_open = reg_open;
        cfg.media_base_url = Some(media_base);
        cfg.clone()
    };

    let after_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &admin,
            Some(&headers),
            "update",
            "site_settings",
            "global",
            "Platform Settings",
            "Updated system settings",
        )
        .with_snapshots(Some(before_snap), Some(after_snap), true),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "System settings updated successfully",
        "data": {
            "base_url": base_url,
            "configured_base_url": configured_base_url,
            "site_name": snapshot.site_name,
            "site_code": snapshot.site_code,
            "default_time_limit": snapshot.default_time_limit,
            "default_memory_limit": snapshot.default_memory_limit,
            "registration_open": snapshot.registration_open,
            "submissions_open": snapshot.submissions_open,
            "theme_default": snapshot.theme_default,
            "max_submission_size_kb": snapshot.max_submission_size_kb,
            "media_base_url": snapshot.media_base_url,
        }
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
    if !user.has_perm("impersonate_user") && !has_admin_tier(&user) {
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
            if let Err(e) =
                sqlx::query("INSERT INTO user_tokens (user_id, token, name) VALUES ($1, $2, $3)")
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
                resp.headers_mut()
                    .insert(axum::http::header::SET_COOKIE, hv);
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

/// Atomically resets `sub_ids` inside a transaction, clears stale Redis & bridge dedupe caches,
/// broadcasts initial `queued` updates, and enqueues each submission onto Redis Stream `p3`.
pub async fn queue_submissions_for_rejudge(
    pool: &PgPool,
    sub_ids: &[i32],
) -> Result<Vec<i32>, sqlx::Error> {
    if sub_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM submission_testcases WHERE submission_id = ANY($1::int[])")
        .bind(sub_ids)
        .execute(&mut *tx)
        .await?;

    let reset_rows = sqlx::query(
        r#"
        UPDATE submissions s
        SET verdict = 'QU',
            points = 0.0,
            case_points = 0.0,
            passed_cases = 0,
            time_taken = 0.0,
            memory_taken = 0,
            compile_error = '',
            judge_name = '',
            max_points = COALESCE(NULLIF(p.points::double precision, 0.0), 100.0),
            rejudged_at = NOW()
        FROM problems p
        WHERE s.id = ANY($1::int[]) AND p.id = s.problem_id
        RETURNING s.id
        "#,
    )
    .bind(sub_ids)
    .fetch_all(&mut *tx)
    .await?;

    let updated_ids: Vec<i32> = reset_rows.into_iter().map(|r| r.get("id")).collect();
    if updated_ids.is_empty() {
        tx.commit().await?;
        return Ok(Vec::new());
    }
    tx.commit().await?;

    let meta_rows = sqlx::query(
        r#"
        SELECT s.id, s.contest_id, s.problem_id, p.uid,p.code AS problem_code,
               p.points::double precision AS problem_points,
               s.language, s.source_code,
               COALESCE(s.is_virtual, FALSE) AS is_virtual,
               c.key AS contest_key, c.end_time AS contest_end_time,
               COALESCE(c.enable_pretests, FALSE) AS contest_enable_pretests,
               COALESCE(c.run_pretests_only, FALSE) AS contest_run_pretests_only,
               COALESCE(c.count_pretest_points, FALSE) AS contest_count_pretest_points,
               COALESCE(cp.is_pretested, FALSE) AS cp_is_pretested
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        LEFT JOIN contest_problems cp ON cp.contest_id = s.contest_id AND cp.problem_id = s.problem_id
        WHERE s.id = ANY($1::int[])
        ORDER BY s.id ASC
        "#,
    )
    .bind(&updated_ids)
    .fetch_all(pool)
    .await?;

    for m in meta_rows {
        let sid: i32 = m.get("id");
        let contest_id: Option<i32> = m.get("contest_id");
        let problem_id: i32 = m.get("problem_id");
        let problem_code: String = m.get("problem_code");
        let problem_points_raw: f64 = m.get("problem_points");
        let max_points = if problem_points_raw > 0.0 {
            problem_points_raw
        } else {
            100.0
        };
        let language: String = m.get("language");
        let source_code: String = m.get("source_code");
        let is_virtual: bool = m.get("is_virtual");
        let contest_key: Option<String> = m.get("contest_key");
        let contest_end_time: Option<chrono::DateTime<chrono::Utc>> = m.get("contest_end_time");
        let contest_enable_pretests: bool = m.get("contest_enable_pretests");
        let contest_run_pretests_only: bool = m.get("contest_run_pretests_only");
        let contest_count_pretest_points: bool = m.get("contest_count_pretest_points");
        let cp_is_pretested: bool = m.get("cp_is_pretested");

        let in_contest = contest_id.is_some() && contest_key.is_some();
        let contest_ended = contest_end_time
            .map(|et| chrono::Utc::now() > et)
            .unwrap_or(true);
        let has_pretests = if in_contest && !is_virtual {
            crate::api::v2_routes::problem_has_pretests(pool, problem_id).await
        } else {
            false
        };
        let policy = crate::api::v2_routes::resolve_submission_grading_policy(
            crate::api::v2_routes::GradingPolicyInput {
                in_contest,
                is_virtual,
                contest_ended,
                contest_enable_pretests: contest_enable_pretests || contest_run_pretests_only,
                problem_is_pretested: cp_is_pretested,
                contest_count_pretest_points,
                problem_has_pretests: has_pretests,
                is_system_test: false,
            },
        );

        crate::utils::redis_cache::clear_submission_runtime_caches(sid as i64).await;
        if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
            dispatcher.clear_submission_dedupe(sid).await;
        }

        let job = crate::api::v2_routes::build_submission_job(
            pool,
            sid,
            problem_id,
            m.get("uid"),
            &language,
            &source_code,
            policy.grading_phase,
        )
        .await;
        let total_cases = job.testcases.len() as i32;
        let case_total = crate::api::v2_routes::compute_policy_case_total(
            &job.testcases,
            policy.grading_phase,
            policy.include_pretest_points,
        );

        let _ = sqlx::query(
            r#"
            UPDATE submissions
            SET total_cases = $2,
                case_total = $3,
                max_points = $4,
                grading_phase = $5,
                include_pretest_points = $6,
                pretest_passed = NULL
            WHERE id = $1
            "#,
        )
        .bind(sid)
        .bind(total_cases)
        .bind(case_total)
        .bind(max_points)
        .bind(policy.grading_phase)
        .bind(policy.include_pretest_points)
        .execute(pool)
        .await;

        let queued_progress = crate::utils::redis_cache::SubmissionLiveProgress {
            submission_id: sid as i64,
            status: "queued".to_string(),
            result: None,
            current_case: 0,
            total_cases,
            passed_cases: 0,
            points: 0.0,
            max_points,
            case_points: 0.0,
            case_total,
            time_ms: 0.0,
            memory_kb: 0,
            compile_error: String::new(),
            grading_phase: policy.grading_phase.to_string(),
            pretest_passed: None,
            include_pretest_points: policy.include_pretest_points,
            is_virtual,
        };
        crate::realtime::emit_submission_progress(pool, &queued_progress).await;

        crate::api::v2_routes::enqueue_or_fallback_submission(
            pool,
            "p3",
            sid,
            &problem_code,
            contest_key.as_deref(),
            job,
        )
        .await;
    }

    Ok(updated_ids)
}

pub async fn rejudge(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let id = match super::v2_routes::resolve_submission_id(&pool, &key).await {
        Ok(id) => id,
        Err(super::v2_routes::ResolveSubError::AmbiguousPrefix) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "Ambiguous submission hash prefix; please specify more characters." })),
            )
                .into_response();
        }
        Err(super::v2_routes::ResolveSubError::NotFound) => {
            if user.has_perm("rejudge_submission") || has_admin_tier(&user) {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": "Submission not found" })),
                )
                    .into_response();
            }
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Permission 'rejudge_submission' required" })),
            )
                .into_response();
        }
    };
    let sub_info = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.problem_id, p.author_id, s.contest_id,
               c.organization_id::bigint AS contest_org_id, c.contest_lock
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        WHERE s.id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    let info_row = match sub_info {
        Ok(Some(r)) => r,
        Ok(None) => {
            if user.has_perm("rejudge_submission") || has_admin_tier(&user) {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": "Submission not found" })),
                )
                    .into_response();
            }
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Permission 'rejudge_submission' required" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let problem_id: i32 = info_row.get("problem_id");
    let author_id: Option<i32> = info_row.get("author_id");
    let contest_id: Option<i32> = info_row.get("contest_id");
    let contest_org_id: Option<i64> = info_row.get("contest_org_id");
    let contest_lock: Option<chrono::DateTime<chrono::Utc>> = info_row.get("contest_lock");

    let mut allowed = user.has_perm("rejudge_submission") || has_admin_tier(&user);
    if !allowed {
        allowed =
            super::problem_meta::can_user_edit_problem(&pool, problem_id, author_id, &user).await;
    }
    if !allowed && let Some(cid) = contest_id {
        allowed = super::contests::can_user_edit_contest(&pool, cid, contest_org_id, &user).await;
    }
    if !allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'rejudge_submission' required" })),
        )
            .into_response();
    }

    if let Some(lock_ts) = contest_lock
        && chrono::Utc::now() >= lock_ts
    {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Contest submissions are locked against rejudging after contest_lock." })),
        )
            .into_response();
    }

    match queue_submissions_for_rejudge(&pool, &[id]).await {
        Ok(queued) if !queued.is_empty() => {
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'rejudge_submission', 'submission', $2, $3)",
            )
            .bind(user.id)
            .bind(id)
            .bind(serde_json::json!({ "rejudged_by": user.username }))
            .execute(&pool)
            .await;

            Json(serde_json::json!({
                "status": "success",
                "submission_id": id,
                "message": format!("Submission {} queued for rejudging", id)
            }))
            .into_response()
        }
        Ok(_) => crate::error::not_found("Submission not found"),
        Err(e) => crate::error::AppError::internal(
            "submission",
            format!("Failed queueing submission {} for rejudge: {}", id, e),
            Some("queue_rejudge"),
            Some("Check Redis streams and PostgreSQL submission tables."),
        )
        .into_response(),
    }
}

async fn rejudge_problem(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let prob = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(code.trim())
        .fetch_optional(&pool)
        .await;

    let (problem_id, author_id) = match prob {
        Ok(Some(r)) => (r.get::<i32, _>("id"), r.get::<Option<i32>, _>("author_id")),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Problem not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let allowed = user.has_perm("rejudge_submission")
        || has_admin_tier(&user)
        || super::problem_meta::can_user_edit_problem(&pool, problem_id, author_id, &user).await;
    if !allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'rejudge_submission' required" })),
        )
            .into_response();
    }

    let sub_ids: Vec<i32> = sqlx::query_scalar(
        r#"
        SELECT s.id
        FROM submissions s
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        WHERE s.problem_id = $1
          AND (c.contest_lock IS NULL OR NOW() < c.contest_lock)
        ORDER BY s.id ASC
        "#,
    )
    .bind(problem_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    match queue_submissions_for_rejudge(&pool, &sub_ids).await {
        Ok(queued) => {
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'rejudge_problem', 'problem', $2, $3)",
            )
            .bind(user.id)
            .bind(problem_id)
            .bind(serde_json::json!({ "problem_code": code, "count": queued.len() }))
            .execute(&pool)
            .await;

            Json(serde_json::json!({
                "status": "success",
                "problem": code,
                "queued_count": queued.len(),
                "submission_ids": queued,
                "message": format!("Queued {} submission(s) for rejudging", sub_ids.len())
            }))
            .into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

pub async fn abort(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    if !user.has_perm("abort_submission") && !has_admin_tier(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'abort_submission' required" })),
        )
            .into_response();
    }

    let id = match super::v2_routes::resolve_submission_id(&pool, &key).await {
        Ok(id) => id,
        Err(super::v2_routes::ResolveSubError::AmbiguousPrefix) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "Ambiguous submission hash prefix; please specify more characters." })),
            )
                .into_response();
        }
        Err(super::v2_routes::ResolveSubError::NotFound) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Submission not found" })),
            )
                .into_response();
        }
    };

    match sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
        "SELECT c.contest_lock FROM submissions s JOIN contests c ON c.id = s.contest_id WHERE s.id = $1 AND c.deleted_at IS NULL",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(Some(lock_ts))) if chrono::Utc::now() >= lock_ts => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Contest submissions are locked against aborting after contest_lock." })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
        _ => {}
    }

    let current_verdict: Option<String> =
        match sqlx::query_scalar("SELECT verdict FROM submissions WHERE id = $1")
            .bind(id)
            .fetch_optional(&pool)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
        };

    let Some(verdict) = current_verdict else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response();
    };
    if verdict != "QU" && verdict != "CI" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "Submission is no longer queued or compiling" })),
        )
            .into_response();
    }

    let result = sqlx::query(
        "UPDATE submissions SET verdict = 'AB' WHERE id = $1 AND verdict IN ('QU', 'CI')",
    )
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
        Ok(_) => crate::error::not_found("Submission not found"),
        Err(e) => crate::error::AppError::internal(
            "submission",
            format!("Failed aborting submission {}: {}", id, e),
            Some("abort_submission"),
            Some("Check PostgreSQL submission row lock and status."),
        )
        .into_response(),
    }
}

async fn ban_user(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<BanUserPayload>,
) -> impl IntoResponse {
    if !user.has_perm("ban_user") && !has_admin_tier(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'ban_user' required" })),
        )
            .into_response();
    }

    let before_snap = super::audit_logs::snapshot_user_by_username(&pool, &payload.username).await;
    let result = sqlx::query(
        "UPDATE users SET is_banned = TRUE WHERE username = $1 AND is_staff = FALSE AND is_superuser = FALSE AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id",
    )
    .bind(&payload.username)
    .fetch_optional(&pool)
    .await;

    match result {
        Ok(Some(row)) => {
            let target_id: i32 = row.get("id");
            super::admin_users::revoke_all_user_sessions(&pool, target_id).await;
            crate::utils::redis_cache::invalidate_rankings_cache().await;
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'ban_user', 'user', $2, $3)",
            )
            .bind(user.id)
            .bind(target_id)
            .bind(serde_json::json!({
                "banned_user": payload.username,
                "reason": payload.reason.clone().unwrap_or_else(|| "Violating site rules".into())
            }))
            .execute(&pool)
            .await;

            audit_user_mutation(
                &pool,
                &user,
                &headers,
                target_id,
                &payload.username,
                format!("Banned user {}", payload.username),
                before_snap,
            )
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
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<MuteUserPayload>,
) -> impl IntoResponse {
    if !user.has_perm("mute_user") && !has_admin_tier(&user) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission 'mute_user' required" })),
        )
            .into_response();
    }

    let before_snap = super::audit_logs::snapshot_user_by_username(&pool, &payload.username).await;
    let result = sqlx::query(
        "UPDATE users SET is_muted = TRUE WHERE username = $1 AND COALESCE(admin_tier, 'none') <> 'owner' RETURNING id",
    )
    .bind(&payload.username)
    .fetch_optional(&pool)
    .await;

    match result {
        Ok(Some(row)) => {
            let target_id: i32 = row.get("id");
            super::admin_users::revoke_all_user_sessions(&pool, target_id).await;
            crate::utils::redis_cache::invalidate_rankings_cache().await;
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'mute_user', 'user', $2, $3)",
            )
            .bind(user.id)
            .bind(target_id)
            .bind(serde_json::json!({
                "muted_user": payload.username,
                "reason": payload.reason.clone().unwrap_or_else(|| "Spam/inappropriate content".into())
            }))
            .execute(&pool)
            .await;

            audit_user_mutation(
                &pool,
                &user,
                &headers,
                target_id,
                &payload.username,
                format!("Muted user {}", payload.username),
                before_snap,
            )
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn system_info(user: AuthUser) -> impl IntoResponse {
    if !has_admin_tier(&user) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Global admin tier required for system info",
        )
        .into_response();
    }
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

#[derive(Deserialize)]
struct GroupForm {
    name: String,
    shortname: String,
    #[serde(default)]
    description: String,
    expected_shortname: Option<String>,
}

async fn create_group(
    RequireStaff(user): RequireStaff,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(form): Json<GroupForm>,
) -> axum::response::Response {
    save_group(pool, user, headers, None, form).await
}
async fn update_group(
    RequireStaff(user): RequireStaff,
    State(pool): State<PgPool>,
    Path(ident): Path<String>,
    headers: HeaderMap,
    Json(form): Json<GroupForm>,
) -> axum::response::Response {
    let gid = match super::entity_lookup::resolve_group_id(&pool, &ident).await {
        Ok(Some(id)) => id,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    save_group(pool, user, headers, Some(gid), form).await
}
async fn save_group(
    pool: PgPool,
    user: AuthUser,
    headers: HeaderMap,
    id: Option<i32>,
    form: GroupForm,
) -> axum::response::Response {
    if !has_admin_tier(&user) && !user.has_perm("edit_all_problem") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let name = form.name.trim();
    let slug = form.shortname.trim().to_ascii_lowercase();
    if name.is_empty()
        || name.chars().count() > 128
        || slug.len() > 100
        || !slug.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !slug
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        || super::shortnames::reserved(&slug)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let before = if let Some(gid) = id {
        match sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT to_jsonb(g) FROM problem_groups g WHERE id=$1 FOR UPDATE",
        )
        .bind(gid)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(Some(v)) => Some(v),
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(e) => return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    } else {
        None
    };
    let old = before
        .as_ref()
        .and_then(|v| v["shortname"].as_str())
        .unwrap_or("");
    if form.expected_shortname.is_some_and(|s| s != old) {
        return StatusCode::CONFLICT.into_response();
    }
    let stmt = if let Some(gid) = id {
        sqlx::query_as::<_, (i32, String)>("UPDATE problem_groups SET name=$1,shortname=$2,description=$3 WHERE id=$4 RETURNING id, groupid").bind(name).bind(&slug).bind(&form.description).bind(gid)
    } else {
        sqlx::query_as::<_, (i32, String)>(
            "INSERT INTO problem_groups(name,shortname,description) VALUES($1,$2,$3) RETURNING id, groupid",
        )
        .bind(name)
        .bind(&slug)
        .bind(&form.description)
    };
    let (gid, groupid) = match stmt.fetch_one(&mut *tx).await {
        Ok(v) => v,
        Err(e) => {
            return crate::error::err_resp(
                if e.as_database_error()
                    .is_some_and(|d| d.is_unique_violation())
                {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                },
                e,
            );
        }
    };
    if let Err(e) = tx.commit().await {
        return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let data =
        serde_json::json!({"id":gid,"groupid":groupid,"name":name,"shortname":slug,"description":form.description});
    super::shortnames::changed("problem_group", gid, old, &slug).await;
    crate::utils::redis_cache::invalidate_problem_cache("").await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &user,
            Some(&headers),
            if id.is_some() { "update" } else { "create" },
            "problem_group",
            gid.to_string(),
            name.to_string(),
            format!("Saved problem group {slug}"),
        )
        .with_snapshots(before, Some(data.clone()), id.is_some()),
    )
    .await;
    Json(serde_json::json!({"status":"success","data":data})).into_response()
}
