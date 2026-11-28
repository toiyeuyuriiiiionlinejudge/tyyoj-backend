//! Core public and authenticated REST v2 API routes (`/api/v2/*`): problems,
//! submissions, judge status, blogs, comments, tickets, users, and redirects.

use super::problem_meta::{
    can_user_edit_problem, can_user_view_problem, create_full_problem, fetch_problem_roles,
    is_user_banned_from_problem, update_full_problem, FullProblemPayload,
};
use crate::error::pagination_bounds;
use crate::permissions::{AuthUser, OptionalAuthUser};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

#[derive(Debug, Serialize, Deserialize)]
pub struct PaginationQuery {
    pub page: Option<i64>,
    pub limit: Option<i64>,
    pub problem: Option<String>,
    pub user: Option<String>,
    pub language: Option<String>,
    pub lang: Option<String>,
    pub verdict: Option<String>,
    pub search: Option<String>,
    pub order_by: Option<String>,
    pub difficulty: Option<i16>,
    pub problem_type: Option<String>,
    pub problem_group: Option<String>,
    pub tag: Option<String>,
    pub contest: Option<String>,
}

pub fn resolve_lang(
    requested_lang: Option<&str>,
    _auth: &OptionalAuthUser,
    headers: &HeaderMap,
) -> String {
    if let Some(l) = requested_lang {
        let l_clean = l.trim().to_lowercase();
        if l_clean == "vi" || l_clean == "en" {
            return l_clean;
        }
    }

    if let Some(accept) = headers.get(header::ACCEPT_LANGUAGE)
        && let Ok(accept_str) = accept.to_str() {
            let lower = accept_str.to_lowercase();
            if lower.starts_with("en") {
                return "en".to_string();
            } else if lower.starts_with("vi") {
                return "vi".to_string();
            }
        }

    "vi".to_string()
}

pub fn escape_like_pattern(term: &str) -> String {
    let mut out = String::with_capacity(term.len() * 2);
    for c in term.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '%' => out.push_str("\\%"),
            '_' => out.push_str("\\_"),
            other => out.push(other),
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemSortOrder {
    CodeAsc,
    CodeDesc,
    NameAsc,
    NameDesc,
    PointsAsc,
    PointsDesc,
    DifficultyAsc,
    DifficultyDesc,
}

impl ProblemSortOrder {
    pub fn parse(s: Option<&str>) -> Result<Self, &'static str> {
        match s.map(|v| v.trim()).filter(|v| !v.is_empty()) {
            None | Some("code_asc") | Some("code") => Ok(ProblemSortOrder::CodeAsc),
            Some("code_desc") => Ok(ProblemSortOrder::CodeDesc),
            Some("name_asc") | Some("name") => Ok(ProblemSortOrder::NameAsc),
            Some("name_desc") => Ok(ProblemSortOrder::NameDesc),
            Some("points_asc") | Some("points") => Ok(ProblemSortOrder::PointsAsc),
            Some("points_desc") => Ok(ProblemSortOrder::PointsDesc),
            Some("difficulty_asc") | Some("difficulty") => Ok(ProblemSortOrder::DifficultyAsc),
            Some("difficulty_desc") => Ok(ProblemSortOrder::DifficultyDesc),
            _ => Err("Invalid sort parameter. Allowed values: code_asc, code_desc, name_asc, name_desc, points_asc, points_desc, difficulty_asc, difficulty_desc"),
        }
    }

    pub fn as_key(self) -> &'static str {
        match self {
            ProblemSortOrder::CodeAsc => "code_asc",
            ProblemSortOrder::CodeDesc => "code_desc",
            ProblemSortOrder::NameAsc => "name_asc",
            ProblemSortOrder::NameDesc => "name_desc",
            ProblemSortOrder::PointsAsc => "points_asc",
            ProblemSortOrder::PointsDesc => "points_desc",
            ProblemSortOrder::DifficultyAsc => "difficulty_asc",
            ProblemSortOrder::DifficultyDesc => "difficulty_desc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserSortOrder {
    PointsDesc,
    PointsAsc,
    RatingDesc,
    RatingAsc,
    UsernameAsc,
    UsernameDesc,
}

impl UserSortOrder {
    pub fn parse(s: Option<&str>) -> Result<Self, &'static str> {
        match s.map(|v| v.trim()).filter(|v| !v.is_empty()) {
            None | Some("points_desc") | Some("points") => Ok(UserSortOrder::PointsDesc),
            Some("points_asc") => Ok(UserSortOrder::PointsAsc),
            Some("rating_desc") | Some("rating") => Ok(UserSortOrder::RatingDesc),
            Some("rating_asc") => Ok(UserSortOrder::RatingAsc),
            Some("username_asc") | Some("username") => Ok(UserSortOrder::UsernameAsc),
            Some("username_desc") => Ok(UserSortOrder::UsernameDesc),
            _ => Err("Invalid sort parameter. Allowed values: points_desc, points_asc, rating_desc, rating_asc, username_asc, username_desc"),
        }
    }

    pub fn as_key(self) -> &'static str {
        match self {
            UserSortOrder::PointsDesc => "points_desc",
            UserSortOrder::PointsAsc => "points_asc",
            UserSortOrder::RatingDesc => "rating_desc",
            UserSortOrder::RatingAsc => "rating_asc",
            UserSortOrder::UsernameAsc => "username_asc",
            UserSortOrder::UsernameDesc => "username_desc",
        }
    }
}

/// Public sample input/output pair returned inside problem details.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProblemSampleDto {
    pub input: String,
    pub output: String,
}

async fn load_problem_samples(
    pool: &PgPool,
    problem_id: i32,
    problem_code: &str,
    tc_vis: &str,
) -> Vec<ProblemSampleDto> {
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let db_rows = sqlx::query(
        r#"
        SELECT input_data, output_data, is_pretest
        FROM testcases
        WHERE problem_id = $1
        ORDER BY is_pretest DESC, order_num ASC, id ASC
        LIMIT 12
        "#,
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut pretests = Vec::new();
    let mut fallbacks = Vec::new();
    for r in db_rows {
        let inp: String = r.get("input_data");
        let out: String = r.get("output_data");
        let is_pretest: bool = r.get("is_pretest");
        if inp.len() > 4096 || out.len() > 4096 {
            continue;
        }
        if !seen.insert((inp.clone(), out.clone())) {
            continue;
        }
        let item = ProblemSampleDto {
            input: inp,
            output: out,
        };
        if is_pretest {
            if pretests.len() < 3 {
                pretests.push(item);
            }
        } else if fallbacks.len() < 2 {
            fallbacks.push(item);
        }
    }
    if !pretests.is_empty() {
        return pretests;
    }
    if !fallbacks.is_empty() {
        return fallbacks;
    }

    let archive_rows = sqlx::query(
        r#"
        SELECT input_file, output_file, is_pretest
        FROM problem_testcases
        WHERE problem_id = $1 AND case_type = 'normal'
        ORDER BY is_pretest DESC, order_index ASC, id ASC
        LIMIT 6
        "#,
    )
    .bind(problem_id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    if archive_rows.is_empty() {
        return Vec::new();
    }
    let Ok(prob_dir) = crate::problems::archive_parser::problem_dir_for(problem_code) else {
        return Vec::new();
    };
    let has_pretest = archive_rows.iter().any(|r| r.get::<bool, _>("is_pretest"));
    let mut out_samples = Vec::new();
    for r in archive_rows {
        let is_pretest: bool = r.get("is_pretest");
        if has_pretest && !is_pretest {
            continue;
        }
        if !has_pretest && tc_vis != "all" {
            break;
        }
        let in_rel: String = r.get("input_file");
        let out_rel: String = r.get("output_file");
        let (Ok(in_clean), Ok(out_clean)) = (
            crate::problems::archive_parser::sanitize_zip_entry_path(&in_rel),
            crate::problems::archive_parser::sanitize_zip_entry_path(&out_rel),
        ) else {
            continue;
        };
        let (Ok(in_bytes), Ok(out_bytes)) = (
            std::fs::read(prob_dir.join(in_clean)),
            std::fs::read(prob_dir.join(out_clean)),
        ) else {
            continue;
        };
        if in_bytes.len() > 4096 || out_bytes.len() > 4096 {
            continue;
        }
        let inp = String::from_utf8_lossy(&in_bytes).to_string();
        let out = String::from_utf8_lossy(&out_bytes).to_string();
        if seen.insert((inp.clone(), out.clone())) {
            out_samples.push(ProblemSampleDto {
                input: inp,
                output: out,
            });
            if out_samples.len() >= 3 {
                break;
            }
        }
    }
    out_samples
}

/// Resolves normalized runtime environment name from `TYYOJ_ENV` or `TYYOJ_ENVIRONMENT`.
pub fn current_tyyoj_env() -> &'static str {
    static ENV_VAL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let val = ENV_VAL.get_or_init(|| {
        std::env::var("TYYOJ_ENV")
            .or_else(|_| std::env::var("TYYOJ_ENVIRONMENT"))
            .unwrap_or_else(|_| "development".to_string())
            .trim()
            .to_ascii_lowercase()
    });
    match val.as_str() {
        "production" | "prod" => "production",
        "test" | "testing" => "test",
        _ => "development",
    }
}

/// Public platform health check (`GET /api/health` and `GET /api/v2/health`)
/// probing PostgreSQL, Redis, active online judge counts, and runtime environment.
async fn health_check(State(pool): State<PgPool>) -> impl IntoResponse {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&pool)
        .await
        .is_ok();
    let redis_ok = crate::utils::redis_cache::ping_redis().await;
    let online_judges: i64 = if db_ok {
        sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM judge_judge WHERE online = TRUE AND is_blocked = FALSE",
        )
        .fetch_one(&pool)
        .await
        .unwrap_or(0)
    } else {
        0
    };

    let status = if db_ok && redis_ok {
        "ok"
    } else if db_ok {
        "degraded"
    } else {
        "error"
    };
    let http_status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        http_status,
        Json(serde_json::json!({
            "status": status,
            "environment": current_tyyoj_env(),
            "database": if db_ok { "up" } else { "down" },
            "redis": if redis_ok { "up" } else { "down" },
            "online_judges": online_judges,
        })),
    )
        .into_response()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionSortOrder {
    IdDesc,
    IdAsc,
    TimeDesc,
    MemoryDesc,
}

impl SubmissionSortOrder {
    pub fn parse(s: Option<&str>) -> Result<Self, &'static str> {
        match s.map(|v| v.trim()).filter(|v| !v.is_empty()) {
            None | Some("id_desc") | Some("id") => Ok(SubmissionSortOrder::IdDesc),
            Some("id_asc") => Ok(SubmissionSortOrder::IdAsc),
            Some("time_desc") | Some("time") => Ok(SubmissionSortOrder::TimeDesc),
            Some("memory_desc") | Some("memory") => Ok(SubmissionSortOrder::MemoryDesc),
            _ => Err("Invalid sort parameter. Allowed values: id_desc, id_asc, time_desc, memory_desc"),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SubmitPayload {
    pub problem_code: String,
    pub language: String,
    pub source_code: String,
    pub contest_id: Option<i32>,
    pub contest_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateOrgPayload {
    pub slug: String,
    pub name: String,
    pub about: Option<String>,
    pub access_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CommentPayload {
    pub problem_code: Option<String>,
    pub body: String,
}

#[derive(Debug, Deserialize)]
pub struct BlogPayload {
    pub title: String,
    pub content: String,
    pub slug: Option<String>,
    pub is_pinned: Option<bool>,
    pub organization_id: Option<i64>,
}


#[derive(Debug, Deserialize)]
pub struct TicketPayload {
    pub title: String,
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct TicketReplyPayload {
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct ShortenPayload {
    pub target_url: String,
}

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/auth/me", get(get_current_user).patch(update_current_user))
        .route(
            "/user/settings",
            get(super::user_settings::get_user_settings)
                .patch(super::user_settings::update_user_settings),
        )
        .route(
            "/user/settings/password",
            post(super::user_settings::change_user_password),
        )
        .route(
            "/user/settings/tokens",
            post(super::user_settings::create_user_api_token),
        )
        .route(
            "/user/settings/tokens/{id}",
            delete(super::user_settings::revoke_user_api_token),
        )
        .route(
            "/user/settings/2fa/totp/setup",
            post(super::user_settings::totp_setup),
        )
        .route(
            "/user/settings/2fa/totp/enable",
            post(super::user_settings::totp_enable),
        )
        .route(
            "/user/settings/2fa/totp/disable",
            post(super::user_settings::totp_disable),
        )
        .route(
            "/user/settings/2fa/scratch-codes",
            post(super::user_settings::regenerate_scratch_codes),
        )
        .route(
            "/user/settings/2fa/webauthn",
            post(super::user_settings::register_webauthn_key),
        )
        .route(
            "/user/settings/2fa/webauthn/{id}",
            delete(super::user_settings::delete_webauthn_key),
        )
        .route("/users", get(list_users))
        .route("/rankings", get(list_users))
        .route("/user/{username}", get(get_user))
        .route("/health", get(health_check))
        .route("/status", get(get_judge_status))
        .route("/problems", get(list_problems).post(create_problem))
        .route("/problem/{code}", get(get_problem).put(update_problem))
        .route("/problem/{code}/translations/{lang}", put(save_problem_translation).delete(delete_problem_translation))
        .route(
            "/contests",
            get(super::contests::list_contests).post(super::contests::create_user_contest),
        )
        .route(
            "/contests/create",
            post(super::contests::create_user_contest),
        )
        .route("/contest/{key}", get(super::contests::get_contest))
        .route(
            "/contest/{key}/translations/{lang}",
            put(save_contest_translation).delete(delete_contest_translation),
        )
        .route(
            "/contest/{key}/scoreboard",
            get(super::contests::get_contest_scoreboard),
        )
        .route(
            "/contest/{key}/statistics",
            get(super::contests::get_contest_statistics),
        )
        .route(
            "/contest/{key}/submissions",
            get(super::contests::list_contest_submissions),
        )
        .route(
            "/contest/{key}/clarifications",
            get(super::contests::list_clarifications)
                .post(super::contests::create_clarification),
        )
        .route(
            "/contest/{key}/clarifications/{id}/answer",
            post(super::contests::answer_clarification),
        )
        .route(
            "/contest/{key}/register",
            post(super::contests::register_contest),
        )
        .route(
            "/contest/{key}/virtual",
            post(super::contests::virtual_contest),
        )
        .route(
            "/contest/{key}/spectate",
            post(super::contests::spectate_contest),
        )
        .route(
            "/contest/{key}/rate",
            post(super::contests::rate_contest_public),
        )
        .route("/submissions", get(list_submissions).post(create_submission))
        .route("/submission/submit", post(create_submission))
        .route("/submission/{id}", get(get_submission))
        .route("/submission/{id}/source", get(get_submission_source))
        .route("/organizations", get(super::organizations::list_organizations).post(create_organization))
        .route("/organization/{slug}", get(super::organizations::get_organization))
        .route("/organization/{slug}/translations/{lang}", put(save_organization_translation).delete(delete_organization_translation))
        .route("/organization/{slug}/join", post(super::organizations::join_organization))
        .route("/organization/{slug}/leave", post(super::organizations::leave_organization))
        .route("/organization/{slug}/members", get(super::organizations::list_org_members))
        .route("/organization/{slug}/members/{username}", delete(super::organizations::remove_org_member))
        .route("/organization/{slug}/problems", get(super::organizations::list_org_problems))
        .route("/organization/{slug}/contests", get(super::organizations::list_org_contests))
        .route("/organization/{slug}/submissions", get(super::organizations::list_org_submissions))
        .route("/organization/{slug}/blogs", get(super::organizations::list_org_blogs))
        .route("/organization/{slug}/requests", get(super::organizations::list_org_requests))
        .route("/organization/{slug}/requests/{req_id}/approve", post(super::organizations::approve_org_request))
        .route("/organization/{slug}/requests/{req_id}/reject", post(super::organizations::reject_org_request))
        .route("/organization/{slug}/settings", put(super::organizations::update_org_settings))
        .route(
            "/organization/{slug}/tags",
            get(super::organizations::list_org_tags)
                .post(super::organizations::create_org_tag)
                .delete(super::organizations::delete_org_tag_by_query),
        )
        .route("/organization/{slug}/tags/{tag_id}", delete(super::organizations::delete_org_tag_by_id))
        .route("/comments", get(list_comments).post(create_comment))
        .route("/comments/{id}", put(update_comment))
        .route("/comment/{id}", put(update_comment))
        .route("/blogs", get(list_blogs).post(create_blog))
        .route("/blog", get(list_blogs).post(create_blog))
        .route("/blog/{id}", get(get_blog_by_slug).put(update_blog))
        .route("/blogs/{id}", put(update_blog))
        .route("/blog/{slug}/translations/{lang}", put(save_blog_translation).delete(delete_blog_translation))
        .route("/tickets", get(list_tickets).post(create_ticket))
        .route("/tickets/{id}", get(get_ticket))
        .route("/tickets/{id}/reply", post(reply_ticket))
        .route("/ticket/{id}", get(get_ticket))
        .route("/ticket/{id}/reply", post(reply_ticket))
        .route("/shorten", post(create_short_url))
        .route("/s/{code}", get(resolve_short_url))
        .route("/languages", get(list_languages))
        .route("/navbar", get(list_navbar))
        .route("/ide/run", post(crate::ide_runner::run_live_ide))
        .route("/uploads/init", post(super::uploads::init_chunked_upload))
        .route(
            "/uploads/{upload_id}/chunk/{chunk_index}",
            axum::routing::put(super::uploads::upload_chunk_part)
                .layer(axum::extract::DefaultBodyLimit::max(12 * 1024 * 1024)),
        )
        .route(
            "/uploads/{upload_id}/complete",
            post(super::uploads::complete_chunked_upload),
        )
        .route(
            "/uploads/{upload_id}",
            axum::routing::delete(super::uploads::cancel_chunked_upload),
        )
        .with_state(pool)
}

#[derive(Debug, Deserialize)]
pub struct ProblemTranslationPayload {
    pub name: Option<String>,
    pub description: Option<String>,
    pub input_format: Option<String>,
    pub output_format: Option<String>,
    pub constraints: Option<String>,
    pub notes: Option<String>,
    pub editorial: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ContestTranslationPayload {
    pub name: Option<String>,
    pub description: Option<String>,
    pub rules: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OrganizationTranslationPayload {
    pub name: Option<String>,
    pub about: Option<String>,
    pub notice: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BlogPostTranslationPayload {
    pub title: Option<String>,
    pub content: Option<String>,
    pub summary: Option<String>,
}

// 1. Current user & permissions
async fn get_current_user(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let settings = super::user_settings::fetch_owner_settings_data(&pool, user.id).await;
    let media_used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(file_size), 0)::bigint FROM media_files WHERE uploader_id = $1",
    )
    .bind(user.id as i64)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);
    let effective_quota = super::media::effective_quota_for_user(
        &user.admin_tier,
        user.media_quota_bytes,
        user.is_staff,
        user.is_superuser,
    );
    let perms: Vec<_> = user.permissions.into_iter().collect();
    Json(serde_json::json!({
        "status": "success",
        "data": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "is_staff": user.is_staff,
            "is_superuser": user.is_superuser,
            "is_active": user.is_active,
            "is_banned": user.is_banned,
            "is_muted": user.is_muted,
            "admin_tier": user.admin_tier,
            "media_quota_bytes": effective_quota,
            "media_used_bytes": media_used_bytes,
            "site_theme": settings.site_theme,
            "language": settings.language,
            "ace_theme": settings.ace_theme,
            "math_engine": settings.math_engine,
            "timezone": settings.timezone,
            "default_language": settings.default_language,
            "about": settings.about,
            "avatar_url": settings.avatar_url,
            "custom_script": settings.custom_script,
            "custom_script_enabled": settings.custom_script_enabled,
            "current_organization_id": settings.current_organization_id,
            "permissions": perms,
        }
    }))
    .into_response()
}

async fn update_current_user(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<super::user_settings::UserSettingsPayload>,
) -> impl IntoResponse {
    if let Err(resp) = super::user_settings::apply_user_settings_update(&pool, user.id, &payload).await {
        return *resp;
    }
    get_current_user(user, State(pool)).await.into_response()
}

// 2. Users
async fn list_users(
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let sort = match UserSortOrder::parse(params.order_by.as_deref()) {
        Ok(s) => s,
        Err(err) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err }))).into_response(),
    };

    let (page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 100);
    let fetch_limit = limit + 1;
    let search_raw = params.search.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let search_pattern = search_raw.map(|s| format!("%{}%", escape_like_pattern(s)));

    let cache_key = format!(
        "{}{}:{}:{}:{}",
        crate::utils::redis_cache::RANKS_CACHE_PREFIX,
        sort.as_key(),
        page,
        limit,
        crate::utils::redis_cache::sha256_hex(search_raw.unwrap_or(""))
    );
    if let Some(cached) = crate::utils::redis_cache::cache_get_json::<serde_json::Value>(&cache_key).await {
        return Json(cached).into_response();
    }

    let pool_ref = &pool;
    let search_ref = &search_pattern;
    let payload_opt = crate::utils::redis_cache::coalesce_cached(&cache_key, || async move {
        let rows = match sort {
            UserSortOrder::PointsDesc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.username, u.email, u.is_staff, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.points DESC NULLS LAST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool_ref).await
            }
            UserSortOrder::PointsAsc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.username, u.email, u.is_staff, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.points ASC NULLS FIRST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool_ref).await
            }
            UserSortOrder::RatingDesc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.username, u.email, u.is_staff, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.rating DESC NULLS LAST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool_ref).await
            }
            UserSortOrder::RatingAsc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.username, u.email, u.is_staff, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.rating ASC NULLS FIRST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool_ref).await
            }
            UserSortOrder::UsernameAsc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.username, u.email, u.is_staff, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY u.username ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool_ref).await
            }
            UserSortOrder::UsernameDesc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.username, u.email, u.is_staff, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY u.username DESC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool_ref).await
            }
        };

        match rows {
            Ok(mut users) => {
                let has_next = (users.len() as i64) > limit;
                users.truncate(limit as usize);
                let data: Vec<_> = users
                    .into_iter()
                    .map(|u| {
                        serde_json::json!({
                            "id": u.get::<i32, _>("id"),
                            "username": u.get::<String, _>("username"),
                            "display_rank": u.get::<Option<String>, _>("display_rank").unwrap_or_else(|| "user".into()),
                            "points": u.get::<Option<f64>, _>("points").unwrap_or(0.0),
                            "rating": u.get::<Option<i32>, _>("rating").unwrap_or(1500),
                            "avatar_url": u.get::<Option<String>, _>("avatar_url").unwrap_or_default(),
                            "is_staff": u.get::<bool, _>("is_staff"),
                        })
                    })
                    .collect();
                Some((
                    serde_json::json!({
                        "status": "success",
                        "data": data,
                        "page": page,
                        "limit": limit,
                        "has_next": has_next,
                    }),
                    15,
                    5,
                ))
            }
            Err(_) => None,
        }
    })
    .await;

    match payload_opt {
        Some(body) => Json(body).into_response(),
        None => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to query rankings")
            .into_response(),
    }
}

async fn get_user(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    let user_row = sqlx::query(
        r#"
        SELECT u.id, u.username, u.is_staff, u.is_superuser, u.is_banned, u.date_joined,
               p.display_rank, p.points, p.performance_points, p.rating, p.about, p.site_theme, p.language,
               COALESCE(p.avatar_url, '') AS avatar_url
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        WHERE u.username = $1
        "#,
    )
    .bind(&username)
    .fetch_optional(&pool)
    .await;

    let u = match user_row {
        Ok(Some(row)) => row,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "User not found" })),
            )
                .into_response()
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let is_banned = u.get::<bool, _>("is_banned");
    let caller_is_staff = auth.0.as_ref().is_some_and(|cu| cu.is_staff || cu.is_superuser);

    if is_banned && !caller_is_staff {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found" })),
        )
            .into_response();
    }

    let target_user_id = u.get::<i32, _>("id");

    // Solved problems: distinct problem codes
    let solved_rows = sqlx::query(
        r#"
        SELECT DISTINCT p.code
        FROM submissions s
        JOIN problems p ON s.problem_id = p.id
        WHERE s.user_id = $1 AND s.verdict = 'AC'
        ORDER BY p.code ASC
        "#,
    )
    .bind(target_user_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let solved_problems: Vec<String> = solved_rows.into_iter().map(|r| r.get::<String, _>("code")).collect();
    let problem_count = solved_problems.len() as i64;

    // Recent submissions (up to 10)
    let sub_rows = sqlx::query(
        r#"
        SELECT s.id, p.code as problem_code, p.name as problem_title, s.verdict, s.points as score,
               s.time_taken as time_ms, s.memory_taken as memory_kb, s.language, s.submitted_at as created_at
        FROM submissions s
        JOIN problems p ON s.problem_id = p.id
        WHERE s.user_id = $1
        ORDER BY s.id DESC
        LIMIT 10
        "#,
    )
    .bind(target_user_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let recent_submissions: Vec<_> = sub_rows
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "id": s.get::<i32, _>("id"),
                "problem_code": s.get::<String, _>("problem_code"),
                "problem_title": s.get::<String, _>("problem_title"),
                "verdict": s.get::<String, _>("verdict"),
                "score": s.get::<f64, _>("score"),
                "time_ms": s.get::<f64, _>("time_ms"),
                "memory_kb": s.get::<i32, _>("memory_kb"),
                "language": s.get::<String, _>("language"),
                "created_at": s.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })
        })
        .collect();

    // Organizations
    let org_rows = sqlx::query(
        r#"
        SELECT o.slug, o.name
        FROM organization_members om
        JOIN organizations o ON om.organization_id = o.id
        WHERE om.user_id = $1
        ORDER BY o.name ASC
        "#,
    )
    .bind(target_user_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let organizations: Vec<_> = org_rows
        .into_iter()
        .map(|o| {
            serde_json::json!({
                "slug": o.get::<String, _>("slug"),
                "name": o.get::<String, _>("name"),
            })
        })
        .collect();

    let points = u.get::<Option<f64>, _>("points").unwrap_or(0.0);
    let perf_points = u.get::<Option<f64>, _>("performance_points").unwrap_or(points);

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "id": target_user_id,
            "username": u.get::<String, _>("username"),
            "display_rank": u.get::<Option<String>, _>("display_rank").unwrap_or_else(|| "user".into()),
            "points": points,
            "performance_points": perf_points,
            "rating": u.get::<Option<i32>, _>("rating").unwrap_or(1500),
            "problem_count": problem_count,
            "about": u.get::<Option<String>, _>("about").unwrap_or_default(),
            "avatar_url": u.get::<Option<String>, _>("avatar_url").unwrap_or_default(),
            "site_theme": u.get::<Option<String>, _>("site_theme").unwrap_or_else(|| "system".into()),
            "language": u.get::<Option<String>, _>("language").unwrap_or_else(|| "vi".into()),
            "date_joined": u.get::<chrono::DateTime<chrono::Utc>, _>("date_joined"),
            "organizations": organizations,
            "badges": Vec::<String>::new(),
            "rating_history": Vec::<serde_json::Value>::new(),
            "solved_problems": solved_problems,
            "submissions": recent_submissions,
        }
    }))
    .into_response()
}

async fn get_judge_status(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let is_admin = auth.0.as_ref().is_some_and(|u| {
        u.is_staff || u.is_superuser || u.permissions.contains("view_judge") || u.permissions.contains("manage_judges")
    });

    let rows = sqlx::query(
        r#"
        SELECT name, is_blocked, online, start_time, ping_ms, load, description, storage_roots, grading_slots, languages
        FROM judge_judge
        ORDER BY id ASC
        "#,
    )
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(judges) => {
            let data: Vec<_> = judges
                .into_iter()
                .map(|j| {
                    if is_admin {
                        serde_json::json!({
                            "name": j.get::<String, _>("name"),
                            "online": j.get::<bool, _>("online"),
                            "ping_ms": j.get::<f64, _>("ping_ms"),
                            "load": j.get::<f64, _>("load"),
                            "start_time": j.get::<Option<chrono::DateTime<chrono::Utc>>, _>("start_time"),
                            "is_blocked": j.get::<bool, _>("is_blocked"),
                            "description": j.get::<String, _>("description"),
                            "storage_roots": j.get::<String, _>("storage_roots"),
                            "grading_slots": j.get::<i32, _>("grading_slots"),
                            "languages": j.get::<serde_json::Value, _>("languages"),
                        })
                    } else {
                        // Strict role-based redaction for regular users & guests:
                        // ONLY name, online status, supported languages
                        serde_json::json!({
                            "name": j.get::<String, _>("name"),
                            "online": j.get::<bool, _>("online"),
                            "languages": j.get::<serde_json::Value, _>("languages"),
                        })
                    }
                })
                .collect();

            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// 3. Problems with Object-Level Authorization & Rich Metadata
async fn list_problems(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let sort = match ProblemSortOrder::parse(params.order_by.as_deref()) {
        Ok(s) => s,
        Err(err) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err }))).into_response(),
    };
    let sort_key = sort.as_key();

    let (page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 100);
    let fetch_limit = limit + 1;

    let search_clean = params.search.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let search_pattern = search_clean.map(|s| format!("%{}%", escape_like_pattern(s)));
    let filter_diff = params.difficulty.filter(|&d| (1..=5).contains(&d));
    let filter_type = params.problem_type.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
    let filter_group = params.problem_group.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
    let filter_tag = params.tag.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);

    let can_see_private = auth.0.as_ref().map(|u| {
        u.is_superuser || u.has_perm("see_private_problem") || u.has_perm("edit_all_problem")
    }).unwrap_or(false);

    let user_id = auth.0.as_ref().map(|u| u.id).unwrap_or(-1);

    if auth.0.is_none() {
        let filter_sig = format!(
            "{}|{}|{}|{}|{}",
            search_clean.unwrap_or(""),
            filter_diff.map(|d| d.to_string()).unwrap_or_default(),
            filter_type.as_deref().unwrap_or(""),
            filter_group.as_deref().unwrap_or(""),
            filter_tag.as_deref().unwrap_or(""),
        );
        let cache_key = format!(
            "{}{}:{}:{}:{}:{}",
            crate::utils::redis_cache::PROBS_LIST_CACHE_PREFIX,
            resolved_lang,
            sort_key,
            page,
            limit,
            crate::utils::redis_cache::sha256_hex(&filter_sig),
        );
        if let Some(hit) = crate::utils::redis_cache::cache_get_json::<serde_json::Value>(&cache_key).await {
            return Json(hit).into_response();
        }
        let pool_ref = &pool;
        let resolved_ref = &resolved_lang;
        let sp_ref = &search_pattern;
        let ft_ref = &filter_type;
        let fg_ref = &filter_group;
        let ftag_ref = &filter_tag;
        if let Some(body) = crate::utils::redis_cache::coalesce_cached(&cache_key, || async move {
            let rows = sqlx::query(
                r#"
                SELECT p.code,
                       COALESCE(pt.name, p.name) AS name,
                       p.points,
                       p.time_limit,
                       p.memory_limit,
                       p.is_public,
                       p.is_organization_private,
                       p.difficulty,
                       p.problem_group,
                       p.problem_types,
                       p.problem_tags,
                       ARRAY(
                           SELECT u2.username
                           FROM problem_authors pa
                           JOIN users u2 ON pa.user_id = u2.id
                           WHERE pa.problem_id = p.id
                           ORDER BY u2.username ASC
                       ) AS authors
                FROM problems p
                LEFT JOIN judge_problemtranslation pt ON p.id = pt.problem_id AND pt.lang = $1
                WHERE (p.is_public = TRUE AND p.is_organization_private = FALSE)
                AND ($2::text IS NULL OR p.code ILIKE $2 ESCAPE '\' OR COALESCE(pt.name, p.name) ILIKE $2 ESCAPE '\')
                AND ($3::smallint IS NULL OR p.difficulty = $3)
                AND ($4::text IS NULL OR $4 = ANY(p.problem_types))
                AND ($5::text IS NULL OR p.problem_group = $5)
                AND ($6::text IS NULL OR $6 = ANY(p.problem_tags))
                ORDER BY
                    (CASE WHEN $7 = 'code_asc' THEN p.code END) ASC,
                    (CASE WHEN $7 = 'code_desc' THEN p.code END) DESC,
                    (CASE WHEN $7 = 'name_asc' THEN COALESCE(pt.name, p.name) END) ASC,
                    (CASE WHEN $7 = 'name_desc' THEN COALESCE(pt.name, p.name) END) DESC,
                    (CASE WHEN $7 = 'points_asc' THEN p.points END) ASC,
                    (CASE WHEN $7 = 'points_desc' THEN p.points END) DESC,
                    (CASE WHEN $7 = 'difficulty_asc' THEN p.difficulty END) ASC,
                    (CASE WHEN $7 = 'difficulty_desc' THEN p.difficulty END) DESC,
                    p.code ASC
                LIMIT $8 OFFSET $9
                "#,
            )
            .bind(resolved_ref)
            .bind(sp_ref.as_deref())
            .bind(filter_diff)
            .bind(ft_ref.as_deref())
            .bind(fg_ref.as_deref())
            .bind(ftag_ref.as_deref())
            .bind(sort_key)
            .bind(fetch_limit)
            .bind(offset)
            .fetch_all(pool_ref)
            .await;

            match rows {
                Ok(mut problems) => {
                    let has_next = (problems.len() as i64) > limit;
                    problems.truncate(limit as usize);
                    let data: Vec<_> = problems
                        .into_iter()
                        .map(|p| {
                            serde_json::json!({
                                "code": p.get::<String, _>("code"),
                                "name": p.get::<String, _>("name"),
                                "points": p.get::<i32, _>("points"),
                                "time_limit": p.get::<f64, _>("time_limit"),
                                "memory_limit": p.get::<i32, _>("memory_limit"),
                                "is_public": p.get::<bool, _>("is_public"),
                                "is_organization_private": p.get::<bool, _>("is_organization_private"),
                                "difficulty": p.get::<i16, _>("difficulty"),
                                "problem_group": p.get::<String, _>("problem_group"),
                                "problem_types": p.get::<Vec<String>, _>("problem_types"),
                                "problem_tags": p.get::<Vec<String>, _>("problem_tags"),
                                "authors": p.get::<Vec<String>, _>("authors"),
                            })
                        })
                        .collect();
                    Some((
                        serde_json::json!({
                            "status": "success",
                            "data": data,
                            "page": page,
                            "limit": limit,
                            "has_next": has_next,
                        }),
                        30,
                        10,
                    ))
                }
                Err(_) => None,
            }
        })
        .await
        {
            return Json(body).into_response();
        }
    }

    let rows = sqlx::query(
        r#"
        SELECT p.code,
               COALESCE(pt.name, p.name) AS name,
               p.points,
               p.time_limit,
               p.memory_limit,
               p.is_public,
               p.is_organization_private,
               p.difficulty,
               p.problem_group,
               p.problem_types,
               p.problem_tags,
               ARRAY(
                   SELECT u2.username
                   FROM problem_authors pa
                   JOIN users u2 ON pa.user_id = u2.id
                   WHERE pa.problem_id = p.id
                   ORDER BY u2.username ASC
               ) AS authors
        FROM problems p
        LEFT JOIN judge_problemtranslation pt ON p.id = pt.problem_id AND pt.lang = $1
        WHERE (
            $2 = TRUE
            OR (p.is_public = TRUE AND p.is_organization_private = FALSE)
            OR ($3 > 0 AND p.author_id = $3)
            OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_authors pa2 WHERE pa2.problem_id = p.id AND pa2.user_id = $3))
            OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_curators pc2 WHERE pc2.problem_id = p.id AND pc2.user_id = $3))
            OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_testers pt2 WHERE pt2.problem_id = p.id AND pt2.user_id = $3))
            OR ($3 > 0 AND p.is_organization_private = TRUE AND p.organization_id IS NOT NULL AND EXISTS(
                SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $3
            ))
        )
        AND ($4::text IS NULL OR p.code ILIKE $4 ESCAPE '\' OR COALESCE(pt.name, p.name) ILIKE $4 ESCAPE '\')
        AND ($5::smallint IS NULL OR p.difficulty = $5)
        AND ($6::text IS NULL OR $6 = ANY(p.problem_types))
        AND ($7::text IS NULL OR p.problem_group = $7)
        AND ($8::text IS NULL OR $8 = ANY(p.problem_tags))
        ORDER BY
            (CASE WHEN $9 = 'code_asc' THEN p.code END) ASC,
            (CASE WHEN $9 = 'code_desc' THEN p.code END) DESC,
            (CASE WHEN $9 = 'name_asc' THEN COALESCE(pt.name, p.name) END) ASC,
            (CASE WHEN $9 = 'name_desc' THEN COALESCE(pt.name, p.name) END) DESC,
            (CASE WHEN $9 = 'points_asc' THEN p.points END) ASC,
            (CASE WHEN $9 = 'points_desc' THEN p.points END) DESC,
            (CASE WHEN $9 = 'difficulty_asc' THEN p.difficulty END) ASC,
            (CASE WHEN $9 = 'difficulty_desc' THEN p.difficulty END) DESC,
            p.code ASC
        LIMIT $10 OFFSET $11
        "#,
    )
    .bind(&resolved_lang)
    .bind(can_see_private)
    .bind(user_id)
    .bind(search_pattern)
    .bind(filter_diff)
    .bind(filter_type)
    .bind(filter_group)
    .bind(filter_tag)
    .bind(sort_key)
    .bind(fetch_limit)
    .bind(offset)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(mut problems) => {
            let has_next = (problems.len() as i64) > limit;
            problems.truncate(limit as usize);
            let data: Vec<_> = problems
                .into_iter()
                .map(|p| {
                    serde_json::json!({
                        "code": p.get::<String, _>("code"),
                        "name": p.get::<String, _>("name"),
                        "points": p.get::<i32, _>("points"),
                        "time_limit": p.get::<f64, _>("time_limit"),
                        "memory_limit": p.get::<i32, _>("memory_limit"),
                        "is_public": p.get::<bool, _>("is_public"),
                        "is_organization_private": p.get::<bool, _>("is_organization_private"),
                        "difficulty": p.get::<i16, _>("difficulty"),
                        "problem_group": p.get::<String, _>("problem_group"),
                        "problem_types": p.get::<Vec<String>, _>("problem_types"),
                        "problem_tags": p.get::<Vec<String>, _>("problem_tags"),
                        "authors": p.get::<Vec<String>, _>("authors"),
                    })
                })
                .collect();
            Json(serde_json::json!({
                "status": "success",
                "data": data,
                "page": page,
                "limit": limit,
                "has_next": has_next,
            }))
            .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

#[derive(Serialize, Deserialize)]
struct ProblemDetailDto {
    id: i32,
    code: String,
    name: String,
    description: String,
    input_format: String,
    output_format: String,
    constraints: String,
    notes: String,
    editorial: String,
    points: i32,
    time_limit: f64,
    memory_limit: i32,
    is_public: bool,
    difficulty: i16,
    is_manually_managed: bool,
    publish_date: chrono::DateTime<chrono::Utc>,
    is_organization_private: bool,
    organization_id: Option<i64>,
    organization_name: Option<String>,
    submission_source_visibility: String,
    testcase_visibility: String,
    testcase_result_visibility: String,
    allow_view_feedback: bool,
    allow_full_markdown: bool,
    pdf_url: String,
    source: String,
    license: String,
    partial_points: bool,
    short_circuit: bool,
    problem_group: String,
    problem_types: Vec<String>,
    problem_tags: Vec<String>,
    allowed_languages: Vec<String>,
    authors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    curators: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    testers: Option<Vec<String>>,
    can_edit: bool,
    lang: String,
    available_languages: Vec<String>,
    translations: serde_json::Map<String, serde_json::Value>,
    samples: Vec<ProblemSampleDto>,
}

#[derive(Serialize, Deserialize)]
struct CachedPublicProblem {
    problem_id: i32,
    author_id: Option<i32>,
    dto: ProblemDetailDto,
}

async fn build_problem_detail_dto(
    pool: &PgPool,
    p: &sqlx::postgres::PgRow,
    resolved_lang: &str,
    can_edit: bool,
) -> ProblemDetailDto {
    let prob_id: i32 = p.get("id");
    let prob_code: String = p.get("code");
    let is_public: bool = p.get("is_public");
    let is_org_private: bool = p.get("is_organization_private");
    let organization_id: Option<i64> = p.get("organization_id");
    let tc_vis: String = p.get("testcase_visibility");

    let roles = fetch_problem_roles(pool, prob_id).await;

    let organization_name: Option<String> = if let Some(oid) = organization_id.and_then(|v| i32::try_from(v).ok()) {
        sqlx::query_scalar("SELECT name FROM organizations WHERE id = $1")
            .bind(oid)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let trans_rows = sqlx::query(
        r#"
        SELECT lang, name, description, input_format, output_format, constraints, notes, editorial
        FROM judge_problemtranslation
        WHERE problem_id = $1
        "#,
    )
    .bind(prob_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut available_languages = Vec::new();
    let mut translations_map = serde_json::Map::new();
    let mut cur_trans: Option<serde_json::Value> = None;
    let mut fallback_trans: Option<serde_json::Value> = None;

    for tr in trans_rows {
        let l: String = tr.get("lang");
        available_languages.push(l.clone());
        let t_val = serde_json::json!({
            "name": tr.get::<String, _>("name"),
            "description": tr.get::<String, _>("description"),
            "input_format": tr.get::<String, _>("input_format"),
            "output_format": tr.get::<String, _>("output_format"),
            "constraints": tr.get::<String, _>("constraints"),
            "notes": tr.get::<String, _>("notes"),
            "editorial": tr.get::<String, _>("editorial"),
        });
        if l == resolved_lang {
            cur_trans = Some(t_val.clone());
        } else if fallback_trans.is_none() {
            fallback_trans = Some(t_val.clone());
        }
        translations_map.insert(l, t_val);
    }

    if available_languages.is_empty() {
        available_languages = vec!["vi".into(), "en".into()];
    }

    let active = cur_trans.or(fallback_trans);
    let name = active.as_ref().and_then(|t| t.get("name")).and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| p.get::<String, _>("name"));
    let description = active.as_ref().and_then(|t| t.get("description")).and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| p.get::<String, _>("description"));
    let input_format = active.as_ref().and_then(|t| t.get("input_format")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let output_format = active.as_ref().and_then(|t| t.get("output_format")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let constraints = active.as_ref().and_then(|t| t.get("constraints")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let notes = active.as_ref().and_then(|t| t.get("notes")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let editorial = active.as_ref().and_then(|t| t.get("editorial")).and_then(|v| v.as_str()).unwrap_or("").to_string();

    let samples = load_problem_samples(pool, prob_id, &prob_code, &tc_vis).await;

    ProblemDetailDto {
        id: prob_id,
        code: prob_code,
        name,
        description,
        input_format,
        output_format,
        constraints,
        notes,
        editorial,
        points: p.get::<i32, _>("points"),
        time_limit: p.get::<f64, _>("time_limit"),
        memory_limit: p.get::<i32, _>("memory_limit"),
        is_public,
        difficulty: p.get::<i16, _>("difficulty"),
        is_manually_managed: p.get::<bool, _>("is_manually_managed"),
        publish_date: p.get::<chrono::DateTime<chrono::Utc>, _>("publish_date"),
        is_organization_private: is_org_private,
        organization_id,
        organization_name,
        submission_source_visibility: p.get::<String, _>("submission_source_visibility"),
        testcase_visibility: tc_vis,
        testcase_result_visibility: p.get::<String, _>("testcase_result_visibility"),
        allow_view_feedback: p.get::<bool, _>("allow_view_feedback"),
        allow_full_markdown: p.get::<bool, _>("allow_full_markdown"),
        pdf_url: p.get::<String, _>("pdf_url"),
        source: p.get::<String, _>("source"),
        license: p.get::<String, _>("license"),
        partial_points: p.get::<bool, _>("partial_points"),
        short_circuit: p.get::<bool, _>("short_circuit"),
        problem_group: p.get::<String, _>("problem_group"),
        problem_types: p.get::<Vec<String>, _>("problem_types"),
        problem_tags: p.get::<Vec<String>, _>("problem_tags"),
        allowed_languages: p.get::<Vec<String>, _>("allowed_languages"),
        authors: roles.authors,
        curators: if can_edit { Some(roles.curators) } else { None },
        testers: if can_edit { Some(roles.testers) } else { None },
        can_edit,
        lang: resolved_lang.to_string(),
        available_languages,
        translations: translations_map,
        samples,
    }
}

async fn get_problem(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);

    if params.contest.is_none() {
        let cache_key = format!(
            "{}{}:{}",
            crate::utils::redis_cache::PROB_CACHE_PREFIX,
            code,
            resolved_lang
        );
        let pool_ref = &pool;
        let code_ref = &code;
        let lang_ref = &resolved_lang;
        if let Some(cached) = crate::utils::redis_cache::coalesce_cached::<CachedPublicProblem, _, _>(&cache_key, || async move {
            let row = sqlx::query(
                r#"
                SELECT id, code, name, description, points, time_limit, memory_limit, is_public, author_id,
                       difficulty, is_manually_managed, publish_date, is_organization_private,
                       organization_id::bigint AS organization_id,
                       submission_source_visibility, testcase_visibility, testcase_result_visibility,
                       allow_view_feedback, allow_full_markdown, allow_source_access,
                       pdf_url, source, license, partial_points, short_circuit,
                       problem_group, problem_types, problem_tags, allowed_languages
                FROM problems
                WHERE code = $1
                "#,
            )
            .bind(code_ref)
            .fetch_optional(pool_ref)
            .await
            .ok()
            .flatten()?;

            let is_public: bool = row.get("is_public");
            let is_org_private: bool = row.get("is_organization_private");
            if !is_public || is_org_private {
                return None;
            }
            let prob_id: i32 = row.get("id");
            let author_id: Option<i32> = row.get("author_id");
            let dto = build_problem_detail_dto(pool_ref, &row, lang_ref, false).await;
            Some((
                CachedPublicProblem {
                    problem_id: prob_id,
                    author_id,
                    dto,
                },
                60,
                15,
            ))
        })
        .await
        {
            let needs_editor_view = match auth.0.as_ref() {
                Some(u) => can_user_edit_problem(&pool, cached.problem_id, cached.author_id, u).await,
                None => false,
            };
            if !needs_editor_view {
                return Json(serde_json::json!({
                    "status": "success",
                    "data": cached.dto
                }))
                .into_response();
            }
        }
    }

    let row = sqlx::query(
        r#"
        SELECT id, code, name, description, points, time_limit, memory_limit, is_public, author_id,
               difficulty, is_manually_managed, publish_date, is_organization_private,
               organization_id::bigint AS organization_id,
               submission_source_visibility, testcase_visibility, testcase_result_visibility,
               allow_view_feedback, allow_full_markdown, allow_source_access,
               pdf_url, source, license, partial_points, short_circuit,
               problem_group, problem_types, problem_tags, allowed_languages
        FROM problems
        WHERE code = $1
        "#,
    )
    .bind(&code)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(p)) => {
            let prob_id: i32 = p.get("id");
            let is_public: bool = p.get("is_public");
            let author_id: Option<i32> = p.get("author_id");
            let is_org_private: bool = p.get("is_organization_private");
            let organization_id: Option<i64> = p.get("organization_id");

            // Check object-level authorization for private / org-restricted problems
            if !is_public || is_org_private {
                if auth.0.is_none() {
                    return crate::error::sanitized_error(
                        StatusCode::UNAUTHORIZED,
                        "Unauthenticated guest attempted access to restricted problem",
                    )
                    .into_response();
                }

                let can_view_standalone = can_user_view_problem(
                    &pool,
                    prob_id,
                    is_public,
                    author_id,
                    is_org_private,
                    organization_id,
                    auth.0.as_ref(),
                )
                .await;
                let can_view_contest_prob = if !can_view_standalone
                    && let Some(ref ckey) = params.contest
                {
                    super::contests::can_user_view_problem_in_contest(
                        &pool,
                        ckey,
                        prob_id,
                        auth.0.as_ref(),
                    )
                    .await
                } else {
                    false
                };
                if !can_view_standalone && !can_view_contest_prob {
                    return crate::error::sanitized_error(
                        StatusCode::FORBIDDEN,
                        "Unauthorized access to restricted problem",
                    )
                    .into_response();
                }
            }

            let can_edit = match auth.0.as_ref() {
                Some(u) => can_user_edit_problem(&pool, prob_id, author_id, u).await,
                None => false,
            };

            let dto = build_problem_detail_dto(&pool, &p, &resolved_lang, can_edit).await;

            Json(serde_json::json!({
                "status": "success",
                "data": dto
            }))
            .into_response()
        }
        Ok(None) => crate::error::sanitized_error(StatusCode::NOT_FOUND, "Problem not found").into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

async fn save_problem_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((code, lang)): Path<(String, String)>,
    crate::error::AppJson(payload): crate::error::AppJson<ProblemTranslationPayload>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let prob = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(&code)
        .fetch_optional(&pool)
        .await;

    let (prob_id, author_id) = match prob {
        Ok(Some(row)) => (row.get::<i32, _>("id"), row.get::<Option<i32>, _>("author_id")),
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

    if !can_user_edit_problem(&pool, prob_id, author_id, &user).await {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission denied to edit this problem translation",
        )
        .into_response();
    }

    let name = match crate::utils::sanitize::reject_and_sanitize_title(
        payload.name.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let desc = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.description.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let input_fmt = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.input_format.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let output_fmt = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.output_format.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let constraints = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.constraints.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let notes = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.notes.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let editorial = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.editorial.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let res = sqlx::query(
        r#"
        INSERT INTO judge_problemtranslation (problem_id, lang, name, description, input_format, output_format, constraints, notes, editorial, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
        ON CONFLICT (problem_id, lang) DO UPDATE SET
            name = EXCLUDED.name,
            description = EXCLUDED.description,
            input_format = EXCLUDED.input_format,
            output_format = EXCLUDED.output_format,
            constraints = EXCLUDED.constraints,
            notes = EXCLUDED.notes,
            editorial = EXCLUDED.editorial,
            updated_at = NOW()
        "#,
    )
    .bind(prob_id)
    .bind(&lang_lower)
    .bind(&name)
    .bind(&desc)
    .bind(&input_fmt)
    .bind(&output_fmt)
    .bind(&constraints)
    .bind(&notes)
    .bind(&editorial)
    .execute(&pool)
    .await;

    match res {
        Ok(_) => {
            crate::utils::redis_cache::invalidate_problem_cache(&code).await;
            Json(serde_json::json!({
                "status": "success",
                "message": "Problem translation saved successfully",
                "lang": lang_lower
            }))
            .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn delete_problem_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((code, lang)): Path<(String, String)>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let prob = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(&code)
        .fetch_optional(&pool)
        .await;

    let (prob_id, author_id) = match prob {
        Ok(Some(row)) => (row.get::<i32, _>("id"), row.get::<Option<i32>, _>("author_id")),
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

    if !can_user_edit_problem(&pool, prob_id, author_id, &user).await {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission denied to delete this problem translation",
        )
        .into_response();
    }

    let _ = sqlx::query("DELETE FROM judge_problemtranslation WHERE problem_id = $1 AND lang = $2")
        .bind(prob_id)
        .bind(&lang_lower)
        .execute(&pool)
        .await;

    crate::utils::redis_cache::invalidate_problem_cache(&code).await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Problem translation deleted successfully"
    }))
    .into_response()
}

async fn create_problem(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    let mut can_create =
        user.has_perm("edit_own_problem") || user.has_perm("edit_all_problem") || user.is_superuser;
    if !can_create
        && let Some(Some(org_id)) = payload.organization_id
            && super::organizations::is_org_admin_user(&pool, org_id as i32, &user).await {
                can_create = true;
            }
    if !can_create {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission 'edit_own_problem' required to create problems",
        )
        .into_response();
    }

    match create_full_problem(&pool, user.id, payload).await {
        Ok((id, code)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Problem {} created successfully", code),
                "id": id,
                "code": code
            })),
        )
            .into_response(),
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn update_problem(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    let prob = sqlx::query("SELECT id, author_id FROM problems WHERE code = $1")
        .bind(&code)
        .fetch_optional(&pool)
        .await;

    match prob {
        Ok(Some(row)) => {
            let prob_id: i32 = row.get("id");
            let author_id: Option<i32> = row.get("author_id");
            if !can_user_edit_problem(&pool, prob_id, author_id, &user).await {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Permission denied to edit problem",
                )
                .into_response();
            }
            match update_full_problem(&pool, &code, payload).await {
                Ok(_) => Json(serde_json::json!({
                    "status": "success",
                    "message": format!("Problem {} updated successfully", code),
                    "code": code
                }))
                .into_response(),
                Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
            }
        }
        Ok(None) => crate::error::sanitized_error(StatusCode::NOT_FOUND, "Problem not found").into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

// 4. Contests with Object-Level Authorization
async fn save_contest_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((key, lang)): Path<(String, String)>,
    crate::error::AppJson(payload): crate::error::AppJson<ContestTranslationPayload>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let contest = sqlx::query("SELECT id FROM contests WHERE key = $1")
        .bind(&key)
        .fetch_optional(&pool)
        .await;

    let contest_id = match contest {
        Ok(Some(row)) => row.get::<i32, _>("id"),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Contest not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let can_edit = user.is_superuser
        || user.is_staff
        || user.has_perm("edit_all_contest")
        || user.has_perm("edit_own_contest");

    if !can_edit {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission denied to edit this contest translation" })),
        )
            .into_response();
    }

    let name = match crate::utils::sanitize::reject_and_sanitize_title(
        payload.name.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let desc = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.description.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let rules = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.rules.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let res = sqlx::query(
        r#"
        INSERT INTO judge_contesttranslation (contest_id, lang, name, description, rules, updated_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        ON CONFLICT (contest_id, lang) DO UPDATE SET
            name = EXCLUDED.name,
            description = EXCLUDED.description,
            rules = EXCLUDED.rules,
            updated_at = NOW()
        "#,
    )
    .bind(contest_id)
    .bind(&lang_lower)
    .bind(&name)
    .bind(&desc)
    .bind(&rules)
    .execute(&pool)
    .await;

    match res {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "message": "Contest translation saved successfully",
            "lang": lang_lower
        }))
        .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn delete_contest_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((key, lang)): Path<(String, String)>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let contest = sqlx::query("SELECT id FROM contests WHERE key = $1")
        .bind(&key)
        .fetch_optional(&pool)
        .await;

    let contest_id = match contest {
        Ok(Some(row)) => row.get::<i32, _>("id"),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Contest not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let can_edit = user.is_superuser
        || user.is_staff
        || user.has_perm("edit_all_contest")
        || user.has_perm("edit_own_contest");

    if !can_edit {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission denied to delete this contest translation" })),
        )
            .into_response();
    }

    let _ = sqlx::query("DELETE FROM judge_contesttranslation WHERE contest_id = $1 AND lang = $2")
        .bind(contest_id)
        .bind(&lang_lower)
        .execute(&pool)
        .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Contest translation deleted successfully"
    }))
    .into_response()
}

// 5. Submissions
async fn list_submissions(
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let sort = match SubmissionSortOrder::parse(params.order_by.as_deref()) {
        Ok(s) => s,
        Err(err) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err }))).into_response(),
    };

    let (page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 100);
    let fetch_limit = limit + 1;

    let rows = match sort {
        SubmissionSortOrder::IdDesc => {
            sqlx::query(
                r#"
                SELECT s.id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url, p.code as problem_code, s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
                FROM submissions s
                JOIN users u ON s.user_id = u.id
                LEFT JOIN profiles pr ON u.id = pr.user_id
                JOIN problems p ON s.problem_id = p.id
                WHERE ($1::text IS NULL OR p.code = $1)
                  AND ($2::text IS NULL OR u.username = $2)
                  AND ($3::text IS NULL OR s.language = $3)
                  AND ($4::text IS NULL OR s.verdict = $4)
                ORDER BY s.id DESC
                LIMIT $5 OFFSET $6
                "#,
            )
            .bind(params.problem).bind(params.user).bind(params.language).bind(params.verdict).bind(fetch_limit).bind(offset)
            .fetch_all(&pool).await
        }
        SubmissionSortOrder::IdAsc => {
            sqlx::query(
                r#"
                SELECT s.id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url, p.code as problem_code, s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
                FROM submissions s
                JOIN users u ON s.user_id = u.id
                LEFT JOIN profiles pr ON u.id = pr.user_id
                JOIN problems p ON s.problem_id = p.id
                WHERE ($1::text IS NULL OR p.code = $1)
                  AND ($2::text IS NULL OR u.username = $2)
                  AND ($3::text IS NULL OR s.language = $3)
                  AND ($4::text IS NULL OR s.verdict = $4)
                ORDER BY s.id ASC
                LIMIT $5 OFFSET $6
                "#,
            )
            .bind(params.problem).bind(params.user).bind(params.language).bind(params.verdict).bind(fetch_limit).bind(offset)
            .fetch_all(&pool).await
        }
        SubmissionSortOrder::TimeDesc => {
            sqlx::query(
                r#"
                SELECT s.id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url, p.code as problem_code, s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
                FROM submissions s
                JOIN users u ON s.user_id = u.id
                LEFT JOIN profiles pr ON u.id = pr.user_id
                JOIN problems p ON s.problem_id = p.id
                WHERE ($1::text IS NULL OR p.code = $1)
                  AND ($2::text IS NULL OR u.username = $2)
                  AND ($3::text IS NULL OR s.language = $3)
                  AND ($4::text IS NULL OR s.verdict = $4)
                ORDER BY s.time_taken DESC, s.id DESC
                LIMIT $5 OFFSET $6
                "#,
            )
            .bind(params.problem).bind(params.user).bind(params.language).bind(params.verdict).bind(fetch_limit).bind(offset)
            .fetch_all(&pool).await
        }
        SubmissionSortOrder::MemoryDesc => {
            sqlx::query(
                r#"
                SELECT s.id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url, p.code as problem_code, s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
                FROM submissions s
                JOIN users u ON s.user_id = u.id
                LEFT JOIN profiles pr ON u.id = pr.user_id
                JOIN problems p ON s.problem_id = p.id
                WHERE ($1::text IS NULL OR p.code = $1)
                  AND ($2::text IS NULL OR u.username = $2)
                  AND ($3::text IS NULL OR s.language = $3)
                  AND ($4::text IS NULL OR s.verdict = $4)
                ORDER BY s.memory_taken DESC, s.id DESC
                LIMIT $5 OFFSET $6
                "#,
            )
            .bind(params.problem).bind(params.user).bind(params.language).bind(params.verdict).bind(fetch_limit).bind(offset)
            .fetch_all(&pool).await
        }
    };

    match rows {
        Ok(mut submissions) => {
            let has_next = (submissions.len() as i64) > limit;
            submissions.truncate(limit as usize);
            let data: Vec<_> = submissions
                .into_iter()
                .map(|s| {
                    serde_json::json!({
                        "id": s.get::<i32, _>("id"),
                        "username": s.get::<String, _>("username"),
                        "avatar_url": s.get::<String, _>("avatar_url"),
                        "problem": s.get::<String, _>("problem_code"),
                        "language": s.get::<String, _>("language"),
                        "verdict": s.get::<String, _>("verdict"),
                        "points": s.get::<f64, _>("points"),
                        "time_taken": s.get::<f64, _>("time_taken"),
                        "memory_taken": s.get::<i32, _>("memory_taken"),
                        "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({
                "status": "success",
                "data": data,
                "page": page,
                "limit": limit,
                "has_next": has_next,
            }))
            .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn create_submission(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<SubmitPayload>,
) -> impl IntoResponse {
    if user.is_banned {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Banned user attempted submission",
        )
        .into_response();
    }

    let prob = sqlx::query(
        "SELECT id, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id, allowed_languages FROM problems WHERE code = $1",
    )
    .bind(&payload.problem_code)
    .fetch_optional(&pool)
    .await;

    let problem_id: i32 = match prob {
        Ok(Some(p)) => {
            let pid: i32 = p.get("id");
            let is_public: bool = p.get("is_public");
            let author_id: Option<i32> = p.get("author_id");
            let is_org_private: bool = p.get("is_organization_private");
            let organization_id: Option<i64> = p.get("organization_id");
            let allowed_languages: Vec<String> = p.get("allowed_languages");

            if is_user_banned_from_problem(&pool, pid, user.id).await {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "User banned from this problem attempted submission",
                )
                .into_response();
            }

            let has_contest_context = payload.contest_id.is_some()
                || payload
                    .contest_key
                    .as_deref()
                    .map(|k| !k.trim().is_empty())
                    .unwrap_or(false);

            if !has_contest_context
                && !can_user_view_problem(
                    &pool,
                    pid,
                    is_public,
                    author_id,
                    is_org_private,
                    organization_id,
                    Some(&user),
                )
                .await
            {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Unauthorized user attempted submission to restricted problem",
                )
                .into_response();
            }

            if !allowed_languages.is_empty() {
                let req_lang = payload.language.trim().to_uppercase();
                let family_lang = match req_lang.as_str() {
                    "CPP20" | "CPP23" | "CPP" => "CPP14",
                    "C" => "C11",
                    other => other,
                };
                let lang_ok = allowed_languages
                    .iter()
                    .any(|al| al.eq_ignore_ascii_case(&req_lang) || al.eq_ignore_ascii_case(family_lang));
                if !lang_ok {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Selected language is not allowed for this problem." })),
                    )
                        .into_response();
                }
            }

            pid
        }
        _ => {
            return crate::error::sanitized_error(
                StatusCode::NOT_FOUND,
                "Problem not found for submission",
            )
            .into_response();
        }
    };

    // If submitting within a contest, resolve contest & enforce access/ban/window/limit policies
    let mut resolved_contest_id: Option<i32> = None;
    let mut resolved_contest_key: Option<String> = None;
    let mut contest_pretest_only = false;
    let mut banned_judge_names: Vec<String> = Vec::new();

    if payload.contest_id.is_some()
        || payload
            .contest_key
            .as_deref()
            .map(|k| !k.trim().is_empty())
            .unwrap_or(false)
    {
        let crow = if let Some(cid) = payload.contest_id {
            sqlx::query(
                r#"
                SELECT id, key, start_time, end_time, time_limit_seconds, locked_after,
                       is_public, is_private, is_private_users, is_organization_private,
                       organization_id::bigint AS organization_id, access_code, run_pretests_only
                FROM contests
                WHERE id = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(cid)
            .fetch_optional(&pool)
            .await
        } else {
            let ck = payload.contest_key.as_deref().unwrap_or("").trim().to_string();
            sqlx::query(
                r#"
                SELECT id, key, start_time, end_time, time_limit_seconds, locked_after,
                       is_public, is_private, is_private_users, is_organization_private,
                       organization_id::bigint AS organization_id, access_code, run_pretests_only
                FROM contests
                WHERE key = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(&ck)
            .fetch_optional(&pool)
            .await
        };

        let c = match crow {
            Ok(Some(r)) => r,
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": "Contest not found" })),
                )
                    .into_response();
            }
            Err(e) => {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
        };

        let cid: i32 = c.get("id");
        let org_id: Option<i64> = c.get("organization_id");
        if super::contests::is_user_banned_from_contest(&pool, cid, user.id).await {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "You are banned from submitting in this contest." })),
            )
                .into_response();
        }

        if !super::contests::can_user_view_contest(
            &pool,
            cid,
            c.get("is_public"),
            c.get("is_private"),
            c.get("is_private_users"),
            c.get("is_organization_private"),
            org_id,
            &c.get::<String, _>("access_code"),
            Some(&user),
            false,
        )
        .await
        {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "You do not have permission to submit to this contest." })),
            )
                .into_response();
        }

        let cp_row = sqlx::query(
            "SELECT is_pretested, max_submissions FROM contest_problems WHERE contest_id = $1 AND problem_id = $2",
        )
        .bind(cid)
        .bind(problem_id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();

        let Some(cp) = cp_row else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Problem is not part of this contest." })),
            )
                .into_response();
        };

        let cp_is_pretested: bool = cp.get("is_pretested");
        let max_submissions: Option<i32> = cp.get("max_submissions");
        let run_pretests: bool = c.get("run_pretests_only");
        contest_pretest_only = run_pretests || cp_is_pretested;

        let is_curator_or_tester = super::contests::can_user_edit_contest(&pool, cid, org_id, &user).await
            || super::contests::is_contest_role_member(&pool, cid, user.id).await;

        let start_time: chrono::DateTime<chrono::Utc> = c.get("start_time");
        let end_time: chrono::DateTime<chrono::Utc> = c.get("end_time");
        let locked_after: Option<chrono::DateTime<chrono::Utc>> = c.get("locked_after");
        let tls: Option<f64> = c.get("time_limit_seconds");
        let now = chrono::Utc::now();

        if !is_curator_or_tester {
            if let Some(la) = locked_after
                && now > la
            {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Contest submissions are locked." })),
                )
                    .into_response();
            }

            let reg = sqlx::query(
                "SELECT is_virtual, spectate, is_disqualified, virtual_start_time, participation_start_time FROM contest_registrations WHERE contest_id = $1 AND user_id = $2",
            )
            .bind(cid)
            .bind(user.id)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();

            let Some(reg_row) = reg else {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "You must register for the contest before submitting." })),
                )
                    .into_response();
            };

            if reg_row.get::<bool, _>("spectate") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Spectators cannot submit solutions during a contest." })),
                )
                    .into_response();
            }
            if reg_row.get::<bool, _>("is_disqualified") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Disqualified participants cannot submit in this contest." })),
                )
                    .into_response();
            }

            let is_virtual: bool = reg_row.get("is_virtual");
            let eff_start = reg_row
                .get::<Option<chrono::DateTime<chrono::Utc>>, _>("participation_start_time")
                .or_else(|| reg_row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("virtual_start_time"))
                .unwrap_or(start_time);

            if now < eff_start {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Contest has not started yet." })),
                )
                    .into_response();
            }
            if !is_virtual && now > end_time {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Contest window has ended." })),
                )
                    .into_response();
            }
            if is_virtual {
                let contest_dur_secs = (end_time - start_time).num_seconds().max(0);
                if (now - eff_start).num_seconds() > contest_dur_secs {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "error": "Your virtual contest window has ended." })),
                    )
                        .into_response();
                }
            }
            if let Some(limit_secs) = tls
                && (now - eff_start).num_seconds() as f64 > limit_secs
            {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Your personal contest time limit has expired." })),
                )
                    .into_response();
            }
        }

        if let Some(max_subs) = max_submissions {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM submissions WHERE contest_id = $1 AND problem_id = $2 AND user_id = $3",
            )
            .bind(cid)
            .bind(problem_id)
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap_or(0);
            if count >= max_subs as i64 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "Maximum submission limit reached for this contest problem." })),
                )
                    .into_response();
            }
        }

        banned_judge_names = sqlx::query_scalar::<_, String>(
            "SELECT j.name FROM contest_banned_judges cbj JOIN judge_judge j ON j.id = cbj.judge_id WHERE cbj.contest_id = $1",
        )
        .bind(cid as i64)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();

        resolved_contest_id = Some(cid);
        resolved_contest_key = Some(c.get::<String, _>("key"));
    }

    let insert_res = sqlx::query(
        r#"
        INSERT INTO submissions (user_id, problem_id, contest_id, language, source_code, verdict, points)
        VALUES ($1, $2, $3, $4, $5, 'QU', 0.0)
        RETURNING id, submitted_at
        "#,
    )
    .bind(user.id)
    .bind(problem_id)
    .bind(resolved_contest_id)
    .bind(&payload.language)
    .bind(&payload.source_code)
    .fetch_one(&pool)
    .await;

    match insert_res {
        Ok(row) => {
            let sub_id: i32 = row.get("id");

            let queued_pool = pool.clone();
            tokio::spawn(async move {
                crate::realtime::emit_submission_by_id(&queued_pool, sub_id).await;
            });

            // Query problem limits & policy flags
            let prob_info = sqlx::query(
                "SELECT time_limit, memory_limit, short_circuit, partial_points FROM problems WHERE id = $1",
            )
            .bind(problem_id)
            .fetch_one(&pool)
            .await;

            let (time_limit_s, memory_limit_kb, short_circuit, partial_points) = match prob_info {
                Ok(p) => (
                    p.get::<f64, _>("time_limit"),
                    p.get::<i32, _>("memory_limit") as u64,
                    p.get::<bool, _>("short_circuit"),
                    p.get::<bool, _>("partial_points"),
                ),
                _ => (1.0, 65536u64, false, true),
            };
            let time_limit_ms = (time_limit_s * 1000.0) as u64;

            // Query problem_data config if configured
            let pdata_row = sqlx::query(
                r#"
                SELECT grader, io_method, io_input_file, io_output_file,
                       checker, checker_args, custom_checker_file, output_limit_length
                FROM problem_data
                WHERE problem_id = $1
                "#,
            )
            .bind(problem_id as i64)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();

            let (
                grader,
                io_method,
                io_input_file,
                io_output_file,
                checker,
                checker_args,
                custom_checker_file,
                output_limit_length,
            ) = if let Some(ref pd) = pdata_row {
                (
                    pd.get::<String, _>("grader"),
                    pd.get::<String, _>("io_method"),
                    pd.get::<String, _>("io_input_file"),
                    pd.get::<String, _>("io_output_file"),
                    pd.get::<String, _>("checker"),
                    pd.get::<String, _>("checker_args"),
                    pd.get::<String, _>("custom_checker_file"),
                    pd.get::<Option<i64>, _>("output_limit_length").map(|v| v as u64),
                )
            } else {
                (
                    "standard".to_string(),
                    "standard".to_string(),
                    String::new(),
                    String::new(),
                    "standard".to_string(),
                    String::new(),
                    String::new(),
                    None,
                )
            };

            // Query uploaded problem_testcases first; fall back to legacy testcases table
            let ptc_rows = sqlx::query(
                r#"
                SELECT id, case_type, input_file, output_file, points, is_pretest, batch_number
                FROM problem_testcases
                WHERE problem_id = $1
                ORDER BY order_index ASC, id ASC
                "#,
            )
            .bind(problem_id as i64)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();

            let mut testcase_jobs = Vec::new();
            let mut use_problem_dir = false;

            if !ptc_rows.is_empty() {
                use_problem_dir = true;
                let mut batch_points_map: std::collections::HashMap<i32, f64> =
                    std::collections::HashMap::new();
                for r in &ptc_rows {
                    let ctype: String = r.get("case_type");
                    if ctype == "batch_start" {
                        let bn: i32 = r.get("batch_number");
                        let bpts: f64 = r.get("points");
                        batch_points_map.insert(bn, bpts);
                    }
                }
                for r in ptc_rows {
                    let ctype: String = r.get("case_type");
                    if ctype != "normal" {
                        continue;
                    }
                    let bn: i32 = r.get("batch_number");
                    let bpts = *batch_points_map.get(&bn).unwrap_or(&0.0);
                    testcase_jobs.push(tyyoj_shared::bridge::TestCaseJob {
                        id: r.get::<i64, _>("id") as i32,
                        input_data: String::new(),
                        output_data: String::new(),
                        points: r.get::<f64, _>("points"),
                        case_type: ctype,
                        input_file: r.get("input_file"),
                        output_file: r.get("output_file"),
                        batch_number: bn,
                        batch_points: bpts,
                        is_pretest: r.get("is_pretest"),
                    });
                }
            }

            if testcase_jobs.is_empty() {
                let tc_rows = sqlx::query(
                    "SELECT id, input_data, output_data, points, is_pretest FROM testcases WHERE problem_id = $1 ORDER BY order_num ASC",
                )
                .bind(problem_id)
                .fetch_all(&pool)
                .await
                .unwrap_or_default();

                for tc in tc_rows {
                    testcase_jobs.push(tyyoj_shared::bridge::TestCaseJob {
                        id: tc.get("id"),
                        input_data: tc.get("input_data"),
                        output_data: tc.get("output_data"),
                        points: tc.get::<i32, _>("points") as f64,
                        case_type: "normal".to_string(),
                        input_file: String::new(),
                        output_file: String::new(),
                        batch_number: 0,
                        batch_points: 0.0,
                        is_pretest: tc.get("is_pretest"),
                    });
                }
            }

            if contest_pretest_only && testcase_jobs.iter().any(|t| t.is_pretest) {
                testcase_jobs.retain(|t| t.is_pretest);
            }

            if testcase_jobs.is_empty() {
                testcase_jobs.push(tyyoj_shared::bridge::TestCaseJob {
                    id: 1,
                    input_data: "2 3\n".into(),
                    output_data: "5\n".into(),
                    points: 100.0,
                    case_type: "normal".to_string(),
                    input_file: String::new(),
                    output_file: String::new(),
                    batch_number: 0,
                    batch_points: 0.0,
                    is_pretest: false,
                });
            }

            let job = tyyoj_shared::bridge::SubmissionJob {
                submission_id: sub_id,
                problem_code: payload.problem_code.clone(),
                language: payload.language.clone(),
                source_code: payload.source_code.clone(),
                time_limit_ms,
                memory_limit_kb,
                testcases: testcase_jobs,
                grader,
                io_method,
                io_input_file,
                io_output_file,
                checker,
                checker_args,
                custom_checker_file,
                output_limit_length,
                short_circuit,
                partial_points,
                use_problem_dir,
            };

            let mut final_verdict = "QU".to_string();
            let mut final_time = 0.0;
            let mut final_memory = 0;

            let eligible_judges_available = if banned_judge_names.is_empty() {
                true
            } else {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM judge_judge WHERE online = TRUE AND is_blocked = FALSE AND NOT (name = ANY($1))",
                )
                .bind(&banned_judge_names)
                .fetch_one(&pool)
                .await
                .unwrap_or(1)
                    > 0
            };

            if eligible_judges_available && let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
                let _ = sqlx::query(
                    "UPDATE judge_judge SET load = LEAST(grading_slots::float8, load + 1.0) WHERE online = TRUE",
                )
                .execute(&pool)
                .await;
                crate::realtime::emit_judge_status_snapshot(&pool, None, None).await;

                let dispatch_start = std::time::Instant::now();
                // Dispatch to connected judge daemon with a timeout
                if let Ok(res) = dispatcher.dispatch(job, std::time::Duration::from_secs(30)).await {
                    let ping_sample_ms = ((dispatch_start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0).max(0.1);
                    final_verdict = res.verdict.clone();
                    final_time = res.time_taken_ms as f64 / 1000.0;
                    final_memory = res.memory_taken_kb as i32;

                    // Update submission record
                    let _ = sqlx::query(
                        r#"
                        UPDATE submissions
                        SET verdict = $1, points = $2, time_taken = $3, memory_taken = $4
                        WHERE id = $5
                        "#,
                    )
                    .bind(&res.verdict)
                    .bind(res.points)
                    .bind(final_time)
                    .bind(final_memory)
                    .bind(sub_id)
                    .execute(&pool)
                    .await;

                    // Insert testcase telemetry
                    for tc in res.testcases {
                        let _ = sqlx::query(
                            r#"
                            INSERT INTO submission_testcases (submission_id, testcase_id, verdict, points, time_taken, memory_taken, stdout, stderr)
                            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                            "#,
                        )
                        .bind(sub_id)
                        .bind(tc.testcase_id)
                        .bind(&tc.verdict)
                        .bind(tc.points)
                        .bind(tc.time_taken_ms as f64 / 1000.0)
                        .bind(tc.memory_taken_kb as i32)
                        .bind(&tc.stdout)
                        .bind(&tc.stderr)
                        .execute(&pool)
                        .await;
                    }

                    let _ = sqlx::query(
                        "UPDATE judge_judge SET load = 0.0, ping_ms = LEAST(ping_ms, $1) WHERE online = TRUE",
                    )
                    .bind(ping_sample_ms)
                    .execute(&pool)
                    .await;
                    crate::utils::redis_cache::invalidate_rankings_cache().await;
                    if let Some(ref ckey) = resolved_contest_key {
                        crate::utils::redis_cache::invalidate_scoreboard_cache(ckey).await;
                    }
                    crate::realtime::emit_submission_by_id(&pool, sub_id).await;
                } else {
                    let _ = sqlx::query("UPDATE judge_judge SET load = 0.0 WHERE online = TRUE")
                        .execute(&pool)
                        .await;
                }
                crate::realtime::emit_judge_status_snapshot(&pool, None, None).await;
            }

            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "submission_id": sub_id,
                    "verdict": final_verdict,
                    "problem": payload.problem_code,
                    "language": payload.language,
                    "memory_taken": final_memory,
                    "time_taken": final_time,
                })),
            )
                .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn get_submission(State(pool): State<PgPool>, Path(id): Path<i32>) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT s.id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url, p.code as problem_code, s.language, s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN profiles pr ON pr.user_id = u.id
        JOIN problems p ON s.problem_id = p.id
        WHERE s.id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(s)) => {
            let tc_rows = sqlx::query(
                r#"
                SELECT testcase_id, verdict, points, time_taken, memory_taken, stdout, stderr
                FROM submission_testcases
                WHERE submission_id = $1
                ORDER BY id ASC
                "#,
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();

            let testcases: Vec<_> = tc_rows
                .into_iter()
                .map(|tc| {
                    serde_json::json!({
                        "testcase_id": tc.get::<Option<i32>, _>("testcase_id"),
                        "verdict": tc.get::<String, _>("verdict"),
                        "points": tc.get::<f64, _>("points"),
                        "time_taken": tc.get::<f64, _>("time_taken"),
                        "memory_taken": tc.get::<i32, _>("memory_taken"),
                        "stdout": tc.get::<Option<String>, _>("stdout"),
                        "stderr": tc.get::<Option<String>, _>("stderr"),
                    })
                })
                .collect();

            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": s.get::<i32, _>("id"),
                    "username": s.get::<String, _>("username"),
                    "avatar_url": s.get::<String, _>("avatar_url"),
                    "problem": s.get::<String, _>("problem_code"),
                    "language": s.get::<String, _>("language"),
                    "verdict": s.get::<String, _>("verdict"),
                    "points": s.get::<f64, _>("points"),
                    "time_taken": s.get::<f64, _>("time_taken"),
                    "memory_taken": s.get::<i32, _>("memory_taken"),
                    "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
                    "testcases": testcases,
                }
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn get_submission_source(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT s.id, s.user_id, s.source_code, s.language, p.is_public, p.allow_source_access, p.submission_source_visibility, p.id as problem_id
        FROM submissions s
        JOIN problems p ON s.problem_id = p.id
        WHERE s.id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(s)) => {
            let sub_user_id: i32 = s.get("user_id");
            let problem_is_public: bool = s.get("is_public");
            let allow_source_access: bool = s.get("allow_source_access");
            let sub_vis: String = s.get("submission_source_visibility");
            let problem_id: i32 = s.get("problem_id");

            let user = match auth.0 {
                Some(u) => u,
                None => {
                    return crate::error::sanitized_error(
                        StatusCode::UNAUTHORIZED,
                        "Unauthenticated source view attempt",
                    )
                    .into_response();
                }
            };

            let ac_check = sqlx::query(
                "SELECT 1 FROM submissions WHERE user_id = $1 AND problem_id = $2 AND verdict = 'AC' LIMIT 1"
            )
            .bind(user.id)
            .bind(problem_id)
            .fetch_optional(&pool)
            .await;

            let has_ac = matches!(ac_check, Ok(Some(_)));

            let allowed = match sub_vis.as_str() {
                "hidden" => user.is_superuser || user.has_perm("view_all_submission") || user.id == sub_user_id,
                "always" => user.is_superuser || user.has_perm("view_all_submission") || user.id == sub_user_id || problem_is_public,
                "after_ac" => user.can_access_submission_source(sub_user_id, problem_is_public, has_ac, true),
                _ => user.can_access_submission_source(sub_user_id, problem_is_public, has_ac, allow_source_access),
            };

            if !allowed {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Submission source access denied",
                )
                .into_response();
            }

            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": id,
                    "language": s.get::<String, _>("language"),
                    "source_code": s.get::<String, _>("source_code"),
                }
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// 6. Organizations (core handlers delegated to api::organizations)
async fn create_organization(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<CreateOrgPayload>,
) -> impl IntoResponse {
    let raw_about = payload.about.unwrap_or_default();
    if let Err(err) = crate::utils::sanitize::reject_script_injection(&payload.name)
        .and_then(|_| crate::utils::sanitize::reject_script_injection(&raw_about))
    {
        return err.into_response();
    }
    let clean_about = crate::utils::sanitize::sanitize_rich_text(&raw_about);

    let res = sqlx::query(
        r#"
        INSERT INTO organizations (slug, name, about, access_code)
        VALUES ($1, $2, $3, COALESCE($4, ''))
        RETURNING id
        "#,
    )
    .bind(&payload.slug)
    .bind(&payload.name)
    .bind(&clean_about)
    .bind(payload.access_code)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(row) => {
            let org_id: i32 = row.get("id");
            let _ = sqlx::query(
                "INSERT INTO organization_members (organization_id, user_id, is_admin) VALUES ($1, $2, TRUE) ON CONFLICT (organization_id, user_id) DO UPDATE SET is_admin = TRUE"
            )
            .bind(org_id)
            .bind(user.id)
            .execute(&pool)
            .await;
            let _ = sqlx::query(
                "INSERT INTO organization_admins (organization_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
            )
            .bind(org_id as i64)
            .bind(user.id as i64)
            .execute(&pool)
            .await;

            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "message": "Organization created",
                    "id": org_id,
                    "slug": payload.slug
                })),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Failed to create organization." })),
        )
            .into_response(),
    }
}

async fn save_organization_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, lang)): Path<(String, String)>,
    crate::error::AppJson(payload): crate::error::AppJson<OrganizationTranslationPayload>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let org = sqlx::query("SELECT id FROM organizations WHERE slug = $1")
        .bind(&slug)
        .fetch_optional(&pool)
        .await;

    let org_id = match org {
        Ok(Some(row)) => row.get::<i32, _>("id"),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Organization not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let can_edit = super::organizations::is_org_admin_user(&pool, org_id, &user).await;

    if !can_edit {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission denied to edit this organization translation" })),
        )
            .into_response();
    }

    let name = match crate::utils::sanitize::reject_and_sanitize_title(
        payload.name.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let about = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.about.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let notice = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.notice.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let res = sqlx::query(
        r#"
        INSERT INTO judge_organizationtranslation (organization_id, lang, name, about, notice, updated_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        ON CONFLICT (organization_id, lang) DO UPDATE SET
            name = EXCLUDED.name,
            about = EXCLUDED.about,
            notice = EXCLUDED.notice,
            updated_at = NOW()
        "#,
    )
    .bind(org_id)
    .bind(&lang_lower)
    .bind(&name)
    .bind(&about)
    .bind(&notice)
    .execute(&pool)
    .await;

    match res {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "message": "Organization translation saved successfully",
            "lang": lang_lower
        }))
        .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn delete_organization_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, lang)): Path<(String, String)>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let org = sqlx::query("SELECT id FROM organizations WHERE slug = $1")
        .bind(&slug)
        .fetch_optional(&pool)
        .await;

    let org_id = match org {
        Ok(Some(row)) => row.get::<i32, _>("id"),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Organization not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let can_edit = super::organizations::is_org_admin_user(&pool, org_id, &user).await;

    if !can_edit {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission denied to delete this organization translation" })),
        )
            .into_response();
    }

    let _ = sqlx::query("DELETE FROM judge_organizationtranslation WHERE organization_id = $1 AND lang = $2")
        .bind(org_id)
        .bind(&lang_lower)
        .execute(&pool)
        .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Organization translation deleted successfully"
    }))
    .into_response()
}

// join_organization moved to api::organizations

// 7. Comments
async fn list_comments(State(pool): State<PgPool>, Query(params): Query<PaginationQuery>) -> impl IntoResponse {
    let (_page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 100);

    let rows = sqlx::query(
        r#"
        SELECT c.id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url, c.body, c.score, c.is_locked, c.created_at, p.code as problem_code
        FROM comments c
        JOIN users u ON c.user_id = u.id
        LEFT JOIN profiles pr ON pr.user_id = u.id
        LEFT JOIN problems p ON c.problem_id = p.id
        WHERE ($1::text IS NULL OR p.code = $1)
        ORDER BY c.id ASC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(params.problem)
    .bind(limit)
    .bind(offset)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(comments) => {
            let data: Vec<_> = comments
                .into_iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.get::<i32, _>("id"),
                        "username": c.get::<String, _>("username"),
                        "avatar_url": c.get::<String, _>("avatar_url"),
                        "body": c.get::<String, _>("body"),
                        "score": c.get::<i32, _>("score"),
                        "is_locked": c.get::<bool, _>("is_locked"),
                        "created_at": c.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn create_comment(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<CommentPayload>,
) -> impl IntoResponse {
    if user.is_muted {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Muted users cannot post comments" })),
        )
            .into_response();
    }

    let mut problem_id: Option<i32> = None;
    if let Some(code) = payload.problem_code {
        let prob = sqlx::query("SELECT id FROM problems WHERE code = $1")
            .bind(&code)
            .fetch_optional(&pool)
            .await;
        if let Ok(Some(p)) = prob {
            problem_id = Some(p.get("id"));
        }
    }

    let clean_body = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.body) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let res = sqlx::query(
        r#"
        INSERT INTO comments (user_id, problem_id, body)
        VALUES ($1, $2, $3)
        RETURNING id, created_at
        "#,
    )
    .bind(user.id)
    .bind(problem_id)
    .bind(&clean_body)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(row) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "status": "success",
                "id": row.get::<i32, _>("id"),
                "username": user.username,
                "body": clean_body,
                "created_at": row.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn update_comment(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<CommentPayload>,
) -> impl IntoResponse {
    if user.is_muted || user.is_banned {
        return crate::error::forbidden("Muted or banned users cannot edit comments");
    }
    let clean_body = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.body) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let existing = sqlx::query("SELECT user_id FROM comments WHERE id = $1")
        .bind(id)
        .fetch_optional(&pool)
        .await;
    match existing {
        Ok(Some(row)) => {
            let author_id: i32 = row.get("user_id");
            if author_id != user.id
                && !user.is_staff
                && !user.is_superuser
                && !user.has_perm("override_comment_lock")
            {
                return crate::error::forbidden("Permission denied to edit this comment");
            }
            let upd = sqlx::query("UPDATE comments SET body = $2 WHERE id = $1")
                .bind(id)
                .bind(&clean_body)
                .execute(&pool)
                .await;
            match upd {
                Ok(_) => Json(serde_json::json!({
                    "status": "success",
                    "id": id,
                    "body": clean_body,
                }))
                .into_response(),
                Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response(),
            }
        }
        Ok(None) => crate::error::not_found("Comment not found"),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

// 8. Blogs
async fn list_blogs(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let rows = sqlx::query(
        r#"
        SELECT b.id, b.slug, COALESCE(bt.title, b.title) as title, COALESCE(bt.content, b.content) as content,
               b.is_pinned, b.created_at, u.username, b.organization_id::bigint AS organization_id,
               COALESCE(p.avatar_url, '') AS avatar_url
        FROM blogs b
        JOIN users u ON b.user_id = u.id
        LEFT JOIN profiles p ON b.user_id = p.user_id
        LEFT JOIN judge_blogposttranslation bt ON b.id = bt.blogpost_id AND bt.lang = $1
        ORDER BY b.is_pinned DESC, b.created_at DESC
        LIMIT 50
        "#,
    )
    .bind(&resolved_lang)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(blogs) => {
            let data: Vec<_> = blogs
                .into_iter()
                .map(|b| {
                    let slug: Option<String> = b.get("slug");
                    serde_json::json!({
                        "id": b.get::<i32, _>("id"),
                        "slug": slug.unwrap_or_else(|| format!("{}", b.get::<i32, _>("id"))),
                        "title": b.get::<String, _>("title"),
                        "content": b.get::<String, _>("content"),
                        "is_pinned": b.get::<bool, _>("is_pinned"),
                        "organization_id": b.get::<Option<i64>, _>("organization_id"),
                        "created_at": b.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                        "author": b.get::<String, _>("username"),
                        "author_avatar_url": b.get::<String, _>("avatar_url"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn get_blog_by_slug(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(slug): Path<String>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);

    let row = sqlx::query(
        r#"
        SELECT b.id, b.slug, b.title, b.content, b.is_pinned, b.created_at, u.username, b.user_id
        FROM blogs b
        JOIN users u ON b.user_id = u.id
        WHERE b.slug = $1 OR b.id::text = $1
        "#,
    )
    .bind(&slug)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(b)) => {
            let blog_id: i32 = b.get("id");

            // Fetch translations from judge_blogposttranslation
            let trans_rows = sqlx::query(
                r#"
                SELECT lang, title, content, summary
                FROM judge_blogposttranslation
                WHERE blogpost_id = $1
                "#,
            )
            .bind(blog_id)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();

            let mut available_languages = Vec::new();
            let mut translations_map = serde_json::Map::new();
            let mut cur_trans: Option<serde_json::Value> = None;
            let mut fallback_trans: Option<serde_json::Value> = None;

            for tr in trans_rows {
                let l: String = tr.get("lang");
                available_languages.push(l.clone());
                let t_val = serde_json::json!({
                    "title": tr.get::<String, _>("title"),
                    "content": tr.get::<String, _>("content"),
                    "summary": tr.get::<String, _>("summary"),
                });
                if l == resolved_lang {
                    cur_trans = Some(t_val.clone());
                } else if fallback_trans.is_none() {
                    fallback_trans = Some(t_val.clone());
                }
                translations_map.insert(l, t_val);
            }

            if available_languages.is_empty() {
                available_languages = vec!["vi".into(), "en".into()];
            }

            let active = cur_trans.or(fallback_trans);
            let title = active.as_ref().and_then(|t| t.get("title")).and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| b.get::<String, _>("title"));
            let content = active.as_ref().and_then(|t| t.get("content")).and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| b.get::<String, _>("content"));
            let summary = active.as_ref().and_then(|t| t.get("summary")).and_then(|v| v.as_str()).unwrap_or("").to_string();

            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": blog_id,
                    "slug": b.get::<Option<String>, _>("slug").unwrap_or_else(|| blog_id.to_string()),
                    "title": title,
                    "content": content,
                    "summary": summary,
                    "is_pinned": b.get::<bool, _>("is_pinned"),
                    "created_at": b.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    "author": b.get::<String, _>("username"),
                    "lang": resolved_lang,
                    "available_languages": available_languages,
                    "translations": translations_map,
                }
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Blog post not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn save_blog_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, lang)): Path<(String, String)>,
    crate::error::AppJson(payload): crate::error::AppJson<BlogPostTranslationPayload>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let blog = sqlx::query("SELECT id, user_id FROM blogs WHERE slug = $1 OR id::text = $1")
        .bind(&slug)
        .fetch_optional(&pool)
        .await;

    let (blog_id, author_id) = match blog {
        Ok(Some(row)) => (row.get::<i32, _>("id"), row.get::<i32, _>("user_id")),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Blog post not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let can_edit = user.is_superuser
        || user.is_staff
        || user.has_perm("edit_all_post")
        || user.has_perm("change_blogpost")
        || (user.id == author_id);

    if !can_edit {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission denied to edit this blog post translation" })),
        )
            .into_response();
    }

    let title = match crate::utils::sanitize::reject_and_sanitize_title(
        payload.title.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let content = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.content.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let summary = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.summary.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let res = sqlx::query(
        r#"
        INSERT INTO judge_blogposttranslation (blogpost_id, lang, title, content, summary, updated_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        ON CONFLICT (blogpost_id, lang) DO UPDATE SET
            title = EXCLUDED.title,
            content = EXCLUDED.content,
            summary = EXCLUDED.summary,
            updated_at = NOW()
        "#,
    )
    .bind(blog_id)
    .bind(&lang_lower)
    .bind(&title)
    .bind(&content)
    .bind(&summary)
    .execute(&pool)
    .await;

    match res {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "message": "Blog post translation saved successfully",
            "lang": lang_lower
        }))
        .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn delete_blog_translation(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((slug, lang)): Path<(String, String)>,
) -> impl IntoResponse {
    let lang_lower = lang.trim().to_lowercase();
    if lang_lower != "vi" && lang_lower != "en" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid language. Allowed values: vi, en" })),
        )
            .into_response();
    }

    let blog = sqlx::query("SELECT id, user_id FROM blogs WHERE slug = $1 OR id::text = $1")
        .bind(&slug)
        .fetch_optional(&pool)
        .await;

    let (blog_id, author_id) = match blog {
        Ok(Some(row)) => (row.get::<i32, _>("id"), row.get::<i32, _>("user_id")),
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Blog post not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let can_edit = user.is_superuser
        || user.is_staff
        || user.has_perm("edit_all_post")
        || user.has_perm("change_blogpost")
        || (user.id == author_id);

    if !can_edit {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Permission denied to delete this blog post translation" })),
        )
            .into_response();
    }

    let _ = sqlx::query("DELETE FROM judge_blogposttranslation WHERE blogpost_id = $1 AND lang = $2")
        .bind(blog_id)
        .bind(&lang_lower)
        .execute(&pool)
        .await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Blog post translation deleted successfully"
    }))
    .into_response()
}

async fn create_blog(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<BlogPayload>,
) -> impl IntoResponse {
    if let Some(org_id) = payload.organization_id
        && !super::organizations::is_org_admin_user(&pool, org_id as i32, &user).await {
            return crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "Organization admin required to post org blog",
            )
            .into_response();
        }

    let clean_title = match crate::utils::sanitize::reject_and_sanitize_title(&payload.title) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let clean_content = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.content) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let is_pinned = payload.is_pinned.unwrap_or(false) && (user.is_staff || user.is_superuser);
    let slug = payload.slug.unwrap_or_else(|| {
        let clean: String = clean_title.to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let trimmed = clean.trim_matches('-');
        if trimmed.is_empty() {
            format!("post-{}", chrono::Utc::now().timestamp())
        } else {
            format!("{}-{}", trimmed, chrono::Utc::now().timestamp())
        }
    });

    let res = sqlx::query(
        r#"
        INSERT INTO blogs (user_id, slug, title, content, is_pinned, organization_id)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, slug, created_at
        "#,
    )
    .bind(user.id)
    .bind(&slug)
    .bind(&clean_title)
    .bind(&clean_content)
    .bind(is_pinned)
    .bind(payload.organization_id)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(row) => {
            let blog_id: i32 = row.get("id");
            let blog_slug: String = row.get("slug");
            let _ = sqlx::query(
                r#"
                INSERT INTO judge_blogposttranslation (blogpost_id, lang, title, content, summary)
                VALUES ($1, 'vi', $2, $3, $4)
                ON CONFLICT (blogpost_id, lang) DO NOTHING
                "#,
            )
            .bind(blog_id)
            .bind(&clean_title)
            .bind(&clean_content)
            .bind(&clean_title)
            .execute(&pool)
            .await;

            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "id": blog_id,
                    "slug": blog_slug,
                    "title": clean_title,
                    "author": user.username,
                })),
            )
                .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn update_blog(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<BlogPayload>,
) -> impl IntoResponse {
    let clean_title = match crate::utils::sanitize::reject_and_sanitize_title(&payload.title) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let clean_content = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.content) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let row = match sqlx::query("SELECT id, user_id FROM blogs WHERE slug = $1 OR id::text = $1")
        .bind(&id)
        .fetch_optional(&pool)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return crate::error::not_found("Blog post not found"),
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };
    let blog_id: i32 = row.get("id");
    let author_id: i32 = row.get("user_id");
    let can_edit = user.is_superuser
        || user.is_staff
        || user.has_perm("edit_all_post")
        || user.has_perm("change_blogpost")
        || user.id == author_id;
    if !can_edit {
        return crate::error::forbidden("Permission denied to edit this blog post");
    }

    match sqlx::query(
        "UPDATE blogs SET title = COALESCE(NULLIF($2, ''), title), content = $3 WHERE id = $1",
    )
    .bind(blog_id)
    .bind(&clean_title)
    .bind(&clean_content)
    .execute(&pool)
    .await
    {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "id": blog_id,
            "title": clean_title,
            "content": clean_content,
        }))
        .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// 9. Support Tickets
async fn list_tickets(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = if user.is_staff || user.is_superuser || user.has_perm("view_ticket") {
        sqlx::query(
            r#"
            SELECT t.id, t.title, t.status, t.created_at, u.username
            FROM tickets t
            JOIN users u ON t.user_id = u.id
            ORDER BY t.created_at DESC
            "#,
        )
        .fetch_all(&pool)
        .await
    } else {
        sqlx::query(
            r#"
            SELECT t.id, t.title, t.status, t.created_at, u.username
            FROM tickets t
            JOIN users u ON t.user_id = u.id
            WHERE t.user_id = $1
            ORDER BY t.created_at DESC
            "#,
        )
        .bind(user.id)
        .fetch_all(&pool)
        .await
    };

    match rows {
        Ok(tickets) => {
            let data: Vec<_> = tickets
                .into_iter()
                .map(|t| {
                    serde_json::json!({
                        "id": t.get::<i32, _>("id"),
                        "title": t.get::<String, _>("title"),
                        "status": t.get::<String, _>("status"),
                        "created_at": t.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                        "author": t.get::<String, _>("username"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn create_ticket(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<TicketPayload>,
) -> impl IntoResponse {
    let clean_title = match crate::utils::sanitize::reject_and_sanitize_title(&payload.title) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let clean_message = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.message) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let ticket_res = sqlx::query(
        "INSERT INTO tickets (user_id, title, status) VALUES ($1, $2, 'open') RETURNING id"
    )
    .bind(user.id)
    .bind(&clean_title)
    .fetch_one(&pool)
    .await;

    match ticket_res {
        Ok(row) => {
            let ticket_id: i32 = row.get("id");
            let _ = sqlx::query(
                "INSERT INTO ticket_messages (ticket_id, user_id, message) VALUES ($1, $2, $3)"
            )
            .bind(ticket_id)
            .bind(user.id)
            .bind(&clean_message)
            .execute(&pool)
            .await;

            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "ticket_id": ticket_id,
                    "title": clean_title,
                })),
            )
                .into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn get_ticket(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    let ticket = sqlx::query(
        "SELECT t.id, t.user_id, t.title, t.status, t.created_at, u.username FROM tickets t JOIN users u ON t.user_id = u.id WHERE t.id = $1"
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    match ticket {
        Ok(Some(t)) => {
            let ticket_user_id: i32 = t.get("user_id");
            if ticket_user_id != user.id && !user.is_staff && !user.is_superuser && !user.has_perm("view_ticket") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Access denied to ticket" })),
                )
                    .into_response();
            }

            let msg_rows = sqlx::query(
                r#"
                SELECT tm.id, tm.message, tm.created_at, u.username
                FROM ticket_messages tm
                JOIN users u ON tm.user_id = u.id
                WHERE tm.ticket_id = $1
                ORDER BY tm.created_at ASC
                "#,
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();

            let messages: Vec<_> = msg_rows
                .into_iter()
                .map(|m| {
                    serde_json::json!({
                        "id": m.get::<i32, _>("id"),
                        "message": m.get::<String, _>("message"),
                        "author": m.get::<String, _>("username"),
                        "created_at": m.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();

            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": t.get::<i32, _>("id"),
                    "title": t.get::<String, _>("title"),
                    "status": t.get::<String, _>("status"),
                    "author": t.get::<String, _>("username"),
                    "created_at": t.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    "messages": messages
                }
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Ticket not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn reply_ticket(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<TicketReplyPayload>,
) -> impl IntoResponse {
    let ticket = sqlx::query("SELECT user_id FROM tickets WHERE id = $1")
        .bind(id)
        .fetch_optional(&pool)
        .await;

    match ticket {
        Ok(Some(t)) => {
            let ticket_user_id: i32 = t.get("user_id");
            if ticket_user_id != user.id && !user.is_staff && !user.is_superuser && !user.has_perm("reply_ticket") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Access denied to reply to this ticket" })),
                )
                    .into_response();
            }

            let clean_msg = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.message) {
                Ok(v) => v,
                Err(err) => return err.into_response(),
            };
            let res = sqlx::query(
                "INSERT INTO ticket_messages (ticket_id, user_id, message) VALUES ($1, $2, $3)"
            )
            .bind(id)
            .bind(user.id)
            .bind(&clean_msg)
            .execute(&pool)
            .await;

            match res {
                Ok(_) => Json(serde_json::json!({
                    "status": "success",
                    "message": "Reply posted"
                }))
                .into_response(),
                Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response(),
            }
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Ticket not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// 10. URL Shortener
async fn create_short_url(
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<ShortenPayload>,
) -> axum::response::Response {
    let target_url = match crate::security::validate_safe_http_url(&payload.target_url, Some("/")).await {
        Ok(u) if !u.is_empty() => u,
        Ok(_) => return crate::error::sanitized_error(StatusCode::BAD_REQUEST, "Target URL is required").into_response(),
        Err(msg) => return crate::error::sanitized_error(StatusCode::BAD_REQUEST, msg).into_response(),
    };

    let code = format!("{:08x}", rand::random::<u32>());

    let res = sqlx::query("INSERT INTO short_urls (code, target_url) VALUES ($1, $2)")
        .bind(&code)
        .bind(&target_url)
        .execute(&pool)
        .await;

    match res {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "code": code,
            "short_url": format!("/s/{}", code),
            "target_url": target_url
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("Failed to create short URL: {}", e);
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to create short URL")
                .into_response()
        }
    }
}

async fn resolve_short_url(State(pool): State<PgPool>, Path(code): Path<String>) -> impl IntoResponse {
    let row = sqlx::query("SELECT target_url FROM short_urls WHERE code = $1")
        .bind(&code)
        .fetch_optional(&pool)
        .await;

    match row {
        Ok(Some(r)) => {
            let _ = sqlx::query("UPDATE short_urls SET clicks = clicks + 1 WHERE code = $1")
                .bind(&code)
                .execute(&pool)
                .await;
            Json(serde_json::json!({
                "status": "success",
                "target_url": r.get::<String, _>("target_url")
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Short URL not found" })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

// 11. Languages & Navbar
async fn list_languages(State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = sqlx::query(
        "SELECT id, key, name, short_name, common_name, ace_mode FROM languages ORDER BY id ASC"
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
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

async fn list_navbar(State(pool): State<PgPool>) -> impl IntoResponse {
    let rows = sqlx::query("SELECT key, label, path, order_num FROM navbar ORDER BY order_num ASC")
        .fetch_all(&pool)
        .await;

    match rows {
        Ok(items) => {
            let data: Vec<_> = items
                .into_iter()
                .map(|i| {
                    serde_json::json!({
                        "key": i.get::<String, _>("key"),
                        "label": i.get::<String, _>("label"),
                        "path": i.get::<String, _>("path"),
                        "order": i.get::<i32, _>("order_num"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}
