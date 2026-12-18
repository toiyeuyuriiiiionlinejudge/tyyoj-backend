//! Core public and authenticated REST v2 API routes (`/api/v2/*`): problems,
//! submissions, judge status, blogs, comments, tickets, users, and redirects.

use super::problem_meta::{
    FullProblemPayload, can_user_edit_problem, can_user_view_problem, create_full_problem,
    fetch_problem_roles, is_user_banned_from_problem, normalize_db_difficulty_rating,
    update_full_problem,
};
use crate::error::pagination_bounds;
use crate::permissions::{AuthUser, OptionalAuthUser};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tyyoj_shared::difficulty::{
    DIFFICULTY_BRACKETS, difficulty_bracket_label, difficulty_tier_opt, legacy_stars_to_rating,
    validate_difficulty_filter_bound,
};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PaginationQuery {
    pub group: Option<String>,
    pub practice: Option<bool>,
    pub page: Option<i64>,
    pub limit: Option<i64>,
    pub problem: Option<String>,
    pub user: Option<String>,
    pub language: Option<String>,
    pub lang: Option<String>,
    pub verdict: Option<String>,
    pub search: Option<String>,
    pub order_by: Option<String>,
    pub sort: Option<String>,
    pub order: Option<String>,
    pub progress_status: Option<String>,
    pub min_rating: Option<i32>,
    pub max_rating: Option<i32>,
    pub unrated: Option<bool>,
    pub difficulty: Option<i16>,
    pub problem_type: Option<String>,
    pub problem_group: Option<String>,
    pub tag: Option<String>,
    pub contest: Option<String>,
    pub tab: Option<String>,
    pub category: Option<String>,
}

impl PaginationQuery {
    /// Returns the explicit `sort` query parameter when non-empty, falling back to `order_by`.
    pub fn sort_param(&self) -> Option<&str> {
        self.sort
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(self.order_by.as_deref())
    }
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
        && let Ok(accept_str) = accept.to_str()
    {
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
    RatingAsc,
    RatingDesc,
    ProgressAsc,
    ProgressDesc,
}

impl ProblemSortOrder {
    /// Parses a problem list `sort` / `order_by` query parameter into a canonical sort variant.
    #[cfg(test)]
    pub fn parse(s: Option<&str>) -> Result<Self, &'static str> {
        Self::parse_with_order(s, None)
    }

    /// Parses problem list `sort` / `order_by` together with optional `order` (`asc` | `desc`).
    pub fn parse_with_order(s: Option<&str>, order: Option<&str>) -> Result<Self, &'static str> {
        let dir_desc = match order
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None => None,
            Some("asc") => Some(false),
            Some("desc") => Some(true),
            _ => return Err("Invalid order parameter. Allowed values: asc, desc"),
        };

        match s
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None => Ok(ProblemSortOrder::CodeAsc),
            Some("code") => Ok(if dir_desc == Some(true) {
                ProblemSortOrder::CodeDesc
            } else {
                ProblemSortOrder::CodeAsc
            }),
            Some("code_asc") => Ok(ProblemSortOrder::CodeAsc),
            Some("code_desc") => Ok(ProblemSortOrder::CodeDesc),
            Some("name") => Ok(if dir_desc == Some(true) {
                ProblemSortOrder::NameDesc
            } else {
                ProblemSortOrder::NameAsc
            }),
            Some("name_asc") => Ok(ProblemSortOrder::NameAsc),
            Some("name_desc") => Ok(ProblemSortOrder::NameDesc),
            Some("points") => Ok(if dir_desc == Some(true) {
                ProblemSortOrder::PointsDesc
            } else {
                ProblemSortOrder::PointsAsc
            }),
            Some("points_asc") => Ok(ProblemSortOrder::PointsAsc),
            Some("points_desc") => Ok(ProblemSortOrder::PointsDesc),
            Some("rating") | Some("difficulty") => Ok(if dir_desc == Some(true) {
                ProblemSortOrder::RatingDesc
            } else {
                ProblemSortOrder::RatingAsc
            }),
            Some("rating_asc") | Some("difficulty_asc") => Ok(ProblemSortOrder::RatingAsc),
            Some("rating_desc") | Some("difficulty_desc") => Ok(ProblemSortOrder::RatingDesc),
            Some("progress") => Ok(if dir_desc == Some(false) {
                ProblemSortOrder::ProgressAsc
            } else {
                ProblemSortOrder::ProgressDesc
            }),
            Some("progress_asc") => Ok(ProblemSortOrder::ProgressAsc),
            Some("progress_desc") => Ok(ProblemSortOrder::ProgressDesc),
            _ => Err(
                "Invalid sort parameter. Allowed values: code_asc, code_desc, name_asc, name_desc, points_asc, points_desc, rating_asc, rating_desc, progress_asc, progress_desc",
            ),
        }
    }

    /// Returns the canonical cache/SQL key representing this sort order.
    pub fn as_key(self) -> &'static str {
        match self {
            ProblemSortOrder::CodeAsc => "code_asc",
            ProblemSortOrder::CodeDesc => "code_desc",
            ProblemSortOrder::NameAsc => "name_asc",
            ProblemSortOrder::NameDesc => "name_desc",
            ProblemSortOrder::PointsAsc => "points_asc",
            ProblemSortOrder::PointsDesc => "points_desc",
            ProblemSortOrder::RatingAsc => "rating_asc",
            ProblemSortOrder::RatingDesc => "rating_desc",
            ProblemSortOrder::ProgressAsc => "progress_asc",
            ProblemSortOrder::ProgressDesc => "progress_desc",
        }
    }
}

/// Filter pill selector for authenticated users' problem solving progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemProgressFilter {
    All,
    Untried,
    Partial,
    Solved,
}

impl ProblemProgressFilter {
    /// Parses `progress_status` query parameter (`all` | `untried` | `partial` | `solved`).
    pub fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("all") => Ok(Self::All),
            Some("untried") => Ok(Self::Untried),
            Some("partial") | Some("in_progress") => Ok(Self::Partial),
            Some("solved") => Ok(Self::Solved),
            _ => Err(
                "Invalid progress_status parameter. Allowed values: all, untried, partial, solved",
            ),
        }
    }

    /// Canonical filter identifier used in SQL queries and cache keys.
    pub fn as_key(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Untried => "untried",
            Self::Partial => "partial",
            Self::Solved => "solved",
        }
    }
}

/// Resolves `(min_rating, max_rating)` problem directory filter bounds.
///
/// When both `min_rating` and `max_rating` are `None` and the deprecated
/// `difficulty` star parameter (`1..=5`) is present, maps it via
/// [`legacy_stars_to_rating`] to filter for that exact rating.
pub fn resolve_rating_filter(
    min_rating: Option<i32>,
    max_rating: Option<i32>,
    legacy_difficulty: Option<i16>,
) -> Result<(Option<i32>, Option<i32>), &'static str> {
    if min_rating.is_some() || max_rating.is_some() {
        if let Some(min_r) = min_rating {
            validate_difficulty_filter_bound(min_r)?;
        }
        if let Some(max_r) = max_rating {
            validate_difficulty_filter_bound(max_r)?;
        }
        return Ok((min_rating, max_rating));
    }
    if let Some(stars) = legacy_difficulty {
        let rating =
            legacy_stars_to_rating(stars).ok_or("Difficulty must be between 1 and 5 stars.")?;
        return Ok((Some(rating), Some(rating)));
    }
    Ok((None, None))
}

/// Generates a cryptographic 64-character lowercase hex public identifier for a submission.
pub fn generate_submission_public_id() -> String {
    let mut rng_bytes = [0u8; 32];
    rand::Rng::fill(&mut rand::thread_rng(), &mut rng_bytes);
    let uid = uuid::Uuid::new_v4();
    let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(uid.as_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(rng_bytes);
    tyyoj_shared::safety::encode_hex(&hasher.finalize())
}

/// Returns the canonical 7-character GitHub-style short hash prefix for `public_id`.
pub fn submission_short_id(public_id: &str) -> &str {
    public_id.get(..7).unwrap_or(public_id)
}

/// Outcome when resolving a submission URL/API key (numeric ID, 64-char hash, or prefix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveSubError {
    NotFound,
    AmbiguousPrefix,
}

/// Resolves a submission key (`id`, full 64-char hex `public_id`, or unique `>=7`-char hex prefix)
/// into its internal primary key `submissions.id`.
pub async fn resolve_submission_id(pool: &PgPool, raw_key: &str) -> Result<i32, ResolveSubError> {
    let key = raw_key.trim();
    if key.is_empty() {
        return Err(ResolveSubError::NotFound);
    }

    if key.len() == 64 && key.chars().all(|c| c.is_ascii_hexdigit()) {
        let lower = key.to_ascii_lowercase();
        let found = sqlx::query_scalar::<_, i32>("SELECT id FROM submissions WHERE public_id = $1")
            .bind(&lower)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
        return found.ok_or(ResolveSubError::NotFound);
    }

    if key.len() >= 7 && key.len() < 64 && key.chars().all(|c| c.is_ascii_hexdigit()) {
        let pattern = format!("{}%", key.to_ascii_lowercase());
        let rows = sqlx::query_scalar::<_, i32>(
            "SELECT id FROM submissions WHERE public_id LIKE $1 LIMIT 2",
        )
        .bind(&pattern)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        if rows.len() > 1 {
            return Err(ResolveSubError::AmbiguousPrefix);
        }
        if let Some(id) = rows.into_iter().next() {
            return Ok(id);
        }
    }

    if key.chars().all(|c| c.is_ascii_digit())
        && let Ok(num_id) = key.parse::<i32>()
        && num_id > 0
    {
        let found = sqlx::query_scalar::<_, i32>("SELECT id FROM submissions WHERE id = $1")
            .bind(num_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
        return found.ok_or(ResolveSubError::NotFound);
    }

    Err(ResolveSubError::NotFound)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LastSubmissionDto {
    id: i32,
    public_id: String,
    short_id: String,
    language: String,
    source_code: String,
    verdict: String,
    grading_phase: String,
    pretest_passed: Option<bool>,
    include_pretest_points: bool,
    submitted_at: chrono::DateTime<chrono::Utc>,
}

async fn fetch_user_last_submission(
    pool: &PgPool,
    user_id: i32,
    problem_id: i32,
    contest_id: Option<i32>,
) -> Option<LastSubmissionDto> {
    let row = sqlx::query(
        r#"
        SELECT id, public_id, language, source_code, verdict,
               grading_phase, pretest_passed, include_pretest_points,
               submitted_at
        FROM submissions
        WHERE user_id = $1 AND problem_id = $2 AND contest_id IS NOT DISTINCT FROM $3 AND pvp_match_id IS NULL AND submission_scope(problem_id,contest_id,user_id)
        ORDER BY submitted_at DESC, id DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .bind(problem_id).bind(contest_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()?;

    let public_id: String = row.get("public_id");
    let short_id = submission_short_id(&public_id).to_string();
    Some(LastSubmissionDto {
        id: row.get("id"),
        public_id,
        short_id,
        language: row.get("language"),
        source_code: row.get("source_code"),
        verdict: row.get("verdict"),
        grading_phase: row.get("grading_phase"),
        pretest_passed: row.get("pretest_passed"),
        include_pretest_points: row.get("include_pretest_points"),
        submitted_at: row.get("submitted_at"),
    })
}

pub(super) async fn fetch_problem_io_info(
    pool: &PgPool,
    problem_id: i32,
) -> (String, String, String) {
    let row = sqlx::query(
        "SELECT io_method, io_input_file, io_output_file FROM problem_data WHERE problem_id = $1",
    )
    .bind(problem_id as i64)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    match row {
        Some(r) => (
            r.get::<String, _>("io_method"),
            r.get::<String, _>("io_input_file"),
            r.get::<String, _>("io_output_file"),
        ),
        None => ("standard".to_string(), String::new(), String::new()),
    }
}

/// Aggregates solved-problem difficulty ratings into all canonical [`DIFFICULTY_BRACKETS`] keys.
pub fn build_rating_brackets<I: IntoIterator<Item = i32>>(
    ratings: I,
) -> serde_json::Map<String, serde_json::Value> {
    let mut counts: [i64; 8] = [0; 8];
    for rating in ratings {
        let label = difficulty_bracket_label(rating);
        if let Some(idx) = DIFFICULTY_BRACKETS.iter().position(|&b| b == label) {
            counts[idx] += 1;
        }
    }
    let mut brackets = serde_json::Map::new();
    for (idx, &label) in DIFFICULTY_BRACKETS.iter().enumerate() {
        brackets.insert(label.to_string(), serde_json::json!(counts[idx]));
    }
    brackets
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
            _ => Err(
                "Invalid sort parameter. Allowed values: points_desc, points_asc, rating_desc, rating_asc, username_asc, username_desc",
            ),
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

pub(super) async fn load_problem_samples(
    pool: &PgPool,
    problem_id: i32,
    _problem_code: &str,
    tc_vis: &str,
) -> Vec<ProblemSampleDto> {
    if tc_vis == "hidden" {
        return Vec::new();
    }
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
        } else if (tc_vis == "everyone" || tc_vis == "all") && fallbacks.len() < 2 {
            fallbacks.push(item);
        }
    }
    if !pretests.is_empty() {
        return pretests;
    }
    if (tc_vis == "everyone" || tc_vis == "all") && !fallbacks.is_empty() {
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
    let Ok(uid) = sqlx::query_scalar::<_, String>("SELECT uid FROM problems WHERE id=$1")
        .bind(problem_id)
        .fetch_one(pool)
        .await
    else {
        return Vec::new();
    };
    let Ok(prob_dir) = crate::problems::archive_parser::problem_dir_for(&uid) else {
        return Vec::new();
    };
    let has_pretest = archive_rows.iter().any(|r| r.get::<bool, _>("is_pretest"));
    let mut out_samples = Vec::new();
    for r in archive_rows {
        let is_pretest: bool = r.get("is_pretest");
        if has_pretest && !is_pretest {
            continue;
        }
        if !has_pretest && tc_vis != "everyone" && tc_vis != "all" {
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

/// Cached lightweight platform health summary shared between public `/api/v2/health` and Home SSR.
pub async fn fetch_public_health_summary(pool: &PgPool) -> serde_json::Value {
    let cache_key = "tyyoj:cache:health:pub";
    if let Some(hit) =
        crate::utils::redis_cache::cache_get_json::<serde_json::Value>(cache_key).await
    {
        return hit;
    }
    let (online_judges, configured_judges, online_ide_runners, configured_ide_runners) = tokio::join!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*)::bigint FROM judge_judge WHERE online = TRUE AND is_blocked = FALSE",
        )
        .fetch_one(pool),
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM judge_judge").fetch_one(pool),
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*)::bigint FROM ide_runners WHERE is_online = TRUE AND is_blocked = FALSE",
        )
        .fetch_one(pool),
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM ide_runners").fetch_one(pool),
    );
    let online_j = online_judges.unwrap_or(0);
    let total_j = configured_judges.unwrap_or(0);
    let online_r = online_ide_runners.unwrap_or(0);
    let total_r = configured_ide_runners.unwrap_or(0);
    let payload = serde_json::json!({
        "status": "ok",
        "online_judges": online_j,
        "configured_judges": total_j,
        "online_ide_runners": online_r,
        "configured_ide_runners": total_r,
    });
    crate::utils::redis_cache::cache_set_json_jittered(cache_key, &payload, 15, 5).await;
    payload
}

/// Public platform health check (`GET /api/health` and `GET /api/v2/health`)
/// probing PostgreSQL, Redis, active judges, managed Live IDE runners, and runtime environment.
async fn health_check(State(pool): State<PgPool>) -> impl IntoResponse {
    let (db_res, redis_ok) = tokio::join!(
        sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&pool),
        crate::utils::redis_cache::ping_redis(),
    );
    let db_ok = db_res.is_ok();
    let (online_judges, configured_judges, online_ide_runners, configured_ide_runners) = if db_ok {
        let (oj, cj, orun, crun) = tokio::join!(
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*)::bigint FROM judge_judge WHERE online = TRUE AND is_blocked = FALSE",
            )
            .fetch_one(&pool),
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM judge_judge")
                .fetch_one(&pool),
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*)::bigint FROM ide_runners WHERE is_online = TRUE AND is_blocked = FALSE",
            )
            .fetch_one(&pool),
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*)::bigint FROM ide_runners")
                .fetch_one(&pool),
        );
        (
            oj.unwrap_or(0),
            cj.unwrap_or(0),
            orun.unwrap_or(0),
            crun.unwrap_or(0),
        )
    } else {
        (0, 0, 0, 0)
    };

    let (effective_online_runners, ide_runner_state) = if online_ide_runners > 0 {
        (online_ide_runners, "up")
    } else if configured_ide_runners == 0 {
        if crate::ide_runner::has_explicit_legacy_runner_env()
            && crate::ide_runner::ping_ide_runner().await
        {
            (1, "up")
        } else {
            (0, "none")
        }
    } else {
        (0, "degraded")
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
            "ide_runner": ide_runner_state,
            "online_judges": online_judges,
            "configured_judges": configured_judges,
            "online_ide_runners": effective_online_runners,
            "configured_ide_runners": configured_ide_runners,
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
            _ => Err(
                "Invalid sort parameter. Allowed values: id_desc, id_asc, time_desc, memory_desc",
            ),
        }
    }
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct SubmitPayload {
    pub practice: Option<bool>,
    pub problem_uid: Option<String>,
    pub problem_code: String,
    pub language: String,
    pub source_code: String,
    pub contest_id: Option<i32>,
    pub contest_key: Option<String>,
    #[serde(default, rename = "async")]
    pub async_mode: bool,
    #[serde(skip)]
    pub pvp_match_id: Option<uuid::Uuid>,
}

/// Request payload for `POST /api/v2/problem/{code}/submit` (asynchronous live-judging default).
#[derive(Debug, Deserialize)]
pub struct ProblemSubmitPayload {
    pub practice: Option<bool>,
    pub problem_uid: Option<String>,
    pub language: String,
    pub source_code: String,
    pub contest_id: Option<i32>,
    pub contest_key: Option<String>,
    #[serde(default = "default_true_flag", rename = "async")]
    pub async_mode: bool,
}

/// Request payload for `POST /api/v2/contest/{key}/problem/{code}/submit` where
/// contest key and problem code come from the URL path.
#[derive(Debug, Deserialize)]
pub struct ContestSubmitPayload {
    pub contest_id: Option<i32>,
    pub problem_uid: Option<String>,
    pub language: String,
    pub source_code: String,
    #[serde(default = "default_true_flag", rename = "async")]
    pub async_mode: bool,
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
        .route("/login", post(super::auth_routes::login))
        .route("/register", post(super::auth_routes::register))
        .route(
            "/me",
            get(get_current_user)
                .patch(update_current_user)
                .put(update_current_user),
        )
        .route(
            "/me/profile",
            get(get_current_user)
                .put(update_current_user)
                .patch(update_current_user),
        )
        .route(
            "/auth/me",
            get(get_current_user)
                .patch(update_current_user)
                .put(update_current_user),
        )
        .route(
            "/user/settings",
            get(super::user_settings::get_user_settings)
                .patch(super::user_settings::update_user_settings)
                .put(super::user_settings::update_user_settings),
        )
        .route(
            "/user/priority-contest",
            put(super::contest_lock::update_priority_contest),
        )
        .route(
            "/user/active-contests-tracker",
            get(super::contest_lock::get_active_contests_tracker),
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
        .route("/browser-route", get(super::shortnames::browser_route))
        .route("/status", get(get_judge_status))
        .route("/judges", get(get_judge_status))
        .route("/problems", get(list_problems).post(create_problem))
        .route("/problem/{code}", get(get_problem).put(update_problem))
        .route(
            "/problem/{code}/my-last-submission",
            get(get_my_last_submission),
        )
        .route(
            "/problem/{code}/submission/{id}",
            get(get_problem_submission),
        )
        .route("/problem/{code}/submit", post(submit_problem))
        .route(
            "/problem/{code}/translations/{lang}",
            put(save_problem_translation).delete(delete_problem_translation),
        )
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
            "/contest-id/{id}/can-admin",
            get(super::contests::check_contest_id_can_admin),
        )
        .route(
            "/contest/{key}/anticheat",
            get(super::contests::get_contest_anticheat),
        )
        .route(
            "/contest/{key}/anticheat/flags/{flag_id}/dismiss",
            post(super::contests::dismiss_anticheat_flag),
        )
        .route(
            "/contest/{key}/anticheat/bans/{user_id}/unban",
            post(super::contests::unban_anticheat_user),
        )
        .route(
            "/contest/{key}/anticheat/bans/{user_id}",
            delete(super::contests::unban_anticheat_user),
        )
        .route(
            "/contest/{key}/anticheat/bans/{user_id}/ban",
            post(super::contests::manual_anticheat_ban),
        )
        .route(
            "/contest/{key}/rejudge",
            post(super::contests::rejudge_contest),
        )
        .route(
            "/contest/{key}/system-test",
            post(super::contests::run_contest_system_test),
        )
        .route(
            "/contest/{key}/system-test/status",
            get(super::contests::get_contest_system_test_status),
        )
        .route("/contest/{key}/problem/{code}", get(get_contest_problem))
        .route(
            "/contest/{key}/problem/{code}/submit",
            post(submit_contest_problem),
        )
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
            "/contest/{key}/export-statements",
            get(super::contests::export_contest_statements),
        )
        .route(
            "/contests/{key}/export-statements",
            get(super::contests::export_contest_statements),
        )
        .route(
            "/contest/{key}/submissions",
            get(super::contests::list_contest_submissions),
        )
        .route(
            "/contest/{key}/clarifications",
            get(super::contests::list_clarifications).post(super::contests::create_clarification),
        )
        .route(
            "/contest/{key}/clarifications/{id}/answer",
            post(super::contests::answer_clarification),
        )
        .route("/contest/{key}/leave", post(super::contests::leave_contest))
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
        .route(
            "/submissions",
            get(list_submissions).post(create_submission),
        )
        .route("/submission/submit", post(create_submission))
        .route("/submission/{id}", get(get_submission))
        .route("/submission/{id}/source", get(get_submission_source))
        .route(
            "/submission/{id}/rejudge",
            post(super::admin_routes::rejudge),
        )
        .route("/submission/{id}/abort", post(super::admin_routes::abort))
        // Daily Check-In & PvP Arena (1v1 Matchmaking, Room, Presence, Settlement, Leaderboard)
        .route("/checkin/status", get(super::pvp::get_checkin_status))
        .route("/checkin/claim", post(super::pvp::claim_daily_checkin))
        .route("/pvp/overview", get(super::pvp::get_pvp_overview))
        .route("/pvp/queue/join", post(super::pvp::join_pvp_queue))
        .route("/pvp/queue/leave", post(super::pvp::leave_pvp_queue))
        .route(
            "/pvp/ready-check/{id}/respond",
            post(super::pvp::respond_pvp_ready_check),
        )
        .route("/pvp/active", get(super::pvp::get_active_pvp_match))
        .route("/pvp/match/{id}", get(super::pvp::get_pvp_match_detail))
        .route(
            "/pvp/match/{id}/presence",
            post(super::pvp::update_pvp_presence),
        )
        .route("/pvp/match/{id}/submit", post(super::pvp::submit_pvp_match))
        .route(
            "/pvp/match/{id}/surrender",
            post(super::pvp::surrender_pvp_match),
        )
        .route("/pvp/history", get(super::pvp::get_pvp_history))
        .route("/pvp/leaderboard", get(super::pvp::get_pvp_leaderboard))
        .route(
            "/leaderboard/streaks",
            get(super::pvp::get_streak_leaderboard),
        )
        .route("/media/me", get(super::media::list_my_media))
        .route(
            "/media/me/upload",
            post(super::media::upload_my_media)
                .layer(axum::extract::DefaultBodyLimit::max(24 * 1024 * 1024)),
        )
        .route("/media/me/{id}", delete(super::media::delete_my_media))
        .route("/chat/bootstrap", get(super::chat::get_chat_bootstrap))
        .route(
            "/chat/contest/{key}/channel",
            get(super::chat::get_contest_chat_channel),
        )
        .route(
            "/chat/pvp/{match_id}/channel",
            get(super::chat::get_pvp_chat_channel),
        )
        .route("/chat/dm", post(super::chat::create_or_open_dm))
        .route(
            "/chat/channels/{channel_id}/messages",
            get(super::chat::list_channel_messages)
                .post(super::chat::send_channel_message)
                .layer(axum::extract::DefaultBodyLimit::max(24 * 1024 * 1024)),
        )
        .route(
            "/chat/channels/{channel_id}/read",
            post(super::chat::mark_channel_read),
        )
        .route(
            "/chat/channels/{channel_id}/typing",
            post(super::chat::send_channel_typing),
        )
        .route(
            "/chat/channels/access",
            get(super::chat::check_realtime_channel_access),
        )
        .route(
            "/chat/messages/{id}",
            put(super::chat::edit_chat_message).delete(super::chat::delete_chat_message),
        )
        .route(
            "/chat/messages/{id}/reactions",
            post(super::chat::toggle_chat_reaction),
        )
        .route(
            "/chat/messages/{id}/pin",
            post(super::chat::toggle_pin_chat_message),
        )
        .route(
            "/chat/privacy",
            get(super::chat::get_chat_privacy).put(super::chat::update_chat_privacy),
        )
        .route(
            "/chat/blocks",
            get(super::chat::list_chat_blocks).post(super::chat::create_chat_block),
        )
        .route(
            "/chat/blocks/{user_id}",
            delete(super::chat::delete_chat_block),
        )
        .route("/chat/presence", get(super::chat::get_chat_presence))
        .route("/chat/users/search", get(super::chat::search_chat_users))
        .route(
            "/organizations",
            get(super::organizations::list_organizations).post(create_organization),
        )
        .route(
            "/organization/{slug}",
            get(super::organizations::get_organization)
                .put(super::organizations::update_org_settings)
                .patch(super::organizations::update_org_settings),
        )
        .route(
            "/organization/{slug}/translations/{lang}",
            put(save_organization_translation).delete(delete_organization_translation),
        )
        .route(
            "/organization/{slug}/join",
            post(super::organizations::join_organization),
        )
        .route(
            "/organization/{slug}/leave",
            post(super::organizations::leave_organization),
        )
        .route(
            "/organization/{slug}/members",
            get(super::organizations::list_org_members),
        )
        .route(
            "/organization/{slug}/members/{username}",
            delete(super::organizations::remove_org_member),
        )
        .route(
            "/organization/{slug}/admins",
            get(super::organizations::list_org_admins).post(super::organizations::add_org_admin),
        )
        .route(
            "/organization/{slug}/admins/{username}",
            delete(super::organizations::remove_org_admin),
        )
        .route(
            "/organization/{slug}/billing",
            get(super::organizations::get_org_billing),
        )
        .route(
            "/organization/{slug}/problems",
            get(super::organizations::list_org_problems),
        )
        .route(
            "/organization/{slug}/contests",
            get(super::organizations::list_org_contests),
        )
        .route(
            "/organization/{slug}/submissions",
            get(super::organizations::list_org_submissions),
        )
        .route(
            "/organization/{slug}/blogs",
            get(super::organizations::list_org_blogs),
        )
        .route(
            "/organization/{slug}/requests",
            get(super::organizations::list_org_requests),
        )
        .route(
            "/organization/{slug}/requests/{req_id}/approve",
            post(super::organizations::approve_org_request),
        )
        .route(
            "/organization/{slug}/requests/{req_id}/reject",
            post(super::organizations::reject_org_request),
        )
        .route(
            "/organization/{slug}/join-requests",
            get(super::organizations::list_org_requests),
        )
        .route(
            "/organization/{slug}/join-requests/{req_id}/approve",
            post(super::organizations::approve_org_request),
        )
        .route(
            "/organization/{slug}/join-requests/{req_id}/reject",
            post(super::organizations::reject_org_request),
        )
        .route(
            "/organization/{slug}/settings",
            put(super::organizations::update_org_settings)
                .patch(super::organizations::update_org_settings),
        )
        .route(
            "/organization/{slug}/tags",
            get(super::organizations::list_org_tags)
                .post(super::organizations::create_org_tag)
                .delete(super::organizations::delete_org_tag_by_query),
        )
        .route(
            "/organization/{slug}/tags/{tag_id}",
            put(super::organizations::update_org_tag_by_id)
                .delete(super::organizations::delete_org_tag_by_id),
        )
        .route("/comments", get(list_comments).post(create_comment))
        .route("/comments/{id}", put(update_comment))
        .route("/comment/{id}", put(update_comment))
        .route(
            "/blogs",
            get(super::blog::list_blogs).post(super::blog::create_blog),
        )
        .route(
            "/blog",
            get(super::blog::list_blogs).post(super::blog::create_blog),
        )
        .route("/blog/meta", get(super::blog::get_blog_meta))
        .route(
            "/blog/authors-lookup",
            get(super::blog::lookup_blog_authors),
        )
        .route(
            "/blog-tags",
            get(super::blog::list_blog_tags).post(super::blog::create_blog_tag),
        )
        .route(
            "/blog/{id}",
            get(super::blog::get_blog_by_slug)
                .put(super::blog::update_blog)
                .delete(super::blog::delete_blog),
        )
        .route(
            "/blogs/{id}",
            get(super::blog::get_blog_by_slug)
                .put(super::blog::update_blog)
                .delete(super::blog::delete_blog),
        )
        .route(
            "/blog/{id}/comments",
            get(super::blog::list_blog_comments).post(super::blog::create_blog_comment),
        )
        .route(
            "/blogs/{id}/comments",
            get(super::blog::list_blog_comments).post(super::blog::create_blog_comment),
        )
        .route(
            "/blog/{id}/comments/{comment_id}",
            delete(super::blog::delete_blog_comment),
        )
        .route(
            "/blogs/{id}/comments/{comment_id}",
            delete(super::blog::delete_blog_comment),
        )
        .route(
            "/blog/{slug}/translations/{lang}",
            put(super::blog::save_blog_translation).delete(super::blog::delete_blog_translation),
        )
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
        .route(
            "/ide/cloud",
            get(super::ide_cloud::list_cloud_files)
                .post(super::ide_cloud::create_cloud_file)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route(
            "/ide/cloud/{id}",
            get(super::ide_cloud::get_cloud_file)
                .put(super::ide_cloud::update_cloud_file)
                .delete(super::ide_cloud::delete_cloud_file)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/uploads/init", post(super::uploads::init_chunked_upload))
        .route("/uploads/sessions", post(super::uploads::init_chunked_upload))
        .route(
            "/uploads/{upload_id}/chunk/{chunk_index}",
            axum::routing::put(super::uploads::upload_chunk_part)
                .layer(axum::extract::DefaultBodyLimit::max(20 * 1024 * 1024)),
        )
        .route(
            "/uploads/sessions/{upload_id}/chunks/{chunk_index}",
            axum::routing::put(super::uploads::upload_chunk_part)
                .layer(axum::extract::DefaultBodyLimit::max(20 * 1024 * 1024)),
        )
        .route(
            "/uploads/{upload_id}/complete",
            post(super::uploads::complete_chunked_upload),
        )
        .route(
            "/uploads/sessions/{upload_id}/finalize",
            post(super::uploads::complete_chunked_upload),
        )
        .route(
            "/uploads/{upload_id}",
            get(super::uploads::get_upload_session_status)
                .delete(super::uploads::cancel_chunked_upload),
        )
        .route(
            "/uploads/sessions/{upload_id}",
            get(super::uploads::get_upload_session_status)
                .delete(super::uploads::cancel_chunked_upload),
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

// 1. Current user & permissions
async fn get_current_user(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let settings = super::user_settings::fetch_owner_settings_data(&pool, user.id).await;
    let media_used_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(COALESCE(NULLIF(size_bytes, 0), file_size)), 0)::bigint FROM media_files WHERE COALESCE(owner_user_id, uploader_id::int) = $1",
    )
    .bind(user.id)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);
    let configured_verified_quota = super::media::get_verified_storage_quota_bytes(&pool).await;
    let smtp_verification_status = super::media::get_smtp_verification_status(&pool).await;
    let pvp_row = sqlx::query(
        r#"
        SELECT
            userid,
            is_verified,
            verified_at,
            COALESCE(verified_method, '') AS verified_method,
            storage_quota_bytes,
            COALESCE(chat_allow_dm, 'everyone') AS chat_allow_dm,
            chat_muted_until,
            COALESCE(chat_mute_reason, '') AS chat_mute_reason,
            pvp_points,
            pvp_wins,
            pvp_losses,
            pvp_draws,
            CASE
                WHEN last_checkin_date IS NOT NULL
                 AND last_checkin_date >= ((NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date - 1)
                THEN checkin_streak
                ELSE 0
            END AS live_checkin_streak,
            checkin_best_streak,
            COALESCE(last_checkin_date = (NOW() AT TIME ZONE 'Asia/Ho_Chi_Minh')::date, FALSE) AS checked_in_today,
            CASE
                WHEN pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW()
                THEN pvp_queue_ban_until
                ELSE NULL
            END AS active_queue_ban_until
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user.id)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();
    let (
        userid,
        is_verified,
        verified_at,
        verified_method,
        storage_quota_override,
        chat_allow_dm,
        chat_muted_until,
        chat_mute_reason,
        pvp_points,
        pvp_wins,
        pvp_losses,
        pvp_draws,
        checkin_streak,
        checkin_best_streak,
        checked_in_today,
        pvp_queue_ban_until,
    ) = match pvp_row {
        Some(r) => (
            r.get::<String, _>("userid"),
            r.get::<bool, _>("is_verified"),
            r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("verified_at"),
            r.get::<String, _>("verified_method"),
            r.get::<Option<i64>, _>("storage_quota_bytes"),
            r.get::<String, _>("chat_allow_dm"),
            r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("chat_muted_until"),
            r.get::<String, _>("chat_mute_reason"),
            r.get::<i32, _>("pvp_points"),
            r.get::<i32, _>("pvp_wins"),
            r.get::<i32, _>("pvp_losses"),
            r.get::<i32, _>("pvp_draws"),
            r.get::<i32, _>("live_checkin_streak"),
            r.get::<i32, _>("checkin_best_streak"),
            r.get::<bool, _>("checked_in_today"),
            r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("active_queue_ban_until"),
        ),
        None => (
            String::new(),
            user.is_verified,
            None,
            String::new(),
            user.storage_quota_bytes,
            user.chat_allow_dm.clone(),
            user.chat_muted_until,
            user.chat_mute_reason.clone(),
            0,
            0,
            0,
            0,
            0,
            0,
            false,
            None,
        ),
    };
    let checkin_enabled_raw: String = sqlx::query_scalar(
        "SELECT COALESCE((SELECT value FROM misc_config WHERE key = 'checkin_enabled'), 'true')",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or_else(|_| "true".to_string());
    let checkin_enabled = matches!(
        checkin_enabled_raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    );
    let effective_quota = super::media::effective_storage_quota_for_user(
        &user.admin_tier,
        storage_quota_override,
        user.media_quota_bytes,
        user.is_staff,
        user.is_superuser,
        is_verified,
        configured_verified_quota,
    );
    let perms: Vec<_> = user.permissions.into_iter().collect();
    let mut data = serde_json::json!({
        "id": user.id,
        "userid": userid,
        "username": user.username,
        "email": user.email,
        "first_name": settings.first_name,
        "last_name": settings.last_name,
        "display_name": settings.display_name_override,
        "display_name_override": settings.display_name_override,
        "rating": settings.rating,
        "school": settings.school,
        "website_url": settings.website_url,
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
        "ui_language": settings.language,
        "ace_theme": settings.ace_theme,
        "math_engine": settings.math_engine,
        "timezone": settings.timezone,
        "default_language": settings.default_language,
        "about": settings.about,
        "bio": settings.about,
        "avatar_url": settings.avatar_url,
        "background_url": settings.background_url,
        "background_opacity": settings.background_opacity,
        "background_blur": settings.background_blur,
        "custom_script": settings.custom_script,
        "custom_script_enabled": settings.custom_script_enabled,
        "holiday_effects_enabled": settings.holiday_effects_enabled,
        "priority_contest_id": settings.priority_contest_id,
        "current_organization_id": settings.current_organization_id,
        "permissions": perms,
    });
    if let Some(obj) = data.as_object_mut() {
        obj.insert("is_verified".into(), serde_json::json!(is_verified));
        obj.insert("verified_at".into(), serde_json::json!(verified_at));
        obj.insert("verified_method".into(), serde_json::json!(verified_method));
        obj.insert(
            "smtp_verification_status".into(),
            serde_json::json!(smtp_verification_status),
        );
        obj.insert(
            "storage_quota_bytes".into(),
            serde_json::json!(effective_quota),
        );
        obj.insert("chat_allow_dm".into(), serde_json::json!(chat_allow_dm));
        obj.insert(
            "chat_muted_until".into(),
            serde_json::json!(chat_muted_until),
        );
        obj.insert(
            "chat_mute_reason".into(),
            serde_json::json!(chat_mute_reason),
        );
        obj.insert("pvp_points".into(), serde_json::json!(pvp_points));
        obj.insert("pvp_wins".into(), serde_json::json!(pvp_wins));
        obj.insert("pvp_losses".into(), serde_json::json!(pvp_losses));
        obj.insert("pvp_draws".into(), serde_json::json!(pvp_draws));
        obj.insert("checkin_streak".into(), serde_json::json!(checkin_streak));
        obj.insert(
            "checkin_best_streak".into(),
            serde_json::json!(checkin_best_streak),
        );
        obj.insert(
            "checked_in_today".into(),
            serde_json::json!(checked_in_today),
        );
        obj.insert("checkin_enabled".into(), serde_json::json!(checkin_enabled));
        obj.insert(
            "pvp_queue_ban_until".into(),
            serde_json::json!(pvp_queue_ban_until),
        );
    }
    Json(serde_json::json!({
        "status": "success",
        "data": data,
    }))
    .into_response()
}

async fn update_current_user(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<
        super::user_settings::UserSettingsPayload,
    >,
) -> impl IntoResponse {
    if let Err(resp) =
        super::user_settings::apply_user_settings_update(&pool, user.id, &payload).await
    {
        return *resp;
    }
    get_current_user(user, State(pool)).await.into_response()
}

/// Cached public rankings loader shared between `/api/v2/rankings` and SSR hydration.
pub async fn fetch_public_rankings_cached(
    pool: &PgPool,
    tab: &str,
    sort: UserSortOrder,
    page: i64,
    limit: i64,
    search_raw: Option<&str>,
) -> Option<serde_json::Value> {
    let offset = (page - 1).saturating_mul(limit);
    if tab == "pvp" || tab == "streak" {
        let cache_key = format!(
            "{}tab:{}:{}:{}:{}",
            crate::utils::redis_cache::RANKS_CACHE_PREFIX,
            tab,
            page,
            limit,
            crate::utils::redis_cache::sha256_hex(search_raw.unwrap_or(""))
        );
        let search_owned = search_raw.unwrap_or("").to_string();
        return crate::utils::redis_cache::coalesce_cached(&cache_key, || async move {
            let res = if tab == "pvp" {
                super::pvp::fetch_pvp_leaderboard_payload(pool, limit, offset, &search_owned).await
            } else {
                super::pvp::fetch_streak_leaderboard_payload(pool, limit, offset, &search_owned)
                    .await
            };
            Some((
                serde_json::json!({
                    "status": "success",
                    "tab": tab,
                    "data": res.items,
                    "page": page,
                    "limit": limit,
                    "total": res.total,
                    "has_next": res.has_next,
                }),
                15,
                5,
            ))
        })
        .await;
    }

    let fetch_limit = limit + 1;
    let search_pattern = search_raw.map(|s| format!("%{}%", escape_like_pattern(s)));
    let cache_key = format!(
        "{}{}:{}:{}:{}",
        crate::utils::redis_cache::RANKS_CACHE_PREFIX,
        sort.as_key(),
        page,
        limit,
        crate::utils::redis_cache::sha256_hex(search_raw.unwrap_or(""))
    );
    let search_ref = &search_pattern;
    crate::utils::redis_cache::coalesce_cached(&cache_key, || async move {
        let rows = match sort {
            UserSortOrder::PointsDesc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.userid, u.username, u.email, u.is_staff, u.is_verified, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE u.is_active = TRUE
                      AND u.is_banned = FALSE
                      AND COALESCE(p.is_unlisted, FALSE) = FALSE
                      AND ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.points DESC NULLS LAST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool).await
            }
            UserSortOrder::PointsAsc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.userid, u.username, u.email, u.is_staff, u.is_verified, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE u.is_active = TRUE
                      AND u.is_banned = FALSE
                      AND COALESCE(p.is_unlisted, FALSE) = FALSE
                      AND ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.points ASC NULLS FIRST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool).await
            }
            UserSortOrder::RatingDesc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.userid, u.username, u.email, u.is_staff, u.is_verified, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE u.is_active = TRUE
                      AND u.is_banned = FALSE
                      AND COALESCE(p.is_unlisted, FALSE) = FALSE
                      AND ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.rating DESC NULLS LAST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool).await
            }
            UserSortOrder::RatingAsc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.userid, u.username, u.email, u.is_staff, u.is_verified, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE u.is_active = TRUE
                      AND u.is_banned = FALSE
                      AND COALESCE(p.is_unlisted, FALSE) = FALSE
                      AND ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY p.rating ASC NULLS FIRST, u.id ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool).await
            }
            UserSortOrder::UsernameAsc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.userid, u.username, u.email, u.is_staff, u.is_verified, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE u.is_active = TRUE
                      AND u.is_banned = FALSE
                      AND COALESCE(p.is_unlisted, FALSE) = FALSE
                      AND ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY u.username ASC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool).await
            }
            UserSortOrder::UsernameDesc => {
                sqlx::query(
                    r#"
                    SELECT u.id, u.userid, u.username, u.email, u.is_staff, u.is_verified, p.display_rank, p.points, p.rating,
                           COALESCE(p.avatar_url, '') AS avatar_url
                    FROM users u
                    LEFT JOIN profiles p ON u.id = p.user_id
                    WHERE u.is_active = TRUE
                      AND u.is_banned = FALSE
                      AND COALESCE(p.is_unlisted, FALSE) = FALSE
                      AND ($1::text IS NULL OR u.username ILIKE $1 ESCAPE '\')
                    ORDER BY u.username DESC
                    LIMIT $2 OFFSET $3
                    "#,
                )
                .bind(search_ref.as_deref()).bind(fetch_limit).bind(offset)
                .fetch_all(pool).await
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
                            "userid": u.get::<String, _>("userid"),
                            "username": u.get::<String, _>("username"),
                            "display_rank": u.get::<Option<String>, _>("display_rank").unwrap_or_else(|| "user".into()),
                            "points": u.get::<Option<f64>, _>("points").unwrap_or(0.0),
                            "rating": u.get::<Option<i32>, _>("rating").unwrap_or(0),
                            "avatar_url": u.get::<Option<String>, _>("avatar_url").unwrap_or_default(),
                            "is_staff": u.get::<bool, _>("is_staff"),
                            "is_verified": u.get::<bool, _>("is_verified"),
                        })
                    })
                    .collect();
                Some((
                    serde_json::json!({
                        "status": "success",
                        "tab": "overall",
                        "data": data,
                        "page": page,
                        "limit": limit,
                        "has_next": has_next,
                    }),
                    20,
                    10,
                ))
            }
            Err(_) => None,
        }
    })
    .await
}

// 2. Users
async fn list_users(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let raw_tab = params
        .tab
        .as_deref()
        .or(params.category.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let tab = match raw_tab.as_deref() {
        None | Some("overall") | Some("all") => "overall",
        Some("pvp") => "pvp",
        Some("streak") | Some("streaks") => "streak",
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "Invalid tab parameter. Allowed values: overall, pvp, streak"
                })),
            )
                .into_response();
        }
    };

    let (page, limit, _offset) = pagination_bounds(params.page, params.limit, 50, 100);
    let search_raw = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let sort = if tab == "overall" {
        match UserSortOrder::parse(params.sort_param()) {
            Ok(s) => s,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": err })),
                )
                    .into_response();
            }
        }
    } else {
        UserSortOrder::PointsDesc
    };

    match fetch_public_rankings_cached(&pool, tab, sort, page, limit, search_raw).await {
        Some(body) => crate::utils::http_cache::json_with_etag(
            &headers,
            "public, max-age=15, stale-while-revalidate=30",
            &body,
        ),
        None => crate::error::sanitized_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to query rankings",
        )
        .into_response(),
    }
}

async fn get_user(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    let is_hex_uid = super::entity_lookup::is_hex64_ident(&username);
    let user_row = sqlx::query(
        r#"
        SELECT u.id, u.userid, u.username, u.first_name, u.last_name, u.is_staff, u.is_superuser,
               u.is_verified, u.verified_at, COALESCE(u.verified_method, '') AS verified_method,
               u.is_active, u.is_banned, u.date_joined,
               p.display_rank, p.display_name_override, p.badges, p.display_badge,
               p.points, p.performance_points, p.rating, p.about, p.site_theme, p.language,
               COALESCE(p.timezone, 'Asia/Ho_Chi_Minh') AS timezone,
               COALESCE(p.school, '') AS school,
               COALESCE(p.website_url, '') AS website_url,
               COALESCE(p.avatar_url, '') AS avatar_url,
               COALESCE(p.is_unlisted, FALSE) AS is_unlisted
        FROM users u
        LEFT JOIN profiles p ON u.id = p.user_id
        WHERE u.username = $1 OR ($2 AND u.userid = $1)
        "#,
    )
    .bind(&username)
    .bind(is_hex_uid)
    .fetch_optional(&pool)
    .await;

    let u = match user_row {
        Ok(Some(row)) => row,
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

    let target_user_id = u.get::<i32, _>("id");
    let is_active = u.get::<bool, _>("is_active");
    let is_banned = u.get::<bool, _>("is_banned");
    let viewer = auth.0.as_ref();
    let is_self = viewer.is_some_and(|cu| cu.id == target_user_id);
    let viewer_is_user_admin = viewer.is_some_and(|cu| {
        cu.is_superuser
            || cu.admin_tier == "owner"
            || cu.admin_tier == "super_admin"
            || cu.has_perm("view_user")
    });

    if (!is_active || is_banned) && !is_self && !viewer_is_user_admin {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found" })),
        )
            .into_response();
    }

    let viewer_id = viewer.map(|cu| cu.id).unwrap_or(-1);
    let can_see_all_problems = viewer.is_some_and(|cu| {
        cu.is_superuser
            || cu.admin_tier == "owner"
            || cu.admin_tier == "super_admin"
            || cu.has_perm("see_private_problem")
            || cu.has_perm("edit_all_problem")
    });
    let can_see_all_subs = viewer.is_some_and(|cu| {
        cu.is_superuser
            || cu.admin_tier == "owner"
            || cu.admin_tier == "super_admin"
            || cu.has_perm("view_all_submission")
    });

    // Solved problems: only expose problems visible to the caller (never leak private/org/future drafts)
    let solved_rows = sqlx::query(
        r#"
        SELECT DISTINCT p.code, p.name, p.difficulty_rating
        FROM submissions s
        JOIN problems p ON s.problem_id = p.id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        WHERE s.user_id = $1 AND ($3 OR submission_scope(p.id,s.contest_id,$5::int))
          AND s.verdict = 'AC'
          AND COALESCE(s.grading_phase, 'full') = 'full'
          AND NOT (
              $3 = FALSE
              AND NOT $4
              AND s.contest_id IS NOT NULL
              AND c.frozen_last_minutes IS NOT NULL
              AND c.frozen_last_minutes > 0
              AND NOW() >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
              AND NOW() < c.end_time
              AND s.submitted_at >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
          )
          AND (
              $2 = TRUE
              OR $4 = TRUE
              OR (p.is_public = TRUE AND p.is_organization_private = FALSE AND p.publish_date <= NOW())
              OR ($5 > 0 AND (
                  p.author_id = $5
                  OR EXISTS(SELECT 1 FROM problem_authors pa WHERE pa.problem_id = p.id AND pa.user_id = $5)
                  OR EXISTS(SELECT 1 FROM problem_curators pc WHERE pc.problem_id = p.id AND pc.user_id = $5)
                  OR (p.is_organization_private = TRUE AND p.organization_id IS NOT NULL AND EXISTS(
                      SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $5
                  ))
              ))
          )
        ORDER BY p.code ASC
        "#,
    )
    .bind(target_user_id)
    .bind(can_see_all_problems)
    .bind(can_see_all_subs)
    .bind(is_self)
    .bind(viewer_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let mut solved_ratings = Vec::with_capacity(solved_rows.len());
    let solved_problems: Vec<serde_json::Value> = solved_rows
        .into_iter()
        .map(|r| {
            let rating = normalize_db_difficulty_rating(r.get("difficulty_rating"));
            if let Some(rv) = rating {
                solved_ratings.push(rv);
            }
            serde_json::json!({
                "code": r.get::<String, _>("code"),
                "name": r.get::<String, _>("name"),
                "difficulty_rating": rating,
                "difficulty_tier": difficulty_tier_opt(rating),
            })
        })
        .collect();
    let rating_brackets = build_rating_brackets(solved_ratings);
    let problem_count = solved_problems.len() as i64;

    // Recent submissions (up to 10, visibility-filtered and freeze-masked)
    let sub_rows = sqlx::query(
        r#"
        SELECT s.id, s.public_id, p.code AS problem_code, p.name AS problem_title,
               CASE WHEN (
                   $3 = FALSE
                   AND NOT $4
                   AND s.contest_id IS NOT NULL
                   AND c.frozen_last_minutes IS NOT NULL
                   AND c.frozen_last_minutes > 0
                   AND NOW() >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
                   AND NOW() < c.end_time
                   AND s.submitted_at >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
               ) THEN '?' ELSE s.verdict END AS verdict,
               CASE WHEN (
                   $3 = FALSE
                   AND NOT $4
                   AND s.contest_id IS NOT NULL
                   AND c.frozen_last_minutes IS NOT NULL
                   AND c.frozen_last_minutes > 0
                   AND NOW() >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
                   AND NOW() < c.end_time
                   AND s.submitted_at >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
               ) THEN 0.0 ELSE s.points END AS score,
               CASE WHEN (
                   $3 = FALSE
                   AND NOT $4
                   AND s.contest_id IS NOT NULL
                   AND c.frozen_last_minutes IS NOT NULL
                   AND c.frozen_last_minutes > 0
                   AND NOW() >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
                   AND NOW() < c.end_time
                   AND s.submitted_at >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
               ) THEN 0.0 ELSE s.time_taken END AS time_ms,
               CASE WHEN (
                   $3 = FALSE
                   AND NOT $4
                   AND s.contest_id IS NOT NULL
                   AND c.frozen_last_minutes IS NOT NULL
                   AND c.frozen_last_minutes > 0
                   AND NOW() >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
                   AND NOW() < c.end_time
                   AND s.submitted_at >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
               ) THEN 0 ELSE s.memory_taken END AS memory_kb,
               s.language, s.grading_phase, s.include_pretest_points, s.is_virtual,
               CASE WHEN (
                   $3 = FALSE
                   AND NOT $4
                   AND s.contest_id IS NOT NULL
                   AND c.frozen_last_minutes IS NOT NULL
                   AND c.frozen_last_minutes > 0
                   AND NOW() >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
                   AND NOW() < c.end_time
                   AND s.submitted_at >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
               ) THEN NULL::boolean ELSE s.pretest_passed END AS pretest_passed,
               s.submitted_at AS created_at
        FROM submissions s
        JOIN problems p ON s.problem_id = p.id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        WHERE s.user_id = $1 AND ($3 OR submission_scope(p.id,s.contest_id,$5::int))
          AND (
              $2 = TRUE
              OR $3 = TRUE
              OR $4 = TRUE
              OR (p.is_public = TRUE AND p.is_organization_private = FALSE AND p.publish_date <= NOW())
              OR ($5 > 0 AND (
                  p.author_id = $5
                  OR EXISTS(SELECT 1 FROM problem_authors pa WHERE pa.problem_id = p.id AND pa.user_id = $5)
                  OR EXISTS(SELECT 1 FROM problem_curators pc WHERE pc.problem_id = p.id AND pc.user_id = $5)
                  OR (p.is_organization_private = TRUE AND p.organization_id IS NOT NULL AND EXISTS(
                      SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $5
                  ))
              ))
          )
        ORDER BY s.id DESC
        LIMIT 10
        "#,
    )
    .bind(target_user_id)
    .bind(can_see_all_problems)
    .bind(can_see_all_subs)
    .bind(is_self)
    .bind(viewer_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let recent_submissions: Vec<_> = sub_rows
        .into_iter()
        .map(|s| {
            let public_id: String = s.get("public_id");
            let short_id = submission_short_id(&public_id).to_string();
            serde_json::json!({
                "id": s.get::<i32, _>("id"),
                "public_id": public_id,
                "short_id": short_id,
                "problem": s.get::<String, _>("problem_code"),
                "problem_code": s.get::<String, _>("problem_code"),
                "problem_title": s.get::<String, _>("problem_title"),
                "verdict": s.get::<String, _>("verdict"),
                "grading_phase": s.get::<String, _>("grading_phase"),
                "pretest_passed": s.get::<Option<bool>, _>("pretest_passed"),
                "include_pretest_points": s.get::<bool, _>("include_pretest_points"),
                "is_virtual": s.get::<bool, _>("is_virtual"),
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
    let perf_points = u
        .get::<Option<f64>, _>("performance_points")
        .unwrap_or(points);
    let (pvp_stats, checkin_stats) =
        super::pvp::fetch_profile_pvp_and_checkin_stats(&pool, target_user_id).await;

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "id": target_user_id,
            "userid": u.get::<String, _>("userid"),
            "username": u.get::<String, _>("username"),
            "first_name": u.get::<Option<String>, _>("first_name").unwrap_or_default(),
            "last_name": u.get::<Option<String>, _>("last_name").unwrap_or_default(),
            "display_rank": u.get::<Option<String>, _>("display_rank").unwrap_or_else(|| "user".into()),
            "display_name": u.get::<Option<String>, _>("display_name_override").unwrap_or_default(),
            "display_name_override": u.get::<Option<String>, _>("display_name_override").unwrap_or_default(),
            "display_badge": u.get::<Option<String>, _>("display_badge").unwrap_or_default(),
            "school": u.get::<Option<String>, _>("school").unwrap_or_default(),
            "website_url": u.get::<Option<String>, _>("website_url").unwrap_or_default(),
            "timezone": u.get::<Option<String>, _>("timezone").unwrap_or_else(|| "Asia/Ho_Chi_Minh".into()),
            "points": points,
            "performance_points": perf_points,
            "rating": u.get::<Option<i32>, _>("rating").unwrap_or(0),
            "problem_count": problem_count,
            "about": u.get::<Option<String>, _>("about").unwrap_or_default(),
            "bio": u.get::<Option<String>, _>("about").unwrap_or_default(),
            "avatar_url": u.get::<Option<String>, _>("avatar_url").unwrap_or_default(),
            "site_theme": u.get::<Option<String>, _>("site_theme").unwrap_or_else(|| "system".into()),
            "language": u.get::<Option<String>, _>("language").unwrap_or_else(|| "vi".into()),
            "ui_language": u.get::<Option<String>, _>("language").unwrap_or_else(|| "vi".into()),
            "date_joined": u.get::<chrono::DateTime<chrono::Utc>, _>("date_joined"),
            "organizations": organizations,
            "badges": u.get::<Option<Vec<String>>, _>("badges").unwrap_or_default(),
            "rating_history": Vec::<serde_json::Value>::new(),
            "rating_brackets": serde_json::Value::Object(rating_brackets),
            "is_verified": u.get::<bool, _>("is_verified"),
            "verified_at": u.get::<Option<chrono::DateTime<chrono::Utc>>, _>("verified_at"),
            "verified_method": u.get::<String, _>("verified_method"),
            "solved_problems": solved_problems,
            "submissions": recent_submissions,
            "pvp_stats": pvp_stats,
            "checkin_stats": checkin_stats,
        }
    }))
    .into_response()
}

async fn get_judge_status(auth: OptionalAuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let is_priv_admin = auth.0.as_ref().is_some_and(|u| {
        u.is_superuser || matches!(u.admin_tier.as_str(), "owner" | "super_admin")
    });

    if is_priv_admin {
        super::judge_watchdog::reconcile_online_judge_crash_states(&pool).await;
    }

    let rows = sqlx::query(
        r#"
        SELECT id, name, is_blocked, online, start_time, ping_ms, load, description,
               storage_roots, grading_slots, languages,
               auto_start, container_name, auto_start_disabled_by_crash,
               last_auto_start_at, last_crash_at, last_crash_reason, last_crash_error_id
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
                    let name: String = j.get("name");
                    let online: bool = j.get("online");
                    if is_priv_admin {
                        let cname: String = j.get("container_name");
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
                            "online": online,
                            "ping_ms": j.get::<f64, _>("ping_ms"),
                            "load": j.get::<f64, _>("load"),
                            "start_time": j.get::<Option<chrono::DateTime<chrono::Utc>>, _>("start_time"),
                            "is_blocked": j.get::<bool, _>("is_blocked"),
                            "description": j.get::<String, _>("description"),
                            "storage_roots": j.get::<String, _>("storage_roots"),
                            "grading_slots": j.get::<i32, _>("grading_slots"),
                            "languages": j.get::<serde_json::Value, _>("languages"),
                            "auto_start": j.get::<bool, _>("auto_start"),
                            "container_name": cname,
                            "effective_container_name": effective,
                            "auto_start_disabled_by_crash": disabled_by_crash,
                            "last_auto_start_at": j.get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_auto_start_at"),
                            "last_crash_at": last_crash_at,
                            "last_crash_reason": last_crash_reason,
                            "last_crash_error_id": last_crash_error_id,
                        })
                    } else {
                        // Strict role-based redaction for regular users & guests:
                        // ONLY name, online status, supported languages
                        serde_json::json!({
                            "name": name,
                            "online": j.get::<bool, _>("online"),
                            "languages": j.get::<serde_json::Value, _>("languages"),
                        })
                    }
                })
                .collect();

            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

fn round_clean_score(score: f64) -> f64 {
    let rounded = (score * 1_000_000.0).round() / 1_000_000.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn map_problem_list_row(p: &sqlx::postgres::PgRow, include_progress: bool) -> serde_json::Value {
    let difficulty_rating = normalize_db_difficulty_rating(p.get("difficulty_rating"));
    let (user_best_score, user_is_solved, user_has_attempted, user_best_submission_id) =
        if include_progress {
            let raw_score: f64 = p.get("user_best_score");
            let solved: bool = p.get("user_is_solved");
            let attempted: bool = p.get("user_has_attempted");
            let best_sub: Option<String> = p.get("user_best_submission_id");
            (
                Some(round_clean_score(raw_score)),
                solved,
                attempted,
                best_sub,
            )
        } else {
            (None, false, false, None)
        };
    let prob_uid: String = p.get("uid");
    serde_json::json!({
        "uid": prob_uid,
        "problemid": prob_uid,
        "code": p.get::<String, _>("code"),
        "name": p.get::<String, _>("name"),
        "points": p.get::<i32, _>("points"),
        "time_limit": p.get::<f64, _>("time_limit"),
        "memory_limit": p.get::<i32, _>("memory_limit"),
        "is_public": p.get::<bool, _>("is_public"),
        "is_organization_private": p.get::<bool, _>("is_organization_private"),
        "difficulty_rating": difficulty_rating,
        "difficulty_tier": difficulty_tier_opt(difficulty_rating),
        "problem_group": p.get::<String, _>("problem_group"),
        "problem_types": p.get::<Vec<String>, _>("problem_types"),
        "problem_tags": p.get::<Vec<String>, _>("problem_tags"),
        "authors": p.get::<Vec<String>, _>("authors"),
        "user_best_score": user_best_score,
        "user_is_solved": user_is_solved,
        "user_has_attempted": user_has_attempted,
        "user_best_submission_id": user_best_submission_id,
    })
}

struct ProblemCountsFilter<'a> {
    resolved_lang: &'a str,
    can_see_private: bool,
    user_id: i32,
    search_pattern: Option<&'a str>,
    min_rating: Option<i32>,
    max_rating: Option<i32>,
    unrated_only: bool,
    filter_type: Option<&'a str>,
    filter_group: Option<&'a str>,
    filter_tag: Option<&'a str>,
    progress_status: &'a str,
}

async fn fetch_problem_counts_summary(
    pool: &PgPool,
    filter: &ProblemCountsFilter<'_>,
) -> serde_json::Value {
    let row = sqlx::query(
        r#"
        WITH ranked_subs AS (
            SELECT
                s.problem_id,
                s.public_id,
                s.verdict,
                LEAST(
                    GREATEST(s.points, 0.0),
                    CASE
                        WHEN p2.points > 0 THEN p2.points::double precision
                        ELSE GREATEST(s.points, 0.0)
                    END
                ) AS eff_points,
                s.submitted_at,
                s.id
            FROM submissions s
            JOIN problems p2 ON p2.id = s.problem_id
            WHERE $3 > 0
              AND $11 <> 'all'
              AND s.user_id = $3 AND submission_scope(s.problem_id,s.contest_id,$3::int)
              AND COALESCE(s.grading_phase, 'full') = 'full'
              AND s.verdict NOT IN ('QU', 'P', 'D')
        ),
        user_ac AS (
            SELECT problem_id, TRUE AS has_ac
            FROM ranked_subs
            WHERE verdict = 'AC'
            GROUP BY problem_id
        ),
        user_best AS (
            SELECT DISTINCT ON (problem_id)
                problem_id,
                eff_points AS best_score,
                public_id AS best_submission_id
            FROM ranked_subs
            ORDER BY
                problem_id,
                eff_points DESC,
                (CASE WHEN verdict = 'AC' THEN 1 ELSE 0 END) DESC,
                submitted_at DESC,
                id DESC
        )
        SELECT
            COUNT(*) FILTER (WHERE p.difficulty_rating IS NULL)::bigint AS unrated_cnt,
            COUNT(*) FILTER (WHERE p.difficulty_rating IS NOT NULL AND p.difficulty_rating <= 1199)::bigint AS intro_cnt,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 1200 AND 1599)::bigint AS core_cnt,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 1600 AND 2099)::bigint AS olympiad_cnt,
            COUNT(*) FILTER (WHERE p.difficulty_rating >= 2100)::bigint AS peak_cnt,
            COUNT(*) FILTER (WHERE p.difficulty_rating IS NOT NULL AND p.difficulty_rating < 1000)::bigint AS b_lt_1000,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 1000 AND 1199)::bigint AS b_1000_1199,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 1200 AND 1399)::bigint AS b_1200_1399,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 1400 AND 1599)::bigint AS b_1400_1599,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 1600 AND 1899)::bigint AS b_1600_1899,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 1900 AND 2099)::bigint AS b_1900_2099,
            COUNT(*) FILTER (WHERE p.difficulty_rating BETWEEN 2100 AND 2399)::bigint AS b_2100_2399,
            COUNT(*) FILTER (WHERE p.difficulty_rating >= 2400)::bigint AS b_2400_plus,
            COUNT(*) FILTER (WHERE
                ($4::text IS NULL OR p.code ILIKE $4 ESCAPE '\' OR COALESCE(pt.name, p.name) ILIKE $4 ESCAPE '\')
                AND ($5::int IS NULL OR (p.difficulty_rating IS NOT NULL AND p.difficulty_rating >= $5))
                AND ($6::int IS NULL OR (p.difficulty_rating IS NOT NULL AND p.difficulty_rating <= $6))
                AND ($10::bool IS FALSE OR p.difficulty_rating IS NULL)
                AND ($7::text IS NULL OR $7 = ANY(p.problem_types))
                AND ($8::text IS NULL OR p.problem_group = $8)
                AND ($9::text IS NULL OR $9 = ANY(p.problem_tags))
                AND (
                    $11 = 'all'
                    OR ($3 <= 0 AND $11 = 'untried')
                    OR ($3 > 0 AND (
                        ($11 = 'untried'
                            AND ub.best_submission_id IS NULL
                            AND NOT (COALESCE(uac.has_ac, FALSE) OR (p.points > 0 AND COALESCE(ub.best_score, 0.0) + 1e-9 >= p.points::double precision)))
                        OR ($11 = 'partial'
                            AND ub.best_submission_id IS NOT NULL
                            AND NOT (COALESCE(uac.has_ac, FALSE) OR (p.points > 0 AND COALESCE(ub.best_score, 0.0) + 1e-9 >= p.points::double precision)))
                        OR ($11 = 'solved'
                            AND (COALESCE(uac.has_ac, FALSE) OR (p.points > 0 AND COALESCE(ub.best_score, 0.0) + 1e-9 >= p.points::double precision)))
                    ))
                )
            )::bigint AS filtered_total
        FROM problems p
        LEFT JOIN judge_problemtranslation pt ON p.id = pt.problem_id AND pt.lang = $1
        LEFT JOIN user_best ub ON ub.problem_id = p.id
        LEFT JOIN user_ac uac ON uac.problem_id = p.id
        WHERE (
            $2 = TRUE
            OR (p.is_public = TRUE AND p.is_organization_private = FALSE AND p.publish_date <= NOW())
            OR ($3 > 0 AND p.author_id = $3)
            OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_authors pa2 WHERE pa2.problem_id = p.id AND pa2.user_id = $3))
            OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_curators pc2 WHERE pc2.problem_id = p.id AND pc2.user_id = $3))
            OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_testers pt2 WHERE pt2.problem_id = p.id AND pt2.user_id = $3))
            OR ($3 > 0 AND p.is_organization_private = TRUE AND p.organization_id IS NOT NULL AND (
                (p.publish_date <= NOW() AND EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $3))
                OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = p.organization_id::int AND oa.user_id = $3)
                OR EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $3 AND om.is_admin = TRUE)
            ))
        )
        "#,
    )
    .bind(filter.resolved_lang)
    .bind(filter.can_see_private)
    .bind(filter.user_id)
    .bind(filter.search_pattern)
    .bind(filter.min_rating)
    .bind(filter.max_rating)
    .bind(filter.filter_type)
    .bind(filter.filter_group)
    .bind(filter.filter_tag)
    .bind(filter.unrated_only)
    .bind(filter.progress_status)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    match row {
        Some(r) => serde_json::json!({
            "total": r.get::<i64, _>("filtered_total"),
            "unrated_count": r.get::<i64, _>("unrated_cnt"),
            "track_counts": {
                "unrated": r.get::<i64, _>("unrated_cnt"),
                "intro": r.get::<i64, _>("intro_cnt"),
                "core": r.get::<i64, _>("core_cnt"),
                "olympiad": r.get::<i64, _>("olympiad_cnt"),
                "peak": r.get::<i64, _>("peak_cnt"),
            },
            "bracket_counts": {
                "<1000": r.get::<i64, _>("b_lt_1000"),
                "1000-1199": r.get::<i64, _>("b_1000_1199"),
                "1200-1399": r.get::<i64, _>("b_1200_1399"),
                "1400-1599": r.get::<i64, _>("b_1400_1599"),
                "1600-1899": r.get::<i64, _>("b_1600_1899"),
                "1900-2099": r.get::<i64, _>("b_1900_2099"),
                "2100-2399": r.get::<i64, _>("b_2100_2399"),
                "2400+": r.get::<i64, _>("b_2400_plus"),
            }
        }),
        None => serde_json::json!({
            "total": 0,
            "unrated_count": 0,
            "track_counts": { "unrated": 0, "intro": 0, "core": 0, "olympiad": 0, "peak": 0 },
            "bracket_counts": {
                "<1000": 0, "1000-1199": 0, "1200-1399": 0, "1400-1599": 0,
                "1600-1899": 0, "1900-2099": 0, "2100-2399": 0, "2400+": 0,
            }
        }),
    }
}

/// Parameters for cached anonymous problem directory queries shared with SSR hydration.
pub struct PublicProblemsQueryParams<'a> {
    pub lang: &'a str,
    pub sort: ProblemSortOrder,
    pub page: i64,
    pub limit: i64,
    pub search_clean: Option<&'a str>,
    pub min_rating: Option<i32>,
    pub max_rating: Option<i32>,
    pub filter_type: Option<&'a str>,
    pub filter_group: Option<&'a str>,
    pub filter_tag: Option<&'a str>,
    pub unrated_only: bool,
    pub progress_key: &'a str,
}

/// Cached anonymous problem directory loader shared between `/api/v2/problems` and SSR hydration.
pub async fn fetch_public_problems_cached_filtered(
    pool: &PgPool,
    q: &PublicProblemsQueryParams<'_>,
) -> Option<serde_json::Value> {
    let sort_key = q.sort.as_key();
    let offset = (q.page - 1).saturating_mul(q.limit);
    let fetch_limit = q.limit + 1;
    let search_pattern = q
        .search_clean
        .map(|s| format!("%{}%", escape_like_pattern(s)));

    let filter_sig = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        q.search_clean.unwrap_or(""),
        q.min_rating.map(|v| v.to_string()).unwrap_or_default(),
        q.max_rating.map(|v| v.to_string()).unwrap_or_default(),
        q.filter_type.unwrap_or(""),
        q.filter_group.unwrap_or(""),
        q.filter_tag.unwrap_or(""),
        q.unrated_only,
        q.progress_key,
    );
    let cache_key = format!(
        "{}{}:{}:{}:{}:{}:{}",
        crate::utils::redis_cache::PROBS_LIST_CACHE_PREFIX,
        super::shortnames::revision(pool).await,
        q.lang,
        sort_key,
        q.page,
        q.limit,
        crate::utils::redis_cache::sha256_hex(&filter_sig),
    );
    if let Some(hit) =
        crate::utils::redis_cache::cache_get_json::<serde_json::Value>(&cache_key).await
    {
        return Some(hit);
    }

    let sp_ref = &search_pattern;
    crate::utils::redis_cache::coalesce_cached(&cache_key, || async move {
        let rows = sqlx::query(
            r#"
            SELECT p.uid, p.code,
                   COALESCE(pt.name, p.name) AS name,
                   p.points,
                   p.time_limit,
                   p.memory_limit,
                   p.is_public,
                   p.is_organization_private,
                   p.difficulty_rating,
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
            WHERE (p.is_public = TRUE AND p.is_organization_private = FALSE AND p.publish_date <= NOW())
            AND ($2::text IS NULL OR p.code ILIKE $2 ESCAPE '\' OR COALESCE(pt.name, p.name) ILIKE $2 ESCAPE '\')
            AND ($3::int IS NULL OR (p.difficulty_rating IS NOT NULL AND p.difficulty_rating >= $3))
            AND ($4::int IS NULL OR (p.difficulty_rating IS NOT NULL AND p.difficulty_rating <= $4))
            AND ($11::bool IS FALSE OR p.difficulty_rating IS NULL)
            AND ($5::text IS NULL OR $5 = ANY(p.problem_types))
            AND ($6::text IS NULL OR p.problem_group = $6)
            AND ($7::text IS NULL OR $7 = ANY(p.problem_tags))
            AND ($12 NOT IN ('partial', 'solved'))
            ORDER BY
                (CASE WHEN $8 = 'code_asc' THEN p.code END) ASC,
                (CASE WHEN $8 = 'code_desc' THEN p.code END) DESC,
                (CASE WHEN $8 = 'name_asc' THEN COALESCE(pt.name, p.name) END) ASC,
                (CASE WHEN $8 = 'name_desc' THEN COALESCE(pt.name, p.name) END) DESC,
                (CASE WHEN $8 = 'points_asc' THEN p.points END) ASC,
                (CASE WHEN $8 = 'points_desc' THEN p.points END) DESC,
                (CASE WHEN $8 = 'rating_asc' THEN p.difficulty_rating END) ASC NULLS LAST,
                (CASE WHEN $8 = 'rating_desc' THEN p.difficulty_rating END) DESC NULLS LAST,
                p.code ASC
            LIMIT $9 OFFSET $10
            "#,
        )
        .bind(q.lang)
        .bind(sp_ref.as_deref())
        .bind(q.min_rating)
        .bind(q.max_rating)
        .bind(q.filter_type)
        .bind(q.filter_group)
        .bind(q.filter_tag)
        .bind(sort_key)
        .bind(fetch_limit)
        .bind(offset)
        .bind(q.unrated_only)
        .bind(q.progress_key)
        .fetch_all(pool)
        .await;

        match rows {
            Ok(mut problems) => {
                let has_next = (problems.len() as i64) > q.limit;
                problems.truncate(q.limit as usize);
                let data: Vec<_> = problems.iter().map(|r| map_problem_list_row(r, false)).collect();
                let counts = fetch_problem_counts_summary(
                    pool,
                    &ProblemCountsFilter {
                        resolved_lang: q.lang,
                        can_see_private: false,
                        user_id: -1,
                        search_pattern: sp_ref.as_deref(),
                        min_rating: q.min_rating,
                        max_rating: q.max_rating,
                        unrated_only: q.unrated_only,
                        filter_type: q.filter_type,
                        filter_group: q.filter_group,
                        filter_tag: q.filter_tag,
                        progress_status: q.progress_key,
                    },
                )
                .await;
                Some((
                    serde_json::json!({
                        "status": "success",
                        "data": data,
                        "page": q.page,
                        "limit": q.limit,
                        "has_next": has_next,
                        "total": counts["total"],
                        "unrated_count": counts["unrated_count"],
                        "track_counts": counts["track_counts"],
                        "bracket_counts": counts["bracket_counts"],
                    }),
                    30,
                    10,
                ))
            }
            Err(_) => None,
        }
    })
    .await
}

/// Convenience wrapper fetching the default public problems page for SSR hydration.
pub async fn fetch_public_problems_cached(
    pool: &PgPool,
    lang: &str,
    page: i64,
    limit: i64,
) -> Option<serde_json::Value> {
    fetch_public_problems_cached_filtered(
        pool,
        &PublicProblemsQueryParams {
            lang,
            sort: ProblemSortOrder::CodeAsc,
            page,
            limit,
            search_clean: None,
            min_rating: None,
            max_rating: None,
            filter_type: None,
            filter_group: None,
            filter_tag: None,
            unrated_only: false,
            progress_key: "all",
        },
    )
    .await
}

// 3. Problems with Object-Level Authorization & Rich Metadata
async fn list_problems(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let sort =
        match ProblemSortOrder::parse_with_order(params.sort_param(), params.order.as_deref()) {
            Ok(s) => s,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": err })),
                )
                    .into_response();
            }
        };
    let progress_filter = match ProblemProgressFilter::parse(params.progress_status.as_deref()) {
        Ok(pf) => pf,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err })),
            )
                .into_response();
        }
    };
    let sort_key = sort.as_key();
    let progress_key = progress_filter.as_key();
    let unrated_only = params.unrated.unwrap_or(false);
    let (min_rating, max_rating) =
        match resolve_rating_filter(params.min_rating, params.max_rating, params.difficulty) {
            Ok(bounds) => bounds,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": err })),
                )
                    .into_response();
            }
        };

    let (page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 100);
    let fetch_limit = limit + 1;

    let search_clean = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let search_pattern = search_clean.map(|s| format!("%{}%", escape_like_pattern(s)));
    let filter_type = params
        .problem_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let filter_group = if let Some(group) = params.group.as_deref() {
        match sqlx::query_scalar::<_, String>("SELECT name FROM problem_groups WHERE shortname=$1")
            .bind(group)
            .fetch_optional(&pool)
            .await
        {
            Ok(Some(name)) => Some(name),
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(e) => return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    } else {
        params.problem_group.clone()
    };
    let filter_tag = params
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let can_see_private = auth
        .0
        .as_ref()
        .map(|u| {
            u.is_superuser
                || u.admin_tier == "owner"
                || u.admin_tier == "super_admin"
                || u.has_perm("see_private_problem")
                || u.has_perm("edit_all_problem")
        })
        .unwrap_or(false);

    let user_id = auth.0.as_ref().map(|u| u.id).unwrap_or(-1);

    if auth.0.is_none()
        && let Some(body) = fetch_public_problems_cached_filtered(
            &pool,
            &PublicProblemsQueryParams {
                lang: &resolved_lang,
                sort,
                page,
                limit,
                search_clean,
                min_rating,
                max_rating,
                filter_type: filter_type.as_deref(),
                filter_group: filter_group.as_deref(),
                filter_tag: filter_tag.as_deref(),
                unrated_only,
                progress_key,
            },
        )
        .await
    {
        return crate::utils::http_cache::json_with_etag(
            &headers,
            "public, max-age=15, stale-while-revalidate=30",
            &body,
        );
    }

    let rows = sqlx::query(
        r#"
        WITH ranked_subs AS (
            SELECT
                s.problem_id,
                s.public_id,
                s.verdict,
                LEAST(
                    GREATEST(s.points, 0.0),
                    CASE
                        WHEN p2.points > 0 THEN p2.points::double precision
                        ELSE GREATEST(s.points, 0.0)
                    END
                ) AS eff_points,
                s.submitted_at,
                s.id
            FROM submissions s
            JOIN problems p2 ON p2.id = s.problem_id
            WHERE $3 > 0
              AND s.user_id = $3 AND submission_scope(s.problem_id,s.contest_id,$3::int)
              AND COALESCE(s.grading_phase, 'full') = 'full'
              AND s.verdict NOT IN ('QU', 'P', 'D')
        ),
        user_ac AS (
            SELECT problem_id, TRUE AS has_ac
            FROM ranked_subs
            WHERE verdict = 'AC'
            GROUP BY problem_id
        ),
        user_best AS (
            SELECT DISTINCT ON (problem_id)
                problem_id,
                eff_points AS best_score,
                public_id AS best_submission_id
            FROM ranked_subs
            ORDER BY
                problem_id,
                eff_points DESC,
                (CASE WHEN verdict = 'AC' THEN 1 ELSE 0 END) DESC,
                submitted_at DESC,
                id DESC
        ),
        enriched AS (
            SELECT p.uid, p.code,
                   COALESCE(pt.name, p.name) AS name,
                   p.points,
                   p.time_limit,
                   p.memory_limit,
                   p.is_public,
                   p.is_organization_private,
                   p.difficulty_rating,
                   p.problem_group,
                   p.problem_types,
                   p.problem_tags,
                   ARRAY(
                       SELECT u2.username
                       FROM problem_authors pa
                       JOIN users u2 ON pa.user_id = u2.id
                       WHERE pa.problem_id = p.id
                       ORDER BY u2.username ASC
                   ) AS authors,
                   COALESCE(ub.best_score, 0.0)::double precision AS user_best_score,
                   (COALESCE(uac.has_ac, FALSE) OR (p.points > 0 AND COALESCE(ub.best_score, 0.0) + 1e-9 >= p.points::double precision)) AS user_is_solved,
                   (ub.best_submission_id IS NOT NULL) AS user_has_attempted,
                   ub.best_submission_id AS user_best_submission_id,
                   CASE
                       WHEN (COALESCE(uac.has_ac, FALSE) OR (p.points > 0 AND COALESCE(ub.best_score, 0.0) + 1e-9 >= p.points::double precision)) THEN 1.0::double precision
                       WHEN p.points > 0 THEN LEAST(1.0::double precision, GREATEST(0.0::double precision, COALESCE(ub.best_score, 0.0) / p.points::double precision))
                       ELSE 0.0::double precision
                   END AS progress_ratio
            FROM problems p
            LEFT JOIN judge_problemtranslation pt ON p.id = pt.problem_id AND pt.lang = $1
            LEFT JOIN user_best ub ON ub.problem_id = p.id
            LEFT JOIN user_ac uac ON uac.problem_id = p.id
            WHERE (
                $2 = TRUE
                OR (p.is_public = TRUE AND p.is_organization_private = FALSE AND p.publish_date <= NOW())
                OR ($3 > 0 AND p.author_id = $3)
                OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_authors pa2 WHERE pa2.problem_id = p.id AND pa2.user_id = $3))
                OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_curators pc2 WHERE pc2.problem_id = p.id AND pc2.user_id = $3))
                OR ($3 > 0 AND EXISTS(SELECT 1 FROM problem_testers pt2 WHERE pt2.problem_id = p.id AND pt2.user_id = $3))
                OR ($3 > 0 AND p.is_organization_private = TRUE AND p.organization_id IS NOT NULL AND (
                    (p.publish_date <= NOW() AND EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $3))
                    OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = p.organization_id::int AND oa.user_id = $3)
                    OR EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $3 AND om.is_admin = TRUE)
                ))
            )
            AND ($4::text IS NULL OR p.code ILIKE $4 ESCAPE '\' OR COALESCE(pt.name, p.name) ILIKE $4 ESCAPE '\')
            AND ($5::int IS NULL OR (p.difficulty_rating IS NOT NULL AND p.difficulty_rating >= $5))
            AND ($6::int IS NULL OR (p.difficulty_rating IS NOT NULL AND p.difficulty_rating <= $6))
            AND ($13::bool IS FALSE OR p.difficulty_rating IS NULL)
            AND ($7::text IS NULL OR $7 = ANY(p.problem_types))
            AND ($8::text IS NULL OR p.problem_group = $8)
            AND ($9::text IS NULL OR $9 = ANY(p.problem_tags))
        )
        SELECT *
        FROM enriched
        WHERE (
            $14 = 'all'
            OR ($14 = 'untried' AND NOT user_has_attempted AND NOT user_is_solved)
            OR ($14 = 'partial' AND user_has_attempted AND NOT user_is_solved)
            OR ($14 = 'solved' AND user_is_solved)
        )
        ORDER BY
            (CASE WHEN $10 = 'code_asc' THEN code END) ASC,
            (CASE WHEN $10 = 'code_desc' THEN code END) DESC,
            (CASE WHEN $10 = 'name_asc' THEN name END) ASC,
            (CASE WHEN $10 = 'name_desc' THEN name END) DESC,
            (CASE WHEN $10 = 'points_asc' THEN points END) ASC,
            (CASE WHEN $10 = 'points_desc' THEN points END) DESC,
            (CASE WHEN $10 = 'rating_asc' THEN difficulty_rating END) ASC NULLS LAST,
            (CASE WHEN $10 = 'rating_desc' THEN difficulty_rating END) DESC NULLS LAST,
            (CASE WHEN $10 = 'progress_asc' THEN (CASE WHEN user_is_solved THEN 1 ELSE 0 END) END) ASC,
            (CASE WHEN $10 = 'progress_asc' THEN progress_ratio END) ASC,
            (CASE WHEN $10 = 'progress_asc' THEN user_best_score END) ASC,
            (CASE WHEN $10 = 'progress_asc' THEN (CASE WHEN user_has_attempted THEN 1 ELSE 0 END) END) ASC,
            (CASE WHEN $10 = 'progress_desc' THEN (CASE WHEN user_is_solved THEN 1 ELSE 0 END) END) DESC,
            (CASE WHEN $10 = 'progress_desc' THEN progress_ratio END) DESC,
            (CASE WHEN $10 = 'progress_desc' THEN user_best_score END) DESC,
            (CASE WHEN $10 = 'progress_desc' THEN (CASE WHEN user_has_attempted THEN 1 ELSE 0 END) END) DESC,
            code ASC
        LIMIT $11 OFFSET $12
        "#,
    )
    .bind(&resolved_lang)
    .bind(can_see_private)
    .bind(user_id)
    .bind(search_pattern.as_deref())
    .bind(min_rating)
    .bind(max_rating)
    .bind(filter_type.as_deref())
    .bind(filter_group.as_deref())
    .bind(filter_tag.as_deref())
    .bind(sort_key)
    .bind(fetch_limit)
    .bind(offset)
    .bind(unrated_only)
    .bind(progress_key)
    .fetch_all(&pool)
    .await;

    let include_progress = auth.0.is_some();
    match rows {
        Ok(mut problems) => {
            let has_next = (problems.len() as i64) > limit;
            problems.truncate(limit as usize);
            let data: Vec<_> = problems
                .iter()
                .map(|r| map_problem_list_row(r, include_progress))
                .collect();
            let counts = fetch_problem_counts_summary(
                &pool,
                &ProblemCountsFilter {
                    resolved_lang: &resolved_lang,
                    can_see_private,
                    user_id,
                    search_pattern: search_pattern.as_deref(),
                    min_rating,
                    max_rating,
                    unrated_only,
                    filter_type: filter_type.as_deref(),
                    filter_group: filter_group.as_deref(),
                    filter_tag: filter_tag.as_deref(),
                    progress_status: progress_key,
                },
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "data": data,
                "page": page,
                "limit": limit,
                "has_next": has_next,
                "total": counts["total"],
                "unrated_count": counts["unrated_count"],
                "track_counts": counts["track_counts"],
                "bracket_counts": counts["bracket_counts"],
            }))
            .into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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
    difficulty_rating: Option<i32>,
    difficulty_tier: String,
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
    io_method: String,
    io_input_file: String,
    io_output_file: String,
    problem_group: String,
    problem_types: Vec<String>,
    problem_tags: Vec<String>,
    allowed_languages: Vec<String>,
    authors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    curators: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    testers: Option<Vec<String>>,
    is_authenticated: bool,
    can_edit: bool,
    can_manage_data: bool,
    can_download_data: bool,
    can_manage_translations: bool,
    can_rejudge: bool,
    can_submit: bool,
    is_solved: bool,
    lang: String,
    available_languages: Vec<String>,
    translations: serde_json::Map<String, serde_json::Value>,
    samples: Vec<ProblemSampleDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_submission: Option<LastSubmissionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    contest_banned_until: Option<chrono::DateTime<chrono::Utc>>,
}

async fn build_problem_detail_dto(
    pool: &PgPool,
    p: &sqlx::postgres::PgRow,
    resolved_lang: &str,
    viewer: Option<&AuthUser>,
    can_edit: bool,
    can_submit: bool,
    context: Option<&super::problem_access::Context>,
) -> ProblemDetailDto {
    let prob_id: i32 = p.get("id");
    let prob_code: String = p.get("code");
    let is_public: bool = p.get("is_public");
    let publish_date: chrono::DateTime<chrono::Utc> = p.get("publish_date");
    let is_org_private: bool = p.get("is_organization_private");
    let organization_id: Option<i64> = p.get("organization_id");
    let tc_vis: String = p.get("testcase_visibility");
    let can_view_editorial = can_edit || (is_public && publish_date <= chrono::Utc::now());

    let roles = fetch_problem_roles(pool, prob_id).await;

    let organization_name: Option<String> =
        if let Some(oid) = organization_id.and_then(|v| i32::try_from(v).ok()) {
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
        let ed_text = if can_view_editorial {
            tr.get::<String, _>("editorial")
        } else {
            String::new()
        };
        let t_val = serde_json::json!({
            "name": tr.get::<String, _>("name"),
            "description": tr.get::<String, _>("description"),
            "input_format": tr.get::<String, _>("input_format"),
            "output_format": tr.get::<String, _>("output_format"),
            "constraints": tr.get::<String, _>("constraints"),
            "notes": tr.get::<String, _>("notes"),
            "editorial": ed_text,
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
    let name = active
        .as_ref()
        .and_then(|t| t.get("name"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| p.get::<String, _>("name"));
    let description = active
        .as_ref()
        .and_then(|t| t.get("description"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| p.get::<String, _>("description"));
    let input_format = active
        .as_ref()
        .and_then(|t| t.get("input_format"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let output_format = active
        .as_ref()
        .and_then(|t| t.get("output_format"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let constraints = active
        .as_ref()
        .and_then(|t| t.get("constraints"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let notes = active
        .as_ref()
        .and_then(|t| t.get("notes"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let editorial = if can_view_editorial {
        active
            .as_ref()
            .and_then(|t| t.get("editorial"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };

    let samples = load_problem_samples(pool, prob_id, &prob_code, &tc_vis).await;
    let (io_method, io_input_file, io_output_file) = fetch_problem_io_info(pool, prob_id).await;
    let rating = normalize_db_difficulty_rating(p.get("difficulty_rating"));
    let is_authenticated = viewer.is_some();
    let can_rejudge = viewer
        .map(|u| {
            u.is_superuser
                || u.admin_tier == "owner"
                || u.admin_tier == "super_admin"
                || u.has_perm("rejudge_submission")
        })
        .unwrap_or(false);
    let can_download_data = can_edit || (tc_vis == "everyone" || tc_vis == "all");
    let is_solved = match viewer.filter(|_|context.is_some()) {
        Some(u) => matches!(
            sqlx::query_scalar::<_, i64>(
                "SELECT 1::bigint FROM submissions WHERE user_id = $1 AND problem_id = $2 AND verdict = 'AC' AND COALESCE(grading_phase, 'full') = 'full' AND contest_id IS NOT DISTINCT FROM $3 AND pvp_match_id IS NULL LIMIT 1",
            )
            .bind(u.id)
            .bind(prob_id).bind(context.and_then(|c|c.contest_id))
            .fetch_optional(pool)
            .await,
            Ok(Some(_))
        ),
        None => false,
    };
    let last_submission = match viewer.filter(|_| context.is_some()) {
        Some(u) => {
            fetch_user_last_submission(pool, u.id, prob_id, context.and_then(|c| c.contest_id))
                .await
        }
        None => None,
    };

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
        difficulty_rating: rating,
        difficulty_tier: difficulty_tier_opt(rating).to_string(),
        is_manually_managed: p.get::<bool, _>("is_manually_managed"),
        publish_date,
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
        io_method,
        io_input_file,
        io_output_file,
        problem_group: p.get::<String, _>("problem_group"),
        problem_types: p.get::<Vec<String>, _>("problem_types"),
        problem_tags: p.get::<Vec<String>, _>("problem_tags"),
        allowed_languages: p.get::<Vec<String>, _>("allowed_languages"),
        authors: roles.authors,
        curators: if can_edit { Some(roles.curators) } else { None },
        testers: if can_edit { Some(roles.testers) } else { None },
        is_authenticated,
        can_edit,
        can_manage_data: can_edit,
        can_download_data,
        can_manage_translations: can_edit,
        can_rejudge,
        can_submit,
        is_solved,
        lang: resolved_lang.to_string(),
        available_languages,
        translations: translations_map,
        samples,
        last_submission,
        contest_banned_until: None,
    }
}

async fn get_problem(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    get_problem_inner(auth, headers, pool, code, params).await
}

async fn get_contest_problem(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path((key, code)): Path<(String, String)>,
    Query(mut params): Query<PaginationQuery>,
) -> impl IntoResponse {
    params.contest = Some(key);
    get_problem_inner(auth, headers, pool, code, params).await
}

async fn get_problem_inner(
    auth: OptionalAuthUser,
    headers: HeaderMap,
    pool: PgPool,
    code: String,
    params: PaginationQuery,
) -> axum::response::Response {
    let resolved_lang = resolve_lang(params.lang.as_deref(), &auth, &headers);
    let contest_key_opt = params
        .contest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let row=sqlx::query("SELECT p.*, (SELECT revision FROM url_revision WHERE singleton) AS url_revision, (SELECT shortname FROM problem_groups WHERE id=p.problem_group_id) AS group_shortname FROM problems p WHERE code=$1").bind(&code).fetch_optional(&pool).await;
    match row {
        Ok(Some(p)) => {
            let prob_id: i32 = p.get("id");
            let viewer = auth.0.as_ref();
            let access = super::problem_access::resolve(
                &pool,
                &p,
                viewer,
                contest_key_opt.as_deref(),
                None,
                params.practice.unwrap_or(false),
            )
            .await;
            if access.denied() {
                return StatusCode::from_u16(if viewer.is_some() { 403 } else { 401 })
                    .unwrap()
                    .into_response();
            }
            if let Some(cid) = access.current().and_then(|c| c.contest_id)
                && let Some(lock_resp) =
                    super::contest_lock::enforce_for_contest_id(&pool, viewer, cid).await
            {
                return lock_resp;
            }
            let edit = if let Some(u) = viewer {
                can_user_edit_problem(&pool, prob_id, p.get("author_id"), u).await
            } else {
                false
            };
            let current = access.current();
            let render = || async {
                let dto = build_problem_detail_dto(
                    &pool,
                    &p,
                    &resolved_lang,
                    viewer,
                    edit,
                    current.is_some_and(|c| c.can_submit),
                    current,
                )
                .await;
                let mut data = serde_json::json!(dto);
                data["uid"] = serde_json::json!(p.get::<String, _>("uid"));
                data["problemid"] = serde_json::json!(p.get::<String, _>("uid"));
                data["group_shortname"] =
                    serde_json::json!(p.get::<Option<String>, _>("group_shortname"));
                data["access_context"] = serde_json::json!(current);
                data["available_contexts"] = serde_json::json!(access.available);
                data["requires_context_selection"] = serde_json::json!(access.ambiguous());
                data
            };
            let data = if viewer.is_none() && contest_key_opt.is_none() {
                let key = format!(
                    "{}{code}:{}:{}:{resolved_lang}",
                    crate::utils::redis_cache::PROB_CACHE_PREFIX,
                    p.get::<String, _>("uid"),
                    p.get::<i64, _>("url_revision")
                );
                match crate::utils::redis_cache::coalesce_cached(&key, || async {
                    Some((render().await, 60, 10))
                })
                .await
                {
                    Some(data) => data,
                    None => render().await,
                }
            } else {
                render().await
            };
            (
                [(header::CACHE_CONTROL, "private, no-store")],
                Json(serde_json::json!({"status":"success","data":data})),
            )
                .into_response()
        }
        Ok(None) => crate::error::sanitized_error(StatusCode::NOT_FOUND, "Problem not found")
            .into_response(),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn get_my_last_submission(
    Query(params): Query<PaginationQuery>,
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT id, is_public, author_id, is_organization_private,
               organization_id::bigint AS organization_id, publish_date
        FROM problems
        WHERE code = $1
        "#,
    )
    .bind(&code)
    .fetch_optional(&pool)
    .await;

    let prob = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Problem not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let prob_id: i32 = prob.get("id");
    let access = super::problem_access::resolve(
        &pool,
        &prob,
        Some(&user),
        params.contest.as_deref(),
        None,
        params.practice.unwrap_or(false),
    )
    .await;
    if access.denied() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(current) = access.current() else {
        return context_required();
    };
    let last = fetch_user_last_submission(&pool, user.id, prob_id, current.contest_id).await;
    Json(serde_json::json!({
        "status": "success",
        "data": last,
    }))
    .into_response()
}

async fn save_problem_translation(
    user: AuthUser,
    headers: HeaderMap,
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
        Ok(Some(row)) => (
            row.get::<i32, _>("id"),
            row.get::<Option<i32>, _>("author_id"),
        ),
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

    let before_snap =
        super::audit_logs::snapshot_problem_translation(&pool, &code, &lang_lower).await;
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
            let after_snap =
                super::audit_logs::snapshot_problem_translation(&pool, &code, &lang_lower).await;
            let audit_action = if before_snap.is_some() {
                "update"
            } else {
                "create"
            };
            let entity_id = format!("{}:{}", code, lang_lower);
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    audit_action,
                    "problem_translation",
                    entity_id.clone(),
                    entity_id,
                    format!("Saved {} translation for problem {}", lang_lower, code),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": "Problem translation saved successfully",
                "lang": lang_lower
            }))
            .into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn delete_problem_translation(
    user: AuthUser,
    headers: HeaderMap,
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
        Ok(Some(row)) => (
            row.get::<i32, _>("id"),
            row.get::<Option<i32>, _>("author_id"),
        ),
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

    let before_snap =
        super::audit_logs::snapshot_problem_translation(&pool, &code, &lang_lower).await;
    let del_res =
        sqlx::query("DELETE FROM judge_problemtranslation WHERE problem_id = $1 AND lang = $2")
            .bind(prob_id)
            .bind(&lang_lower)
            .execute(&pool)
            .await;

    if let Ok(r) = del_res
        && r.rows_affected() > 0
    {
        let entity_id = format!("{}:{}", code, lang_lower);
        crate::audit::record_admin_audit_best_effort(
            &pool,
            crate::audit::AuditLogInput::for_actor(
                &user,
                Some(&headers),
                "delete",
                "problem_translation",
                entity_id.clone(),
                entity_id,
                format!("Deleted {} translation for problem {}", lang_lower, code),
            )
            .with_snapshots(before_snap, None, true),
        )
        .await;
    }

    crate::utils::redis_cache::invalidate_problem_cache(&code).await;

    Json(serde_json::json!({
        "status": "success",
        "message": "Problem translation deleted successfully"
    }))
    .into_response()
}

async fn create_problem(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<FullProblemPayload>,
) -> impl IntoResponse {
    let target_org_id = payload.organization_id.flatten().map(|id| id as i32);
    let can_create = if let Some(org_id) = target_org_id {
        if !super::organizations::is_org_admin_user(&pool, org_id, &user).await {
            return crate::error::sanitized_error(
                StatusCode::FORBIDDEN,
                "Organization admin privileges required to create an organization problem",
            )
            .into_response();
        }
        true
    } else {
        user.has_perm("edit_own_problem")
            || user.has_perm("edit_all_problem")
            || user.is_superuser
            || user.admin_tier == "owner"
            || user.admin_tier == "super_admin"
    };
    if !can_create {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Permission 'edit_own_problem' required to create problems",
        )
        .into_response();
    }

    match create_full_problem(&pool, user.id, payload).await {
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
                })),
            )
                .into_response()
        }
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn update_problem(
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
            if !can_user_edit_problem(&pool, prob_id, author_id, &user).await {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Permission denied to edit problem",
                )
                .into_response();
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
                Err((status, msg)) => {
                    (status, Json(serde_json::json!({ "error": msg }))).into_response()
                }
            }
        }
        Ok(None) => crate::error::sanitized_error(StatusCode::NOT_FOUND, "Problem not found")
            .into_response(),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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

    let contest = sqlx::query(
        "SELECT id, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL",
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let (contest_id, org_id) = match contest {
        Ok(Some(row)) => (
            row.get::<i32, _>("id"),
            row.get::<Option<i64>, _>("organization_id"),
        ),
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

    let can_edit = super::contests::can_user_edit_contest(&pool, contest_id, org_id, &user).await;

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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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

    let contest = sqlx::query(
        "SELECT id, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL",
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let (contest_id, org_id) = match contest {
        Ok(Some(row)) => (
            row.get::<i32, _>("id"),
            row.get::<Option<i64>, _>("organization_id"),
        ),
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

    let can_edit = super::contests::can_user_edit_contest(&pool, contest_id, org_id, &user).await;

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
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let sort = match SubmissionSortOrder::parse(params.sort_param()) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err })),
            )
                .into_response();
        }
    };

    let (page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 100);
    let fetch_limit = limit + 1;
    let viewer_id = auth.0.as_ref().map(|u| u.id).unwrap_or(-1);
    let can_see_all = auth
        .0
        .as_ref()
        .map(|u| {
            u.is_superuser
                || u.admin_tier == "owner"
                || u.admin_tier == "super_admin"
                || u.has_perm("view_all_submission")
        })
        .unwrap_or(false);
    let can_rejudge = auth
        .0
        .as_ref()
        .map(|u| {
            u.is_superuser
                || u.admin_tier == "owner"
                || u.admin_tier == "super_admin"
                || u.has_perm("rejudge_submission")
        })
        .unwrap_or(false);
    let can_abort = auth
        .0
        .as_ref()
        .map(|u| {
            u.is_superuser
                || u.admin_tier == "owner"
                || u.admin_tier == "super_admin"
                || u.has_perm("abort_submission")
        })
        .unwrap_or(false);

    let sort_key = match sort {
        SubmissionSortOrder::IdDesc => "id_desc",
        SubmissionSortOrder::IdAsc => "id_asc",
        SubmissionSortOrder::TimeDesc => "time_desc",
        SubmissionSortOrder::MemoryDesc => "memory_desc",
    };

    let rows = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.user_id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url,
               p.code AS problem_code, s.language,
               CASE WHEN (
                   $5 = FALSE
                   AND s.user_id <> $6
                   AND s.contest_id IS NOT NULL
                   AND c.frozen_last_minutes IS NOT NULL
                   AND c.frozen_last_minutes > 0
                   AND NOW() >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
                   AND NOW() < c.end_time
                   AND s.submitted_at >= (c.end_time - make_interval(mins => c.frozen_last_minutes))
                   AND NOT EXISTS(SELECT 1 FROM contest_authors ca WHERE ca.contest_id = c.id AND ca.user_id = $6)
                   AND NOT EXISTS(SELECT 1 FROM contest_curators cc WHERE cc.contest_id = c.id AND cc.user_id = $6)
                   AND NOT EXISTS(SELECT 1 FROM contest_testers ct WHERE ct.contest_id = c.id AND ct.user_id = $6)
               ) THEN TRUE ELSE FALSE END AS is_frozen_masked,
               s.verdict, s.points, s.time_taken, s.memory_taken, s.submitted_at,
               s.max_points, s.case_points, s.case_total, s.total_cases, s.passed_cases,
               s.grading_phase, s.pretest_passed, s.include_pretest_points, s.is_virtual,
               p.points::double precision AS problem_points
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN profiles pr ON u.id = pr.user_id
        JOIN problems p ON s.problem_id = p.id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        WHERE ($1::text IS NULL OR p.code = $1) AND ($5 OR submission_scope(p.id,s.contest_id,$6::int))
          AND ($2::text IS NULL OR u.username = $2)
          AND ($3::text IS NULL OR s.language = $3)
          AND ($4::text IS NULL OR s.verdict = $4)
          AND (
              $5 = TRUE
              OR ($6 > 0 AND s.user_id = $6)
              OR s.pvp_match_id IS NULL
              OR NOT EXISTS (
                  SELECT 1 FROM pvp_matches pm
                  WHERE pm.id = s.pvp_match_id AND pm.status = 'active'
              )
          )
          AND (
              $5 = TRUE
              OR ($6 > 0 AND s.user_id = $6)
              OR ($6 > 0 AND p.author_id = $6)
              OR ($6 > 0 AND EXISTS(SELECT 1 FROM problem_authors pa WHERE pa.problem_id = p.id AND pa.user_id = $6))
              OR ($6 > 0 AND EXISTS(SELECT 1 FROM problem_curators pc WHERE pc.problem_id = p.id AND pc.user_id = $6))
              OR (
                  (
                      (p.is_public = TRUE AND p.is_organization_private = FALSE AND p.publish_date <= NOW())
                      OR ($6 > 0 AND p.is_organization_private = TRUE AND p.organization_id IS NOT NULL AND (
                          (p.publish_date <= NOW() AND EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $6))
                          OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = p.organization_id::int AND oa.user_id = $6)
                          OR EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $6 AND om.is_admin = TRUE)
                      ))
                  )
                  AND (
                      s.contest_id IS NULL
                      OR (c.is_public = TRUE AND c.is_private = FALSE AND c.is_private_users = FALSE AND c.is_organization_private = FALSE AND c.start_time <= NOW())
                      OR ($6 > 0 AND (
                          EXISTS(SELECT 1 FROM contest_registrations cr WHERE cr.contest_id = c.id AND cr.user_id = $6)
                          OR EXISTS(SELECT 1 FROM contest_authors ca WHERE ca.contest_id = c.id AND ca.user_id = $6)
                          OR EXISTS(SELECT 1 FROM contest_curators cc WHERE cc.contest_id = c.id AND cc.user_id = $6)
                          OR EXISTS(SELECT 1 FROM contest_testers ct WHERE ct.contest_id = c.id AND ct.user_id = $6)
                      ))
                  )
              )
              OR (
                  s.contest_id IS NOT NULL
                  AND (
                      (c.is_public = TRUE AND c.is_private = FALSE AND c.is_private_users = FALSE AND c.is_organization_private = FALSE AND c.start_time <= NOW())
                      OR ($6 > 0 AND (
                          EXISTS(SELECT 1 FROM contest_authors ca WHERE ca.contest_id = c.id AND ca.user_id = $6)
                          OR EXISTS(SELECT 1 FROM contest_curators cc WHERE cc.contest_id = c.id AND cc.user_id = $6)
                          OR EXISTS(SELECT 1 FROM contest_testers ct WHERE ct.contest_id = c.id AND ct.user_id = $6)
                      ))
                  )
              )
          )
        ORDER BY
            (CASE WHEN $7 = 'id_asc' THEN s.id END) ASC,
            (CASE WHEN $7 = 'time_desc' THEN s.time_taken END) DESC,
            (CASE WHEN $7 = 'memory_desc' THEN s.memory_taken END) DESC,
            (CASE WHEN $7 = 'id_desc' THEN s.id END) DESC,
            s.id DESC
        LIMIT $8 OFFSET $9
        "#,
    )
    .bind(params.problem)
    .bind(params.user)
    .bind(params.language)
    .bind(params.verdict)
    .bind(can_see_all)
    .bind(viewer_id)
    .bind(sort_key)
    .bind(fetch_limit)
    .bind(offset)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(mut submissions) => {
            let has_next = (submissions.len() as i64) > limit;
            submissions.truncate(limit as usize);
            let data: Vec<_> = submissions
                .into_iter()
                .map(|s| {
                    let sub_user_id: i32 = s.get("user_id");
                    let is_owner = viewer_id > 0 && sub_user_id == viewer_id;
                    let frozen_masked: bool = s.get("is_frozen_masked");
                    let verdict: String = if frozen_masked {
                        "?".to_string()
                    } else {
                        s.get::<String, _>("verdict")
                    };
                    let prob_pts: f64 = s.get("problem_points");
                    let sub_max_pts: f64 = s.get("max_points");
                    let resolved_max_pts = if frozen_masked {
                        0.0
                    } else if prob_pts > 0.0 {
                        prob_pts
                    } else if sub_max_pts > 0.0 {
                        sub_max_pts
                    } else {
                        100.0
                    };
                    let points: f64 = if frozen_masked { 0.0 } else { s.get("points") };
                    let time_taken: f64 = if frozen_masked {
                        0.0
                    } else {
                        s.get("time_taken")
                    };
                    let memory_taken: i32 = if frozen_masked {
                        0
                    } else {
                        s.get("memory_taken")
                    };
                    let case_points: f64 = if frozen_masked {
                        0.0
                    } else {
                        s.get("case_points")
                    };
                    let case_total: f64 = if frozen_masked {
                        0.0
                    } else {
                        s.get("case_total")
                    };
                    let total_cases: i32 = if frozen_masked {
                        0
                    } else {
                        s.get("total_cases")
                    };
                    let passed_cases: i32 = if frozen_masked {
                        0
                    } else {
                        s.get("passed_cases")
                    };
                    let grading_phase: String = s.get("grading_phase");
                    let pretest_passed: Option<bool> = if frozen_masked {
                        None
                    } else {
                        s.get("pretest_passed")
                    };
                    let include_pretest_points: bool = s.get("include_pretest_points");
                    let is_virtual: bool = s.get("is_virtual");
                    let public_id: String = s.get("public_id");
                    let short_id = submission_short_id(&public_id).to_string();
                    let problem_code: String = s.get("problem_code");
                    serde_json::json!({
                        "id": s.get::<i32, _>("id"),
                        "public_id": public_id,
                        "short_id": short_id,
                        "username": s.get::<String, _>("username"),
                        "avatar_url": s.get::<String, _>("avatar_url"),
                        "problem": problem_code,
                        "problem_code": problem_code,
                        "language": s.get::<String, _>("language"),
                        "verdict": verdict,
                        "grading_phase": grading_phase,
                        "pretest_passed": pretest_passed,
                        "include_pretest_points": include_pretest_points,
                        "is_virtual": is_virtual,
                        "points": points,
                        "max_points": resolved_max_pts,
                        "case_points": case_points,
                        "case_total": case_total,
                        "total_cases": total_cases,
                        "passed_cases": passed_cases,
                        "time_taken": time_taken,
                        "memory_taken": memory_taken,
                        "submitted_at": s.get::<chrono::DateTime<chrono::Utc>, _>("submitted_at"),
                        "is_owner": is_owner,
                        "can_rejudge": can_rejudge,
                        "can_abort": can_abort,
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

struct ContestAnticheatPolicy {
    enabled: bool,
    auto_ban: bool,
    similarity_threshold: f64,
    flag_threshold: i32,
    ban_duration_minutes: i32,
}

struct AnticheatScanCtx<'a> {
    pool: &'a PgPool,
    contest_id: i32,
    contest_key: &'a str,
    problem_id: i32,
    problem_code: &'a str,
    submission_id: i32,
    user: &'a AuthUser,
    language: &'a str,
    source_code: &'a str,
    policy: &'a ContestAnticheatPolicy,
}

struct BestSimilarityMatch {
    submission_id: i32,
    user_id: i32,
    username: String,
    similarity: f64,
    matched_fingerprints: i32,
}

async fn run_contest_anticheat_scan(ctx: AnticheatScanCtx<'_>) {
    let candidates = sqlx::query(
        r#"
        SELECT s.id, s.user_id, u.username, s.language, s.source_code
        FROM submissions s
        JOIN users u ON u.id = s.user_id
        WHERE s.contest_id = $1 AND s.problem_id = $2 AND s.user_id != $3
        ORDER BY s.id DESC
        LIMIT 250
        "#,
    )
    .bind(ctx.contest_id)
    .bind(ctx.problem_id)
    .bind(ctx.user.id)
    .fetch_all(ctx.pool)
    .await
    .unwrap_or_default();

    let mut best: Option<BestSimilarityMatch> = None;
    for cand in candidates {
        let prev_id: i32 = cand.get("id");
        let prev_uid: i32 = cand.get("user_id");
        let prev_uname: String = cand.get("username");
        let prev_lang: String = cand.get("language");
        let prev_src: String = cand.get("source_code");

        let sim_res = crate::utils::anticheat::compute_similarity(
            ctx.source_code,
            ctx.language,
            &prev_src,
            &prev_lang,
        );
        if sim_res.similarity < ctx.policy.similarity_threshold {
            continue;
        }
        let matched_fp = sim_res.matched_fingerprints.min(i32::MAX as usize) as i32;
        let is_better = best.as_ref().is_none_or(|cur| {
            sim_res.similarity > cur.similarity
                || (sim_res.similarity == cur.similarity && matched_fp > cur.matched_fingerprints)
        });
        if is_better {
            best = Some(BestSimilarityMatch {
                submission_id: prev_id,
                user_id: prev_uid,
                username: prev_uname,
                similarity: sim_res.similarity.clamp(0.0, 1.0),
                matched_fingerprints: matched_fp,
            });
        }
    }

    let Some(matched) = best else {
        return;
    };

    let flag_lang: String = ctx.language.trim().chars().take(32).collect();
    let flag_row = sqlx::query(
        r#"
        INSERT INTO contest_anticheat_flags (
            contest_id, problem_id, submission_id, matched_submission_id,
            user_id, matched_user_id, language, similarity, matched_fingerprints, status
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'open')
        RETURNING id, created_at
        "#,
    )
    .bind(ctx.contest_id)
    .bind(ctx.problem_id)
    .bind(ctx.submission_id)
    .bind(matched.submission_id)
    .bind(ctx.user.id)
    .bind(matched.user_id)
    .bind(&flag_lang)
    .bind(matched.similarity)
    .bind(matched.matched_fingerprints)
    .fetch_optional(ctx.pool)
    .await
    .ok()
    .flatten();

    let Some(fr) = flag_row else {
        return;
    };
    let flag_id: i32 = fr.get("id");
    let created_at: chrono::DateTime<chrono::Utc> = fr.get("created_at");

    crate::realtime::emit_contest_anticheat_flag(
        ctx.contest_id,
        serde_json::json!({
            "contest_id": ctx.contest_id,
            "contest_key": ctx.contest_key,
            "flag_id": flag_id,
            "problem_code": ctx.problem_code,
            "submission_id": ctx.submission_id,
            "matched_submission_id": matched.submission_id,
            "username": ctx.user.username,
            "matched_username": matched.username,
            "similarity": matched.similarity,
            "language": ctx.language,
            "created_at": created_at,
        }),
    );

    let open_flags: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM contest_anticheat_flags WHERE contest_id = $1 AND user_id = $2 AND status IN ('open', 'confirmed')",
    )
    .bind(ctx.contest_id)
    .bind(ctx.user.id)
    .fetch_one(ctx.pool)
    .await
    .unwrap_or(0);

    if ctx.policy.auto_ban && open_flags >= (ctx.policy.flag_threshold.max(1) as i64) {
        let banned_until = chrono::Utc::now()
            + chrono::Duration::minutes(ctx.policy.ban_duration_minutes.max(1) as i64);
        let reason = format!(
            "Auto-banned after {} anti-cheat flags (max similarity {:.0}%)",
            open_flags,
            matched.similarity * 100.0
        );

        let _ = sqlx::query(
            r#"
            UPDATE contest_anticheat_bans
            SET is_active = FALSE, unbanned_at = NOW()
            WHERE contest_id = $1 AND user_id = $2 AND is_active = TRUE
            "#,
        )
        .bind(ctx.contest_id)
        .bind(ctx.user.id)
        .execute(ctx.pool)
        .await;

        let ban_ins = sqlx::query(
            r#"
            INSERT INTO contest_anticheat_bans (
                contest_id, user_id, reason, flag_count, banned_until, is_active
            )
            VALUES ($1, $2, $3, $4, $5, TRUE)
            "#,
        )
        .bind(ctx.contest_id)
        .bind(ctx.user.id)
        .bind(&reason)
        .bind(open_flags.min(i32::MAX as i64) as i32)
        .bind(banned_until)
        .execute(ctx.pool)
        .await;

        if ban_ins.is_ok() {
            crate::realtime::emit_contest_anticheat_ban(
                ctx.contest_id,
                ctx.user.id,
                serde_json::json!({
                    "contest_id": ctx.contest_id,
                    "contest_key": ctx.contest_key,
                    "user_id": ctx.user.id,
                    "username": ctx.user.username,
                    "flag_count": open_flags,
                    "banned_until": banned_until,
                    "reason": reason,
                    "is_active": true,
                }),
            );
        }
    }
}

async fn create_submission(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<SubmitPayload>,
) -> impl IntoResponse {
    create_submission_inner(user, pool, payload).await
}

/// Handles `POST /api/v2/problem/{code}/submit`, dispatching asynchronous live-judging
/// and returning `201 Created` immediately with `status: "queued"` and `total_cases`.
async fn submit_problem(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(code): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<ProblemSubmitPayload>,
) -> impl IntoResponse {
    let inner_payload = SubmitPayload {
        problem_uid: payload.problem_uid,
        practice: payload.practice,
        problem_code: code,
        language: payload.language,
        source_code: payload.source_code,
        contest_id: payload.contest_id,
        contest_key: payload.contest_key,
        async_mode: payload.async_mode,
        pvp_match_id: None,
    };
    create_submission_inner(user, pool, inner_payload).await
}

async fn submit_contest_problem(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((key, code)): Path<(String, String)>,
    crate::error::AppJson(payload): crate::error::AppJson<ContestSubmitPayload>,
) -> impl IntoResponse {
    let inner_payload = SubmitPayload {
        problem_uid: payload.problem_uid,
        practice: None,
        problem_code: code,
        language: payload.language,
        source_code: payload.source_code,
        contest_id: payload.contest_id,
        contest_key: Some(key),
        async_mode: payload.async_mode,
        pvp_match_id: None,
    };
    create_submission_inner(user, pool, inner_payload).await
}

/// Dispatches an isolated PvP Arena submission through the standard judging pipeline.
pub(crate) async fn dispatch_pvp_submission(
    user: AuthUser,
    pool: PgPool,
    problem_code: String,
    language: String,
    source_code: String,
    async_mode: bool,
    pvp_match_id: uuid::Uuid,
) -> axum::response::Response {
    let inner_payload = SubmitPayload {
        problem_uid: None,
        practice: None,
        problem_code,
        language,
        source_code,
        contest_id: None,
        contest_key: None,
        async_mode,
        pvp_match_id: Some(pvp_match_id),
    };
    create_submission_inner(user, pool, inner_payload).await
}

fn context_required() -> axum::response::Response {
    (StatusCode::CONFLICT,Json(serde_json::json!({"code":"CONTEXT_SELECTION_REQUIRED","error":"Select a submission context."}))).into_response()
}
async fn create_submission_inner(
    user: AuthUser,
    pool: PgPool,
    mut payload: SubmitPayload,
) -> axum::response::Response {
    if user.is_banned {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Banned user attempted submission",
        )
        .into_response();
    }

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let prob = sqlx::query(
        "SELECT id, uid, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id, publish_date, allowed_languages, points::double precision AS problem_points FROM problems WHERE code = $1 AND ($2::uuid IS NULL OR id=(SELECT problem_id FROM pvp_matches WHERE id=$2)) FOR SHARE",
    )
    .bind(&payload.problem_code).bind(payload.pvp_match_id)
    .fetch_optional(&mut *tx)
    .await;

    let (problem_id, problem_points, problem_uid): (i32, f64, String) = match prob {
        Ok(Some(p)) => {
            let pid: i32 = p.get("id");
            let prob_pts_raw: f64 = p.get("problem_points");
            let prob_pts = if prob_pts_raw > 0.0 {
                prob_pts_raw
            } else {
                100.0
            };
            let allowed_languages: Vec<String> = p.get("allowed_languages");
            if payload
                .problem_uid
                .as_deref()
                .is_some_and(|uid| uid != p.get::<&str, _>("uid"))
            {
                return StatusCode::CONFLICT.into_response();
            }
            if is_user_banned_from_problem(&pool, pid, user.id).await {
                return StatusCode::FORBIDDEN.into_response();
            }
            if payload.pvp_match_id.is_none() {
                let access = super::problem_access::resolve(
                    &pool,
                    &p,
                    Some(&user),
                    payload.contest_key.as_deref(),
                    payload.contest_id,
                    payload.practice.unwrap_or(false),
                )
                .await;
                if access.denied() {
                    return StatusCode::FORBIDDEN.into_response();
                }
                let Some(current) = access.current() else {
                    return context_required();
                };
                payload.contest_id = current.contest_id;
                payload.contest_key = current.contest_key.clone();
            }

            if payload.language.trim().eq_ignore_ascii_case("cpp_themis") {
                payload.language = "cpp_themis".to_string();
            }

            if !allowed_languages.is_empty() {
                let req_lang = payload.language.trim().to_uppercase();
                let family_lang = match req_lang.as_str() {
                    "CPP20" | "CPP23" | "CPP" | "CPP_THEMIS" => "CPP14",
                    "C" => "C11",
                    other => other,
                };
                let lang_ok = allowed_languages.iter().any(|al| {
                    al.eq_ignore_ascii_case(&req_lang) || al.eq_ignore_ascii_case(family_lang)
                });
                if !lang_ok {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "Selected language is not allowed for this problem." })),
                    )
                        .into_response();
                }
            }

            (pid, prob_pts, p.get("uid"))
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
    let mut resolved_is_virtual: bool = false;
    let mut contest_enable_pretests: bool = false;
    let mut contest_count_pretest_points: bool = false;
    let mut problem_is_pretested: bool = false;
    let mut contest_ended: bool = false;
    let mut banned_judge_names: Vec<String> = Vec::new();
    let mut contest_anticheat_policy: Option<ContestAnticheatPolicy> = None;
    let mut contest_staff_exempt = false;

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
                       organization_id::bigint AS organization_id, access_code,
                       run_pretests_only, enable_pretests, count_pretest_points,
                       anticheat_enabled, anticheat_auto_ban, anticheat_similarity_threshold,
                       anticheat_flag_threshold, anticheat_ban_duration_minutes
                FROM contests
                WHERE id = $1 AND deleted_at IS NULL FOR SHARE
                "#,
            )
            .bind(cid)
            .fetch_optional(&mut *tx)
            .await
        } else {
            let ck = payload
                .contest_key
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string();
            sqlx::query(
                r#"
                SELECT id, key, start_time, end_time, time_limit_seconds, locked_after,
                       is_public, is_private, is_private_users, is_organization_private,
                       organization_id::bigint AS organization_id, access_code,
                       run_pretests_only, enable_pretests, count_pretest_points,
                       anticheat_enabled, anticheat_auto_ban, anticheat_similarity_threshold,
                       anticheat_flag_threshold, anticheat_ban_duration_minutes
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
        if let Some((until, _reason)) =
            super::contests::active_contest_anticheat_ban(&pool, cid, user.id).await
        {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": format!(
                        "You are temporarily banned from submitting in this contest until {} (anti-cheat policy).",
                        until.to_rfc3339()
                    ),
                    "banned_until": until
                })),
            )
                .into_response();
        }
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

        if let Some(lock_resp) =
            super::contest_lock::enforce_for_contest_id(&pool, Some(&user), cid).await
        {
            return lock_resp;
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
        let enable_pretests_col: bool = c.get("enable_pretests");
        let run_pretests_col: bool = c.get("run_pretests_only");
        contest_enable_pretests = enable_pretests_col || run_pretests_col;
        contest_count_pretest_points = c.get("count_pretest_points");
        problem_is_pretested = cp_is_pretested;

        let is_curator_or_tester =
            super::contests::can_user_edit_contest(&pool, cid, org_id, &user).await
                || super::contests::is_contest_role_member(&pool, cid, user.id).await;
        contest_staff_exempt = is_curator_or_tester;

        let start_time: chrono::DateTime<chrono::Utc> = c.get("start_time");
        let end_time: chrono::DateTime<chrono::Utc> = c.get("end_time");
        let locked_after: Option<chrono::DateTime<chrono::Utc>> = c.get("locked_after");
        let tls: Option<f64> = c.get("time_limit_seconds");
        let now = chrono::Utc::now();
        contest_ended = now > end_time;

        let reg = sqlx::query(
            "SELECT is_virtual, spectate, is_disqualified, virtual_start_time, participation_start_time FROM contest_registrations WHERE contest_id = $1 AND user_id = $2 AND left_at IS NULL FOR UPDATE",
        )
        .bind(cid)
        .bind(user.id)
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten();

        if let Some(ref reg_row) = reg {
            resolved_is_virtual = reg_row.get("is_virtual");
        }

        if !is_curator_or_tester {
            if !super::contests::active(&pool, cid, user.id).await {
                return StatusCode::FORBIDDEN.into_response();
            }
            if let Some(la) = locked_after
                && now > la
            {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Contest submissions are locked." })),
                )
                    .into_response();
            }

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

            let is_virtual = resolved_is_virtual;
            let eff_start = reg_row
                .get::<Option<chrono::DateTime<chrono::Utc>>, _>("participation_start_time")
                .or_else(|| {
                    reg_row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("virtual_start_time")
                })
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
        contest_anticheat_policy = Some(ContestAnticheatPolicy {
            enabled: c.get("anticheat_enabled"),
            auto_ban: c.get("anticheat_auto_ban"),
            similarity_threshold: c.get("anticheat_similarity_threshold"),
            flag_threshold: c.get("anticheat_flag_threshold"),
            ban_duration_minutes: c.get("anticheat_ban_duration_minutes"),
        });
    }

    let policy = if resolved_contest_id.is_some() {
        let has_pretests = problem_has_pretests(&pool, problem_id).await;
        resolve_submission_grading_policy(GradingPolicyInput {
            in_contest: true,
            is_virtual: resolved_is_virtual,
            contest_ended,
            contest_enable_pretests,
            problem_is_pretested,
            contest_count_pretest_points,
            problem_has_pretests: has_pretests,
            is_system_test: false,
        })
    } else {
        GradingPolicyDecision {
            grading_phase: "full",
            include_pretest_points: true,
        }
    };
    let resolved_grading_phase = policy.grading_phase;
    let resolved_include_pretest_points = policy.include_pretest_points;

    let mut prebuilt_job = build_submission_job(
        &pool,
        0,
        problem_id,
        &problem_uid,
        &payload.language,
        &payload.source_code,
        resolved_grading_phase,
    )
    .await;
    let total_cases = prebuilt_job.testcases.len() as i32;
    let case_total = compute_policy_case_total(
        &prebuilt_job.testcases,
        resolved_grading_phase,
        resolved_include_pretest_points,
    );
    let max_points = problem_points;
    let generated_public_id = generate_submission_public_id();

    let insert_res = sqlx::query(
        r#"
        INSERT INTO submissions (
            public_id, user_id, problem_id, contest_id, language, source_code, verdict,
            points, total_cases, passed_cases, max_points, case_points, case_total,
            compile_error, grading_phase, include_pretest_points, is_virtual, pvp_match_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, 'QU', 0.0, $7, 0, $8, 0.0, $9, '', $10, $11, $12, $13)
        RETURNING id, public_id, submitted_at
        "#,
    )
    .bind(&generated_public_id)
    .bind(user.id)
    .bind(problem_id)
    .bind(resolved_contest_id)
    .bind(&payload.language)
    .bind(&payload.source_code)
    .bind(total_cases)
    .bind(max_points)
    .bind(case_total)
    .bind(resolved_grading_phase)
    .bind(resolved_include_pretest_points)
    .bind(resolved_is_virtual)
    .bind(payload.pvp_match_id)
    .fetch_one(&mut *tx)
    .await;

    match insert_res {
        Ok(row) => {
            if let Err(e) = tx.commit().await {
                return crate::error::err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            let sub_id: i32 = row.get("id");
            let sub_public_id: String = row.get("public_id");
            let sub_short_id = submission_short_id(&sub_public_id).to_string();
            prebuilt_job.submission_id = sub_id;

            if let (Some(cid), Some(ckey), Some(policy)) = (
                resolved_contest_id,
                resolved_contest_key.as_deref(),
                contest_anticheat_policy.as_ref(),
            ) && policy.enabled
                && !contest_staff_exempt
            {
                run_contest_anticheat_scan(AnticheatScanCtx {
                    pool: &pool,
                    contest_id: cid,
                    contest_key: ckey,
                    problem_id,
                    problem_code: &payload.problem_code,
                    submission_id: sub_id,
                    user: &user,
                    language: &payload.language,
                    source_code: &payload.source_code,
                    policy,
                })
                .await;
            }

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

            let tier = if resolved_contest_key.is_some() {
                "p1"
            } else {
                "p2"
            };

            if payload.async_mode {
                let queued_progress = crate::utils::redis_cache::SubmissionLiveProgress {
                    submission_id: sub_id as i64,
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
                    grading_phase: resolved_grading_phase.to_string(),
                    pretest_passed: None,
                    include_pretest_points: resolved_include_pretest_points,
                    is_virtual: resolved_is_virtual,
                };
                crate::realtime::emit_submission_progress(&pool, &queued_progress).await;

                if eligible_judges_available {
                    enqueue_or_fallback_submission(
                        &pool,
                        tier,
                        sub_id,
                        &payload.problem_code,
                        resolved_contest_key.as_deref(),
                        prebuilt_job,
                    )
                    .await;
                }

                return (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "status": "queued",
                        "submission_id": sub_id,
                        "id": sub_id,
                        "public_id": sub_public_id,
                        "short_id": sub_short_id,
                        "verdict": "QU",
                        "result": serde_json::Value::Null,
                        "grading_phase": resolved_grading_phase,
                        "pretest_passed": serde_json::Value::Null,
                        "include_pretest_points": resolved_include_pretest_points,
                        "is_virtual": resolved_is_virtual,
                        "current_case": 0,
                        "total_cases": total_cases,
                        "passed_cases": 0,
                        "points": 0.0,
                        "max_points": max_points,
                        "case_points": 0.0,
                        "case_total": case_total,
                        "time_ms": 0.0,
                        "memory_kb": 0,
                        "compile_error": "",
                        "problem": payload.problem_code,
                        "problem_code": payload.problem_code,
                        "language": payload.language,
                        "memory_taken": 0,
                        "time_taken": 0.0,
                    })),
                )
                    .into_response();
            }

            let queued_pool = pool.clone();
            tokio::spawn(async move {
                crate::realtime::emit_submission_by_id(&queued_pool, sub_id).await;
            });

            let outcome = if eligible_judges_available {
                let wait_timeout = resolve_submission_timeout(&prebuilt_job);
                let waiter_rx = register_submission_waiter(sub_id).await;
                enqueue_or_fallback_submission(
                    &pool,
                    tier,
                    sub_id,
                    &payload.problem_code,
                    resolved_contest_key.as_deref(),
                    prebuilt_job,
                )
                .await;
                if let Ok(Ok(res)) = tokio::time::timeout(wait_timeout, waiter_rx).await {
                    res
                } else {
                    DispatchOutcome {
                        verdict: "QU".to_string(),
                        grading_phase: resolved_grading_phase.to_string(),
                        pretest_passed: None,
                        include_pretest_points: resolved_include_pretest_points,
                        is_virtual: resolved_is_virtual,
                        time_s: 0.0,
                        memory_kb: 0,
                        points: 0.0,
                        max_points,
                        case_points: 0.0,
                        case_total,
                        total_cases,
                        passed_cases: 0,
                        compile_error: String::new(),
                    }
                }
            } else {
                DispatchOutcome {
                    verdict: "QU".to_string(),
                    grading_phase: resolved_grading_phase.to_string(),
                    pretest_passed: None,
                    include_pretest_points: resolved_include_pretest_points,
                    is_virtual: resolved_is_virtual,
                    time_s: 0.0,
                    memory_kb: 0,
                    points: 0.0,
                    max_points,
                    case_points: 0.0,
                    case_total,
                    total_cases,
                    passed_cases: 0,
                    compile_error: String::new(),
                }
            };

            let sync_result = crate::utils::redis_cache::map_db_verdict_to_result(&outcome.verdict);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "submission_id": sub_id,
                    "id": sub_id,
                    "public_id": sub_public_id,
                    "short_id": sub_short_id,
                    "verdict": outcome.verdict,
                    "result": sync_result,
                    "grading_phase": outcome.grading_phase,
                    "pretest_passed": outcome.pretest_passed,
                    "include_pretest_points": outcome.include_pretest_points,
                    "is_virtual": outcome.is_virtual,
                    "current_case": outcome.total_cases,
                    "total_cases": outcome.total_cases,
                    "passed_cases": outcome.passed_cases,
                    "points": outcome.points,
                    "max_points": outcome.max_points,
                    "case_points": outcome.case_points,
                    "case_total": outcome.case_total,
                    "time_ms": (outcome.time_s * 1000.0 * 1000.0).round() / 1000.0,
                    "memory_kb": outcome.memory_kb,
                    "compile_error": outcome.compile_error,
                    "problem": payload.problem_code,
                    "problem_code": payload.problem_code,
                    "language": payload.language,
                    "memory_taken": outcome.memory_kb,
                    "time_taken": outcome.time_s,
                })),
            )
                .into_response()
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

fn resolve_effective_testcase_visibility(
    contest_id: Option<i32>,
    contest_vis: Option<&str>,
    problem_vis: &str,
    legacy_result_vis: &str,
) -> &'static str {
    if contest_id.is_some()
        && let Some(cv) = contest_vis
    {
        match cv.trim() {
            "summary_only" => return "summary_only",
            "subtask_only" => return "subtask_only",
            "case_verdict_only" => return "case_verdict_only",
            "full_detail" => return "full_detail",
            _ => {}
        }
    }
    match problem_vis.trim() {
        "summary_only" => "summary_only",
        "subtask_only" => "subtask_only",
        "case_verdict_only" => "case_verdict_only",
        "full_detail" => "full_detail",
        "hidden" => "summary_only",
        _ => match legacy_result_vis.trim() {
            "hidden" => "summary_only",
            "summary" => "subtask_only",
            _ => "case_verdict_only",
        },
    }
}

fn verdict_severity(v: &str) -> u8 {
    match v {
        "AC" => 0,
        "PA" | "SC" => 1,
        "WA" => 2,
        "IR" => 3,
        "OLE" => 4,
        "RTE" | "RE" => 5,
        "TLE" => 6,
        "MLE" => 7,
        "CE" => 8,
        "IE" => 9,
        _ => 2,
    }
}

async fn get_problem_submission(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Path((problem_code, key)): Path<(String, String)>,
) -> impl IntoResponse {
    let sub_id = match resolve_submission_id(&pool, &key).await {
        Ok(id) => id,
        Err(ResolveSubError::AmbiguousPrefix) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "Ambiguous submission hash prefix; please specify more characters." })),
            )
                .into_response();
        }
        Err(ResolveSubError::NotFound) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Submission not found" })),
            )
                .into_response();
        }
    };
    let owner_problem: Option<String> = sqlx::query_scalar(
        "SELECT p.code FROM submissions s JOIN problems p ON p.id = s.problem_id WHERE s.id = $1",
    )
    .bind(sub_id)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();
    if owner_problem.as_deref() != Some(problem_code.trim()) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found for problem" })),
        )
            .into_response();
    }
    get_submission_inner(auth, pool, sub_id)
        .await
        .into_response()
}

async fn get_submission(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let id = match resolve_submission_id(&pool, &key).await {
        Ok(id) => id,
        Err(ResolveSubError::AmbiguousPrefix) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "Ambiguous submission hash prefix; please specify more characters." })),
            )
                .into_response();
        }
        Err(ResolveSubError::NotFound) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Submission not found" })),
            )
                .into_response();
        }
    };
    get_submission_inner(auth, pool, id).await.into_response()
}

async fn get_submission_inner(auth: OptionalAuthUser, pool: PgPool, id: i32) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.user_id, s.problem_id, s.contest_id, u.username,
               COALESCE(pr.avatar_url, '') AS avatar_url, p.code AS problem_code,
               p.is_public, p.author_id, p.is_organization_private,
               p.organization_id::bigint AS organization_id, p.publish_date,
               p.testcase_visibility AS problem_testcase_visibility,
               p.testcase_result_visibility, p.allow_view_feedback,
               p.allow_source_access, p.submission_source_visibility,
               p.points::double precision AS problem_points,
               c.key AS contest_key, c.organization_id::bigint AS contest_org_id,
               c.testcase_visibility AS contest_testcase_visibility,
               c.end_time AS contest_end_time, c.frozen_last_minutes,
               c.is_frozen AS contest_is_frozen, c.freeze_time AS contest_freeze_time,
               pm.status AS pvp_match_status,
               s.language, s.verdict, s.points, s.time_taken, s.memory_taken,
               s.total_cases, s.passed_cases, s.max_points, s.case_points, s.case_total,
               s.grading_phase, s.pretest_passed, s.include_pretest_points, s.is_virtual,
               s.compile_error, s.judge_name, s.submitted_at, s.rejudged_at
        FROM submissions s
        JOIN users u ON s.user_id = u.id
        LEFT JOIN profiles pr ON pr.user_id = u.id
        JOIN problems p ON s.problem_id = p.id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        LEFT JOIN pvp_matches pm ON s.pvp_match_id = pm.id
        WHERE s.id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    match row {
        Ok(Some(s)) => {
            let sub_user_id: i32 = s.get("user_id");
            let prob_id: i32 = s.get("problem_id");
            let author_id: Option<i32> = s.get("author_id");
            let is_public: bool = s.get("is_public");
            let is_org_private: bool = s.get("is_organization_private");
            let org_id: Option<i64> = s.get("organization_id");
            let publish_date: chrono::DateTime<chrono::Utc> = s.get("publish_date");
            let contest_id: Option<i32> = s.get("contest_id");
            let contest_key: Option<String> = s.get("contest_key");
            let contest_org_id: Option<i64> = s.get("contest_org_id");
            let submitted_at: chrono::DateTime<chrono::Utc> = s.get("submitted_at");
            let rejudged_at: Option<chrono::DateTime<chrono::Utc>> = s.get("rejudged_at");

            let viewer = auth.0.as_ref();
            let is_owner = viewer.map(|u| u.id == sub_user_id).unwrap_or(false);
            let is_global_sub_admin = viewer
                .map(|u| {
                    u.is_superuser
                        || u.admin_tier == "owner"
                        || u.admin_tier == "super_admin"
                        || u.has_perm("view_all_submission")
                })
                .unwrap_or(false);
            let is_prob_editor = match viewer {
                Some(u) => can_user_edit_problem(&pool, prob_id, author_id, u).await,
                None => false,
            };
            let is_contest_staff = match (contest_id, viewer) {
                (Some(cid), Some(u)) => {
                    super::contests::can_user_edit_contest(&pool, cid, contest_org_id, u).await
                        || super::contests::is_contest_role_member(&pool, cid, u.id).await
                }
                _ => false,
            };

            if !is_global_sub_admin
                && !is_prob_editor
                && !is_contest_staff
                && !super::problem_access::submission_scope(&pool, prob_id, contest_id, viewer)
                    .await
            {
                return if viewer.is_some() {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::UNAUTHORIZED
                }
                .into_response();
            }
            let pvp_active =
                s.get::<Option<String>, _>("pvp_match_status").as_deref() == Some("active");
            let mut allowed = is_owner
                || is_global_sub_admin
                || (!pvp_active && (is_prob_editor || is_contest_staff));
            if pvp_active && !(is_owner || is_global_sub_admin) {
                allowed = false;
            } else if !allowed {
                let standalone_ok = can_user_view_problem(
                    &pool,
                    prob_id,
                    is_public,
                    author_id,
                    is_org_private,
                    org_id,
                    publish_date,
                    viewer,
                )
                .await;
                let contest_ok = if let Some(ref ckey) = contest_key {
                    super::contests::can_user_view_problem_in_contest(&pool, ckey, prob_id, viewer)
                        .await
                } else {
                    contest_id.is_none()
                };
                allowed = standalone_ok && contest_ok;
                if !allowed && let Some(ref ckey) = contest_key {
                    allowed = super::contests::can_user_view_problem_in_contest(
                        &pool, ckey, prob_id, viewer,
                    )
                    .await;
                }
            }

            if !allowed {
                if viewer.is_none() {
                    return crate::error::sanitized_error(
                        StatusCode::UNAUTHORIZED,
                        "Unauthenticated guest attempted to view restricted submission",
                    )
                    .into_response();
                }
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Permission denied to view this submission",
                )
                .into_response();
            }

            let frozen_last: Option<i32> = s.get("frozen_last_minutes");
            let contest_end: Option<chrono::DateTime<chrono::Utc>> = s.get("contest_end_time");
            let contest_is_frozen: Option<bool> = s.get("contest_is_frozen");
            let contest_freeze_time: Option<chrono::DateTime<chrono::Utc>> =
                s.get("contest_freeze_time");
            let frozen_masked =
                if is_owner || is_global_sub_admin || is_prob_editor || is_contest_staff {
                    false
                } else if let Some(end_ts) = contest_end {
                    let now = chrono::Utc::now();
                    if now < end_ts {
                        let mins = frozen_last.unwrap_or(0);
                        if mins > 0 {
                            let freeze_start = end_ts - chrono::Duration::minutes(mins as i64);
                            now >= freeze_start && submitted_at >= freeze_start
                        } else if let Some(ft) = contest_freeze_time {
                            now >= ft && submitted_at >= ft
                        } else {
                            contest_is_frozen.unwrap_or(false)
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };

            let prob_tc_vis: String = s.get("problem_testcase_visibility");
            let tcr_vis: String = s.get("testcase_result_visibility");
            let contest_tc_vis: Option<String> = s.get("contest_testcase_visibility");
            let allow_feedback: bool = s.get("allow_view_feedback");
            let effective_visibility = if frozen_masked {
                "summary_only"
            } else {
                resolve_effective_testcase_visibility(
                    contest_id,
                    contest_tc_vis.as_deref(),
                    &prob_tc_vis,
                    &tcr_vis,
                )
            };
            let is_admin_view = !frozen_masked
                && (viewer
                    .map(|u| u.is_staff || u.is_superuser || u.admin_tier != "none")
                    .unwrap_or(false)
                    || is_contest_staff);

            let raw_verdict: String = s.get("verdict");
            let db_points: f64 = s.get("points");
            let db_time_taken: f64 = s.get("time_taken");
            let db_memory_taken: i32 = s.get("memory_taken");
            let db_total_cases: i32 = s.get("total_cases");
            let db_passed_cases: i32 = s.get("passed_cases");
            let db_max_points: f64 = s.get("max_points");
            let db_problem_points: f64 = s.get("problem_points");
            let db_case_points: f64 = s.get("case_points");
            let db_case_total: f64 = s.get("case_total");
            let db_compile_error: String = s.get("compile_error");
            let db_judge_name: String = s.get("judge_name");
            let resolved_problem_max = if db_problem_points > 0.0 {
                db_problem_points
            } else if db_max_points > 0.0 {
                db_max_points
            } else {
                100.0
            };

            let tc_rows = if frozen_masked || raw_verdict == "QU" {
                Vec::new()
            } else {
                sqlx::query(
                    r#"
                    SELECT st.testcase_id, st.case_number, st.batch_id,
                           COALESCE(pt.batch_number, 0) AS pt_batch_number,
                           COALESCE(st.is_pretest, COALESCE(pt.is_pretest, FALSE)) AS tc_is_pretest,
                           st.verdict, st.points, st.max_points,
                           st.time_taken, st.memory_taken, st.stdout, st.stderr,
                           st.checker_feedback, st.input_preview,
                           st.expected_preview, st.output_preview
                    FROM submission_testcases st
                    LEFT JOIN problem_testcases pt ON pt.id = st.testcase_id
                    WHERE st.submission_id = $1
                    ORDER BY CASE WHEN st.case_number > 0 THEN st.case_number ELSE st.id END ASC, st.id ASC
                    "#,
                )
                .bind(id)
                .fetch_all(&pool)
                .await
                .unwrap_or_default()
            };

            let batch_max_map: std::collections::HashMap<i32, f64> = if tc_rows.is_empty() {
                std::collections::HashMap::new()
            } else {
                sqlx::query(
                    "SELECT batch_number, points FROM problem_testcases WHERE problem_id = $1 AND case_type = 'batch_start'",
                )
                .bind(prob_id as i64)
                .fetch_all(&pool)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|r| (r.get::<i32, _>("batch_number"), r.get::<f64, _>("points")))
                .collect()
            };

            struct SubtaskAgg {
                batch_id: i32,
                worst_verdict: String,
                earned_raw: f64,
                passed_cases: i32,
                total_cases: i32,
                time_taken: f64,
                memory_taken: i32,
                has_non_ac: bool,
            }
            let mut subtask_map: std::collections::BTreeMap<i32, SubtaskAgg> =
                std::collections::BTreeMap::new();
            let mut all_testcases_full = Vec::with_capacity(tc_rows.len());

            for (idx, tc) in tc_rows.into_iter().enumerate() {
                let tc_id: Option<i32> = tc.get("testcase_id");
                let raw_case_num: i32 = tc.get("case_number");
                let case_number = if raw_case_num > 0 {
                    raw_case_num
                } else {
                    (idx + 1) as i32
                };
                let raw_batch_id: i32 = tc.get("batch_id");
                let pt_batch: i32 = tc.get("pt_batch_number");
                let batch_id = if raw_batch_id > 0 {
                    raw_batch_id
                } else {
                    pt_batch
                };
                let tc_is_pretest: bool = tc.get("tc_is_pretest");
                let tc_verdict: String = tc.get("verdict");
                let tc_points: f64 = tc.get("points");
                let tc_max_points: f64 = tc.get("max_points");
                let tc_time: f64 = tc.get("time_taken");
                let tc_mem: i32 = tc.get("memory_taken");
                let tc_stdout: Option<String> = tc.get("stdout");
                let tc_stderr: Option<String> = tc.get("stderr");
                let tc_fb: String = tc.get("checker_feedback");
                let tc_in_prev: String = tc.get("input_preview");
                let tc_exp_prev: String = tc.get("expected_preview");
                let tc_out_prev: String = tc.get("output_preview");

                if batch_id > 0 {
                    let agg = subtask_map.entry(batch_id).or_insert_with(|| SubtaskAgg {
                        batch_id,
                        worst_verdict: "AC".to_string(),
                        earned_raw: 0.0,
                        passed_cases: 0,
                        total_cases: 0,
                        time_taken: 0.0,
                        memory_taken: 0,
                        has_non_ac: false,
                    });
                    agg.total_cases += 1;
                    if tc_verdict == "AC" {
                        agg.passed_cases += 1;
                    } else {
                        agg.has_non_ac = true;
                        if verdict_severity(&tc_verdict) > verdict_severity(&agg.worst_verdict) {
                            agg.worst_verdict = tc_verdict.clone();
                        }
                    }
                    agg.earned_raw += tc_points.max(0.0);
                    agg.time_taken += tc_time;
                    agg.memory_taken = agg.memory_taken.max(tc_mem);
                }

                all_testcases_full.push((
                    tc_id,
                    case_number,
                    batch_id,
                    tc_is_pretest,
                    tc_verdict,
                    tc_points,
                    tc_max_points,
                    tc_time,
                    tc_mem,
                    tc_stdout,
                    tc_stderr,
                    tc_fb,
                    tc_in_prev,
                    tc_exp_prev,
                    tc_out_prev,
                ));
            }

            let scale_ratio = if db_case_total > 0.0 && resolved_problem_max > 0.0 {
                resolved_problem_max / db_case_total
            } else {
                1.0
            };

            let built_subtasks: Vec<serde_json::Value> = subtask_map
                .into_values()
                .map(|agg| {
                    let batch_raw_max = batch_max_map.get(&agg.batch_id).copied().unwrap_or(0.0);
                    let batch_verdict = if !agg.has_non_ac && agg.total_cases > 0 {
                        "AC".to_string()
                    } else {
                        agg.worst_verdict.clone()
                    };
                    let scaled_earned = ((agg.earned_raw * scale_ratio) * 100.0).round() / 100.0;
                    let scaled_max = ((batch_raw_max * scale_ratio) * 100.0).round() / 100.0;
                    let norm_status =
                        crate::utils::redis_cache::map_db_verdict_to_result(&batch_verdict)
                            .unwrap_or_else(|| batch_verdict.clone());
                    serde_json::json!({
                        "batch_id": agg.batch_id,
                        "subtask_index": agg.batch_id,
                        "verdict": batch_verdict,
                        "status": norm_status,
                        "points": scaled_earned,
                        "max_points": scaled_max,
                        "raw_points": (agg.earned_raw * 100.0).round() / 100.0,
                        "raw_max_points": batch_raw_max,
                        "passed_cases": agg.passed_cases,
                        "total_cases": agg.total_cases,
                        "time_taken": agg.time_taken,
                        "time_ms": (agg.time_taken * 1000.0).round(),
                        "memory_taken": agg.memory_taken,
                        "memory_kb": agg.memory_taken,
                    })
                })
                .collect();

            let (subtasks, testcases) = if frozen_masked
                || (!is_admin_view && effective_visibility == "summary_only")
            {
                (Vec::new(), Vec::new())
            } else if !is_admin_view && effective_visibility == "subtask_only" {
                (built_subtasks, Vec::new())
            } else {
                let show_full_case_io = is_admin_view || effective_visibility == "full_detail";
                let mapped_cases: Vec<serde_json::Value> = all_testcases_full
                    .into_iter()
                    .map(
                        |(
                            tc_id,
                            case_number,
                            batch_id,
                            tc_is_pretest,
                            tc_verdict,
                            tc_points,
                            tc_max_points,
                            tc_time,
                            tc_mem,
                            tc_stdout,
                            tc_stderr,
                            tc_fb,
                            tc_in_prev,
                            tc_exp_prev,
                            tc_out_prev,
                        )| {
                            let status_norm = crate::utils::redis_cache::map_db_verdict_to_result(&tc_verdict)
                                .unwrap_or_else(|| tc_verdict.clone());
                            serde_json::json!({
                                "testcase_id": tc_id,
                                "case_number": case_number,
                                "batch_id": batch_id,
                                "is_pretest": tc_is_pretest,
                                "verdict": tc_verdict,
                                "status": status_norm,
                                "points": tc_points,
                                "max_points": tc_max_points,
                                "time_taken": tc_time,
                                "time_ms": (tc_time * 1000.0).round(),
                                "memory_taken": tc_mem,
                                "memory_kb": tc_mem,
                                "stdout": if show_full_case_io { tc_stdout } else { None },
                                "stderr": if show_full_case_io { tc_stderr } else { None },
                                "checker_feedback": if show_full_case_io && !tc_fb.is_empty() { serde_json::Value::String(tc_fb) } else { serde_json::Value::Null },
                                "input_preview": if show_full_case_io && !tc_in_prev.is_empty() { serde_json::Value::String(tc_in_prev) } else { serde_json::Value::Null },
                                "expected_preview": if show_full_case_io && !tc_exp_prev.is_empty() { serde_json::Value::String(tc_exp_prev) } else { serde_json::Value::Null },
                                "output_preview": if show_full_case_io && !tc_out_prev.is_empty() { serde_json::Value::String(tc_out_prev) } else { serde_json::Value::Null },
                            })
                        },
                    )
                    .collect();
                (built_subtasks, mapped_cases)
            };

            let allow_source_access: bool = s.get("allow_source_access");
            let sub_vis: String = s.get("submission_source_visibility");
            let can_view_source = if let Some(u) = viewer {
                if pvp_active {
                    is_owner || is_global_sub_admin
                } else if is_owner || is_global_sub_admin || is_prob_editor || is_contest_staff {
                    true
                } else {
                    let active_contest = contest_end
                        .map(|end_ts| chrono::Utc::now() < end_ts)
                        .unwrap_or(false);
                    if active_contest || is_user_banned_from_problem(&pool, prob_id, u.id).await {
                        false
                    } else {
                        let has_ac = matches!(
                            sqlx::query("SELECT 1 FROM submissions WHERE user_id = $1 AND problem_id = $2 AND verdict = 'AC' AND COALESCE(grading_phase, 'full') = 'full' LIMIT 1")
                                .bind(u.id)
                                .bind(prob_id)
                                .fetch_optional(&pool)
                                .await,
                            Ok(Some(_))
                        );
                        let standalone_view = can_user_view_problem(
                            &pool,
                            prob_id,
                            is_public,
                            author_id,
                            is_org_private,
                            org_id,
                            publish_date,
                            Some(u),
                        )
                        .await;
                        standalone_view
                            && match sub_vis.as_str() {
                                "hidden" => false,
                                "always" => is_public && !is_org_private,
                                "after_ac" => u.can_access_submission_source(
                                    sub_user_id,
                                    is_public,
                                    has_ac,
                                    true,
                                ),
                                _ => u.can_access_submission_source(
                                    sub_user_id,
                                    is_public,
                                    has_ac,
                                    allow_source_access,
                                ),
                            }
                    }
                }
            } else {
                false
            };

            let can_rejudge = viewer
                .map(|u| {
                    u.is_superuser
                        || u.admin_tier == "owner"
                        || u.admin_tier == "super_admin"
                        || u.has_perm("rejudge_submission")
                        || is_contest_staff
                        || is_prob_editor
                })
                .unwrap_or(false);
            let can_abort = viewer
                .map(|u| {
                    u.is_superuser
                        || u.admin_tier == "owner"
                        || u.admin_tier == "super_admin"
                        || u.has_perm("abort_submission")
                        || is_contest_staff
                        || is_prob_editor
                })
                .unwrap_or(false);

            let live_opt = if !frozen_masked && raw_verdict == "QU" {
                crate::utils::redis_cache::get_submission_progress(id as i64).await
            } else {
                None
            };

            let verdict: String = if frozen_masked {
                "?".to_string()
            } else {
                raw_verdict.clone()
            };
            let show_feedback = is_admin_view || allow_feedback;
            let status_str: String = if frozen_masked {
                "done".to_string()
            } else if let Some(ref live) = live_opt {
                live.status.clone()
            } else {
                crate::utils::redis_cache::status_from_db_verdict(&raw_verdict).to_string()
            };
            let result_val: Option<String> = if frozen_masked {
                None
            } else if let Some(ref live) = live_opt {
                live.result.clone()
            } else {
                crate::utils::redis_cache::map_db_verdict_to_result(&raw_verdict)
            };
            let total_cases: i32 = if frozen_masked {
                0
            } else if let Some(ref live) = live_opt {
                live.total_cases.max(db_total_cases)
            } else {
                db_total_cases
            };
            let current_case: i32 = if frozen_masked {
                0
            } else if let Some(ref live) = live_opt {
                live.current_case
            } else if raw_verdict != "QU" {
                total_cases
            } else {
                0
            };
            let passed_cases: i32 = if frozen_masked {
                0
            } else if let Some(ref live) = live_opt {
                live.passed_cases
            } else {
                db_passed_cases
            };
            let max_points: f64 = if frozen_masked {
                0.0
            } else {
                resolved_problem_max
            };
            let points: f64 = if frozen_masked {
                0.0
            } else if let Some(ref live) = live_opt {
                live.points.clamp(0.0, resolved_problem_max)
            } else {
                db_points.clamp(0.0, resolved_problem_max)
            };
            let case_points: f64 = if frozen_masked {
                0.0
            } else if let Some(ref live) = live_opt {
                live.case_points
            } else {
                db_case_points
            };
            let case_total: f64 = if frozen_masked {
                0.0
            } else if let Some(ref live) = live_opt {
                if live.case_total > 0.0 {
                    live.case_total
                } else {
                    db_case_total
                }
            } else {
                db_case_total
            };
            let time_taken: f64 = if frozen_masked {
                0.0
            } else if let Some(ref live) = live_opt {
                live.time_ms / 1000.0
            } else {
                db_time_taken
            };
            let time_ms: f64 = if frozen_masked {
                0.0
            } else if let Some(ref live) = live_opt {
                live.time_ms
            } else {
                (db_time_taken * 1000.0 * 1000.0).round() / 1000.0
            };
            let memory_taken: i32 = if frozen_masked {
                0
            } else if let Some(ref live) = live_opt {
                live.memory_kb as i32
            } else {
                db_memory_taken
            };
            let compile_error: String = if frozen_masked || !show_feedback {
                String::new()
            } else if verdict == "IE" && !is_admin_view {
                "Internal judge error occurred while grading this submission. Please contact an administrator.".to_string()
            } else if let Some(ref live) = live_opt {
                live.compile_error.clone()
            } else {
                db_compile_error
            };
            let db_grading_phase: String = s.get("grading_phase");
            let db_pretest_passed: Option<bool> = s.get("pretest_passed");
            let db_include_pretest_points: bool = s.get("include_pretest_points");
            let db_is_virtual: bool = s.get("is_virtual");
            let grading_phase = if let Some(ref live) = live_opt {
                if live.grading_phase.trim().is_empty() {
                    db_grading_phase
                } else {
                    live.grading_phase.clone()
                }
            } else {
                db_grading_phase
            };
            let pretest_passed: Option<bool> = if frozen_masked {
                None
            } else if let Some(ref live) = live_opt {
                live.pretest_passed.or(db_pretest_passed)
            } else {
                db_pretest_passed
            };
            let include_pretest_points = if let Some(ref live) = live_opt {
                live.include_pretest_points
            } else {
                db_include_pretest_points
            };
            let is_virtual = db_is_virtual;

            let judge_node: Option<String> = if is_admin_view && !db_judge_name.trim().is_empty() {
                Some(db_judge_name)
            } else {
                None
            };

            let public_id: String = s.get("public_id");
            let short_id = submission_short_id(&public_id).to_string();
            let problem_code: String = s.get("problem_code");
            let mut data_val = serde_json::json!({
                "id": s.get::<i32, _>("id"),
                "submission_id": s.get::<i32, _>("id") as i64,
                "public_id": public_id,
                "short_id": short_id,
                "username": s.get::<String, _>("username"),
                "avatar_url": s.get::<String, _>("avatar_url"),
                "problem": problem_code,
                "problem_code": problem_code,
                "contest_key": contest_key,
                "language": s.get::<String, _>("language"),
                "status": status_str,
                "result": result_val,
                "verdict": verdict,
                "current_case": current_case,
                "total_cases": total_cases,
                "passed_cases": passed_cases,
                "points": points,
                "max_points": max_points,
                "case_points": case_points,
                "case_total": case_total,
                "time_ms": time_ms,
                "time_taken": time_taken,
                "memory_kb": memory_taken as i64,
                "memory_taken": memory_taken,
                "compile_error": compile_error,
                "submitted_at": submitted_at,
                "rejudged_at": rejudged_at,
                "judge_node": judge_node,
                "is_admin_view": is_admin_view,
                "effective_visibility": effective_visibility,
                "subtasks": subtasks,
                "testcases": testcases,
                "is_owner": is_owner,
                "can_view_source": can_view_source,
                "can_rejudge": can_rejudge,
                "can_abort": can_abort,
            });
            if let Some(obj) = data_val.as_object_mut() {
                obj.insert("grading_phase".into(), serde_json::json!(grading_phase));
                obj.insert("pretest_passed".into(), serde_json::json!(pretest_passed));
                obj.insert(
                    "include_pretest_points".into(),
                    serde_json::json!(include_pretest_points),
                );
                obj.insert("is_virtual".into(), serde_json::json!(is_virtual));
            }
            Json(serde_json::json!({
                "status": "success",
                "data": data_val
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Submission not found" })),
        )
            .into_response(),
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn get_submission_source(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let id = match resolve_submission_id(&pool, &key).await {
        Ok(id) => id,
        Err(ResolveSubError::AmbiguousPrefix) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "Ambiguous submission hash prefix; please specify more characters." })),
            )
                .into_response();
        }
        Err(ResolveSubError::NotFound) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "Submission not found" })),
            )
                .into_response();
        }
    };
    let row = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.user_id, s.contest_id, s.source_code, s.language,
               p.id AS problem_id, p.code AS problem_code, p.is_public, p.author_id, p.is_organization_private,
               p.organization_id::bigint AS organization_id, p.publish_date,
               p.allow_source_access, p.submission_source_visibility,
               c.end_time AS contest_end_time, c.organization_id::bigint AS contest_org_id,
               pm.status AS pvp_match_status
        FROM submissions s
        JOIN problems p ON s.problem_id = p.id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        LEFT JOIN pvp_matches pm ON s.pvp_match_id = pm.id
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
            let author_id: Option<i32> = s.get("author_id");
            let is_org_private: bool = s.get("is_organization_private");
            let org_id: Option<i64> = s.get("organization_id");
            let publish_date: chrono::DateTime<chrono::Utc> = s.get("publish_date");
            let allow_source_access: bool = s.get("allow_source_access");
            let sub_vis: String = s.get("submission_source_visibility");
            let problem_id: i32 = s.get("problem_id");
            let contest_id: Option<i32> = s.get("contest_id");
            let contest_org_id: Option<i64> = s.get("contest_org_id");
            let contest_end: Option<chrono::DateTime<chrono::Utc>> = s.get("contest_end_time");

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

            let pvp_active =
                s.get::<Option<String>, _>("pvp_match_status").as_deref() == Some("active");
            let scoped =
                super::problem_access::submission_scope(&pool, problem_id, contest_id, Some(&user))
                    .await;
            let is_privileged = (user.id == sub_user_id && scoped)
                || user.is_superuser
                || user.admin_tier == "owner"
                || user.admin_tier == "super_admin"
                || user.has_perm("view_all_submission")
                || (!pvp_active
                    && (can_user_edit_problem(&pool, problem_id, author_id, &user).await
                        || match contest_id {
                            Some(cid) => {
                                super::contests::can_user_edit_contest(
                                    &pool,
                                    cid,
                                    contest_org_id,
                                    &user,
                                )
                                .await
                                    || super::contests::is_contest_role_member(&pool, cid, user.id)
                                        .await
                            }
                            None => false,
                        }));

            let allowed = if is_privileged {
                true
            } else if !scoped
                || pvp_active
                || contest_end
                    .map(|end_ts| chrono::Utc::now() < end_ts)
                    .unwrap_or(false)
                || is_user_banned_from_problem(&pool, problem_id, user.id).await
                || !can_user_view_problem(
                    &pool,
                    problem_id,
                    problem_is_public,
                    author_id,
                    is_org_private,
                    org_id,
                    publish_date,
                    Some(&user),
                )
                .await
            {
                false
            } else {
                let ac_check = sqlx::query(
                    "SELECT 1 FROM submissions WHERE user_id = $1 AND problem_id = $2 AND verdict = 'AC' AND COALESCE(grading_phase, 'full') = 'full' LIMIT 1",
                )
                .bind(user.id)
                .bind(problem_id)
                .fetch_optional(&pool)
                .await;
                let has_ac = matches!(ac_check, Ok(Some(_)));

                match sub_vis.as_str() {
                    "hidden" => false,
                    "always" => problem_is_public && !is_org_private,
                    "after_ac" => user.can_access_submission_source(
                        sub_user_id,
                        problem_is_public,
                        has_ac,
                        true,
                    ),
                    _ => user.can_access_submission_source(
                        sub_user_id,
                        problem_is_public,
                        has_ac,
                        allow_source_access,
                    ),
                }
            };

            if !allowed {
                return crate::error::sanitized_error(
                    StatusCode::FORBIDDEN,
                    "Submission source access denied",
                )
                .into_response();
            }

            let public_id: String = s.get("public_id");
            let short_id = submission_short_id(&public_id).to_string();
            Json(serde_json::json!({
                "status": "success",
                "data": {
                    "id": id,
                    "public_id": public_id,
                    "short_id": short_id,
                    "problem": s.get::<String, _>("problem_code"),
                    "problem_code": s.get::<String, _>("problem_code"),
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

// 6. Organizations (core handlers delegated to api::organizations)
async fn create_organization(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<CreateOrgPayload>,
) -> impl IntoResponse {
    let clean_slug = match super::organizations::validate_org_slug(&payload.slug) {
        Ok(s) => s,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };
    let clean_name = payload.name.trim().to_string();
    if clean_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Organization name is required." })),
        )
            .into_response();
    }
    let raw_about = payload.about.unwrap_or_default();
    if let Err(err) = crate::utils::sanitize::reject_script_injection(&clean_name)
        .and_then(|_| crate::utils::sanitize::reject_script_injection(&raw_about))
    {
        return err.into_response();
    }
    let clean_about = crate::utils::sanitize::sanitize_rich_text(&raw_about);

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let res = sqlx::query(
        r#"
        INSERT INTO organizations (slug, name, about, access_code)
        VALUES ($1, $2, $3, COALESCE($4, ''))
        RETURNING id
        "#,
    )
    .bind(&clean_slug)
    .bind(&clean_name)
    .bind(&clean_about)
    .bind(payload.access_code.as_deref().map(str::trim))
    .fetch_one(&mut *tx)
    .await;

    let org_id: i32 = match res {
        Ok(row) => row.get("id"),
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Failed to create organization." })),
            )
                .into_response();
        }
    };

    if let Err(e) = sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, is_admin) VALUES ($1, $2, TRUE) ON CONFLICT (organization_id, user_id) DO UPDATE SET is_admin = TRUE",
    )
    .bind(org_id)
    .bind(user.id)
    .execute(&mut *tx)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }
    if let Err(e) = sqlx::query(
        "INSERT INTO organization_admins (organization_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(org_id as i64)
    .bind(user.id as i64)
    .execute(&mut *tx)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "success",
            "message": "Organization created",
            "id": org_id,
            "slug": clean_slug
        })),
    )
        .into_response()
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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

    let _ = sqlx::query(
        "DELETE FROM judge_organizationtranslation WHERE organization_id = $1 AND lang = $2",
    )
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
async fn list_comments(
    auth: OptionalAuthUser,
    State(pool): State<PgPool>,
    Query(params): Query<PaginationQuery>,
) -> impl IntoResponse {
    let (_page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 100);
    let viewer_id = auth.0.as_ref().map(|u| u.id).unwrap_or(-1);
    let can_see_private = auth
        .0
        .as_ref()
        .map(|u| {
            u.is_superuser
                || u.admin_tier == "owner"
                || u.admin_tier == "super_admin"
                || u.has_perm("see_private_problem")
                || u.has_perm("edit_all_problem")
        })
        .unwrap_or(false);

    let rows = sqlx::query(
        r#"
        SELECT c.id, u.username, COALESCE(pr.avatar_url, '') AS avatar_url, c.body, c.score, c.is_locked, c.created_at, p.code as problem_code
        FROM comments c
        JOIN users u ON c.user_id = u.id
        LEFT JOIN profiles pr ON pr.user_id = u.id
        LEFT JOIN problems p ON c.problem_id = p.id
        WHERE c.deleted_at IS NULL
          AND ($1::text IS NULL OR p.code = $1)
          AND (
              c.problem_id IS NULL
              OR $2 = TRUE
              OR (p.is_public = TRUE AND p.is_organization_private = FALSE AND p.publish_date <= NOW())
              OR ($3 > 0 AND (
                  p.author_id = $3
                  OR EXISTS(SELECT 1 FROM problem_authors pa WHERE pa.problem_id = p.id AND pa.user_id = $3)
                  OR EXISTS(SELECT 1 FROM problem_curators pc WHERE pc.problem_id = p.id AND pc.user_id = $3)
                  OR EXISTS(SELECT 1 FROM problem_testers pt WHERE pt.problem_id = p.id AND pt.user_id = $3)
                  OR (p.is_organization_private = TRUE AND p.organization_id IS NOT NULL AND (
                      (p.publish_date <= NOW() AND EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $3))
                      OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = p.organization_id::int AND oa.user_id = $3)
                      OR EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = p.organization_id::int AND om.user_id = $3 AND om.is_admin = TRUE)
                  ))
              ))
          )
        ORDER BY c.id ASC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(params.problem)
    .bind(can_see_private)
    .bind(viewer_id)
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn create_comment(
    user: AuthUser,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<CommentPayload>,
) -> impl IntoResponse {
    if !user.is_active || user.is_banned || user.is_muted {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Muted or banned users cannot post comments" })),
        )
            .into_response();
    }

    let mut problem_id: Option<i32> = None;
    if let Some(code) = payload
        .problem_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let prob = sqlx::query(
            "SELECT id, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id, publish_date FROM problems WHERE code = $1",
        )
        .bind(code)
        .fetch_optional(&pool)
        .await;
        match prob {
            Ok(Some(p)) => {
                let pid: i32 = p.get("id");
                let is_public: bool = p.get("is_public");
                let author_id: Option<i32> = p.get("author_id");
                let is_org_private: bool = p.get("is_organization_private");
                let organization_id: Option<i64> = p.get("organization_id");
                let publish_date: chrono::DateTime<chrono::Utc> = p.get("publish_date");
                if is_user_banned_from_problem(&pool, pid, user.id).await
                    || !can_user_view_problem(
                        &pool,
                        pid,
                        is_public,
                        author_id,
                        is_org_private,
                        organization_id,
                        publish_date,
                        Some(&user),
                    )
                    .await
                {
                    return crate::error::forbidden("Permission denied to comment on this problem");
                }
                problem_id = Some(pid);
            }
            Ok(None) => return crate::error::not_found("Problem not found"),
            Err(e) => {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
        }
    }

    let clean_body = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.body) {
        Ok(v) if !v.trim().is_empty() => v,
        Ok(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Comment body cannot be empty" })),
            )
                .into_response();
        }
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

async fn update_comment(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
    crate::error::AppJson(payload): crate::error::AppJson<CommentPayload>,
) -> impl IntoResponse {
    if !user.is_active || user.is_muted || user.is_banned {
        return crate::error::forbidden("Muted or banned users cannot edit comments");
    }
    let clean_body = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.body) {
        Ok(v) if !v.trim().is_empty() => v,
        Ok(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Comment body cannot be empty" })),
            )
                .into_response();
        }
        Err(err) => return err.into_response(),
    };

    let existing =
        sqlx::query("SELECT user_id, is_locked FROM comments WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .fetch_optional(&pool)
            .await;
    match existing {
        Ok(Some(row)) => {
            let author_id: i32 = row.get("user_id");
            let is_locked: bool = row.get("is_locked");
            let is_mod = user.is_superuser
                || user.admin_tier == "owner"
                || user.admin_tier == "super_admin"
                || user.has_perm("override_comment_lock");
            if (author_id != user.id && !is_mod) || (is_locked && !is_mod) {
                return crate::error::forbidden("Permission denied to edit this comment");
            }
            let upd =
                sqlx::query("UPDATE comments SET body = $2, updated_at = NOW() WHERE id = $1")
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

// 8. Blogs handlers live in `crate::api::blog`.

// 9. Support Tickets
async fn list_tickets(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    let can_view_all = user.is_superuser
        || user.admin_tier == "owner"
        || user.admin_tier == "super_admin"
        || user.has_perm("view_ticket")
        || user.has_perm("manage_ticket");
    let rows = if can_view_all {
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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
        "INSERT INTO tickets (user_id, title, status) VALUES ($1, $2, 'open') RETURNING id",
    )
    .bind(user.id)
    .bind(&clean_title)
    .fetch_one(&pool)
    .await;

    match ticket_res {
        Ok(row) => {
            let ticket_id: i32 = row.get("id");
            let _ = sqlx::query(
                "INSERT INTO ticket_messages (ticket_id, user_id, message) VALUES ($1, $2, $3)",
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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
            let can_view = ticket_user_id == user.id
                || user.is_superuser
                || user.admin_tier == "owner"
                || user.admin_tier == "super_admin"
                || user.has_perm("view_ticket")
                || user.has_perm("manage_ticket");
            if !can_view {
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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
            let can_reply = ticket_user_id == user.id
                || user.is_superuser
                || user.admin_tier == "owner"
                || user.admin_tier == "super_admin"
                || user.has_perm("reply_ticket")
                || user.has_perm("manage_ticket");
            if !can_reply {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({ "error": "Access denied to reply to this ticket" })),
                )
                    .into_response();
            }

            let clean_msg = match crate::utils::sanitize::reject_and_sanitize_rich(&payload.message)
            {
                Ok(v) => v,
                Err(err) => return err.into_response(),
            };
            let res = sqlx::query(
                "INSERT INTO ticket_messages (ticket_id, user_id, message) VALUES ($1, $2, $3)",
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

// 10. URL Shortener
async fn create_short_url(
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<ShortenPayload>,
) -> axum::response::Response {
    let target_url =
        match crate::security::validate_safe_http_url(&payload.target_url, Some("/")).await {
            Ok(u) if !u.is_empty() => u,
            Ok(_) => {
                return crate::error::sanitized_error(
                    StatusCode::BAD_REQUEST,
                    "Target URL is required",
                )
                .into_response();
            }
            Err(msg) => {
                return crate::error::sanitized_error(StatusCode::BAD_REQUEST, msg).into_response();
            }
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
            crate::error::sanitized_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to create short URL",
            )
            .into_response()
        }
    }
}

async fn resolve_short_url(
    State(pool): State<PgPool>,
    Path(code): Path<String>,
) -> impl IntoResponse {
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

// 11. Languages & Navbar
async fn list_languages(headers: HeaderMap, State(pool): State<PgPool>) -> impl IntoResponse {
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
            let body = serde_json::json!({ "status": "success", "data": data });
            crate::utils::http_cache::json_with_etag(
                &headers,
                "public, max-age=60, stale-while-revalidate=120",
                &body,
            )
        }
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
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
        Err(e) => {
            crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
        }
    }
}

/// Inputs required to determine whether a submission runs pretests only or full tests
/// and whether pretest testcases contribute to the submission's final score.
#[derive(Debug, Clone, Copy)]
pub struct GradingPolicyInput {
    pub in_contest: bool,
    pub is_virtual: bool,
    pub contest_ended: bool,
    pub contest_enable_pretests: bool,
    pub problem_is_pretested: bool,
    pub contest_count_pretest_points: bool,
    pub problem_has_pretests: bool,
    pub is_system_test: bool,
}

/// Resolved grading phase (`"pretest"` or `"full"`) and pretest-point scoring flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GradingPolicyDecision {
    pub grading_phase: &'static str,
    pub include_pretest_points: bool,
}

/// Resolves deterministic grading phase and `include_pretest_points` for a submission:
/// - Non-contest submissions ALWAYS evaluate `"full"` with `include_pretest_points = true`.
/// - Virtual contest participants (`is_virtual == true`) ALWAYS evaluate `"full"` with
///   `include_pretest_points = true`.
/// - During an active official contest window when pretests are enabled and the problem has
///   `>= 1` pretest testcase (`problem_has_pretests == true`), live submissions use `"pretest"`.
/// - During system testing or after the contest window ends, official submissions evaluate
///   `"full"` with `include_pretest_points = contest_count_pretest_points` (falling back to
///   `true` if pretests were not used on that problem/contest).
pub fn resolve_submission_grading_policy(input: GradingPolicyInput) -> GradingPolicyDecision {
    if !input.in_contest || input.is_virtual {
        return GradingPolicyDecision {
            grading_phase: "full",
            include_pretest_points: true,
        };
    }

    let pretest_mode_enabled = input.contest_enable_pretests || input.problem_is_pretested;
    if !input.is_system_test
        && !input.contest_ended
        && pretest_mode_enabled
        && input.problem_has_pretests
    {
        return GradingPolicyDecision {
            grading_phase: "pretest",
            include_pretest_points: input.contest_count_pretest_points,
        };
    }

    GradingPolicyDecision {
        grading_phase: "full",
        include_pretest_points: if pretest_mode_enabled && input.problem_has_pretests {
            input.contest_count_pretest_points
        } else {
            true
        },
    }
}

/// Checks whether a problem currently defines at least one pretest testcase or pretest batch.
pub async fn problem_has_pretests(pool: &PgPool, problem_id: i32) -> bool {
    let ptc_has = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM problem_testcases WHERE problem_id = $1 AND is_pretest = TRUE)",
    )
    .bind(problem_id as i64)
    .fetch_one(pool)
    .await
    .unwrap_or(false);
    if ptc_has {
        return true;
    }
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM testcases WHERE problem_id = $1 AND is_pretest = TRUE)",
    )
    .bind(problem_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

/// Assembles a [`tyyoj_shared::bridge::SubmissionJob`] from problem metadata and testcases
/// for both initial submissions (`submit_solution`) and administrative rejudges / system tests.
pub async fn build_submission_job(
    pool: &PgPool,
    sub_id: i32,
    problem_id: i32,
    problem_uid: &str,
    language: &str,
    source_code: &str,
    grading_phase: &str,
) -> tyyoj_shared::bridge::SubmissionJob {
    let prob_info = sqlx::query(
        "SELECT time_limit, memory_limit, short_circuit, partial_points FROM problems WHERE id = $1",
    )
    .bind(problem_id)
    .fetch_one(pool)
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

    let pdata_row = sqlx::query(
        r#"
        SELECT grader, io_method, io_input_file, io_output_file,
               checker, checker_args, custom_checker_file, output_limit_length
        FROM problem_data
        WHERE problem_id = $1
        "#,
    )
    .bind(problem_id as i64)
    .fetch_optional(pool)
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
            pd.get::<Option<i64>, _>("output_limit_length")
                .map(|v| v as u64),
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

    let ptc_rows = sqlx::query(
        r#"
        SELECT id, case_type, input_file, output_file, points, is_pretest, batch_number
        FROM problem_testcases
        WHERE problem_id = $1
        ORDER BY order_index ASC, id ASC
        "#,
    )
    .bind(problem_id as i64)
    .fetch_all(pool)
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
                batch_short_circuit: false,
            });
        }
    }

    if testcase_jobs.is_empty() {
        let tc_rows = sqlx::query(
            "SELECT id, input_data, output_data, points, is_pretest FROM testcases WHERE problem_id = $1 ORDER BY order_num ASC",
        )
        .bind(problem_id)
        .fetch_all(pool)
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
                batch_short_circuit: false,
            });
        }
    }

    let normalized_phase =
        if grading_phase == "pretest" && testcase_jobs.iter().any(|t| t.is_pretest) {
            testcase_jobs.retain(|t| t.is_pretest);
            "pretest".to_string()
        } else {
            "full".to_string()
        };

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
            batch_short_circuit: false,
        });
    }

    tyyoj_shared::bridge::SubmissionJob {
        submission_id: sub_id,
        problem_uid: tyyoj_shared::ProblemUid::try_from(problem_uid.to_owned())
            .expect("checked problems.uid"),
        language: language.to_string(),
        source_code: source_code.to_string(),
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
        grading_phase: normalized_phase,
    }
}

/// Final persisted telemetry returned after judging completes via [`dispatch_and_persist_submission`].
#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    /// Final canonical database verdict (`"AC"`, `"WA"`, `"RTE"`, `"CE"`, etc.).
    pub verdict: String,
    /// Grading phase evaluated for this submission (`"pretest"` or `"full"`).
    pub grading_phase: String,
    /// Whether all pretest testcases passed (`None` if no pretests existed).
    pub pretest_passed: Option<bool>,
    /// Whether pretest weights count toward the problem score during `"full"` grading.
    pub include_pretest_points: bool,
    /// Whether the submission belongs to a virtual contest registration.
    pub is_virtual: bool,
    /// Total elapsed runtime in seconds.
    pub time_s: f64,
    /// Peak resident memory in kibibytes.
    pub memory_kb: i32,
    /// Final scaled points bounded within `[0.0, max_points]`.
    pub points: f64,
    /// Maximum achievable score (`problems.points`).
    pub max_points: f64,
    /// Raw judge testcase/subtask points earned before scaling to `max_points`.
    pub case_points: f64,
    /// Raw sum of testcase/subtask weights evaluated by the judge.
    pub case_total: f64,
    /// Total testcase count evaluated.
    pub total_cases: i32,
    /// Number of passed (`AC`) testcases.
    pub passed_cases: i32,
    /// Truncated compiler diagnostic output when compilation failed.
    pub compile_error: String,
}

/// Scales raw testcase/batch judge points (`case_points / case_total`) into `[0.0, problem_points]`
/// rounded to 2 decimal places. When `partial` is `false`, returns `problem_points` only if `all_ac`.
pub fn compute_scaled_submission_points(
    case_points: f64,
    case_total: f64,
    problem_points: f64,
    partial: bool,
    all_ac: bool,
) -> f64 {
    let max_pts = if problem_points.is_finite() && problem_points > 0.0 {
        problem_points
    } else {
        0.0
    };
    if !partial {
        return if all_ac { max_pts } else { 0.0 };
    }
    if case_total.is_finite() && case_total > 0.0 {
        let clamped = ((case_points.max(0.0) / case_total) * max_pts).clamp(0.0, max_pts);
        (clamped * 100.0).round() / 100.0
    } else if all_ac {
        max_pts
    } else {
        0.0
    }
}

/// Computes the raw sum of testcase/subtask weights across a [`tyyoj_shared::bridge::SubmissionJob`].
pub fn compute_job_case_total(testcases: &[tyyoj_shared::bridge::TestCaseJob]) -> f64 {
    let mut seen_batches: std::collections::HashSet<i32> = std::collections::HashSet::new();
    let mut total = 0.0;
    for tc in testcases {
        if tc.batch_number > 0 {
            if seen_batches.insert(tc.batch_number) {
                total += tc.batch_points.max(0.0);
            }
        } else {
            total += tc.points.max(0.0);
        }
    }
    total
}

/// Computes effective raw case weight denominator honoring `grading_phase` and
/// `include_pretest_points` (safely falling back to all cases when every case is a pretest).
pub fn compute_policy_case_total(
    testcases: &[tyyoj_shared::bridge::TestCaseJob],
    grading_phase: &str,
    include_pretest_points: bool,
) -> f64 {
    if grading_phase == "full" && !include_pretest_points {
        let non_pretests: Vec<_> = testcases
            .iter()
            .filter(|t| !t.is_pretest)
            .cloned()
            .collect();
        if !non_pretests.is_empty() {
            let main_total = compute_job_case_total(&non_pretests);
            if main_total > 0.0 {
                return main_total;
            }
        }
    }
    compute_job_case_total(testcases)
}

/// Per-testcase scoring projection used to compute pretest-aware submission totals.
#[derive(Debug, Clone)]
pub struct ScoredCaseItem {
    pub verdict: String,
    pub points: f64,
    pub is_pretest: bool,
}

/// Result of pretest-aware score calculation.
#[derive(Debug, Clone, PartialEq)]
pub struct PretestScoringBreakdown {
    pub scaled_points: f64,
    pub case_points: f64,
    pub case_total: f64,
    pub pretest_passed: Option<bool>,
}

/// Computes `pretest_passed`, `case_points`, `case_total`, and scaled `points` in `[0.0, problem_points]`.
/// When `grading_phase == "full"` and `!include_pretest_points`, normalizes strictly over non-pretest
/// testcases so solving all main cases still earns 100% of `problem_points` (with safe fallback if
/// zero non-pretest cases exist).
#[allow(clippy::too_many_arguments)]
pub fn compute_pretest_aware_points(
    overall_verdict: &str,
    raw_total_points: f64,
    full_job_case_total: f64,
    policy_case_total: f64,
    problem_points: f64,
    partial_points: bool,
    grading_phase: &str,
    include_pretest_points: bool,
    cases: &[ScoredCaseItem],
    judge_pretest_passed: Option<bool>,
) -> PretestScoringBreakdown {
    let has_pretest_cases = cases.iter().any(|c| c.is_pretest);
    let pretest_passed = if overall_verdict == "CE" {
        if has_pretest_cases || grading_phase == "pretest" || judge_pretest_passed.is_some() {
            Some(false)
        } else {
            None
        }
    } else if has_pretest_cases {
        Some(
            cases
                .iter()
                .filter(|c| c.is_pretest)
                .all(|c| c.verdict == "AC"),
        )
    } else {
        judge_pretest_passed
    };

    if overall_verdict == "CE" {
        let fallback_ct = if policy_case_total > 0.0 {
            policy_case_total
        } else if full_job_case_total > 0.0 {
            full_job_case_total
        } else {
            problem_points
        };
        return PretestScoringBreakdown {
            scaled_points: 0.0,
            case_points: 0.0,
            case_total: fallback_ct,
            pretest_passed,
        };
    }

    if grading_phase == "full" && !include_pretest_points && cases.iter().any(|c| !c.is_pretest) {
        let main_case_points: f64 = cases
            .iter()
            .filter(|c| !c.is_pretest)
            .map(|c| c.points.max(0.0))
            .sum();
        let eff_main_total = if policy_case_total > 0.0 {
            policy_case_total
        } else if full_job_case_total > 0.0 {
            full_job_case_total
        } else {
            problem_points
        };
        let all_main_ac = cases
            .iter()
            .filter(|c| !c.is_pretest)
            .all(|c| c.verdict == "AC");
        let scaled = compute_scaled_submission_points(
            main_case_points,
            eff_main_total,
            problem_points,
            partial_points,
            overall_verdict == "AC" && all_main_ac,
        );
        return PretestScoringBreakdown {
            scaled_points: scaled,
            case_points: main_case_points,
            case_total: eff_main_total,
            pretest_passed,
        };
    }

    let eff_case_total = if full_job_case_total > 0.0 {
        full_job_case_total
    } else {
        problem_points
    };
    let scaled = compute_scaled_submission_points(
        raw_total_points,
        eff_case_total,
        problem_points,
        partial_points,
        overall_verdict == "AC",
    );
    PretestScoringBreakdown {
        scaled_points: scaled,
        case_points: raw_total_points,
        case_total: eff_case_total,
        pretest_passed,
    }
}

/// Recomputes a user's `profiles.points` (sum of best scaled scores on public problems)
/// and `profiles.performance_points` (decayed harmonic weight `0.95^k`) after grading.
async fn recalculate_user_points_conn(conn: &mut sqlx::PgConnection, user_id: i32) {
    let rows = sqlx::query_scalar::<_, f64>(
        r#"
        SELECT MAX(LEAST(GREATEST(s.points, 0.0), p.points::double precision)) AS best_pts
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        WHERE s.user_id = $1
          AND s.verdict NOT IN ('QU', 'AB', 'CI')
          AND COALESCE(s.grading_phase, 'full') = 'full'
          AND p.is_public = TRUE
          AND p.is_organization_private = FALSE
        GROUP BY s.problem_id
        ORDER BY best_pts DESC, s.problem_id ASC
        "#,
    )
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();

    let total_raw: f64 = rows.iter().copied().sum();
    let pp_raw: f64 = rows
        .iter()
        .enumerate()
        .map(|(idx, &pts)| pts * 0.95_f64.powi(idx as i32))
        .sum();
    let total_points = (total_raw * 100.0).round() / 100.0;
    let perf_points = (pp_raw * 100.0).round() / 100.0;

    let _ =
        sqlx::query("UPDATE profiles SET points = $1, performance_points = $2 WHERE user_id = $3")
            .bind(total_points)
            .bind(perf_points)
            .bind(user_id)
            .execute(&mut *conn)
            .await;
}

fn truncate_compile_error(raw: &str) -> String {
    const MAX_LEN: usize = 8192;
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_LEN {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(MAX_LEN).collect();
        s.push_str("\n...[truncated]");
        s
    }
}

static SUBMISSION_WAITERS: std::sync::LazyLock<
    tokio::sync::Mutex<
        std::collections::HashMap<i32, Vec<tokio::sync::oneshot::Sender<DispatchOutcome>>>,
    >,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

static ACTIVE_DISPATCHING: std::sync::LazyLock<tokio::sync::Mutex<std::collections::HashSet<i32>>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashSet::new()));

static RETRY_COUNTS: std::sync::LazyLock<tokio::sync::Mutex<std::collections::HashMap<i32, u8>>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

static IN_FLIGHT_DISPATCHES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Computes an adequate grading timeout proportional to testcase count and per-case limit.
pub fn resolve_submission_timeout(
    job: &tyyoj_shared::bridge::SubmissionJob,
) -> std::time::Duration {
    let per_case_s = (job.time_limit_ms / 1000).max(1) + 2;
    let total_s = ((job.testcases.len() as u64).saturating_mul(per_case_s) + 30).clamp(45, 300);
    std::time::Duration::from_secs(total_s)
}

async fn register_submission_waiter(
    sub_id: i32,
) -> tokio::sync::oneshot::Receiver<DispatchOutcome> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut guard = SUBMISSION_WAITERS.lock().await;
    guard.entry(sub_id).or_default().push(tx);
    rx
}

async fn notify_submission_waiters(sub_id: i32, outcome: DispatchOutcome) {
    let waiters = {
        let mut guard = SUBMISSION_WAITERS.lock().await;
        guard.remove(&sub_id).unwrap_or_default()
    };
    for tx in waiters {
        let _ = tx.send(outcome.clone());
    }
}

/// Enqueues `sub_id` onto the Redis Stream priority queue (`p0 > p1 > p2 > p3`)
/// for asynchronous or scheduled execution; falls back to direct local dispatch if Redis is unreachable.
pub async fn enqueue_or_fallback_submission(
    pool: &PgPool,
    priority_tier: &str,
    sub_id: i32,
    problem_code: &str,
    resolved_contest_key: Option<&str>,
    job: tyyoj_shared::bridge::SubmissionJob,
) {
    if crate::utils::redis_cache::xadd_priority_job(
        priority_tier,
        sub_id as i64,
        job.problem_uid.as_str(),
        &job.language,
    )
    .await
    .is_some()
    {
        return;
    }

    let spawn_pool = pool.clone();
    let spawn_code = problem_code.to_string();
    let spawn_ckey = resolved_contest_key.map(str::to_string);
    let tier = priority_tier.to_string();
    let timeout = resolve_submission_timeout(&job);
    tokio::spawn(async move {
        let outcome = dispatch_and_persist_submission(
            &spawn_pool,
            sub_id,
            &spawn_code,
            spawn_ckey.as_deref(),
            &tier,
            job,
            timeout,
        )
        .await;
        notify_submission_waiters(sub_id, outcome).await;
    });
}

/// Persists an `IE` terminal state if repeated judge failures exhaust retry attempts so
/// submissions never remain permanently stuck in `queued`.
async fn persist_submission_internal_error(
    pool: &PgPool,
    sub_id: i32,
    err_msg: &str,
) -> DispatchOutcome {
    let meta = sqlx::query(
        r#"
        SELECT s.user_id, s.contest_id, s.total_cases, s.max_points, s.case_total,
               s.grading_phase, s.include_pretest_points, s.is_virtual,
               c.key AS contest_key, p.points::double precision AS problem_points
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
        WHERE s.id = $1
        "#,
    )
    .bind(sub_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let prob_pts = meta
        .as_ref()
        .map(|r| r.get::<f64, _>("problem_points"))
        .filter(|v| *v > 0.0)
        .unwrap_or(100.0);
    let case_total = meta
        .as_ref()
        .map(|r| r.get::<f64, _>("case_total"))
        .unwrap_or(prob_pts);
    let total_cases = meta
        .as_ref()
        .map(|r| r.get::<i32, _>("total_cases"))
        .unwrap_or(0);
    let user_id: Option<i32> = meta.as_ref().map(|r| r.get("user_id"));
    let contest_id: Option<i32> = meta.as_ref().and_then(|r| r.get("contest_id"));
    let contest_key: Option<String> = meta.as_ref().and_then(|r| r.get("contest_key"));
    let grading_phase = meta
        .as_ref()
        .map(|r| r.get::<String, _>("grading_phase"))
        .unwrap_or_else(|| "full".to_string());
    let include_pretest_points = meta
        .as_ref()
        .map(|r| r.get::<bool, _>("include_pretest_points"))
        .unwrap_or(true);
    let is_virtual = meta
        .as_ref()
        .map(|r| r.get::<bool, _>("is_virtual"))
        .unwrap_or(false);
    let ie_pretest_passed = if grading_phase == "pretest" {
        Some(false)
    } else {
        None
    };
    let msg = truncate_compile_error(err_msg);

    if let Ok(mut tx) = pool.begin().await {
        let _ = sqlx::query(
            r#"
            UPDATE submissions
            SET verdict = 'IE', points = 0.0, case_points = 0.0, passed_cases = 0,
                max_points = $2, compile_error = $3,
                pretest_passed = CASE WHEN grading_phase = 'pretest' THEN FALSE ELSE pretest_passed END
            WHERE id = $1 AND verdict = 'QU'
            "#,
        )
        .bind(sub_id)
        .bind(prob_pts)
        .bind(&msg)
        .execute(&mut *tx)
        .await;

        if let Some(uid) = user_id {
            recalculate_user_points_conn(&mut tx, uid).await;
        }
        let _ = tx.commit().await;
    }
    if let Some(ref ckey) = contest_key {
        crate::utils::redis_cache::invalidate_scoreboard_cache(ckey).await;
    }
    crate::middleware::error_logger::persist_error_log(
        pool,
        &crate::error::generate_error_id(),
        "critical",
        "judge",
        "BG",
        &format!("/bridge/submission/{}", sub_id),
        500,
        user_id.map(i64::from),
        "",
        "127.0.0.1",
        "The judge encountered an internal error while grading this submission.",
        &msg,
        &serde_json::json!({
            "submission_id": sub_id,
            "contest_key": contest_key,
            "verdict": "IE",
            "stage": "dispatch_exhausted",
        }),
    )
    .await;
    crate::realtime::emit_submission_by_id(pool, sub_id).await;
    if let Some(cid) = contest_id {
        super::contests::on_contest_submission_finished(pool, cid).await;
    }
    super::pvp::on_submission_graded(pool, sub_id).await;

    DispatchOutcome {
        verdict: "IE".to_string(),
        grading_phase,
        pretest_passed: ie_pretest_passed,
        include_pretest_points,
        is_virtual,
        time_s: 0.0,
        memory_kb: 0,
        points: 0.0,
        max_points: prob_pts,
        case_points: 0.0,
        case_total,
        total_cases,
        passed_cases: 0,
        compile_error: msg,
    }
}

/// Dispatches `job` over the TCP judge bridge, persists final outcomes & per-testcase
/// diagnostics to PostgreSQL, and returns `(DispatchOutcome, succeeded)`.
async fn dispatch_and_persist_submission_inner(
    pool: &PgPool,
    sub_id: i32,
    resolved_contest_key: Option<&str>,
    job: tyyoj_shared::bridge::SubmissionJob,
    timeout: std::time::Duration,
) -> (DispatchOutcome, bool) {
    let sub_meta = sqlx::query(
        r#"
        SELECT s.user_id, s.contest_id, s.grading_phase, s.include_pretest_points, s.is_virtual,
               p.points::double precision AS problem_points, p.partial_points
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        WHERE s.id = $1
        "#,
    )
    .bind(sub_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let sub_user_id: Option<i32> = sub_meta.as_ref().map(|r| r.get("user_id"));
    let sub_contest_id: Option<i32> = sub_meta.as_ref().and_then(|r| r.get("contest_id"));
    let eff_grading_phase = sub_meta
        .as_ref()
        .map(|r| r.get::<String, _>("grading_phase"))
        .filter(|s| s == "pretest" || s == "full")
        .unwrap_or_else(|| {
            if job.grading_phase == "pretest" {
                "pretest".to_string()
            } else {
                "full".to_string()
            }
        });
    let eff_include_pretest_points = sub_meta
        .as_ref()
        .map(|r| r.get::<bool, _>("include_pretest_points"))
        .unwrap_or(true);
    let eff_is_virtual = sub_meta
        .as_ref()
        .map(|r| r.get::<bool, _>("is_virtual"))
        .unwrap_or(false);
    let problem_points = sub_meta
        .as_ref()
        .map(|r| r.get::<f64, _>("problem_points"))
        .filter(|v| *v > 0.0)
        .unwrap_or(100.0);
    let problem_partial = sub_meta
        .as_ref()
        .map(|r| r.get::<bool, _>("partial_points"))
        .unwrap_or(job.partial_points);

    let job_total_cases = job.testcases.len() as i32;
    let job_case_total = compute_job_case_total(&job.testcases);
    let policy_case_total = compute_policy_case_total(
        &job.testcases,
        &eff_grading_phase,
        eff_include_pretest_points,
    );
    let mut outcome = DispatchOutcome {
        verdict: "QU".to_string(),
        grading_phase: eff_grading_phase.clone(),
        pretest_passed: None,
        include_pretest_points: eff_include_pretest_points,
        is_virtual: eff_is_virtual,
        time_s: 0.0,
        memory_kb: 0,
        points: 0.0,
        max_points: problem_points,
        case_points: 0.0,
        case_total: policy_case_total,
        total_cases: job_total_cases,
        passed_cases: 0,
        compile_error: String::new(),
    };

    let Some(dispatcher) = crate::bridge::get_judge_dispatcher() else {
        return (outcome, false);
    };

    let _ = sqlx::query(
        "UPDATE judge_judge SET load = LEAST(grading_slots::float8, load + 1.0) WHERE online = TRUE",
    )
    .execute(pool)
    .await;
    crate::utils::redis_cache::set_judge_telemetry("active_pool", true, 1.0, 0.0).await;
    crate::realtime::emit_judge_status_snapshot(pool, None, None).await;

    let initial_progress = crate::utils::redis_cache::SubmissionLiveProgress {
        submission_id: sub_id as i64,
        status: "queued".to_string(),
        result: None,
        current_case: 0,
        total_cases: job_total_cases,
        passed_cases: 0,
        points: 0.0,
        max_points: problem_points,
        case_points: 0.0,
        case_total: policy_case_total,
        time_ms: 0.0,
        memory_kb: 0,
        compile_error: String::new(),
        grading_phase: eff_grading_phase.clone(),
        pretest_passed: None,
        include_pretest_points: eff_include_pretest_points,
        is_virtual: eff_is_virtual,
    };
    crate::realtime::emit_submission_progress(pool, &initial_progress).await;

    let (progress_tx, mut progress_rx) =
        tokio::sync::mpsc::unbounded_channel::<tyyoj_shared::bridge::BridgeMessage>();
    let relay_pool = pool.clone();
    let relay_handle = tokio::spawn(async move {
        let mut live = initial_progress;
        let mut acc_time_ms = 0.0_f64;
        while let Some(msg) = progress_rx.recv().await {
            match msg {
                tyyoj_shared::bridge::BridgeMessage::GradingBegin {
                    total_cases,
                    max_points,
                    case_total,
                    ..
                } => {
                    live.status = "compiling".to_string();
                    if total_cases > 0 {
                        live.total_cases = total_cases;
                    }
                    let resolved_ct = if case_total > 0.0 {
                        case_total
                    } else if max_points > 0.0 {
                        max_points
                    } else {
                        live.case_total
                    };
                    live.case_total = resolved_ct;
                    live.max_points = problem_points;
                    crate::realtime::emit_submission_progress(&relay_pool, &live).await;
                }
                tyyoj_shared::bridge::BridgeMessage::CompileMessage { log, is_error, .. } => {
                    if is_error {
                        live.status = "done".to_string();
                        live.result = Some("CE".to_string());
                        live.points = 0.0;
                        live.case_points = 0.0;
                        live.max_points = problem_points;
                        live.compile_error = truncate_compile_error(&log);
                    } else {
                        live.status = "judging".to_string();
                    }
                    crate::realtime::emit_submission_progress(&relay_pool, &live).await;
                }
                tyyoj_shared::bridge::BridgeMessage::TestCaseStatus {
                    case_num,
                    total_cases,
                    passed_cases,
                    time_ms,
                    memory_kb,
                    batch_points,
                    case_points,
                    ..
                } => {
                    live.status = "judging".to_string();
                    live.current_case = case_num;
                    if total_cases > 0 {
                        live.total_cases = total_cases;
                    }
                    live.passed_cases = passed_cases;
                    acc_time_ms += time_ms;
                    live.time_ms = acc_time_ms;
                    live.memory_kb = live.memory_kb.max(memory_kb);
                    if let Some(raw_cp) = case_points.or(batch_points) {
                        live.case_points = raw_cp;
                        live.points = compute_scaled_submission_points(
                            raw_cp,
                            live.case_total,
                            problem_points,
                            problem_partial,
                            false,
                        );
                    }
                    live.max_points = problem_points;
                    crate::realtime::emit_submission_progress(&relay_pool, &live).await;
                }
                tyyoj_shared::bridge::BridgeMessage::BatchEnd {
                    points,
                    max_points,
                    case_total,
                    ..
                } => {
                    live.status = "judging".to_string();
                    let resolved_ct = if case_total > 0.0 {
                        case_total
                    } else if max_points > 0.0 {
                        max_points
                    } else {
                        live.case_total
                    };
                    live.case_total = resolved_ct;
                    live.case_points = points;
                    live.max_points = problem_points;
                    live.points = compute_scaled_submission_points(
                        points,
                        live.case_total,
                        problem_points,
                        problem_partial,
                        false,
                    );
                    crate::realtime::emit_submission_progress(&relay_pool, &live).await;
                }
                tyyoj_shared::bridge::BridgeMessage::GradingEnd {
                    points,
                    max_points,
                    case_total,
                    time_ms,
                    memory_kb,
                    total_cases,
                    passed_cases,
                    compile_error,
                    ..
                } => {
                    // Defer broadcasting terminal `status = "done"` until after the DB
                    // transaction commits both testcase rows and recalculated user points.
                    let resolved_ct = if case_total > 0.0 {
                        case_total
                    } else if max_points > 0.0 {
                        max_points
                    } else {
                        live.case_total
                    };
                    live.case_total = resolved_ct;
                    live.case_points = points;
                    live.max_points = problem_points;
                    live.points = compute_scaled_submission_points(
                        points,
                        live.case_total,
                        problem_points,
                        problem_partial,
                        false,
                    );
                    live.time_ms = time_ms;
                    live.memory_kb = memory_kb;
                    if total_cases > 0 {
                        live.total_cases = total_cases;
                    }
                    live.current_case = live.total_cases;
                    live.passed_cases = passed_cases;
                    if !compile_error.is_empty() {
                        live.compile_error = truncate_compile_error(&compile_error);
                    }
                    crate::realtime::emit_submission_progress(&relay_pool, &live).await;
                }
                _ => {}
            }
        }
    });

    let job_case_is_pretest: std::collections::HashMap<i32, bool> =
        job.testcases.iter().map(|t| (t.id, t.is_pretest)).collect();
    let dispatch_start = std::time::Instant::now();
    let dispatch_res = dispatcher
        .dispatch_with_progress(job, timeout, progress_tx)
        .await;
    let _ = relay_handle.await;

    let mut succeeded = false;
    match dispatch_res {
        Ok(res) => {
            succeeded = true;
            let ping_sample_ms =
                ((dispatch_start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0).max(0.1);
            let final_time = res.time_taken_ms as f64 / 1000.0;
            let final_memory = res.memory_taken_kb as i32;
            let total_cases_db = (res.testcases.len() as i32).max(job_total_cases);
            let passed_cases_db = res.testcases.iter().filter(|t| t.verdict == "AC").count() as i32;
            let compile_err_db = res
                .compile_error
                .as_deref()
                .map(truncate_compile_error)
                .unwrap_or_default();

            let raw_case_points = if res.verdict == "CE" { 0.0 } else { res.points };
            let scored_items: Vec<ScoredCaseItem> = res
                .testcases
                .iter()
                .map(|tc| ScoredCaseItem {
                    verdict: tc.verdict.clone(),
                    points: tc.points,
                    is_pretest: tc.is_pretest
                        || job_case_is_pretest
                            .get(&tc.testcase_id)
                            .copied()
                            .unwrap_or(false),
                })
                .collect();
            let breakdown = compute_pretest_aware_points(
                &res.verdict,
                raw_case_points,
                job_case_total,
                policy_case_total,
                problem_points,
                problem_partial,
                &eff_grading_phase,
                eff_include_pretest_points,
                &scored_items,
                res.pretest_passed,
            );

            outcome = DispatchOutcome {
                verdict: res.verdict.clone(),
                grading_phase: eff_grading_phase.clone(),
                pretest_passed: breakdown.pretest_passed,
                include_pretest_points: eff_include_pretest_points,
                is_virtual: eff_is_virtual,
                time_s: final_time,
                memory_kb: final_memory,
                points: breakdown.scaled_points,
                max_points: problem_points,
                case_points: breakdown.case_points,
                case_total: breakdown.case_total,
                total_cases: total_cases_db,
                passed_cases: passed_cases_db,
                compile_error: compile_err_db.clone(),
            };

            if let Ok(mut tx) = pool.begin().await {
                let _ = sqlx::query(
                    r#"
                    UPDATE submissions
                    SET verdict = $1, points = $2, time_taken = $3, memory_taken = $4,
                        total_cases = $5, passed_cases = $6, max_points = $7,
                        case_points = $8, case_total = $9, compile_error = $10,
                        judge_name = $11, grading_phase = $12, pretest_passed = $13,
                        include_pretest_points = $14
                    WHERE id = $15
                    "#,
                )
                .bind(&res.verdict)
                .bind(breakdown.scaled_points)
                .bind(final_time)
                .bind(final_memory)
                .bind(total_cases_db)
                .bind(passed_cases_db)
                .bind(problem_points)
                .bind(breakdown.case_points)
                .bind(breakdown.case_total)
                .bind(&compile_err_db)
                .bind(&res.judge_name)
                .bind(&eff_grading_phase)
                .bind(breakdown.pretest_passed)
                .bind(eff_include_pretest_points)
                .bind(sub_id)
                .execute(&mut *tx)
                .await;

                let _ = sqlx::query("DELETE FROM submission_testcases WHERE submission_id = $1")
                    .bind(sub_id)
                    .execute(&mut *tx)
                    .await;

                for (tc, sc) in res.testcases.into_iter().zip(scored_items) {
                    let _ = sqlx::query(
                        r#"
                        INSERT INTO submission_testcases (
                            submission_id, testcase_id, case_number, batch_id, verdict,
                            points, max_points, time_taken, memory_taken, stdout, stderr,
                            checker_feedback, input_preview, expected_preview, output_preview,
                            is_pretest
                        )
                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
                        "#,
                    )
                    .bind(sub_id)
                    .bind(tc.testcase_id)
                    .bind(tc.case_number)
                    .bind(tc.batch_id)
                    .bind(&tc.verdict)
                    .bind(tc.points)
                    .bind(tc.max_points)
                    .bind(tc.time_taken_ms as f64 / 1000.0)
                    .bind(tc.memory_taken_kb as i32)
                    .bind(&tc.stdout)
                    .bind(&tc.stderr)
                    .bind(&tc.checker_feedback)
                    .bind(&tc.input_preview)
                    .bind(&tc.expected_preview)
                    .bind(&tc.output_preview)
                    .bind(sc.is_pretest)
                    .execute(&mut *tx)
                    .await;
                }

                if let Some(uid) = sub_user_id {
                    recalculate_user_points_conn(&mut tx, uid).await;
                }
                let _ = tx.commit().await;
            }

            let _ = sqlx::query(
                "UPDATE judge_judge SET load = 0.0, ping_ms = LEAST(ping_ms, $1) WHERE online = TRUE",
            )
            .bind(ping_sample_ms)
            .execute(pool)
            .await;
            crate::utils::redis_cache::set_judge_telemetry(
                "active_pool",
                true,
                0.0,
                ping_sample_ms,
            )
            .await;
            crate::utils::redis_cache::invalidate_rankings_cache().await;
            if let Some(ckey) = resolved_contest_key {
                crate::utils::redis_cache::invalidate_scoreboard_cache(ckey).await;
            }
            if res.verdict == "IE" {
                crate::middleware::error_logger::persist_error_log(
                    pool,
                    &crate::error::generate_error_id(),
                    "critical",
                    "judge",
                    "BG",
                    &format!("/bridge/submission/{}", sub_id),
                    500,
                    sub_user_id.map(i64::from),
                    "",
                    "127.0.0.1",
                    "The judge encountered an internal error while grading this submission.",
                    &format!("Judge '{}' returned IE: {}", res.judge_name, compile_err_db),
                    &serde_json::json!({
                        "submission_id": sub_id,
                        "judge_name": res.judge_name,
                        "contest_key": resolved_contest_key,
                        "verdict": "IE",
                        "compile_error": compile_err_db,
                    }),
                )
                .await;
            }
            crate::realtime::emit_submission_by_id(pool, sub_id).await;
            if let Some(cid) = sub_contest_id {
                super::contests::on_contest_submission_finished(pool, cid).await;
            }
            super::pvp::on_submission_graded(pool, sub_id).await;
        }
        Err(err) => {
            crate::middleware::error_logger::persist_error_log(
                pool,
                &crate::error::generate_error_id(),
                "error",
                "judge",
                "BG",
                &format!("/bridge/submission/{}", sub_id),
                502,
                sub_user_id.map(i64::from),
                "",
                "127.0.0.1",
                "The judge bridge failed while dispatching this submission.",
                &err,
                &serde_json::json!({
                    "submission_id": sub_id,
                    "contest_key": resolved_contest_key,
                    "stage": "dispatch_with_progress",
                }),
            )
            .await;
            outcome.compile_error = err;
            let _ = sqlx::query("UPDATE judge_judge SET load = 0.0 WHERE online = TRUE")
                .execute(pool)
                .await;
            crate::utils::redis_cache::set_judge_telemetry("active_pool", true, 0.0, 0.0).await;
            crate::realtime::emit_submission_by_id(pool, sub_id).await;
        }
    }

    crate::realtime::emit_judge_status_snapshot(pool, None, None).await;
    (outcome, succeeded)
}

/// Logs the job into the 4-tier Redis Stream (`p0`..`p3`), dispatches directly to a judge,
/// persists outcomes, and acknowledges the Redis Stream entry.
pub async fn dispatch_and_persist_submission(
    pool: &PgPool,
    sub_id: i32,
    _problem_code: &str,
    resolved_contest_key: Option<&str>,
    priority_tier: &str,
    job: tyyoj_shared::bridge::SubmissionJob,
    timeout: std::time::Duration,
) -> DispatchOutcome {
    let stream_entry_id = crate::utils::redis_cache::xadd_priority_job(
        priority_tier,
        sub_id as i64,
        job.problem_uid.as_str(),
        &job.language,
    )
    .await;

    let (outcome, _) =
        dispatch_and_persist_submission_inner(pool, sub_id, resolved_contest_key, job, timeout)
            .await;

    if let Some(ref entry_id) = stream_entry_id {
        crate::utils::redis_cache::xack_priority_job(priority_tier, entry_id).await;
    }

    outcome
}

/// Starts the persistent background priority scheduler consuming Redis Streams
/// `p0 > p1 > p2 > p3` (including `p3` rejudges), waking immediately on enqueue
/// and recovering un-ACKed entries if a judge disconnects mid-batch.
pub fn spawn_priority_job_scheduler(pool: PgPool) {
    tokio::spawn(async move {
        crate::utils::redis_cache::ensure_priority_stream_groups().await;
        let consumer_name = format!("backend-sched-{}", std::process::id());

        // One-time startup recovery for un-ACKed pending PEL entries from prior runs
        for tier in crate::utils::redis_cache::PRIORITY_TIERS {
            while let Some((entry_id, job_id)) =
                crate::utils::redis_cache::xautoclaim_stale_priority_job(tier, &consumer_name, 0)
                    .await
            {
                if job_id <= 0 {
                    crate::utils::redis_cache::xack_priority_job(tier, &entry_id).await;
                    continue;
                }
                let sub_id = job_id as i32;
                let row = sqlx::query(
                    "SELECT s.verdict, p.uid AS problem_uid, s.language FROM submissions s JOIN problems p ON p.id = s.problem_id WHERE s.id = $1",
                )
                .bind(sub_id)
                .fetch_optional(&pool)
                .await
                .ok()
                .flatten();
                crate::utils::redis_cache::xack_priority_job(tier, &entry_id).await;
                if let Some(r) = row {
                    let v: String = r.get("verdict");
                    if v == "QU" {
                        let pcode: String = r.get("problem_uid");
                        let lang: String = r.get("language");
                        let _ = crate::utils::redis_cache::xadd_priority_job(
                            tier, job_id, &pcode, &lang,
                        )
                        .await;
                    }
                }
            }
        }

        loop {
            let Some(dispatcher) = crate::bridge::get_judge_dispatcher() else {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                continue;
            };

            let connected = dispatcher.connected_judges();
            let idle = dispatcher.idle_judges();
            let in_flight = IN_FLIGHT_DISPATCHES.load(std::sync::atomic::Ordering::SeqCst);
            if connected == 0 || idle == 0 || in_flight >= connected {
                tokio::select! {
                    _ = crate::utils::redis_cache::wait_job_queue_wakeup(std::time::Duration::from_millis(250)) => {}
                    _ = dispatcher.wait_judge_ready(std::time::Duration::from_millis(250)) => {}
                }
                continue;
            }

            let Some((tier, entry_id, job_id)) =
                crate::utils::redis_cache::xreadgroup_next_priority_job(&consumer_name, false)
                    .await
            else {
                crate::utils::redis_cache::wait_job_queue_wakeup(std::time::Duration::from_millis(
                    250,
                ))
                .await;
                continue;
            };

            if job_id <= 0 {
                crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                continue;
            }

            let sub_id = job_id as i32;
            {
                let mut active = ACTIVE_DISPATCHING.lock().await;
                if !active.insert(sub_id) {
                    crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                    continue;
                }
            }

            let meta_row = match sqlx::query(
                r#"
                SELECT s.problem_id, p.uid AS problem_uid, s.language, s.source_code,
                       s.verdict, COALESCE(s.grading_phase, 'full') AS grading_phase,
                       c.key AS contest_key
                FROM submissions s
                JOIN problems p ON p.id = s.problem_id
                LEFT JOIN contests c ON c.id = s.contest_id AND c.deleted_at IS NULL
                WHERE s.id = $1
                "#,
            )
            .bind(sub_id)
            .fetch_optional(&pool)
            .await
            {
                Ok(Some(row)) => row,
                Ok(None) => {
                    ACTIVE_DISPATCHING.lock().await.remove(&sub_id);
                    crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                    continue;
                }
                Err(e) => {
                    tracing::error!(
                        "Priority scheduler failed loading metadata for submission #{}: {}",
                        sub_id,
                        e
                    );
                    ACTIVE_DISPATCHING.lock().await.remove(&sub_id);
                    crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                    continue;
                }
            };
            let m = meta_row;

            let current_verdict: String = m.get("verdict");
            if current_verdict != "QU" {
                ACTIVE_DISPATCHING.lock().await.remove(&sub_id);
                crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                continue;
            }

            let problem_id: i32 = m.get("problem_id");
            let problem_uid: String = m.get("problem_uid");
            let language: String = m.get("language");
            let source_code: String = m.get("source_code");
            let contest_key: Option<String> = m.get("contest_key");
            let grading_phase: String = m.get("grading_phase");

            IN_FLIGHT_DISPATCHES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let task_pool = pool.clone();

            tokio::spawn(async move {
                let job = build_submission_job(
                    &task_pool,
                    sub_id,
                    problem_id,
                    &problem_uid,
                    &language,
                    &source_code,
                    &grading_phase,
                )
                .await;
                let timeout = resolve_submission_timeout(&job);

                let (outcome, succeeded) = dispatch_and_persist_submission_inner(
                    &task_pool,
                    sub_id,
                    contest_key.as_deref(),
                    job,
                    timeout,
                )
                .await;

                IN_FLIGHT_DISPATCHES.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                ACTIVE_DISPATCHING.lock().await.remove(&sub_id);

                if succeeded {
                    RETRY_COUNTS.lock().await.remove(&sub_id);
                    crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                    notify_submission_waiters(sub_id, outcome).await;
                } else {
                    let err_msg = if outcome.compile_error.is_empty() {
                        "Judge disconnected before completing submission".to_string()
                    } else {
                        outcome.compile_error.clone()
                    };
                    let still_qu = sqlx::query_scalar::<_, String>(
                        "SELECT verdict FROM submissions WHERE id = $1",
                    )
                    .bind(sub_id)
                    .fetch_optional(&task_pool)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|v| v == "QU");

                    if !still_qu {
                        RETRY_COUNTS.lock().await.remove(&sub_id);
                        crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                    } else {
                        let attempt = {
                            let mut rc = RETRY_COUNTS.lock().await;
                            let entry = rc.entry(sub_id).or_insert(0);
                            *entry += 1;
                            *entry
                        };
                        if attempt >= 3 {
                            tracing::error!(
                                "Submission #{} exhausted {} attempts ({}); marking IE",
                                sub_id,
                                attempt,
                                err_msg
                            );
                            let ie_outcome =
                                persist_submission_internal_error(&task_pool, sub_id, &err_msg)
                                    .await;
                            RETRY_COUNTS.lock().await.remove(&sub_id);
                            crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                            notify_submission_waiters(sub_id, ie_outcome).await;
                        } else {
                            tracing::warn!(
                                "Submission #{} interrupted (attempt {}): {}; re-queueing onto {}",
                                sub_id,
                                attempt,
                                err_msg,
                                tier
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                            crate::utils::redis_cache::xack_priority_job(&tier, &entry_id).await;
                            let _ = crate::utils::redis_cache::xadd_priority_job(
                                &tier,
                                sub_id as i64,
                                &problem_uid,
                                &language,
                            )
                            .await;
                        }
                    }
                }

                crate::utils::redis_cache::notify_job_queue();
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problem_sort_order_parse_supports_rating_and_legacy_difficulty() {
        assert_eq!(ProblemSortOrder::parse(None), Ok(ProblemSortOrder::CodeAsc));
        assert_eq!(
            ProblemSortOrder::parse(Some("  ")),
            Ok(ProblemSortOrder::CodeAsc)
        );
        assert_eq!(
            ProblemSortOrder::parse(Some("rating_asc")),
            Ok(ProblemSortOrder::RatingAsc)
        );
        assert_eq!(
            ProblemSortOrder::parse(Some("rating")),
            Ok(ProblemSortOrder::RatingAsc)
        );
        assert_eq!(
            ProblemSortOrder::parse(Some("difficulty_asc")),
            Ok(ProblemSortOrder::RatingAsc)
        );
        assert_eq!(
            ProblemSortOrder::parse(Some("difficulty")),
            Ok(ProblemSortOrder::RatingAsc)
        );
        assert_eq!(
            ProblemSortOrder::parse(Some("rating_desc")),
            Ok(ProblemSortOrder::RatingDesc)
        );
        assert_eq!(
            ProblemSortOrder::parse(Some("difficulty_desc")),
            Ok(ProblemSortOrder::RatingDesc)
        );
        assert_eq!(ProblemSortOrder::RatingAsc.as_key(), "rating_asc");
        assert_eq!(ProblemSortOrder::RatingDesc.as_key(), "rating_desc");

        let err = ProblemSortOrder::parse(Some("unknown")).unwrap_err();
        assert!(err.contains("rating_asc"));
        assert!(err.contains("rating_desc"));
        assert!(err.contains("progress_asc"));
        assert!(err.contains("progress_desc"));

        assert_eq!(
            ProblemSortOrder::parse_with_order(Some("progress"), None),
            Ok(ProblemSortOrder::ProgressDesc)
        );
        assert_eq!(
            ProblemSortOrder::parse_with_order(Some("progress"), Some("asc")),
            Ok(ProblemSortOrder::ProgressAsc)
        );
        assert_eq!(
            ProblemSortOrder::parse_with_order(Some("progress"), Some("desc")),
            Ok(ProblemSortOrder::ProgressDesc)
        );
        assert_eq!(
            ProblemSortOrder::parse_with_order(Some("progress_asc"), Some("desc")),
            Ok(ProblemSortOrder::ProgressAsc)
        );
        assert!(ProblemSortOrder::parse_with_order(Some("progress"), Some("sideways")).is_err());

        assert_eq!(
            ProblemProgressFilter::parse(None),
            Ok(ProblemProgressFilter::All)
        );
        assert_eq!(
            ProblemProgressFilter::parse(Some("all")),
            Ok(ProblemProgressFilter::All)
        );
        assert_eq!(
            ProblemProgressFilter::parse(Some("UNTRIED")),
            Ok(ProblemProgressFilter::Untried)
        );
        assert_eq!(
            ProblemProgressFilter::parse(Some("partial")),
            Ok(ProblemProgressFilter::Partial)
        );
        assert_eq!(
            ProblemProgressFilter::parse(Some("in_progress")),
            Ok(ProblemProgressFilter::Partial)
        );
        assert_eq!(
            ProblemProgressFilter::parse(Some("solved")),
            Ok(ProblemProgressFilter::Solved)
        );
        assert!(ProblemProgressFilter::parse(Some("bogus")).is_err());
        assert_eq!(round_clean_score(-0.0), 0.0);
        assert_eq!(round_clean_score(3.5000000001), 3.5);
    }

    #[test]
    fn resolve_rating_filter_handles_bounds_and_legacy_stars() {
        assert_eq!(resolve_rating_filter(None, None, None), Ok((None, None)));
        assert_eq!(
            resolve_rating_filter(Some(1000), Some(1599), None),
            Ok((Some(1000), Some(1599)))
        );
        assert_eq!(
            resolve_rating_filter(None, None, Some(3)),
            Ok((Some(1600), Some(1600)))
        );
        // Explicit rating range takes precedence over deprecated star filter.
        assert_eq!(
            resolve_rating_filter(Some(800), None, Some(5)),
            Ok((Some(800), None))
        );
        assert!(resolve_rating_filter(None, None, Some(0)).is_err());
        assert!(resolve_rating_filter(None, None, Some(6)).is_err());
        assert!(resolve_rating_filter(Some(-1), None, None).is_err());
        assert!(resolve_rating_filter(None, Some(4001), None).is_err());
    }

    #[test]
    fn build_rating_brackets_initializes_all_eight_keys_and_counts_ratings() {
        let brackets =
            build_rating_brackets([0, 800, 999, 1000, 1200, 1599, 1899, 2099, 2399, 2400, 4000]);
        assert_eq!(brackets.len(), 8);
        assert_eq!(brackets.get("<1000").and_then(|v| v.as_i64()), Some(3));
        assert_eq!(brackets.get("1000-1199").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(brackets.get("1200-1399").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(brackets.get("1400-1599").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(brackets.get("1600-1899").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(brackets.get("1900-2099").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(brackets.get("2100-2399").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(brackets.get("2400+").and_then(|v| v.as_i64()), Some(2));
    }

    fn dummy_problem_dto() -> ProblemDetailDto {
        let mut translations = serde_json::Map::new();
        translations.insert(
            "vi".to_string(),
            serde_json::json!({
                "name": "Bai toan A",
                "description": "Tinh tong $a + b$.\n\nGia su $1 \\le a, b \\le 10^9$.",
                "input_format": "",
                "output_format": "",
                "constraints": "",
                "notes": "",
                "editorial": ""
            }),
        );
        ProblemDetailDto {
            id: 10,
            code: "SUM".to_string(),
            name: "Sum".to_string(),
            description: "Compute $a + b$.\n\nGiven two integers.".to_string(),
            input_format: String::new(),
            output_format: String::new(),
            constraints: String::new(),
            notes: String::new(),
            editorial: String::new(),
            points: 100,
            time_limit: 1.0,
            memory_limit: 256,
            is_public: false,
            difficulty_rating: Some(800),
            difficulty_tier: "Newbie".to_string(),
            is_manually_managed: false,
            publish_date: chrono::Utc::now(),
            is_organization_private: false,
            organization_id: None,
            organization_name: None,
            submission_source_visibility: "follow".to_string(),
            testcase_visibility: "everyone".to_string(),
            testcase_result_visibility: "all".to_string(),
            allow_view_feedback: true,
            allow_full_markdown: true,
            pdf_url: String::new(),
            source: String::new(),
            license: String::new(),
            partial_points: true,
            short_circuit: false,
            io_method: "standard".to_string(),
            io_input_file: String::new(),
            io_output_file: String::new(),
            problem_group: String::new(),
            problem_types: vec![],
            problem_tags: vec![],
            allowed_languages: vec!["CPP14".to_string()],
            authors: vec![],
            curators: None,
            testers: None,
            is_authenticated: true,
            can_edit: false,
            can_manage_data: false,
            can_download_data: false,
            can_manage_translations: false,
            can_rejudge: false,
            can_submit: true,
            is_solved: false,
            lang: "vi".to_string(),
            available_languages: vec!["vi".to_string()],
            translations,
            samples: vec![ProblemSampleDto {
                input: "1 2\n".to_string(),
                output: "3\n".to_string(),
            }],
            last_submission: None,
            contest_banned_until: None,
        }
    }

    #[test]
    fn contest_problem_dto_preserves_unwatermarked_description_and_samples() {
        let dto = dummy_problem_dto();
        assert!(!dto.description.contains('\u{200b}'));
        assert!(!dto.description.contains('\u{200c}'));
        assert!(!dto.description.contains('\u{200d}'));
        assert_eq!(dto.samples[0].input, "1 2\n");
        assert_eq!(dto.samples[0].output, "3\n");
    }

    #[test]
    fn contest_submit_payload_does_not_require_problem_code_or_contest_key() {
        let parsed: ContestSubmitPayload =
            serde_json::from_str(r#"{"language":"CPP14","source_code":"int main(){}"}"#)
                .expect("payload should deserialize without problem_code or contest_key");
        assert_eq!(parsed.language, "CPP14");
        assert_eq!(parsed.source_code, "int main(){}");
        assert!(parsed.async_mode);

        let prob_parsed: ProblemSubmitPayload =
            serde_json::from_str(r#"{"language":"PY3","source_code":"print(1)"}"#)
                .expect("problem submit payload should default to async");
        assert!(prob_parsed.async_mode);

        let legacy_parsed: SubmitPayload = serde_json::from_str(
            r#"{"problem_code":"aplusb","language":"PY3","source_code":"print(1)"}"#,
        )
        .expect("legacy submit payload should default to sync");
        assert!(!legacy_parsed.async_mode);
    }

    #[test]
    fn compute_job_case_total_handles_batches() {
        let jobs = vec![
            tyyoj_shared::bridge::TestCaseJob {
                id: 1,
                input_data: String::new(),
                output_data: String::new(),
                points: 10.0,
                case_type: "normal".into(),
                input_file: String::new(),
                output_file: String::new(),
                batch_number: 1,
                batch_points: 60.0,
                is_pretest: false,
                batch_short_circuit: false,
            },
            tyyoj_shared::bridge::TestCaseJob {
                id: 2,
                input_data: String::new(),
                output_data: String::new(),
                points: 10.0,
                case_type: "normal".into(),
                input_file: String::new(),
                output_file: String::new(),
                batch_number: 1,
                batch_points: 60.0,
                is_pretest: false,
                batch_short_circuit: false,
            },
            tyyoj_shared::bridge::TestCaseJob {
                id: 3,
                input_data: String::new(),
                output_data: String::new(),
                points: 40.0,
                case_type: "normal".into(),
                input_file: String::new(),
                output_file: String::new(),
                batch_number: 0,
                batch_points: 0.0,
                is_pretest: false,
                batch_short_circuit: false,
            },
        ];
        assert!((compute_job_case_total(&jobs) - 100.0).abs() < 1e-9);
    }

    #[test]
    fn compute_scaled_submission_points_covers_raw_scaling_batches_and_binary_ac() {
        // 40 cases x 10 raw points (case_total = 400) on a 100-point problem
        assert_eq!(
            compute_scaled_submission_points(0.0, 400.0, 100.0, true, false),
            0.0
        );
        assert_eq!(
            compute_scaled_submission_points(200.0, 400.0, 100.0, true, false),
            50.0
        );
        assert_eq!(
            compute_scaled_submission_points(400.0, 400.0, 100.0, true, true),
            100.0
        );

        // Subtask / batch partial pass (30 + 30 + 40 = 100, passing batch 1 only)
        assert_eq!(
            compute_scaled_submission_points(30.0, 100.0, 100.0, true, false),
            30.0
        );
        // Unequal raw subtask weights (30 + 30 + 60 = 120) scaled to 100-point problem
        assert_eq!(
            compute_scaled_submission_points(30.0, 120.0, 100.0, true, false),
            25.0
        );

        // Non-partial (all-or-nothing) problem: 39/40 AC -> 0; 40/40 AC -> 100
        assert_eq!(
            compute_scaled_submission_points(390.0, 400.0, 100.0, false, false),
            0.0
        );
        assert_eq!(
            compute_scaled_submission_points(400.0, 400.0, 100.0, false, true),
            100.0
        );
    }

    #[test]
    fn resolve_effective_testcase_visibility_enforces_contest_override_and_defaults() {
        // Standalone submission uses problem setting
        assert_eq!(
            resolve_effective_testcase_visibility(
                None,
                Some("summary_only"),
                "case_verdict_only",
                "all"
            ),
            "case_verdict_only"
        );
        assert_eq!(
            resolve_effective_testcase_visibility(None, None, "subtask_only", "all"),
            "subtask_only"
        );
        assert_eq!(
            resolve_effective_testcase_visibility(None, None, "full_detail", "all"),
            "full_detail"
        );
        // Legacy mapping
        assert_eq!(
            resolve_effective_testcase_visibility(None, None, "authors", "hidden"),
            "summary_only"
        );
        assert_eq!(
            resolve_effective_testcase_visibility(None, None, "authors", "all"),
            "case_verdict_only"
        );

        // Contest 'inherit' falls back to problem setting
        assert_eq!(
            resolve_effective_testcase_visibility(Some(7), Some("inherit"), "subtask_only", "all"),
            "subtask_only"
        );
        // Contest non-'inherit' overrides problem setting
        assert_eq!(
            resolve_effective_testcase_visibility(
                Some(7),
                Some("summary_only"),
                "full_detail",
                "all"
            ),
            "summary_only"
        );
        assert_eq!(
            resolve_effective_testcase_visibility(
                Some(7),
                Some("full_detail"),
                "summary_only",
                "hidden"
            ),
            "full_detail"
        );
    }

    #[test]
    fn resolve_submission_grading_policy_enforces_pretest_virtual_and_system_test_rules() {
        // Standalone practice: always full & include pretest points
        assert_eq!(
            resolve_submission_grading_policy(GradingPolicyInput {
                in_contest: false,
                is_virtual: false,
                contest_ended: false,
                contest_enable_pretests: true,
                problem_is_pretested: true,
                contest_count_pretest_points: false,
                problem_has_pretests: true,
                is_system_test: false,
            }),
            GradingPolicyDecision {
                grading_phase: "full",
                include_pretest_points: true,
            }
        );

        // Virtual participant in active pretest contest: always full & include pretest points
        assert_eq!(
            resolve_submission_grading_policy(GradingPolicyInput {
                in_contest: true,
                is_virtual: true,
                contest_ended: false,
                contest_enable_pretests: true,
                problem_is_pretested: false,
                contest_count_pretest_points: false,
                problem_has_pretests: true,
                is_system_test: false,
            }),
            GradingPolicyDecision {
                grading_phase: "full",
                include_pretest_points: true,
            }
        );

        // Official live submission with pretests enabled and >=1 pretest testcase
        assert_eq!(
            resolve_submission_grading_policy(GradingPolicyInput {
                in_contest: true,
                is_virtual: false,
                contest_ended: false,
                contest_enable_pretests: true,
                problem_is_pretested: false,
                contest_count_pretest_points: false,
                problem_has_pretests: true,
                is_system_test: false,
            }),
            GradingPolicyDecision {
                grading_phase: "pretest",
                include_pretest_points: false,
            }
        );

        // Fallback to full if problem has 0 pretest cases
        assert_eq!(
            resolve_submission_grading_policy(GradingPolicyInput {
                in_contest: true,
                is_virtual: false,
                contest_ended: false,
                contest_enable_pretests: true,
                problem_is_pretested: true,
                contest_count_pretest_points: false,
                problem_has_pretests: false,
                is_system_test: false,
            }),
            GradingPolicyDecision {
                grading_phase: "full",
                include_pretest_points: true,
            }
        );

        // System testing: always full, honors count_pretest_points
        assert_eq!(
            resolve_submission_grading_policy(GradingPolicyInput {
                in_contest: true,
                is_virtual: false,
                contest_ended: true,
                contest_enable_pretests: true,
                problem_is_pretested: false,
                contest_count_pretest_points: false,
                problem_has_pretests: true,
                is_system_test: true,
            }),
            GradingPolicyDecision {
                grading_phase: "full",
                include_pretest_points: false,
            }
        );
        assert_eq!(
            resolve_submission_grading_policy(GradingPolicyInput {
                in_contest: true,
                is_virtual: false,
                contest_ended: true,
                contest_enable_pretests: true,
                problem_is_pretested: false,
                contest_count_pretest_points: true,
                problem_has_pretests: true,
                is_system_test: true,
            }),
            GradingPolicyDecision {
                grading_phase: "full",
                include_pretest_points: true,
            }
        );
    }

    #[test]
    fn compute_pretest_aware_points_handles_included_excluded_and_all_pretest_fallback() {
        let make_job_tc = |id: i32, pts: f64, is_pretest: bool| tyyoj_shared::bridge::TestCaseJob {
            id,
            input_data: String::new(),
            output_data: String::new(),
            points: pts,
            case_type: "normal".to_string(),
            input_file: String::new(),
            output_file: String::new(),
            batch_number: 0,
            batch_points: 0.0,
            is_pretest,
            batch_short_circuit: false,
        };

        // 1 pretest (10 raw) + 2 main cases (45 raw each) = 100 total raw weight
        let job_tcs = vec![
            make_job_tc(1, 10.0, true),
            make_job_tc(2, 45.0, false),
            make_job_tc(3, 45.0, false),
        ];
        let full_ct = compute_job_case_total(&job_tcs);
        let excl_ct = compute_policy_case_total(&job_tcs, "full", false);
        assert_eq!(full_ct, 100.0);
        assert_eq!(excl_ct, 90.0);

        // Pretest AC, Main #1 AC, Main #2 WA -> 10 + 45 = 55 raw
        let partial_cases = vec![
            ScoredCaseItem {
                verdict: "AC".into(),
                points: 10.0,
                is_pretest: true,
            },
            ScoredCaseItem {
                verdict: "AC".into(),
                points: 45.0,
                is_pretest: false,
            },
            ScoredCaseItem {
                verdict: "WA".into(),
                points: 0.0,
                is_pretest: false,
            },
        ];

        // With count_pretest_points = true: (10 + 45) / 100 * 100 = 55.0
        let incl = compute_pretest_aware_points(
            "WA",
            55.0,
            full_ct,
            full_ct,
            100.0,
            true,
            "full",
            true,
            &partial_cases,
            Some(true),
        );
        assert_eq!(incl.scaled_points, 55.0);
        assert_eq!(incl.pretest_passed, Some(true));

        // With count_pretest_points = false: 45 / 90 * 100 = 50.0 (pretest excluded!)
        let excl = compute_pretest_aware_points(
            "WA",
            55.0,
            full_ct,
            excl_ct,
            100.0,
            true,
            "full",
            false,
            &partial_cases,
            Some(true),
        );
        assert_eq!(excl.scaled_points, 50.0);
        assert_eq!(excl.case_points, 45.0);
        assert_eq!(excl.case_total, 90.0);
        assert_eq!(excl.pretest_passed, Some(true));

        // All cases AC + count_pretest_points = false -> still 100.0 (100%)
        let all_ac_cases = vec![
            ScoredCaseItem {
                verdict: "AC".into(),
                points: 10.0,
                is_pretest: true,
            },
            ScoredCaseItem {
                verdict: "AC".into(),
                points: 45.0,
                is_pretest: false,
            },
            ScoredCaseItem {
                verdict: "AC".into(),
                points: 45.0,
                is_pretest: false,
            },
        ];
        let full_excl = compute_pretest_aware_points(
            "AC",
            100.0,
            full_ct,
            excl_ct,
            100.0,
            true,
            "full",
            false,
            &all_ac_cases,
            Some(true),
        );
        assert_eq!(full_excl.scaled_points, 100.0);
        assert_eq!(full_excl.pretest_passed, Some(true));

        // Division-by-zero safety: all cases are pretest, count_pretest_points = false
        let all_pretest_jobs = vec![make_job_tc(1, 50.0, true), make_job_tc(2, 50.0, true)];
        let fallback_ct = compute_policy_case_total(&all_pretest_jobs, "full", false);
        assert_eq!(fallback_ct, 100.0);
        let all_pretest_cases = vec![
            ScoredCaseItem {
                verdict: "AC".into(),
                points: 50.0,
                is_pretest: true,
            },
            ScoredCaseItem {
                verdict: "WA".into(),
                points: 0.0,
                is_pretest: true,
            },
        ];
        let safe_fb = compute_pretest_aware_points(
            "WA",
            50.0,
            100.0,
            fallback_ct,
            100.0,
            true,
            "full",
            false,
            &all_pretest_cases,
            Some(false),
        );
        assert_eq!(safe_fb.scaled_points, 50.0);
        assert_eq!(safe_fb.pretest_passed, Some(false));
    }
}
