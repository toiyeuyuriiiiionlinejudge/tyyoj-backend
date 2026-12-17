//! Problem metadata persistence, access control, ban policies, allowed
//! compilers, numeric difficulty ratings, PDF validation, and translator/author role sync.

use crate::error::deserialize_double_option;
use crate::permissions::AuthUser;
use axum::http::StatusCode;
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::HashSet;
use tyyoj_shared::difficulty::{
    difficulty_tier_opt, legacy_stars_to_rating, normalize_optional_difficulty_rating,
};

pub const DEFAULT_ALLOWED_LANGUAGES: &[&str] = &[
    "CPP14",
    "cpp_themis",
    "C11",
    "PAS",
    "PP",
    "PY3",
    "JAVA",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum UserRef {
    Id(i32),
    Username(String),
    Obj {
        id: Option<i32>,
        username: Option<String>,
    },
}

#[derive(Debug, Default, Deserialize)]
pub struct FullProblemPayload {
    pub expected_id: Option<i32>,
    pub expected_uid: Option<String>,
    pub code: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub time_limit: Option<f64>,
    pub memory_limit: Option<i32>,
    pub points: Option<i32>,
    pub is_public: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub difficulty_rating: Option<Option<i32>>,
    #[serde(default)]
    pub difficulty: Option<i16>,
    pub is_manually_managed: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub publish_date: Option<Option<String>>,
    #[serde(default)]
    pub publish_timezone_offset_minutes: Option<i32>,
    pub is_organization_private: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub organization_id: Option<Option<i64>>,
    pub submission_source_visibility: Option<String>,
    pub testcase_visibility: Option<String>,
    pub testcase_result_visibility: Option<String>,
    pub allow_view_feedback: Option<bool>,
    pub allow_full_markdown: Option<bool>,
    pub pdf_url: Option<String>,
    pub source: Option<String>,
    pub license: Option<String>,
    pub partial_points: Option<bool>,
    pub short_circuit: Option<bool>,
    pub problem_group: Option<String>,
    pub problem_types: Option<Vec<String>>,
    pub problem_tags: Option<Vec<String>>,
    pub allowed_languages: Option<Vec<String>>,
    pub authors: Option<Vec<UserRef>>,
    pub curators: Option<Vec<UserRef>>,
    pub testers: Option<Vec<UserRef>>,
    pub banned_users: Option<Vec<UserRef>>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProblemRoles {
    pub authors: Vec<String>,
    pub curators: Vec<String>,
    pub testers: Vec<String>,
    pub banned_users: Vec<String>,
}

pub fn validate_code(code: &str) -> Result<String, &'static str> {
    let trimmed = code.trim();
    if super::shortnames::reserved(trimmed) {
        return Err("Reserved identifier.");
    }
    if trimmed.is_empty() || trimmed.len() > 50 {
        return Err("Problem code must be between 1 and 50 characters.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(
            "Problem code may only contain ASCII letters, digits, underscores, and hyphens.",
        );
    }
    Ok(trimmed.to_string())
}

/// Normalizes raw database `difficulty_rating` values (`Some(<= 0)` or `None` -> `None`).
pub fn normalize_db_difficulty_rating(raw: Option<i32>) -> Option<i32> {
    match raw {
        Some(r) if r > 0 => Some(r),
        _ => None,
    }
}

/// Effective problem visibility classification for admin UI & telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemVisibilityStatus {
    Public,
    Scheduled,
    OrgPrivate,
    Private,
}

/// Classifies standalone visibility from database flags and `publish_date` against `now`.
pub fn compute_problem_visibility_status(
    is_public: bool,
    is_organization_private: bool,
    publish_date: DateTime<Utc>,
    now: DateTime<Utc>,
) -> ProblemVisibilityStatus {
    if is_organization_private {
        ProblemVisibilityStatus::OrgPrivate
    } else if !is_public {
        ProblemVisibilityStatus::Private
    } else if publish_date > now {
        ProblemVisibilityStatus::Scheduled
    } else {
        ProblemVisibilityStatus::Public
    }
}

/// Returns `(visibility_status, effective_public, publish_in_seconds)` for admin DTOs.
pub fn visibility_summary(
    is_public: bool,
    is_organization_private: bool,
    publish_date: DateTime<Utc>,
    now: DateTime<Utc>,
) -> (ProblemVisibilityStatus, bool, i64) {
    let status =
        compute_problem_visibility_status(is_public, is_organization_private, publish_date, now);
    let effective_public = status == ProblemVisibilityStatus::Public;
    let publish_in_seconds = if status == ProblemVisibilityStatus::Scheduled {
        (publish_date - now).num_seconds().max(0)
    } else {
        0
    };
    (status, effective_public, publish_in_seconds)
}

/// Metadata returned after persisting a problem record.
#[derive(Debug, Clone, Serialize)]
pub struct ProblemSaveResult {
    pub uid: String,
    pub id: i32,
    pub code: String,
    pub difficulty_rating: Option<i32>,
    pub difficulty_tier: &'static str,
    pub publish_date: DateTime<Utc>,
    pub visibility_status: ProblemVisibilityStatus,
    pub effective_public: bool,
    pub publish_in_seconds: i64,
}

/// Resolves whether the payload specifies a rating update and what value to store.
///
/// * `Ok(None)` — neither `difficulty_rating` nor deprecated `difficulty` was provided (omitted).
/// * `Ok(Some(None))` — caller explicitly cleared rating to Unrated (`null` or `0`).
/// * `Ok(Some(Some(r)))` — caller supplied valid rating `1..=4000` (or legacy `1..=5` star).
pub fn resolve_payload_difficulty_rating(
    payload: &FullProblemPayload,
) -> Result<Option<Option<i32>>, &'static str> {
    match payload.difficulty_rating {
        Some(None) => Ok(Some(None)),
        Some(Some(rating)) => normalize_optional_difficulty_rating(rating).map(Some),
        None => {
            if let Some(stars) = payload.difficulty {
                legacy_stars_to_rating(stars)
                    .map(|r| Some(Some(r)))
                    .ok_or("Difficulty must be between 1 and 5 stars.")
            } else {
                Ok(None)
            }
        }
    }
}

pub fn validate_time_limit(tl: f64) -> Result<(), &'static str> {
    if !tl.is_finite() || !(0.1..=60.0).contains(&tl) {
        return Err("Time limit must be between 0.1 and 60.0 seconds.");
    }
    Ok(())
}

pub fn validate_memory_limit(ml: i32) -> Result<(), &'static str> {
    if !(4096..=2_097_152).contains(&ml) {
        return Err("Memory limit must be between 4096 and 2097152 KiB.");
    }
    Ok(())
}

pub fn validate_pdf_url(raw: &str) -> Result<String, &'static str> {
    crate::security::validate_safe_http_url_syntax(raw, Some("/media/"))
        .map(|(u, _)| u)
        .map_err(|_| "Invalid PDF URL: must be empty, a safe public http(s):// URL, or /media/.")
}

pub fn validate_submission_source_vis(val: &str) -> Result<String, &'static str> {
    let v = val.trim().to_lowercase();
    match v.as_str() {
        "global" | "always" | "after_ac" | "hidden" => Ok(v),
        _ => Err("Invalid submission source visibility option."),
    }
}

pub fn validate_testcase_vis(val: &str) -> Result<String, &'static str> {
    let v = val.trim().to_lowercase();
    match v.as_str() {
        "summary_only" | "subtask_only" | "case_verdict_only" | "full_detail" | "authors"
        | "everyone" | "hidden" => Ok(v),
        _ => Err(
            "Invalid testcase visibility option. Allowed: summary_only, subtask_only, case_verdict_only, full_detail.",
        ),
    }
}

pub fn validate_testcase_result_vis(val: &str) -> Result<String, &'static str> {
    let v = val.trim().to_lowercase();
    match v.as_str() {
        "all" | "summary" | "hidden" => Ok(v),
        _ => Err("Invalid testcase result visibility option."),
    }
}

pub fn parse_publish_date(raw: &str) -> Result<DateTime<Utc>, &'static str> {
    parse_publish_date_with_offset(raw, None)
}

/// Parses an RFC3339 / ISO-8601 timestamp with timezone offset to UTC.
/// Naive timestamps require an explicit `tz_offset_minutes` so UTC+7 inputs are
/// never silently interpreted as UTC future timestamps.
pub fn parse_publish_date_with_offset(
    raw: &str,
    tz_offset_minutes: Option<i32>,
) -> Result<DateTime<Utc>, &'static str> {
    let s = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc));
    }
    for fmt in &[
        "%Y-%m-%d %H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%dT%H:%M%:z",
        "%Y-%m-%dT%H:%M%z",
        "%Y-%m-%d %H:%M%:z",
        "%Y-%m-%d %H:%M%z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Ok(dt.with_timezone(&Utc));
        }
    }
    if let Some(mins) = tz_offset_minutes {
        if !(-840..=840).contains(&mins) {
            return Err("Timezone offset minutes out of range (-840..=840).");
        }
        let offset = FixedOffset::east_opt(mins * 60).ok_or("Invalid timezone offset minutes.")?;
        for fmt in &[
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
        ] {
            if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
                return offset
                    .from_local_datetime(&ndt)
                    .single()
                    .map(|dt| dt.with_timezone(&Utc))
                    .ok_or("Ambiguous local publish date.");
            }
        }
        if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
            let ndt = nd.and_hms_opt(0, 0, 0).unwrap();
            return offset
                .from_local_datetime(&ndt)
                .single()
                .map(|dt| dt.with_timezone(&Utc))
                .ok_or("Ambiguous local publish date.");
        }
    } else {
        for fmt in &[
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
        ] {
            if NaiveDateTime::parse_from_str(s, fmt).is_ok() {
                return Err(
                    "Publish date must include an explicit timezone offset (e.g. Z or +07:00).",
                );
            }
        }
        if NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok() {
            return Err(
                "Publish date must include an explicit time and timezone offset (e.g. T00:00:00Z or +07:00).",
            );
        }
    }
    Err("Invalid publish date format.")
}

pub fn clean_string_list(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let t = item.trim().to_string();
        if !t.is_empty() && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

pub fn validate_payload_fields(payload: &FullProblemPayload) -> Result<(), &'static str> {
    resolve_payload_difficulty_rating(payload)?;
    if let Some(tl) = payload.time_limit {
        validate_time_limit(tl)?;
    }
    if let Some(ml) = payload.memory_limit {
        validate_memory_limit(ml)?;
    }
    if let Some(ref pdf) = payload.pdf_url {
        validate_pdf_url(pdf)?;
    }
    if let Some(ref ssv) = payload.submission_source_visibility {
        validate_submission_source_vis(ssv)?;
    }
    if let Some(ref tcv) = payload.testcase_visibility {
        validate_testcase_vis(tcv)?;
    }
    if let Some(ref tcrv) = payload.testcase_result_visibility {
        validate_testcase_result_vis(tcrv)?;
    }
    if let Some(Some(ref pd)) = payload.publish_date
        && !pd.trim().is_empty()
    {
        parse_publish_date_with_offset(pd, payload.publish_timezone_offset_minutes)?;
    }
    Ok(())
}

pub async fn resolve_user_ids(pool: &PgPool, refs: &[UserRef]) -> Vec<i32> {
    let mut ids_input = Vec::new();
    let mut names_input = Vec::new();
    for r in refs {
        match r {
            UserRef::Id(id) => ids_input.push(*id),
            UserRef::Username(u) => {
                let t = u.trim();
                if !t.is_empty() {
                    names_input.push(t.to_string());
                }
            }
            UserRef::Obj { id, username } => {
                if let Some(i) = id {
                    ids_input.push(*i);
                } else if let Some(u) = username {
                    let t = u.trim();
                    if !t.is_empty() {
                        names_input.push(t.to_string());
                    }
                }
            }
        }
    }

    let mut resolved = Vec::new();
    let mut seen = HashSet::new();

    if !ids_input.is_empty()
        && let Ok(rows) = sqlx::query("SELECT id FROM users WHERE id = ANY($1::int[])")
            .bind(&ids_input)
            .fetch_all(pool)
            .await
    {
        for r in rows {
            let uid: i32 = r.get("id");
            if seen.insert(uid) {
                resolved.push(uid);
            }
        }
    }

    if !names_input.is_empty()
        && let Ok(rows) = sqlx::query("SELECT id FROM users WHERE username = ANY($1::text[])")
            .bind(&names_input)
            .fetch_all(pool)
            .await
    {
        for r in rows {
            let uid: i32 = r.get("id");
            if seen.insert(uid) {
                resolved.push(uid);
            }
        }
    }

    resolved
}

pub async fn sync_problem_relations(
    pool: &PgPool,
    problem_id: i32,
    authors: Option<&Vec<UserRef>>,
    curators: Option<&Vec<UserRef>>,
    testers: Option<&Vec<UserRef>>,
    banned_users: Option<&Vec<UserRef>>,
    default_author_id: Option<i32>,
) {
    if let Some(refs) = authors {
        let uids = resolve_user_ids(pool, refs).await;
        let _ = sqlx::query("DELETE FROM problem_authors WHERE problem_id = $1")
            .bind(problem_id)
            .execute(pool)
            .await;
        if !uids.is_empty() {
            let _ = sqlx::query(
                "INSERT INTO problem_authors (problem_id, user_id) SELECT $1, UNNEST($2::int[]) ON CONFLICT DO NOTHING",
            )
            .bind(problem_id)
            .bind(&uids)
            .execute(pool)
            .await;
            let _ = sqlx::query("UPDATE problems SET author_id = $2 WHERE id = $1")
                .bind(problem_id)
                .bind(uids[0])
                .execute(pool)
                .await;
        }
    } else if let Some(creator_id) = default_author_id {
        let _ = sqlx::query(
            "INSERT INTO problem_authors (problem_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(problem_id)
        .bind(creator_id)
        .execute(pool)
        .await;
    }

    if let Some(refs) = curators {
        let uids = resolve_user_ids(pool, refs).await;
        let _ = sqlx::query("DELETE FROM problem_curators WHERE problem_id = $1")
            .bind(problem_id)
            .execute(pool)
            .await;
        if !uids.is_empty() {
            let _ = sqlx::query(
                "INSERT INTO problem_curators (problem_id, user_id) SELECT $1, UNNEST($2::int[]) ON CONFLICT DO NOTHING",
            )
            .bind(problem_id)
            .bind(&uids)
            .execute(pool)
            .await;
        }
    }

    if let Some(refs) = testers {
        let uids = resolve_user_ids(pool, refs).await;
        let _ = sqlx::query("DELETE FROM problem_testers WHERE problem_id = $1")
            .bind(problem_id)
            .execute(pool)
            .await;
        if !uids.is_empty() {
            let _ = sqlx::query(
                "INSERT INTO problem_testers (problem_id, user_id) SELECT $1, UNNEST($2::int[]) ON CONFLICT DO NOTHING",
            )
            .bind(problem_id)
            .bind(&uids)
            .execute(pool)
            .await;
        }
    }

    if let Some(refs) = banned_users {
        let uids = resolve_user_ids(pool, refs).await;
        let _ = sqlx::query("DELETE FROM problem_banned_users WHERE problem_id = $1")
            .bind(problem_id)
            .execute(pool)
            .await;
        if !uids.is_empty() {
            let _ = sqlx::query(
                "INSERT INTO problem_banned_users (problem_id, user_id) SELECT $1, UNNEST($2::int[]) ON CONFLICT DO NOTHING",
            )
            .bind(problem_id)
            .bind(&uids)
            .execute(pool)
            .await;
        }
    }
}

pub async fn fetch_problem_roles(pool: &PgPool, problem_id: i32) -> ProblemRoles {
    let authors: Vec<String> = sqlx::query_scalar(
        "SELECT u.username FROM problem_authors pa JOIN users u ON pa.user_id = u.id WHERE pa.problem_id = $1 ORDER BY u.username ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let curators: Vec<String> = sqlx::query_scalar(
        "SELECT u.username FROM problem_curators pc JOIN users u ON pc.user_id = u.id WHERE pc.problem_id = $1 ORDER BY u.username ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let testers: Vec<String> = sqlx::query_scalar(
        "SELECT u.username FROM problem_testers pt JOIN users u ON pt.user_id = u.id WHERE pt.problem_id = $1 ORDER BY u.username ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let banned_users: Vec<String> = sqlx::query_scalar(
        "SELECT u.username FROM problem_banned_users pb JOIN users u ON pb.user_id = u.id WHERE pb.problem_id = $1 ORDER BY u.username ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    ProblemRoles {
        authors,
        curators,
        testers,
        banned_users,
    }
}

pub async fn ensure_problem_group(pool: &PgPool, group_name: &str) {
    let trimmed = group_name.trim();
    if !trimmed.is_empty() {
        let _ = sqlx::query(
            "INSERT INTO problem_groups (name) VALUES ($1) ON CONFLICT (name) DO NOTHING",
        )
        .bind(trimmed)
        .execute(pool)
        .await;
    }
}

pub async fn is_user_banned_from_problem(pool: &PgPool, problem_id: i32, user_id: i32) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM problem_banned_users WHERE problem_id = $1 AND user_id = $2)",
    )
    .bind(problem_id)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
pub async fn can_user_view_problem(
    pool: &PgPool,
    problem_id: i32,
    is_public: bool,
    author_id: Option<i32>,
    is_organization_private: bool,
    organization_id: Option<i64>,
    publish_date: DateTime<Utc>,
    user_opt: Option<&AuthUser>,
) -> bool {
    let now = Utc::now();
    if is_public && !is_organization_private && publish_date <= now {
        return true;
    }

    let user = match user_opt {
        Some(u) => u,
        None => return false,
    };

    if user.is_superuser
        || user.admin_tier == "owner"
        || user.admin_tier == "super_admin"
        || user.has_perm("see_private_problem")
        || user.has_perm("edit_all_problem")
    {
        return true;
    }

    if author_id == Some(user.id) {
        return true;
    }

    let org_id_i32 = organization_id.and_then(|v| i32::try_from(v).ok());
    let is_released = publish_date <= now;

    sqlx::query_scalar(
        r#"
        SELECT (
            EXISTS(SELECT 1 FROM problem_authors WHERE problem_id = $1 AND user_id = $2)
            OR EXISTS(SELECT 1 FROM problem_curators WHERE problem_id = $1 AND user_id = $2)
            OR EXISTS(SELECT 1 FROM problem_testers WHERE problem_id = $1 AND user_id = $2)
            OR ($3 = TRUE AND $4::int IS NOT NULL AND (
                ($5 = TRUE AND EXISTS(
                    SELECT 1 FROM organization_members WHERE organization_id = $4::int AND user_id = $2
                ))
                OR EXISTS(
                    SELECT 1 FROM organization_admins WHERE organization_id = $4::int AND user_id = $2
                )
                OR EXISTS(
                    SELECT 1 FROM organization_members WHERE organization_id = $4::int AND user_id = $2 AND is_admin = TRUE
                )
            ))
        )
        "#,
    )
    .bind(problem_id)
    .bind(user.id)
    .bind(is_organization_private)
    .bind(org_id_i32)
    .bind(is_released)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

pub async fn can_user_edit_problem(
    pool: &PgPool,
    problem_id: i32,
    author_id: Option<i32>,
    user: &AuthUser,
) -> bool {
    if user.is_superuser
        || user.admin_tier == "owner"
        || user.admin_tier == "super_admin"
        || user.has_perm("edit_all_problem")
    {
        return true;
    }
    if author_id == Some(user.id) {
        return true;
    }

    sqlx::query_scalar(
        r#"
        SELECT (
            EXISTS(SELECT 1 FROM problem_authors WHERE problem_id = $1 AND user_id = $2)
            OR EXISTS(SELECT 1 FROM problem_curators WHERE problem_id = $1 AND user_id = $2)
            OR EXISTS(
                SELECT 1
                FROM problems p
                JOIN organizations o ON o.id = p.organization_id
                WHERE p.id = $1
                  AND (
                      EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = o.id AND oa.user_id = $2)
                      OR EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = o.id AND om.user_id = $2 AND om.is_admin = TRUE)
                  )
            )
        )
        "#,
    )
    .bind(problem_id)
    .bind(user.id)
    .fetch_one(pool)
    .await
    .unwrap_or(false)
}

pub async fn create_full_problem(
    pool: &PgPool,
    creator_id: i32,
    payload: FullProblemPayload,
) -> Result<ProblemSaveResult, (StatusCode, &'static str)> {
    let raw_code = payload.code.as_deref().unwrap_or("");
    let code = validate_code(raw_code).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((StatusCode::BAD_REQUEST, "Problem name is required."))?
        .to_string();

    validate_payload_fields(&payload).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let difficulty_rating = resolve_payload_difficulty_rating(&payload)
        .map_err(|m| (StatusCode::BAD_REQUEST, m))?
        .flatten();

    let raw_desc = payload.description.as_deref().unwrap_or("");
    if crate::utils::sanitize::reject_script_injection(&name).is_err()
        || crate::utils::sanitize::reject_script_injection(raw_desc).is_err()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            crate::utils::sanitize::SCRIPT_INJECTION_ERROR_MSG,
        ));
    }
    let description = crate::utils::sanitize::sanitize_rich_text(raw_desc);
    let time_limit = payload.time_limit.unwrap_or(1.0);
    let memory_limit = payload.memory_limit.unwrap_or(65536);
    let points = payload.points.unwrap_or(100);
    let is_public = payload.is_public.unwrap_or(false);
    let is_manually_managed = payload.is_manually_managed.unwrap_or(false);
    let publish_date = match payload
        .publish_date
        .as_ref()
        .and_then(|opt| opt.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(pd) => parse_publish_date_with_offset(pd, payload.publish_timezone_offset_minutes)
            .map_err(|m| (StatusCode::BAD_REQUEST, m))?,
        None => Utc::now(),
    };
    let is_organization_private = payload.is_organization_private.unwrap_or(false);
    let organization_id = payload.organization_id.flatten().filter(|&id| id > 0);
    let submission_source_visibility = match payload.submission_source_visibility.as_deref() {
        Some(v) => validate_submission_source_vis(v).map_err(|m| (StatusCode::BAD_REQUEST, m))?,
        None => "global".to_string(),
    };
    let testcase_visibility = match payload.testcase_visibility.as_deref() {
        Some(v) => validate_testcase_vis(v).map_err(|m| (StatusCode::BAD_REQUEST, m))?,
        None => "case_verdict_only".to_string(),
    };
    let testcase_result_visibility = match payload.testcase_result_visibility.as_deref() {
        Some(v) => validate_testcase_result_vis(v).map_err(|m| (StatusCode::BAD_REQUEST, m))?,
        None => "all".to_string(),
    };
    let allow_view_feedback = payload.allow_view_feedback.unwrap_or(true);
    let allow_full_markdown = payload.allow_full_markdown.unwrap_or(false);
    let allow_source_access = submission_source_visibility != "hidden";
    let pdf_url = match payload.pdf_url.as_deref() {
        Some(raw) => crate::security::validate_safe_http_url(raw, Some("/media/"))
            .await
            .map_err(|m| (StatusCode::BAD_REQUEST, m))?,
        None => String::new(),
    };
    let source = payload
        .source
        .clone()
        .unwrap_or_default()
        .trim()
        .to_string();
    let license = payload
        .license
        .clone()
        .unwrap_or_default()
        .trim()
        .to_string();
    let partial_points = payload.partial_points.unwrap_or(true);
    let short_circuit = payload.short_circuit.unwrap_or(false);
    let problem_group = payload
        .problem_group
        .clone()
        .unwrap_or_default()
        .trim()
        .to_string();
    let problem_types = clean_string_list(payload.problem_types.clone().unwrap_or_default());
    let problem_tags = clean_string_list(payload.problem_tags.clone().unwrap_or_default());
    let allowed_languages = match payload.allowed_languages.clone() {
        Some(langs) if !langs.is_empty() => clean_string_list(langs),
        Some(_) => Vec::new(),
        None => DEFAULT_ALLOWED_LANGUAGES
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };

    ensure_problem_group(pool, &problem_group).await;

    let res = sqlx::query(
        r#"
        INSERT INTO problems (
            code, name, description, time_limit, memory_limit, points, is_public, author_id,
            difficulty_rating, is_manually_managed, publish_date, is_organization_private, organization_id,
            submission_source_visibility, testcase_visibility, testcase_result_visibility,
            allow_view_feedback, allow_full_markdown, allow_source_access,
            pdf_url, source, license, partial_points, short_circuit,
            problem_group, problem_types, problem_tags, allowed_languages
        )
        VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8,
            $9, $10, $11, $12, $13,
            $14, $15, $16,
            $17, $18, $19,
            $20, $21, $22, $23, $24,
            $25, $26, $27, $28
        )
        RETURNING id, uid, difficulty_rating, is_public, is_organization_private, publish_date
        "#,
    )
    .bind(&code)
    .bind(&name)
    .bind(&description)
    .bind(time_limit)
    .bind(memory_limit)
    .bind(points)
    .bind(is_public)
    .bind(creator_id)
    .bind(difficulty_rating)
    .bind(is_manually_managed)
    .bind(publish_date)
    .bind(is_organization_private)
    .bind(organization_id)
    .bind(&submission_source_visibility)
    .bind(&testcase_visibility)
    .bind(&testcase_result_visibility)
    .bind(allow_view_feedback)
    .bind(allow_full_markdown)
    .bind(allow_source_access)
    .bind(&pdf_url)
    .bind(&source)
    .bind(&license)
    .bind(partial_points)
    .bind(short_circuit)
    .bind(&problem_group)
    .bind(&problem_types)
    .bind(&problem_tags)
    .bind(&allowed_languages)
    .fetch_one(pool)
    .await;

    match res {
        Ok(r) => {
            let prob_id: i32 = r.get("id");
            let saved_rating = normalize_db_difficulty_rating(r.get("difficulty_rating"));
            let saved_public: bool = r.get("is_public");
            let saved_org_priv: bool = r.get("is_organization_private");
            let saved_pub_date: DateTime<Utc> = r.get("publish_date");
            let (visibility_status, effective_public, publish_in_seconds) =
                visibility_summary(saved_public, saved_org_priv, saved_pub_date, Utc::now());
            sync_problem_relations(
                pool,
                prob_id,
                payload.authors.as_ref(),
                payload.curators.as_ref(),
                payload.testers.as_ref(),
                payload.banned_users.as_ref(),
                Some(creator_id),
            )
            .await;
            crate::utils::redis_cache::invalidate_problem_cache(&code).await;
            Ok(ProblemSaveResult {
                uid: r.get("uid"),
                id: prob_id,
                code,
                difficulty_rating: saved_rating,
                difficulty_tier: difficulty_tier_opt(saved_rating),
                publish_date: saved_pub_date,
                visibility_status,
                effective_public,
                publish_in_seconds,
            })
        }
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation()) =>
        {
            Err((StatusCode::CONFLICT, "Problem code already in use."))
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to create problem");
            Err((
                StatusCode::BAD_REQUEST,
                "Could not create problem. Check for duplicate code or invalid references.",
            ))
        }
    }
}

pub async fn update_full_problem(
    pool: &PgPool,
    code: &str,
    actor: &crate::permissions::AuthUser,
    payload: FullProblemPayload,
) -> Result<ProblemSaveResult, (StatusCode, &'static str)> {
    validate_payload_fields(&payload).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let difficulty_action =
        resolve_payload_difficulty_rating(&payload).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let difficulty_set = difficulty_action.is_some();
    let difficulty_val = difficulty_action.flatten();

    let new_code = validate_code(payload.code.as_deref().unwrap_or(code))
        .map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let mut tx = pool.begin().await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Cannot open transaction.",
        )
    })?;
    let existing =
        sqlx::query("SELECT id,uid,author_id,is_public FROM problems WHERE code = $1 FOR UPDATE")
            .bind(code)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Failed to query existing problem state");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal database error.",
                )
            })?;
    let Some(existing_row) = existing else {
        return Err((
            StatusCode::NOT_FOUND,
            "The requested resource could not be found.",
        ));
    };
    let id = existing_row.get("id");
    if !can_user_edit_problem(pool, id, existing_row.get("author_id"), actor).await {
        return Err((StatusCode::FORBIDDEN, "Permission denied."));
    }
    if payload
        .expected_uid
        .as_deref()
        .is_some_and(|v| v != existing_row.get::<&str, _>("uid"))
        || super::shortnames::stale(
            pool,
            "problems",
            code,
            &new_code,
            id,
            payload
                .expected_id
                .or(payload.expected_uid.as_ref().map(|_| id)),
        )
        .await
    {
        return Err((StatusCode::CONFLICT, "Stale problem editor."));
    }
    let prev_is_public: bool = existing_row.get("is_public");

    let publish_date = match payload.publish_date.as_ref() {
        Some(Some(pd)) if !pd.trim().is_empty() => Some(
            parse_publish_date_with_offset(pd, payload.publish_timezone_offset_minutes)
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?,
        ),
        // Explicit `null` or empty string clears scheduled publish delays and publishes immediately.
        Some(None) | Some(Some(_)) => Some(Utc::now()),
        // Omitted `publish_date`: transitioning `false -> true` defaults safely to NOW().
        None => {
            if !prev_is_public && payload.is_public == Some(true) {
                Some(Utc::now())
            } else {
                None
            }
        }
    };

    let org_set = payload.organization_id.is_some();
    let org_val = payload.organization_id.flatten().filter(|&id| id > 0);

    let sub_vis = match payload.submission_source_visibility.as_deref() {
        Some(v) => {
            Some(validate_submission_source_vis(v).map_err(|m| (StatusCode::BAD_REQUEST, m))?)
        }
        None => None,
    };
    let tc_vis = match payload.testcase_visibility.as_deref() {
        Some(v) => Some(validate_testcase_vis(v).map_err(|m| (StatusCode::BAD_REQUEST, m))?),
        None => None,
    };
    let tcr_vis = match payload.testcase_result_visibility.as_deref() {
        Some(v) => Some(validate_testcase_result_vis(v).map_err(|m| (StatusCode::BAD_REQUEST, m))?),
        None => None,
    };
    let pdf_url = match payload.pdf_url.as_deref() {
        Some(u) => Some(
            crate::security::validate_safe_http_url(u, Some("/media/"))
                .await
                .map_err(|m| (StatusCode::BAD_REQUEST, m))?,
        ),
        None => None,
    };
    let allow_source_access = sub_vis.as_deref().map(|v| v != "hidden");
    let group_opt = payload
        .problem_group
        .as_deref()
        .map(|g| g.trim().to_string());
    if let Some(ref g) = group_opt {
        ensure_problem_group(pool, g).await;
    }

    if let Some(ref nm) = payload.name
        && crate::utils::sanitize::reject_script_injection(nm).is_err()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            crate::utils::sanitize::SCRIPT_INJECTION_ERROR_MSG,
        ));
    }
    if let Some(ref desc) = payload.description
        && crate::utils::sanitize::reject_script_injection(desc).is_err()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            crate::utils::sanitize::SCRIPT_INJECTION_ERROR_MSG,
        ));
    }
    let description_opt = payload
        .description
        .as_deref()
        .map(crate::utils::sanitize::sanitize_rich_text);
    let types_opt = payload.problem_types.clone().map(clean_string_list);
    let tags_opt = payload.problem_tags.clone().map(clean_string_list);
    let langs_opt = payload.allowed_languages.clone().map(clean_string_list);

    let res = sqlx::query(
        r#"
        UPDATE problems
        SET name = COALESCE(NULLIF(BTRIM($2), ''), name),
            description = COALESCE($3, description),
            time_limit = COALESCE($4, time_limit),
            memory_limit = COALESCE($5, memory_limit),
            points = COALESCE($6, points),
            is_public = COALESCE($7, is_public),
            difficulty_rating = CASE WHEN $8 THEN $9 ELSE difficulty_rating END,
            is_manually_managed = COALESCE($10, is_manually_managed),
            publish_date = COALESCE($11, publish_date),
            is_organization_private = COALESCE($12, is_organization_private),
            organization_id = CASE WHEN $13 THEN $14 ELSE organization_id END,
            submission_source_visibility = COALESCE($15, submission_source_visibility),
            testcase_visibility = COALESCE($16, testcase_visibility),
            testcase_result_visibility = COALESCE($17, testcase_result_visibility),
            allow_view_feedback = COALESCE($18, allow_view_feedback),
            allow_full_markdown = COALESCE($19, allow_full_markdown),
            allow_source_access = COALESCE($20, allow_source_access),
            pdf_url = COALESCE($21, pdf_url),
            source = COALESCE($22, source),
            license = COALESCE($23, license),
            partial_points = COALESCE($24, partial_points),
            short_circuit = COALESCE($25, short_circuit),
            problem_group = COALESCE($26, problem_group),
            problem_types = COALESCE($27, problem_types),
            problem_tags = COALESCE($28, problem_tags),
            allowed_languages = COALESCE($29, allowed_languages),code=$30
        WHERE code = $1
        RETURNING id, uid, difficulty_rating, is_public, is_organization_private, publish_date
        "#,
    )
    .bind(code)
    .bind(payload.name.as_deref())
    .bind(description_opt.as_deref())
    .bind(payload.time_limit)
    .bind(payload.memory_limit)
    .bind(payload.points)
    .bind(payload.is_public)
    .bind(difficulty_set)
    .bind(difficulty_val)
    .bind(payload.is_manually_managed)
    .bind(publish_date)
    .bind(payload.is_organization_private)
    .bind(org_set)
    .bind(org_val)
    .bind(sub_vis)
    .bind(tc_vis)
    .bind(tcr_vis)
    .bind(payload.allow_view_feedback)
    .bind(payload.allow_full_markdown)
    .bind(allow_source_access)
    .bind(pdf_url)
    .bind(payload.source.as_deref().map(str::trim))
    .bind(payload.license.as_deref().map(str::trim))
    .bind(payload.partial_points)
    .bind(payload.short_circuit)
    .bind(group_opt)
    .bind(types_opt)
    .bind(tags_opt)
    .bind(langs_opt)
    .bind(&new_code)
    .fetch_optional(&mut *tx)
    .await;

    match res {
        Ok(Some(r)) => {
            tx.commit()
                .await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Cannot save problem."))?;
            super::shortnames::changed("problem", id, code, &new_code).await;
            let prob_id: i32 = r.get("id");
            let saved_rating = normalize_db_difficulty_rating(r.get("difficulty_rating"));
            let saved_public: bool = r.get("is_public");
            let saved_org_priv: bool = r.get("is_organization_private");
            let saved_pub_date: DateTime<Utc> = r.get("publish_date");
            let (visibility_status, effective_public, publish_in_seconds) =
                visibility_summary(saved_public, saved_org_priv, saved_pub_date, Utc::now());
            sync_problem_relations(
                pool,
                prob_id,
                payload.authors.as_ref(),
                payload.curators.as_ref(),
                payload.testers.as_ref(),
                payload.banned_users.as_ref(),
                None,
            )
            .await;
            if payload.short_circuit.is_some() || payload.partial_points.is_some() {
                super::problem_data::resync_problem_init_yaml(pool, prob_id).await;
            }
            crate::utils::redis_cache::invalidate_problem_cache(code).await;
            Ok(ProblemSaveResult {
                uid: r.get("uid"),
                id: prob_id,
                code: new_code,
                difficulty_rating: saved_rating,
                difficulty_tier: difficulty_tier_opt(saved_rating),
                publish_date: saved_pub_date,
                visibility_status,
                effective_public,
                publish_in_seconds,
            })
        }
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            "The requested resource could not be found.",
        )),
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation()) =>
        {
            Err((StatusCode::CONFLICT, "Problem code already in use."))
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to update problem");
            Err((
                StatusCode::BAD_REQUEST,
                "Invalid request. Please check your input and try again.",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_payload_difficulty_rating_supports_numeric_legacy_and_validation() {
        let empty = FullProblemPayload::default();
        assert_eq!(resolve_payload_difficulty_rating(&empty), Ok(None));

        let numeric = FullProblemPayload {
            difficulty_rating: Some(Some(1500)),
            ..Default::default()
        };
        assert_eq!(
            resolve_payload_difficulty_rating(&numeric),
            Ok(Some(Some(1500)))
        );

        let unrated_zero = FullProblemPayload {
            difficulty_rating: Some(Some(0)),
            ..Default::default()
        };
        assert_eq!(
            resolve_payload_difficulty_rating(&unrated_zero),
            Ok(Some(None))
        );

        let unrated_explicit_null: FullProblemPayload =
            serde_json::from_str(r#"{"difficulty_rating":null}"#).unwrap();
        assert_eq!(
            resolve_payload_difficulty_rating(&unrated_explicit_null),
            Ok(Some(None))
        );

        let bounds_max = FullProblemPayload {
            difficulty_rating: Some(Some(4000)),
            ..Default::default()
        };
        assert_eq!(
            resolve_payload_difficulty_rating(&bounds_max),
            Ok(Some(Some(4000)))
        );

        let too_low = FullProblemPayload {
            difficulty_rating: Some(Some(-1)),
            ..Default::default()
        };
        assert!(resolve_payload_difficulty_rating(&too_low).is_err());

        let too_high = FullProblemPayload {
            difficulty_rating: Some(Some(4001)),
            ..Default::default()
        };
        assert!(resolve_payload_difficulty_rating(&too_high).is_err());

        for (stars, expected) in [(1, 800), (2, 1200), (3, 1600), (4, 2000), (5, 2400)] {
            let legacy = FullProblemPayload {
                difficulty: Some(stars),
                ..Default::default()
            };
            assert_eq!(
                resolve_payload_difficulty_rating(&legacy),
                Ok(Some(Some(expected)))
            );
        }

        let bad_stars_zero = FullProblemPayload {
            difficulty: Some(0),
            ..Default::default()
        };
        assert!(resolve_payload_difficulty_rating(&bad_stars_zero).is_err());

        let bad_stars_six = FullProblemPayload {
            difficulty: Some(6),
            ..Default::default()
        };
        assert!(resolve_payload_difficulty_rating(&bad_stars_six).is_err());

        // Numeric rating takes precedence over deprecated star field.
        let both = FullProblemPayload {
            difficulty_rating: Some(Some(2100)),
            difficulty: Some(1),
            ..Default::default()
        };
        assert_eq!(
            resolve_payload_difficulty_rating(&both),
            Ok(Some(Some(2100)))
        );
        assert!(validate_payload_fields(&both).is_ok());
    }

    #[test]
    fn parse_publish_date_converts_offsets_and_rejects_ambiguous_naive() {
        let plus7 = parse_publish_date("2026-12-07T21:53:00+07:00").expect("valid +07:00 RFC3339");
        let utc_eq = parse_publish_date("2026-12-07T14:53:00Z").expect("valid UTC RFC3339");
        assert_eq!(plus7, utc_eq);

        let no_colon = parse_publish_date("2026-12-07T21:53:00+0700").expect("valid +0700 ISO");
        assert_eq!(no_colon, utc_eq);

        // Must never silently interpret a naive local timestamp as UTC+0.
        assert!(parse_publish_date("2026-12-07T21:53:00").is_err());
        assert!(parse_publish_date("2026-12-07 21:53").is_err());
        assert!(parse_publish_date("2026-12-07").is_err());

        // Explicit offset parameter allows deterministic conversion of naive timestamps.
        let with_vn_offset = parse_publish_date_with_offset("2026-12-07T21:53:00", Some(420))
            .expect("naive with explicit +420m offset");
        assert_eq!(with_vn_offset, utc_eq);
    }

    #[test]
    fn compute_problem_visibility_status_classifies_all_states() {
        let now = parse_publish_date("2026-12-07T15:00:00Z").unwrap();
        let past = parse_publish_date("2026-12-07T14:59:00Z").unwrap();
        let future = parse_publish_date("2026-12-07T22:43:00Z").unwrap();

        assert_eq!(
            compute_problem_visibility_status(false, false, past, now),
            ProblemVisibilityStatus::Private
        );
        assert_eq!(
            compute_problem_visibility_status(true, true, past, now),
            ProblemVisibilityStatus::OrgPrivate
        );
        assert_eq!(
            compute_problem_visibility_status(true, false, future, now),
            ProblemVisibilityStatus::Scheduled
        );
        assert_eq!(
            compute_problem_visibility_status(true, false, past, now),
            ProblemVisibilityStatus::Public
        );
    }

    #[test]
    fn full_problem_payload_distinguishes_omitted_vs_null_publish_date() {
        let omitted: FullProblemPayload = serde_json::from_str(r#"{"is_public":true}"#).unwrap();
        assert_eq!(omitted.publish_date, None);

        let cleared: FullProblemPayload =
            serde_json::from_str(r#"{"is_public":true,"publish_date":null}"#).unwrap();
        assert_eq!(cleared.publish_date, Some(None));
    }
}
