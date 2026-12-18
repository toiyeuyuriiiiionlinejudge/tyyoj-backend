//! Contest subsystem handlers (public directory, participant registration & scoreboard,
//! statistics, clarifications, admin/curator CRUD, recovery, cloning, ZIP export, and Elo rating).

use super::organizations::{is_org_admin_user, is_org_member_user};
use super::problem_meta::{UserRef, clean_string_list, parse_publish_date, resolve_user_ids};
use super::v2_routes::{escape_like_pattern, resolve_lang};
use crate::error::{
    bad_req, deserialize_double_option, err_resp, forbidden, not_found, pagination_bounds,
};
use crate::permissions::{AuthUser, OptionalAuthUser};
use crate::problems::archive_parser::{problem_dir_for, sanitize_problem_code};
use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Write};
use tyyoj_shared::rating::{ParticipantRating, calculate_ratings};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum JudgeRef {
    Id(i32),
    Name(String),
    Obj {
        id: Option<i32>,
        name: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
pub struct ContestProblemInput {
    pub problem_uid: Option<String>,
    pub problem_id: Option<i32>,
    pub code: Option<String>,
    pub order_index: Option<i32>,
    pub label: Option<String>,
    pub points: Option<f64>,
    pub partial: Option<bool>,
    pub is_pretested: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_submissions: Option<Option<i32>>,
    pub output_prefix_override: Option<i32>,
    #[serde(default)]
    pub _delete: bool,
}

#[derive(Debug, Deserialize)]
pub struct ContestAnnouncementInput {
    pub title: String,
    pub content: Option<String>,
    pub date: Option<String>,
    #[serde(default)]
    pub _delete: bool,
}

#[derive(Debug, Deserialize)]
pub struct ContestFullPayload {
    pub expected_id: Option<i32>,

    pub key: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub summary: Option<String>,
    pub tags: Option<Vec<String>>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub registration_start: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub registration_end: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub contest_lock: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub locked_after: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub time_limit_seconds: Option<Option<f64>>,
    pub format: Option<String>,
    pub format_name: Option<String>,
    pub format_config: Option<serde_json::Value>,
    pub is_frozen: Option<bool>,
    pub frozen_last_minutes: Option<i32>,
    pub points_precision: Option<i16>,
    pub run_pretests_only: Option<bool>,
    pub enable_pretests: Option<bool>,
    pub auto_system_test: Option<bool>,
    pub system_test_pretest_passed_only: Option<bool>,
    pub count_pretest_points: Option<bool>,
    pub show_resource_usage: Option<bool>,
    pub use_clarifications: Option<bool>,
    pub enable_team_formation: Option<bool>,
    pub allow_list_participants: Option<bool>,
    pub scoreboard_visibility: Option<String>,
    pub testcase_visibility: Option<String>,
    pub scoreboard_cache_duration: Option<i32>,
    pub hide_problem_tags: Option<bool>,
    pub hide_problem_authors: Option<bool>,
    pub show_short_display: Option<bool>,
    pub is_rated: Option<bool>,
    pub use_rating_floor: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub rating_floor: Option<Option<i32>>,
    pub rate_all: Option<bool>,
    pub rate_exclude_after_window: Option<bool>,
    pub rate_disqualified: Option<bool>,
    pub is_public: Option<bool>,
    pub is_private: Option<bool>,
    pub is_private_users: Option<bool>,
    pub is_organization_private: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub organization_id: Option<Option<i64>>,
    pub is_official: Option<bool>,
    pub official_ranking_csv: Option<String>,
    pub ranking_access_code: Option<String>,
    pub access_code: Option<String>,
    pub og_image: Option<String>,
    pub logo_override_image: Option<String>,
    pub pinned: Option<bool>,
    pub disallow_common_name: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_team_size: Option<Option<i32>>,
    pub disallow_virtual: Option<bool>,
    pub authors: Option<Vec<UserRef>>,
    pub curators: Option<Vec<UserRef>>,
    pub testers: Option<Vec<UserRef>>,
    pub private_users: Option<Vec<UserRef>>,
    pub scoreboard_viewers: Option<Vec<UserRef>>,
    pub excluded_ratings: Option<Vec<UserRef>>,
    pub banned_users: Option<Vec<UserRef>>,
    pub banned_judges: Option<Vec<JudgeRef>>,
    pub problems: Option<Vec<ContestProblemInput>>,
    pub announcements: Option<Vec<ContestAnnouncementInput>>,
    pub anticheat_enabled: Option<bool>,
    pub anticheat_auto_ban: Option<bool>,
    pub anticheat_similarity_threshold: Option<f64>,
    pub anticheat_flag_threshold: Option<i32>,
    pub anticheat_ban_duration_minutes: Option<i32>,
    pub lock_external_chat: Option<bool>,
    pub contest_chat_mode: Option<String>,
}

/// Optional JSON body accepted by `POST /api/v2/contest/{key}/anticheat/bans/{user_id}/ban`.
#[derive(Debug, Default, Deserialize)]
pub struct ManualBanPayload {
    pub duration_minutes: Option<i32>,
    pub reason: Option<String>,
}

/// Optional JSON body accepted by `POST /api/v2/contest/{key}/system-test`.
#[derive(Debug, Default, Deserialize)]
pub struct SystemTestRequestPayload {
    pub pretest_passed_only: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ListContestsQuery {
    pub lang: Option<String>,
    pub category: Option<String>,
    pub search: Option<String>,
    pub tag: Option<String>,
    pub format: Option<String>,
    pub page: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AdminListContestsQuery {
    pub include_deleted: Option<String>,
    pub search: Option<String>,
    pub month: Option<i32>,
    pub year: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct ScoreboardQuery {
    pub format: Option<String>,
    pub ranking_access_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterContestPayload {
    #[serde(default)]
    pub is_virtual: bool,
    #[serde(default)]
    pub spectate: bool,
    pub access_code: Option<String>,
    pub organization_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct RecoverContestsPayload {
    pub keys: Option<Vec<String>>,
    pub ids: Option<Vec<i32>>,
}

#[derive(Debug, Deserialize)]
pub struct CloneContestPayload {
    pub new_key: Option<String>,
    pub new_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateAnnouncementPayload {
    pub title: String,
    pub content: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateClarificationPayload {
    pub problem_code: Option<String>,
    pub question: String,
}

#[derive(Debug, Deserialize)]
pub struct AnswerClarificationPayload {
    pub answer: String,
    pub is_public: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteContestQuery {
    pub hard: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ContestSubmissionsQuery {
    pub problem: Option<String>,
    pub user: Option<String>,
    pub verdict: Option<String>,
    pub language: Option<String>,
    pub page: Option<i64>,
    pub limit: Option<i64>,
}

pub fn validate_contest_key(key: &str) -> Result<String, &'static str> {
    let trimmed = key.trim();
    if super::shortnames::reserved(trimmed) {
        return Err("Reserved identifier.");
    }
    if trimmed.is_empty() || trimmed.len() > 50 {
        return Err("Contest key must be between 1 and 50 characters.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(
            "Contest key may only contain ASCII letters, digits, underscores, and hyphens.",
        );
    }
    Ok(trimmed.to_string())
}

pub fn normalize_format_name(raw: Option<&str>) -> Result<String, &'static str> {
    let f = raw
        .unwrap_or("default")
        .trim()
        .to_lowercase()
        .replace(' ', "_");
    match f.as_str() {
        "" | "default" => Ok("default".to_string()),
        "tyyoj" | "vnoi" => Ok("tyyoj".to_string()),
        "icpc" => Ok("icpc".to_string()),
        "ioi" => Ok("ioi".to_string()),
        "legacy_ioi" | "ioi16" => Ok("legacy_ioi".to_string()),
        "atcoder" => Ok("atcoder".to_string()),
        "ecoo" => Ok("ecoo".to_string()),
        _ => Err(
            "Invalid scoring format. Allowed: default, tyyoj, icpc, ioi, legacy_ioi, atcoder, ecoo.",
        ),
    }
}

pub fn validate_scoreboard_visibility(val: Option<&str>) -> Result<String, &'static str> {
    let v = val.unwrap_or("contest").trim().to_lowercase();
    match v.as_str() {
        "contest" | "public" | "users" => Ok(v),
        _ => Err("Invalid scoreboard_visibility. Allowed: contest, public, users."),
    }
}

pub fn validate_contest_testcase_visibility(val: Option<&str>) -> Result<String, &'static str> {
    let v = val.unwrap_or("inherit").trim().to_lowercase();
    match v.as_str() {
        "inherit" | "summary_only" | "subtask_only" | "case_verdict_only" | "full_detail" => Ok(v),
        _ => Err(
            "Invalid testcase_visibility. Allowed: inherit, summary_only, subtask_only, case_verdict_only, full_detail.",
        ),
    }
}

fn parse_required_dt(raw: &str, field: &str) -> Result<DateTime<Utc>, String> {
    parse_publish_date(raw).map_err(|_| format!("Invalid {} timestamp format.", field))
}

fn parse_optional_dt_patch(
    patch: &Option<Option<String>>,
    field: &str,
) -> Result<Option<Option<DateTime<Utc>>>, String> {
    match patch {
        None => Ok(None),
        Some(None) => Ok(Some(None)),
        Some(Some(s)) if s.trim().is_empty() => Ok(Some(None)),
        Some(Some(s)) => parse_publish_date(s)
            .map(|dt| Some(Some(dt)))
            .map_err(|_| format!("Invalid {} timestamp format.", field)),
    }
}

fn parse_format_config(raw: Option<&serde_json::Value>) -> Result<serde_json::Value, String> {
    match raw {
        None => Ok(serde_json::json!({})),
        Some(serde_json::Value::Null) => Ok(serde_json::json!({})),
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(serde_json::json!({}));
            }
            serde_json::from_str::<serde_json::Value>(trimmed)
                .map_err(|_| "format_config must be valid JSON object.".to_string())
        }
        Some(v @ serde_json::Value::Object(_)) => Ok(v.clone()),
        _ => Err("format_config must be a JSON object.".to_string()),
    }
}

async fn validate_contest_image_url(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    crate::security::validate_safe_http_url(trimmed, Some("/media/"))
        .await
        .map_err(|e| format!("Invalid {} URL: {}", field, e))
}

fn truncate_str(s: &str, max_len: usize) -> String {
    s.chars().take(max_len).collect()
}

fn clamp_similarity_threshold(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.1, 1.0)
    } else {
        0.85
    }
}

/// Returns `true` when `user` has site-wide contest administration privileges.
pub fn is_contest_site_admin(user: &AuthUser) -> bool {
    user.is_superuser
        || user.admin_tier == "owner"
        || user.admin_tier == "super_admin"
        || user.has_perm("edit_all_contest")
}

pub async fn is_contest_staff_or_curator(pool: &PgPool, contest_id: i32, user: &AuthUser) -> bool {
    if is_contest_site_admin(user) {
        return true;
    }
    let cid = contest_id as i64;
    let uid = user.id as i64;
    let count: i64 = sqlx::query_scalar(
        r#"
        SELECT (
            (SELECT COUNT(*) FROM contest_authors WHERE contest_id = $1 AND user_id = $2) +
            (SELECT COUNT(*) FROM contest_curators WHERE contest_id = $1 AND user_id = $2)
        )
        "#,
    )
    .bind(cid)
    .bind(uid)
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    count > 0
}

pub async fn is_contest_role_member(pool: &PgPool, contest_id: i32, user_id: i32) -> bool {
    let cid = contest_id as i64;
    let uid = user_id as i64;
    let count: i64 = sqlx::query_scalar(
        r#"
        SELECT (
            (SELECT COUNT(*) FROM contest_authors WHERE contest_id = $1 AND user_id = $2) +
            (SELECT COUNT(*) FROM contest_curators WHERE contest_id = $1 AND user_id = $2) +
            (SELECT COUNT(*) FROM contest_testers WHERE contest_id = $1 AND user_id = $2)
        )
        "#,
    )
    .bind(cid)
    .bind(uid)
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    count > 0
}

/// Returns the active, unexpired anti-cheat temporary ban `(banned_until, reason)`
/// for `(contest_id, user_id)`, if one exists.
pub async fn active_contest_anticheat_ban(
    pool: &PgPool,
    contest_id: i32,
    user_id: i32,
) -> Option<(DateTime<Utc>, String)> {
    sqlx::query_as::<_, (DateTime<Utc>, String)>(
        r#"
        SELECT banned_until, reason
        FROM contest_anticheat_bans
        WHERE contest_id = $1 AND user_id = $2 AND is_active = TRUE AND banned_until > NOW()
        ORDER BY banned_until DESC
        LIMIT 1
        "#,
    )
    .bind(contest_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// Returns `true` when `user_id` is banned permanently in `contest_banned_users`
/// or has an active, unexpired temporary ban in `contest_anticheat_bans`.
pub async fn is_user_banned_from_contest(pool: &PgPool, contest_id: i32, user_id: i32) -> bool {
    sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM contest_banned_users WHERE contest_id = $1 AND user_id = $2
        ) OR EXISTS(
            SELECT 1 FROM contest_anticheat_bans
            WHERE contest_id = $3 AND user_id = $4 AND is_active = TRUE AND banned_until > NOW()
        )
        "#,
    )
    .bind(contest_id as i64)
    .bind(user_id as i64)
    .bind(contest_id)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap_or(true)
}

/// Returns `true` when `user` may manage contest anti-cheat telemetry, flags, and bans.
pub async fn can_user_manage_contest_anticheat(
    pool: &PgPool,
    contest_id: i32,
    org_id: Option<i64>,
    user: &AuthUser,
) -> bool {
    if user.is_superuser
        || user.admin_tier == "owner"
        || user.admin_tier == "super_admin"
        || user.has_perm("moss_contest")
    {
        return true;
    }
    can_user_edit_contest(pool, contest_id, org_id, user).await
        || is_contest_role_member(pool, contest_id, user.id).await
}

/// `GET /api/v2/contest-id/{id}/can-admin`: Verifies whether the authenticated
/// user may administer or subscribe to anti-cheat events for contest `id`.
pub async fn check_contest_id_can_admin(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(id): Path<i32>,
) -> impl IntoResponse {
    let row = sqlx::query(
        "SELECT organization_id::bigint AS organization_id FROM contests WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await;

    let org_id: Option<i64> = match row {
        Ok(Some(r)) => r.get("organization_id"),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if can_user_manage_contest_anticheat(&pool, id, org_id, &user).await {
        Json(serde_json::json!({
            "status": "success",
            "allowed": true,
            "data": { "allowed": true },
        }))
        .into_response()
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "allowed": false,
                "error": "Forbidden",
            })),
        )
            .into_response()
    }
}

pub async fn can_user_view_problem_in_contest(
    pool: &PgPool,
    contest_key: &str,
    problem_id: i32,
    user: Option<&AuthUser>,
) -> bool {
    let ck = contest_key.trim();
    if ck.is_empty() {
        return false;
    }
    let crow = sqlx::query(
        r#"
        SELECT id, start_time, is_public, is_private, is_private_users, is_organization_private, organization_id::bigint AS organization_id, access_code
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(ck)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some(c) = crow else {
        return false;
    };
    let cid: i32 = c.get("id");
    let org_id: Option<i64> = c.get("organization_id");

    let in_contest = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM contest_problems WHERE contest_id = $1 AND problem_id = $2)",
    )
    .bind(cid)
    .bind(problem_id)
    .fetch_one(pool)
    .await
    .unwrap_or(false);
    if !in_contest {
        return false;
    }

    if !can_user_view_contest(
        pool,
        cid,
        c.get("is_public"),
        c.get("is_private"),
        c.get("is_private_users"),
        c.get("is_organization_private"),
        org_id,
        &c.get::<String, _>("access_code"),
        user,
        false,
    )
    .await
    {
        return false;
    }

    if let Some(u) = user
        && (can_user_edit_contest(pool, cid, org_id, u).await
            || is_contest_role_member(pool, cid, u.id).await)
    {
        return true;
    }

    let start_time: DateTime<Utc> = c.get("start_time");
    if Utc::now() < start_time {
        return false;
    }

    if let Some(u) = user {
        return active(pool, cid, u.id).await;
    }
    false
}

pub async fn can_user_edit_contest(
    pool: &PgPool,
    contest_id: i32,
    org_id: Option<i64>,
    user: &AuthUser,
) -> bool {
    if is_contest_staff_or_curator(pool, contest_id, user).await {
        return true;
    }
    if user.has_perm("edit_own_contest") && is_contest_role_member(pool, contest_id, user.id).await
    {
        return true;
    }
    if let Some(oid) = org_id
        && is_org_admin_user(pool, oid as i32, user).await
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub async fn can_user_view_contest(
    pool: &PgPool,
    contest_id: i32,
    is_public: bool,
    is_private: bool,
    is_private_users: bool,
    is_organization_private: bool,
    organization_id: Option<i64>,
    access_code: &str,
    user: Option<&AuthUser>,
    allow_access_code_entry: bool,
) -> bool {
    if let Some(u) = user {
        if u.is_superuser
            || u.is_staff
            || u.has_perm("see_private_contest")
            || u.has_perm("edit_all_contest")
        {
            return true;
        }
        if is_contest_role_member(pool, contest_id, u.id).await {
            return true;
        }
        if let Some(oid) = organization_id
            && is_org_admin_user(pool, oid as i32, u).await
        {
            return true;
        }
        // Check if registered participant (unless explicit private whitelist/org lock overrides)
        let is_registered = sqlx::query_scalar::<_, bool>("SELECT active_participant($1,$2)")
            .bind(contest_id)
            .bind(u.id)
            .fetch_one(pool)
            .await
            .unwrap_or(false);

        if is_private_users {
            let in_whitelist = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM contest_private_users WHERE contest_id = $1 AND user_id = $2)",
            )
            .bind(contest_id as i64)
            .bind(u.id as i64)
            .fetch_one(pool)
            .await
            .unwrap_or(false);
            if !in_whitelist {
                return false;
            }
        }

        if is_organization_private {
            if let Some(oid) = organization_id {
                if !is_org_member_user(pool, oid as i32, u.id).await {
                    return false;
                }
            } else {
                return false;
            }
        }

        if is_registered {
            return true;
        }
        if !access_code.is_empty() {
            return allow_access_code_entry;
        }
        (is_public && !is_private) || is_private_users || is_organization_private
    } else {
        if is_private
            || is_private_users
            || is_organization_private
            || (!allow_access_code_entry && !access_code.is_empty())
        {
            return false;
        }
        if is_public {
            return true;
        }
        false
    }
}

async fn resolve_judge_ids(pool: &PgPool, refs: &[JudgeRef]) -> Vec<i64> {
    let mut ids = Vec::new();
    let mut names = Vec::new();
    for r in refs {
        match r {
            JudgeRef::Id(id) => ids.push(*id as i64),
            JudgeRef::Name(n) => {
                let t = n.trim();
                if !t.is_empty() {
                    names.push(t.to_string());
                }
            }
            JudgeRef::Obj { id, name } => {
                if let Some(i) = id {
                    ids.push(*i as i64);
                } else if let Some(n) = name {
                    let t = n.trim();
                    if !t.is_empty() {
                        names.push(t.to_string());
                    }
                }
            }
        }
    }
    if !names.is_empty()
        && let Ok(rows) = sqlx::query("SELECT id FROM judge_judge WHERE name = ANY($1)")
            .bind(&names)
            .fetch_all(pool)
            .await
    {
        for r in rows {
            ids.push(r.get::<i32, _>("id") as i64);
        }
    }
    let mut seen = HashSet::new();
    ids.into_iter().filter(|id| seen.insert(*id)).collect()
}

async fn sync_user_join_table(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    table: &str,
    contest_id: i64,
    user_ids: &[i32],
) -> Result<(), sqlx::Error> {
    let del_sql = match table {
        "contest_authors" => "DELETE FROM contest_authors WHERE contest_id = $1",
        "contest_curators" => "DELETE FROM contest_curators WHERE contest_id = $1",
        "contest_testers" => "DELETE FROM contest_testers WHERE contest_id = $1",
        "contest_private_users" => "DELETE FROM contest_private_users WHERE contest_id = $1",
        "contest_scoreboard_viewers" => {
            "DELETE FROM contest_scoreboard_viewers WHERE contest_id = $1"
        }
        "contest_excluded_ratings" => "DELETE FROM contest_excluded_ratings WHERE contest_id = $1",
        "contest_banned_users" => "DELETE FROM contest_banned_users WHERE contest_id = $1",
        _ => return Ok(()),
    };
    sqlx::query(del_sql)
        .bind(contest_id)
        .execute(&mut **tx)
        .await?;
    if user_ids.is_empty() {
        return Ok(());
    }
    let uids: Vec<i64> = user_ids.iter().map(|&x| x as i64).collect();
    let ins_sql = match table {
        "contest_authors" => {
            "INSERT INTO contest_authors (contest_id, user_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING"
        }
        "contest_curators" => {
            "INSERT INTO contest_curators (contest_id, user_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING"
        }
        "contest_testers" => {
            "INSERT INTO contest_testers (contest_id, user_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING"
        }
        "contest_private_users" => {
            "INSERT INTO contest_private_users (contest_id, user_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING"
        }
        "contest_scoreboard_viewers" => {
            "INSERT INTO contest_scoreboard_viewers (contest_id, user_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING"
        }
        "contest_excluded_ratings" => {
            "INSERT INTO contest_excluded_ratings (contest_id, user_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING"
        }
        "contest_banned_users" => {
            "INSERT INTO contest_banned_users (contest_id, user_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING"
        }
        _ => return Ok(()),
    };
    sqlx::query(ins_sql)
        .bind(contest_id)
        .bind(&uids)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn sync_banned_judges(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    contest_id: i64,
    judge_ids: &[i64],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM contest_banned_judges WHERE contest_id = $1")
        .bind(contest_id)
        .execute(&mut **tx)
        .await?;
    if !judge_ids.is_empty() {
        sqlx::query(
            "INSERT INTO contest_banned_judges (contest_id, judge_id) SELECT $1, UNNEST($2::bigint[]) ON CONFLICT DO NOTHING",
        )
        .bind(contest_id)
        .bind(judge_ids)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn sync_contest_problems(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pool: &PgPool,
    contest_id: i32,
    user: &AuthUser,
    problems: &[ContestProblemInput],
) -> Result<(), (StatusCode, String)> {
    sqlx::query("DELETE FROM contest_problems WHERE contest_id = $1")
        .bind(contest_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut seen_pids = HashSet::new();
    for (idx, item) in problems.iter().enumerate() {
        if item._delete {
            continue;
        }
        let prob_row = if let Some(uid) = item.problem_uid.as_deref() {
            sqlx::query("SELECT id,code,is_public,author_id,is_organization_private,organization_id::bigint AS organization_id FROM problems WHERE uid=$1 AND ($2::int IS NULL OR id=$2) FOR SHARE").bind(uid).bind(item.problem_id).fetch_optional(&mut **tx).await.ok().flatten()
        } else if let Some(id) = item.problem_id {
            sqlx::query(
                "SELECT id, code, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id FROM problems WHERE id = $1 FOR SHARE",
            )
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .ok()
            .flatten()
        } else if let Some(ref code) = item.code {
            let trimmed = code.trim();
            if trimmed.is_empty() {
                None
            } else {
                sqlx::query(
                    "SELECT id, code, is_public, author_id, is_organization_private, organization_id::bigint AS organization_id FROM problems WHERE code = $1 AND NOT EXISTS (SELECT FROM released_shortnames WHERE kind='problems' AND previous=$1) FOR SHARE",
                )
                .bind(trimmed)
                .fetch_optional(&mut **tx)
                .await
                .ok()
                .flatten()
            }
        } else {
            None
        };

        let Some(pr) = prob_row else {
            return Err((StatusCode::CONFLICT, "Problem reference changed.".into()));
        };
        let pid: i32 = pr.get("id");
        let p_code: String = pr.get("code");
        let is_public: bool = pr.get("is_public");
        let author_id: Option<i32> = pr.get("author_id");
        let is_org_priv: bool = pr.get("is_organization_private");
        let prob_org_id: Option<i64> = pr.get("organization_id");

        if !is_public {
            let mut allowed =
                super::problem_meta::can_user_edit_problem(pool, pid, author_id, user).await;
            if !allowed
                && is_org_priv
                && let Some(oid) = prob_org_id
            {
                allowed = is_org_admin_user(pool, oid as i32, user).await;
            }
            if !allowed {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "Permission denied to attach private problem '{}' to this contest.",
                        p_code
                    ),
                ));
            }
        }

        if !seen_pids.insert(pid) {
            continue;
        }
        let label_clean = truncate_str(item.label.as_deref().unwrap_or("").trim(), 16);
        let letter = if label_clean.is_empty() {
            truncate_str(&format!("{}", (idx + 1)), 10)
        } else {
            truncate_str(&label_clean, 10)
        };
        let order_idx = item.order_index.unwrap_or((idx + 1) as i32);
        let pts = item.points.unwrap_or(100.0).max(0.0);
        let partial = item.partial.unwrap_or(true);
        let is_pretested = item.is_pretested.unwrap_or(false);
        let max_subs = match item.max_submissions {
            Some(Some(m)) if m >= 0 => Some(m),
            _ => None,
        };
        let output_prefix = item.output_prefix_override.unwrap_or(0).max(0);

        sqlx::query(
            r#"
            INSERT INTO contest_problems
                (contest_id, problem_id, letter, label, order_index, points, partial, is_pretested, max_submissions, output_prefix_override)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (contest_id, problem_id) DO UPDATE SET
                letter = EXCLUDED.letter,
                label = EXCLUDED.label,
                order_index = EXCLUDED.order_index,
                points = EXCLUDED.points,
                partial = EXCLUDED.partial,
                is_pretested = EXCLUDED.is_pretested,
                max_submissions = EXCLUDED.max_submissions,
                output_prefix_override = EXCLUDED.output_prefix_override
            "#,
        )
        .bind(contest_id)
        .bind(pid)
        .bind(&letter)
        .bind(&label_clean)
        .bind(order_idx)
        .bind(pts)
        .bind(partial)
        .bind(is_pretested)
        .bind(max_subs)
        .bind(output_prefix)
        .execute(&mut **tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    Ok(())
}

async fn sync_contest_announcements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    contest_id: i64,
    author_id: i64,
    announcements: &[ContestAnnouncementInput],
) -> Result<(), String> {
    sqlx::query("DELETE FROM contest_announcements WHERE contest_id = $1")
        .bind(contest_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;

    for item in announcements {
        if item._delete || item.title.trim().is_empty() {
            continue;
        }
        let dt = item
            .date
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| parse_publish_date(s).ok())
            .unwrap_or_else(Utc::now);

        let raw_content = item.content.as_deref().unwrap_or("");
        if let Err(err) = crate::utils::sanitize::reject_script_injection(&item.title)
            .and_then(|_| crate::utils::sanitize::reject_script_injection(raw_content))
        {
            return Err(err.message.to_string());
        }
        let clean_title = crate::utils::sanitize::sanitize_plain_title(&item.title);
        let clean_content = crate::utils::sanitize::sanitize_rich_text(raw_content);

        sqlx::query(
            r#"
            INSERT INTO contest_announcements (contest_id, title, content, date, author_id)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(contest_id)
        .bind(truncate_str(&clean_title, 255))
        .bind(&clean_content)
        .bind(dt)
        .bind(author_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn fetch_usernames_for_join(pool: &PgPool, table: &str, contest_id: i32) -> Vec<String> {
    let sql = match table {
        "contest_authors" => {
            "SELECT u.username FROM contest_authors j JOIN users u ON u.id = j.user_id WHERE j.contest_id = $1 ORDER BY u.username ASC"
        }
        "contest_curators" => {
            "SELECT u.username FROM contest_curators j JOIN users u ON u.id = j.user_id WHERE j.contest_id = $1 ORDER BY u.username ASC"
        }
        "contest_testers" => {
            "SELECT u.username FROM contest_testers j JOIN users u ON u.id = j.user_id WHERE j.contest_id = $1 ORDER BY u.username ASC"
        }
        "contest_private_users" => {
            "SELECT u.username FROM contest_private_users j JOIN users u ON u.id = j.user_id WHERE j.contest_id = $1 ORDER BY u.username ASC"
        }
        "contest_scoreboard_viewers" => {
            "SELECT u.username FROM contest_scoreboard_viewers j JOIN users u ON u.id = j.user_id WHERE j.contest_id = $1 ORDER BY u.username ASC"
        }
        "contest_excluded_ratings" => {
            "SELECT u.username FROM contest_excluded_ratings j JOIN users u ON u.id = j.user_id WHERE j.contest_id = $1 ORDER BY u.username ASC"
        }
        "contest_banned_users" => {
            "SELECT u.username FROM contest_banned_users j JOIN users u ON u.id = j.user_id WHERE j.contest_id = $1 ORDER BY u.username ASC"
        }
        _ => return vec![],
    };
    sqlx::query_scalar::<_, String>(sql)
        .bind(contest_id as i64)
        .fetch_all(pool)
        .await
        .unwrap_or_default()
}

fn round_with_precision(val: f64, precision: i16) -> f64 {
    let p = precision.clamp(0, 6) as i32;
    let factor = 10f64.powi(p);
    (val * factor).round() / factor
}

#[derive(Debug, Clone)]
struct ProblemMetaRow {
    problem_id: i32,
    code: String,
    name: String,
    label: String,
    max_points: f64,
    partial: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoreboardCell {
    pub problem_code: String,
    pub label: String,
    pub points: f64,
    pub solved: bool,
    pub attempts: i32,
    pub time_minutes: i64,
    pub frozen: bool,
    pub verdict: String,
    pub grading_phase: String,
    pub pretest_passed: Option<bool>,
}

#[derive(Debug, Clone)]
struct ComputedStanding {
    user_id: Option<i32>,
    username: String,
    avatar_url: String,
    org_short_name: Option<String>,
    total_points: f64,
    solved_count: i32,
    penalty: i64,
    last_best_sec: i64,
    rating: i32,
    rating_delta: Option<i32>,
    is_virtual: bool,
    is_disqualified: bool,
    is_official: bool,
    cells: HashMap<String, ScoreboardCell>,
    primary_verdict: String,
    primary_problem: String,
    last_submitted_at: Option<DateTime<Utc>>,
}

struct ComputeScoreboardOutput {
    is_currently_frozen: bool,
    effective_format: String,
    points_precision: i16,
    show_short_display: bool,
    problems: Vec<ProblemMetaRow>,
    standings: Vec<ComputedStanding>,
}

async fn compute_contest_scoreboard(
    pool: &PgPool,
    contest_id: i32,
    viewer_id: Option<i32>,
    can_bypass_freeze: bool,
    format_override: Option<&str>,
) -> Result<ComputeScoreboardOutput, sqlx::Error> {
    let crow = sqlx::query(
        r#"
        SELECT start_time, end_time, freeze_time, is_frozen, frozen_last_minutes,
               format, format_name, points_precision, show_short_display,
               is_official, official_ranking_csv
        FROM contests
        WHERE id = $1
        "#,
    )
    .bind(contest_id)
    .fetch_one(pool)
    .await?;

    let start_time: DateTime<Utc> = crow.get("start_time");
    let end_time: DateTime<Utc> = crow.get("end_time");
    let freeze_time: Option<DateTime<Utc>> = crow.get("freeze_time");
    let is_frozen: bool = crow.get("is_frozen");
    let frozen_last_minutes: i32 = crow.get("frozen_last_minutes");
    let raw_fmt: String = crow.get("format_name");
    let legacy_fmt: String = crow.get("format");
    let points_precision: i16 = crow.get("points_precision");
    let show_short_display: bool = crow.get("show_short_display");
    let is_official: bool = crow.get("is_official");
    let official_csv: String = crow.get("official_ranking_csv");

    let effective_format = {
        let base = if let Some(ov) = format_override {
            ov.trim().to_lowercase()
        } else if raw_fmt != "default" && !raw_fmt.trim().is_empty() {
            raw_fmt.to_lowercase()
        } else {
            legacy_fmt.to_lowercase()
        };
        if base == "default" || base.is_empty() {
            "tyyoj".to_string()
        } else {
            base
        }
    };

    let now = Utc::now();
    let mut freeze_cutoff: Option<DateTime<Utc>> = None;
    if frozen_last_minutes > 0 {
        let cutoff = end_time - chrono::Duration::minutes(frozen_last_minutes as i64);
        freeze_cutoff = Some(cutoff);
    } else if is_frozen {
        freeze_cutoff = freeze_time;
    }

    let is_currently_frozen = if let Some(cutoff) = freeze_cutoff {
        now >= cutoff && now < end_time && !can_bypass_freeze
    } else {
        false
    };

    let prob_rows = sqlx::query(
        r#"
        SELECT cp.problem_id,p.uid, p.code, p.name, cp.letter, cp.label, cp.points, cp.partial
        FROM contest_problems cp
        JOIN problems p ON p.id = cp.problem_id
        WHERE cp.contest_id = $1
        ORDER BY cp.order_index ASC, cp.problem_id ASC
        "#,
    )
    .bind(contest_id)
    .fetch_all(pool)
    .await?;

    let mut problems = Vec::with_capacity(prob_rows.len());
    for (idx, r) in prob_rows.into_iter().enumerate() {
        let code: String = r.get("code");
        let lbl: String = r.get("label");
        let letter: String = r.get("letter");
        let resolved_lbl = if !lbl.trim().is_empty() {
            lbl
        } else if !letter.trim().is_empty() {
            letter
        } else {
            format!("P{}", idx + 1)
        };
        problems.push(ProblemMetaRow {
            problem_id: r.get("problem_id"),
            code,
            name: r.get("name"),
            label: resolved_lbl,
            max_points: r.get("points"),
            partial: r.get("partial"),
        });
    }

    // Load registered (non-spectator) participants
    let reg_rows = sqlx::query(
        r#"
        SELECT cr.user_id, u.username, COALESCE(pr.rating, 0) AS rating,
               COALESCE(pr.avatar_url, '') AS avatar_url,
               COALESCE(org_part.short_name, org_prof.short_name) AS org_short_name,
               cr.is_virtual, cr.is_disqualified, cr.rating_delta,
               COALESCE(cr.participation_start_time, cr.virtual_start_time, $2) AS eff_start
        FROM contest_registrations cr
        JOIN users u ON u.id = cr.user_id
        LEFT JOIN profiles pr ON pr.user_id = u.id
        LEFT JOIN organizations org_part ON org_part.id = cr.organization_id
        LEFT JOIN organizations org_prof ON org_prof.id = pr.current_organization_id
        WHERE cr.contest_id = $1 AND COALESCE(cr.spectate, FALSE) = FALSE
        "#,
    )
    .bind(contest_id)
    .bind(start_time)
    .fetch_all(pool)
    .await?;

    #[derive(Clone)]
    struct PartInfo {
        user_id: i32,
        username: String,
        avatar_url: String,
        rating: i32,
        org_short_name: Option<String>,
        is_virtual: bool,
        is_disqualified: bool,
        rating_delta: Option<i32>,
        eff_start: DateTime<Utc>,
    }

    let mut parts_by_id: HashMap<i32, PartInfo> = HashMap::new();
    for r in reg_rows {
        let uid: i32 = r.get("user_id");
        parts_by_id.insert(
            uid,
            PartInfo {
                user_id: uid,
                username: r.get("username"),
                avatar_url: r.get("avatar_url"),
                rating: r.get("rating"),
                org_short_name: r.get("org_short_name"),
                is_virtual: r.get("is_virtual"),
                is_disqualified: r.get("is_disqualified"),
                rating_delta: r.get("rating_delta"),
                eff_start: r.get("eff_start"),
            },
        );
    }

    // Also include anyone who submitted directly inside contest_id even if added directly
    let sub_rows = sqlx::query(
        r#"
        SELECT s.user_id, u.username, COALESCE(pr.rating, 0) AS rating,
               COALESCE(pr.avatar_url, '') AS avatar_url,
               org.short_name AS org_short_name,
               s.problem_id, p.code AS problem_code, p.points::double precision AS problem_points,
               s.verdict, s.points, s.max_points AS sub_max_points,
               COALESCE(s.grading_phase, 'full') AS grading_phase,
               s.pretest_passed,
               s.submitted_at
        FROM submissions s
        JOIN users u ON u.id = s.user_id
        JOIN problems p ON p.id = s.problem_id
        LEFT JOIN profiles pr ON pr.user_id = u.id
        LEFT JOIN organizations org ON org.id = pr.current_organization_id
        WHERE s.contest_id = $1
        ORDER BY s.submitted_at ASC, s.id ASC
        "#,
    )
    .bind(contest_id)
    .fetch_all(pool)
    .await?;

    struct SubRec {
        user_id: i32,
        problem_id: i32,
        verdict: String,
        points: f64,
        denom_points: f64,
        grading_phase: String,
        pretest_passed: Option<bool>,
        submitted_at: DateTime<Utc>,
    }

    let mut subs: Vec<SubRec> = Vec::with_capacity(sub_rows.len());
    for r in sub_rows {
        let uid: i32 = r.get("user_id");
        let p_pts: f64 = r.get("problem_points");
        let s_max: f64 = r.get("sub_max_points");
        let denom = if p_pts > 0.0 {
            p_pts
        } else if s_max > 0.0 {
            s_max
        } else {
            100.0
        };
        parts_by_id.entry(uid).or_insert_with(|| PartInfo {
            user_id: uid,
            username: r.get("username"),
            avatar_url: r.get("avatar_url"),
            rating: r.get("rating"),
            org_short_name: r.get("org_short_name"),
            is_virtual: false,
            is_disqualified: false,
            rating_delta: None,
            eff_start: start_time,
        });
        subs.push(SubRec {
            user_id: uid,
            problem_id: r.get("problem_id"),
            verdict: r.get("verdict"),
            points: r.get("points"),
            denom_points: denom,
            grading_phase: r.get("grading_phase"),
            pretest_passed: r.get("pretest_passed"),
            submitted_at: r.get("submitted_at"),
        });
    }

    let problem_map: HashMap<i32, &ProblemMetaRow> =
        problems.iter().map(|p| (p.problem_id, p)).collect();

    // Group submissions by (user_id, problem_id)
    let mut grouped: HashMap<(i32, i32), Vec<&SubRec>> = HashMap::new();
    for s in &subs {
        grouped
            .entry((s.user_id, s.problem_id))
            .or_default()
            .push(s);
    }

    let mut standings: Vec<ComputedStanding> = Vec::with_capacity(parts_by_id.len());
    for part in parts_by_id.values() {
        let mut cells: HashMap<String, ScoreboardCell> = HashMap::new();
        let mut total_points = 0.0f64;
        let mut solved_count = 0i32;
        let mut penalty_sec = 0i64;
        let mut max_best_sec = 0i64;
        let mut primary_verdict = "—".to_string();
        let mut primary_problem = "—".to_string();
        let mut last_sub: Option<DateTime<Utc>> = None;

        for pmeta in &problems {
            let attempts_list = grouped
                .get(&(part.user_id, pmeta.problem_id))
                .cloned()
                .unwrap_or_default();
            if attempts_list.is_empty() {
                continue;
            }
            let mut wrong_before_ac = 0i32;
            let mut total_wrong = 0i32;
            let mut solved = false;
            let mut ac_time_sec = 0i64;
            let mut best_pts = 0.0f64;
            let mut best_pts_time_sec = 0i64;
            let mut cell_frozen = false;
            let mut last_verdict = "QU".to_string();
            let mut last_grading_phase = "full".to_string();
            let mut last_pretest_passed: Option<bool> = None;
            let mut any_pretest_passed = false;

            for s in attempts_list {
                let is_sub_frozen = is_currently_frozen
                    && viewer_id != Some(part.user_id)
                    && freeze_cutoff.map(|c| s.submitted_at >= c).unwrap_or(false);

                if last_sub.map(|ls| s.submitted_at > ls).unwrap_or(true) {
                    last_sub = Some(s.submitted_at);
                    primary_problem = pmeta.code.clone();
                    primary_verdict = if is_sub_frozen {
                        "?".to_string()
                    } else {
                        s.verdict.clone()
                    };
                }

                if is_sub_frozen {
                    cell_frozen = true;
                    last_verdict = "?".to_string();
                    last_grading_phase = "full".to_string();
                    last_pretest_passed = None;
                    continue;
                }

                let is_full = s.grading_phase != "pretest";
                last_verdict = s.verdict.clone();
                last_grading_phase = s.grading_phase.clone();
                last_pretest_passed = s.pretest_passed.or_else(|| {
                    if !is_full && s.verdict == "AC" {
                        Some(true)
                    } else {
                        None
                    }
                });
                if last_pretest_passed == Some(true) {
                    any_pretest_passed = true;
                }

                let rel_sec = (s.submitted_at - part.eff_start).num_seconds().max(0);
                // Map problem's scaled score (0..problem.points) into contest problem weight
                let scaled_pts = if pmeta.partial {
                    ((s.points / s.denom_points) * pmeta.max_points).clamp(0.0, pmeta.max_points)
                } else if s.verdict == "AC" {
                    pmeta.max_points
                } else {
                    0.0
                };

                if scaled_pts > best_pts {
                    best_pts = scaled_pts;
                    best_pts_time_sec = rel_sec;
                }

                if s.verdict == "AC" {
                    if is_full && !solved {
                        solved = true;
                        ac_time_sec = rel_sec;
                    }
                } else if matches!(
                    s.verdict.as_str(),
                    "WA" | "TLE" | "MLE" | "OLE" | "RE" | "IR"
                ) {
                    total_wrong += 1;
                    if !solved {
                        wrong_before_ac += 1;
                    }
                }
            }

            let cell_pts = match effective_format.as_str() {
                "icpc" => {
                    if solved {
                        penalty_sec += ac_time_sec + (wrong_before_ac as i64) * 1200;
                        1.0
                    } else {
                        0.0
                    }
                }
                "atcoder" => {
                    if best_pts > 0.0 {
                        let t = if solved {
                            ac_time_sec
                        } else {
                            best_pts_time_sec
                        };
                        max_best_sec = max_best_sec.max(t + (total_wrong as i64) * 300);
                    }
                    round_with_precision(best_pts, points_precision)
                }
                _ => {
                    if best_pts > 0.0 {
                        penalty_sec += best_pts_time_sec;
                    }
                    round_with_precision(best_pts, points_precision)
                }
            };

            if solved {
                solved_count += 1;
            }
            total_points += cell_pts;
            max_best_sec = max_best_sec.max(best_pts_time_sec);

            let (display_verdict, display_phase, display_pretest_passed) = if cell_frozen && !solved
            {
                ("?".to_string(), "full".to_string(), None)
            } else if solved {
                (
                    "AC".to_string(),
                    "full".to_string(),
                    if any_pretest_passed {
                        Some(true)
                    } else {
                        last_pretest_passed
                    },
                )
            } else {
                (last_verdict, last_grading_phase, last_pretest_passed)
            };

            cells.insert(
                pmeta.code.clone(),
                ScoreboardCell {
                    problem_code: pmeta.code.clone(),
                    label: pmeta.label.clone(),
                    points: cell_pts,
                    solved,
                    attempts: if solved {
                        wrong_before_ac + 1
                    } else {
                        total_wrong
                    },
                    time_minutes: ac_time_sec / 60,
                    frozen: cell_frozen && !solved,
                    verdict: display_verdict,
                    grading_phase: display_phase,
                    pretest_passed: display_pretest_passed,
                },
            );
        }

        let final_penalty = if effective_format == "atcoder" {
            max_best_sec / 60
        } else {
            penalty_sec / 60
        };

        standings.push(ComputedStanding {
            user_id: Some(part.user_id),
            username: part.username.clone(),
            avatar_url: part.avatar_url.clone(),
            org_short_name: part.org_short_name.clone(),
            total_points: round_with_precision(total_points, points_precision),
            solved_count,
            penalty: final_penalty,
            last_best_sec: penalty_sec,
            rating: part.rating,
            rating_delta: part.rating_delta,
            is_virtual: part.is_virtual,
            is_disqualified: part.is_disqualified,
            is_official: false,
            cells,
            primary_verdict,
            primary_problem,
            last_submitted_at: last_sub,
        });
    }

    // Parse optional official ranking CSV rows
    if is_official && !official_csv.trim().is_empty() {
        for line in official_csv.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = trimmed.split(',').map(|c| c.trim()).collect();
            if cols.len() < 2 {
                continue;
            }
            let uname = cols[0];
            if uname.eq_ignore_ascii_case("username") || uname.eq_ignore_ascii_case("user") {
                continue;
            }
            let Ok(pts) = cols[1].parse::<f64>() else {
                continue;
            };
            let pen = cols.get(2).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
            if let Some(existing) = standings.iter_mut().find(|s| s.username == uname) {
                existing.is_official = true;
            } else {
                standings.push(ComputedStanding {
                    user_id: None,
                    username: uname.to_string(),
                    avatar_url: String::new(),
                    org_short_name: None,
                    total_points: round_with_precision(pts, points_precision),
                    solved_count: 0,
                    penalty: pen,
                    last_best_sec: pen * 60,
                    rating: 0,
                    rating_delta: None,
                    is_virtual: false,
                    is_disqualified: false,
                    is_official: true,
                    cells: HashMap::new(),
                    primary_verdict: "OFFICIAL".to_string(),
                    primary_problem: "—".to_string(),
                    last_submitted_at: None,
                });
            }
        }
    }

    standings.sort_by(|a, b| {
        a.is_disqualified
            .cmp(&b.is_disqualified)
            .then_with(|| {
                b.total_points
                    .partial_cmp(&a.total_points)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.solved_count.cmp(&a.solved_count))
            .then_with(|| a.last_best_sec.cmp(&b.last_best_sec))
            .then_with(|| a.penalty.cmp(&b.penalty))
            .then_with(|| a.username.cmp(&b.username))
    });

    let _ = problem_map;

    Ok(ComputeScoreboardOutput {
        is_currently_frozen,
        effective_format,
        points_precision,
        show_short_display,
        problems,
        standings,
    })
}

/// Serializes contest rating recalculation under a Redis distributed lock and
/// guarantees lock release regardless of success or failure.
async fn apply_rating_for_contest_id(
    pool: &PgPool,
    contest_id: i32,
    contest_key: &str,
    actor_id: i32,
) -> Result<usize, String> {
    let lock_key = format!("tyyoj:lock:rating:{}", contest_id);
    let owner_token = uuid::Uuid::new_v4().to_string();
    if !crate::utils::redis_cache::try_acquire_lock(&lock_key, &owner_token, 120_000).await {
        return Err("Rating recalculation already in progress.".to_string());
    }

    let result = apply_rating_for_contest_id_inner(pool, contest_id, contest_key, actor_id).await;
    crate::utils::redis_cache::release_lock(&lock_key, &owner_token).await;
    result
}

async fn apply_rating_for_contest_id_inner(
    pool: &PgPool,
    contest_id: i32,
    contest_key: &str,
    actor_id: i32,
) -> Result<usize, String> {
    let crow = sqlx::query(
        r#"
        SELECT is_rated, use_rating_floor, rating_floor, rate_disqualified
        FROM contests
        WHERE id = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(contest_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "Contest not found".to_string())?;

    let is_rated: bool = crow.get("is_rated");
    let use_rating_floor: bool = crow.get("use_rating_floor");
    let rating_floor: Option<i32> = crow.get("rating_floor");
    let rate_disqualified: bool = crow.get("rate_disqualified");

    if !is_rated {
        return Err("This contest is marked as unrated.".to_string());
    }

    let excluded_ids: HashSet<i32> = sqlx::query_scalar::<_, i64>(
        "SELECT user_id FROM contest_excluded_ratings WHERE contest_id = $1",
    )
    .bind(contest_id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|id| id as i32)
    .collect();

    let sb = compute_contest_scoreboard(pool, contest_id, None, true, None)
        .await
        .map_err(|e| e.to_string())?;

    let mut participants: Vec<ParticipantRating> = Vec::new();
    let mut old_ratings: HashMap<i64, i32> = HashMap::new();
    let mut current_rank = 0usize;
    for row in &sb.standings {
        let Some(uid) = row.user_id else {
            continue;
        };
        if row.is_disqualified && !rate_disqualified {
            continue;
        }
        if excluded_ids.contains(&uid) {
            continue;
        }
        if use_rating_floor
            && let Some(rf) = rating_floor
            && row.rating < rf
        {
            continue;
        }
        current_rank += 1;
        old_ratings.insert(uid as i64, row.rating);
        participants.push(ParticipantRating {
            user_id: uid as i64,
            current_rating: row.rating as f64,
            current_volatility: 400.0,
            rank: current_rank,
        });
    }

    let changes = calculate_ratings(&participants);
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;

    for ch in &changes {
        let new_r = ch.new_rating.round() as i32;
        let old_r = old_ratings.get(&ch.user_id).copied().unwrap_or(0);
        let delta = new_r - old_r;

        sqlx::query("UPDATE profiles SET rating = $1 WHERE user_id = $2")
            .bind(new_r)
            .bind(ch.user_id as i32)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

        sqlx::query(
            "UPDATE contest_registrations SET rating_delta = $1 WHERE contest_id = $2 AND user_id = $3",
        )
        .bind(delta)
        .bind(contest_id)
        .bind(ch.user_id as i32)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
    }

    let _ = sqlx::query(
        r#"
        INSERT INTO audit_logs (actor_id, action, target_type, target_id, details)
        VALUES ($1, 'rate_contest', 'contest', $2, $3)
        "#,
    )
    .bind(actor_id)
    .bind(contest_id)
    .bind(serde_json::json!({ "participants_rated": participants.len() }))
    .execute(&mut *tx)
    .await;

    tx.commit().await.map_err(|e| e.to_string())?;

    crate::utils::redis_cache::invalidate_scoreboard_cache(contest_key).await;
    crate::utils::redis_cache::invalidate_rankings_cache().await;
    crate::realtime::emit_scoreboard_update(contest_key);
    crate::realtime::emit_contest_update(Some(contest_key), "rated");

    Ok(participants.len())
}

// ---------------------------------------------------------------------------
// PUBLIC / CONTESTANT ENDPOINTS
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ContestRowFlags {
    is_authenticated: bool,
    can_edit: bool,
    is_organizer: bool,
    can_rate: bool,
    can_clone: bool,
    can_publish_problems: bool,
}

fn map_contest_list_row(
    c: &sqlx::postgres::PgRow,
    now: DateTime<Utc>,
    flags: ContestRowFlags,
) -> serde_json::Value {
    let cid: i32 = c.get("id");
    let org_id: Option<i64> = c.get("organization_id");
    let start_t: DateTime<Utc> = c.get("start_time");
    let end_t: DateTime<Utc> = c.get("end_time");
    let access_code: String = c.get("access_code");
    let status_str = if now < start_t {
        "upcoming"
    } else if now <= end_t {
        "active"
    } else {
        "past"
    };

    let mut item = serde_json::Map::new();
    item.insert("id".into(), serde_json::json!(cid));
    item.insert(
        "contestid".into(),
        serde_json::json!(c.get::<String, _>("contestid")),
    );
    item.insert("key".into(), serde_json::json!(c.get::<String, _>("key")));
    item.insert(
        "name".into(),
        serde_json::json!(c.get::<String, _>("localized_name")),
    );
    item.insert(
        "description".into(),
        serde_json::json!(c.get::<String, _>("localized_description")),
    );
    item.insert(
        "summary".into(),
        serde_json::json!(c.get::<String, _>("summary")),
    );
    item.insert(
        "tags".into(),
        serde_json::json!(c.get::<Vec<String>, _>("tags")),
    );
    item.insert("start_time".into(), serde_json::json!(start_t));
    item.insert("end_time".into(), serde_json::json!(end_t));
    item.insert(
        "registration_start".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("registration_start")),
    );
    item.insert(
        "registration_end".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("registration_end")),
    );
    item.insert(
        "time_limit_seconds".into(),
        serde_json::json!(c.get::<Option<f64>, _>("time_limit_seconds")),
    );
    item.insert(
        "format".into(),
        serde_json::json!(c.get::<String, _>("format")),
    );
    item.insert(
        "format_name".into(),
        serde_json::json!(c.get::<String, _>("format_name")),
    );
    item.insert(
        "is_frozen".into(),
        serde_json::json!(c.get::<bool, _>("is_frozen")),
    );
    item.insert(
        "frozen_last_minutes".into(),
        serde_json::json!(c.get::<i32, _>("frozen_last_minutes")),
    );
    item.insert(
        "points_precision".into(),
        serde_json::json!(c.get::<i16, _>("points_precision")),
    );
    item.insert(
        "enable_pretests".into(),
        serde_json::json!(
            c.get::<bool, _>("enable_pretests") || c.get::<bool, _>("run_pretests_only")
        ),
    );
    item.insert(
        "auto_system_test".into(),
        serde_json::json!(c.get::<bool, _>("auto_system_test")),
    );
    item.insert(
        "count_pretest_points".into(),
        serde_json::json!(c.get::<bool, _>("count_pretest_points")),
    );
    item.insert(
        "system_test_status".into(),
        serde_json::json!(c.get::<String, _>("system_test_status")),
    );
    item.insert(
        "system_test_total".into(),
        serde_json::json!(c.get::<i32, _>("system_test_total")),
    );
    item.insert(
        "system_test_completed".into(),
        serde_json::json!(c.get::<i32, _>("system_test_completed")),
    );
    item.insert(
        "is_rated".into(),
        serde_json::json!(c.get::<bool, _>("is_rated")),
    );
    item.insert(
        "is_public".into(),
        serde_json::json!(c.get::<bool, _>("is_public")),
    );
    item.insert(
        "is_private".into(),
        serde_json::json!(c.get::<bool, _>("is_private")),
    );
    item.insert(
        "is_private_users".into(),
        serde_json::json!(c.get::<bool, _>("is_private_users")),
    );
    item.insert(
        "is_organization_private".into(),
        serde_json::json!(c.get::<bool, _>("is_organization_private")),
    );
    item.insert(
        "is_official".into(),
        serde_json::json!(c.get::<bool, _>("is_official")),
    );
    item.insert("organization_id".into(), serde_json::json!(org_id));
    item.insert(
        "org_short_name".into(),
        serde_json::json!(c.get::<Option<String>, _>("org_short_name")),
    );
    item.insert(
        "org_name".into(),
        serde_json::json!(c.get::<Option<String>, _>("org_name")),
    );
    item.insert(
        "access_code_required".into(),
        serde_json::json!(!access_code.is_empty()),
    );
    item.insert(
        "disallow_virtual".into(),
        serde_json::json!(c.get::<bool, _>("disallow_virtual")),
    );
    item.insert(
        "pinned".into(),
        serde_json::json!(c.get::<bool, _>("pinned")),
    );
    item.insert(
        "og_image".into(),
        serde_json::json!(c.get::<String, _>("og_image")),
    );
    item.insert(
        "logo_override_image".into(),
        serde_json::json!(c.get::<String, _>("logo_override_image")),
    );
    item.insert(
        "participant_count".into(),
        serde_json::json!(c.get::<i64, _>("participant_count")),
    );
    item.insert(
        "is_authenticated".into(),
        serde_json::json!(flags.is_authenticated),
    );
    item.insert(
        "is_registered".into(),
        serde_json::json!(flags.is_authenticated && c.get::<bool, _>("is_registered")),
    );
    item.insert("is_organizer".into(), serde_json::json!(flags.is_organizer));
    item.insert(
        "spectate".into(),
        serde_json::json!(flags.is_authenticated && c.get::<bool, _>("is_spectate")),
    );
    item.insert("status".into(), serde_json::json!(status_str));
    item.insert("can_edit".into(), serde_json::json!(flags.can_edit));
    item.insert(
        "can_manage_translations".into(),
        serde_json::json!(flags.can_edit),
    );
    item.insert("can_clone".into(), serde_json::json!(flags.can_clone));
    item.insert("can_rate".into(), serde_json::json!(flags.can_rate));
    item.insert(
        "can_view_all_problems".into(),
        serde_json::json!(flags.is_organizer),
    );
    item.insert(
        "can_download_data".into(),
        serde_json::json!(flags.is_organizer),
    );
    item.insert(
        "can_publish_problems".into(),
        serde_json::json!(flags.can_publish_problems),
    );
    item.insert(
        "can_post_announcement".into(),
        serde_json::json!(flags.is_organizer),
    );
    item.insert(
        "can_answer_clarification".into(),
        serde_json::json!(flags.is_organizer),
    );
    serde_json::Value::Object(item)
}

/// Parameters for cached anonymous public contest listings shared with SSR hydration.
pub struct PublicContestsQuery<'a> {
    pub lang: &'a str,
    pub category: &'a str,
    pub limit: i64,
    pub offset: i64,
    pub search_raw: Option<&'a str>,
    pub tag_filter: Option<&'a str>,
    pub format_filter: Option<&'a str>,
}

/// Cached anonymous public contest listing shared between `/api/v2/contests` and SSR hydration.
pub async fn fetch_public_contests_cached(
    pool: &PgPool,
    q: &PublicContestsQuery<'_>,
) -> Option<serde_json::Value> {
    let sig = format!(
        "c={}|l={}|lim={}|off={}|s={}|t={}|f={}",
        q.category,
        q.lang,
        q.limit,
        q.offset,
        q.search_raw.unwrap_or(""),
        q.tag_filter.unwrap_or(""),
        q.format_filter.unwrap_or("")
    );
    let cache_key = format!(
        "{}{}:{}",
        crate::utils::redis_cache::CONTESTS_LIST_CACHE_PREFIX,
        super::shortnames::revision(pool).await,
        crate::utils::redis_cache::sha256_hex(&sig)
    );
    let search_pattern = q
        .search_raw
        .map(|s| format!("%{}%", escape_like_pattern(s)));

    crate::utils::redis_cache::coalesce_cached(&cache_key, || async move {
        let rows = sqlx::query(
            r#"
            SELECT c.id, c.contestid, c.key,
                   COALESCE(ct.name, c.name) AS localized_name,
                   COALESCE(ct.description, c.description) AS localized_description,
                   c.summary, c.tags, c.start_time, c.end_time, c.registration_start, c.registration_end,
                   c.time_limit_seconds, c.format, c.format_name, c.is_frozen, c.frozen_last_minutes,
                   c.points_precision, c.is_rated, c.run_pretests_only, c.enable_pretests,
                   c.auto_system_test, c.count_pretest_points, c.system_test_status,
                   c.system_test_total, c.system_test_completed,
                   c.is_public, c.is_private, c.is_private_users,
                   c.is_organization_private, c.organization_id::bigint AS organization_id, c.access_code, c.disallow_virtual,
                   c.is_official, c.pinned, c.og_image, c.logo_override_image,
                   o.short_name AS org_short_name, o.name AS org_name,
                   (SELECT COUNT(*) FROM contest_registrations cr WHERE active_participant(cr.contest_id,cr.user_id) AND cr.contest_id = c.id AND COALESCE(cr.spectate, FALSE) = FALSE) AS participant_count,
                   FALSE AS is_registered,
                   FALSE AS is_spectate
            FROM contests c
            LEFT JOIN judge_contesttranslation ct ON ct.contest_id = c.id AND ct.lang = $1
            LEFT JOIN organizations o ON o.id = c.organization_id
            WHERE c.deleted_at IS NULL
              AND (c.is_public = TRUE AND c.is_private = FALSE AND c.is_private_users = FALSE AND c.is_organization_private = FALSE)
              AND ($2::text IS NULL OR COALESCE(ct.name, c.name) ILIKE $2 ESCAPE '\' OR c.key ILIKE $2 ESCAPE '\' OR c.summary ILIKE $2 ESCAPE '\')
              AND ($3::text IS NULL OR $3 = ANY(c.tags))
              AND ($4::text IS NULL OR LOWER(c.format_name) = $4 OR LOWER(c.format) = $4)
              AND (
                  $5 = 'all'
                  OR ($5 = 'active' AND c.start_time <= NOW() AND c.end_time >= NOW())
                  OR ($5 = 'upcoming' AND c.start_time > NOW())
                  OR ($5 = 'past' AND c.end_time < NOW())
              )
            ORDER BY c.pinned DESC, c.start_time DESC, c.id DESC
            LIMIT $6 OFFSET $7
            "#,
        )
        .bind(q.lang)
        .bind(search_pattern.as_deref())
        .bind(q.tag_filter)
        .bind(q.format_filter)
        .bind(q.category)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(pool)
        .await
        .ok()?;

        let now = Utc::now();
        let data: Vec<serde_json::Value> = rows
            .iter()
            .map(|c| map_contest_list_row(c, now, ContestRowFlags::default()))
            .collect();
        Some((
            serde_json::json!({ "status": "success", "lang": q.lang, "data": data }),
            20,
            10,
        ))
    })
    .await
}

/// `GET /api/v2/contests`: List contests visible to requester with status filtering and localization.
pub async fn list_contests(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(params): Query<ListContestsQuery>,
) -> impl IntoResponse {
    let lang = resolve_lang(
        params.lang.as_deref(),
        &OptionalAuthUser(auth_user.clone()),
        &headers,
    );
    let viewer_id = auth_user.as_ref().map(|u| u.id);
    let can_see_all = auth_user
        .as_ref()
        .map(|u| {
            u.is_superuser
                || u.is_staff
                || u.has_perm("see_private_contest")
                || u.has_perm("edit_all_contest")
        })
        .unwrap_or(false);

    let (_page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 200);
    let search_clean = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let search_pattern = search_clean.map(|s| format!("%{}%", escape_like_pattern(s)));
    let tag_filter = params
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let format_filter = params
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_lowercase);
    let category = params
        .category
        .as_deref()
        .map(str::trim)
        .unwrap_or("all")
        .to_lowercase();

    if auth_user.is_none()
        && let Some(cached) = fetch_public_contests_cached(
            &pool,
            &PublicContestsQuery {
                lang: &lang,
                category: &category,
                limit,
                offset,
                search_raw: search_clean,
                tag_filter: tag_filter.as_deref(),
                format_filter: format_filter.as_deref(),
            },
        )
        .await
    {
        return crate::utils::http_cache::json_with_etag(
            &headers,
            "public, max-age=15, stale-while-revalidate=30",
            &cached,
        );
    }

    let rows = sqlx::query(
        r#"
        SELECT c.id, c.contestid, c.key,
               COALESCE(ct.name, c.name) AS localized_name,
               COALESCE(ct.description, c.description) AS localized_description,
               c.summary, c.tags, c.start_time, c.end_time, c.registration_start, c.registration_end,
               c.time_limit_seconds, c.format, c.format_name, c.is_frozen, c.frozen_last_minutes,
               c.points_precision, c.is_rated, c.run_pretests_only, c.enable_pretests,
               c.auto_system_test, c.count_pretest_points, c.system_test_status,
               c.system_test_total, c.system_test_completed,
               c.is_public, c.is_private, c.is_private_users,
               c.is_organization_private, c.organization_id::bigint AS organization_id, c.access_code, c.disallow_virtual,
               c.is_official, c.pinned, c.og_image, c.logo_override_image,
               o.short_name AS org_short_name, o.name AS org_name,
               (SELECT COUNT(*) FROM contest_registrations cr WHERE active_participant(cr.contest_id,cr.user_id) AND cr.contest_id = c.id AND COALESCE(cr.spectate, FALSE) = FALSE) AS participant_count,
               EXISTS(SELECT 1 FROM contest_registrations cr2 WHERE active_participant(c.id,$1) AND cr2.contest_id = c.id AND cr2.user_id = $1) AS is_registered,
               COALESCE((SELECT cr3.spectate FROM contest_registrations cr3 WHERE active_participant(c.id,$1) AND cr3.contest_id = c.id AND cr3.user_id = $1 LIMIT 1), FALSE) AS is_spectate
        FROM contests c
        LEFT JOIN judge_contesttranslation ct ON ct.contest_id = c.id AND ct.lang = $2
        LEFT JOIN organizations o ON o.id = c.organization_id
        WHERE c.deleted_at IS NULL
          AND (
              $3::boolean = TRUE
              OR (c.is_public = TRUE AND c.is_private = FALSE AND c.is_private_users = FALSE AND c.is_organization_private = FALSE)
              OR ($1 IS NOT NULL AND (
                  EXISTS(SELECT 1 FROM contest_authors ca WHERE ca.contest_id = c.id AND ca.user_id = $1)
                  OR EXISTS(SELECT 1 FROM contest_curators cc WHERE cc.contest_id = c.id AND cc.user_id = $1)
                  OR EXISTS(SELECT 1 FROM contest_testers cte WHERE cte.contest_id = c.id AND cte.user_id = $1)
                  OR EXISTS(SELECT 1 FROM contest_private_users cpu WHERE cpu.contest_id = c.id AND cpu.user_id = $1)
                  OR EXISTS(SELECT 1 FROM contest_registrations cr4 WHERE active_participant(c.id,$1) AND cr4.contest_id = c.id AND cr4.user_id = $1)
                  OR (c.organization_id IS NOT NULL AND c.is_organization_private AND NOT c.is_private_users AND c.access_code='' AND (
                      EXISTS(SELECT 1 FROM organization_members om WHERE om.organization_id = c.organization_id AND om.user_id = $1)
                      OR EXISTS(SELECT 1 FROM organization_admins oa WHERE oa.organization_id = c.organization_id AND oa.user_id = $1)
                  ))
              ))
          )
          AND ($4::text IS NULL OR COALESCE(ct.name, c.name) ILIKE $4 ESCAPE '\' OR c.key ILIKE $4 ESCAPE '\' OR c.summary ILIKE $4 ESCAPE '\')
          AND ($5::text IS NULL OR $5 = ANY(c.tags))
          AND ($6::text IS NULL OR LOWER(c.format_name) = $6 OR LOWER(c.format) = $6)
          AND (
              $7 = 'all'
              OR ($7 = 'active' AND c.start_time <= NOW() AND c.end_time >= NOW())
              OR ($7 = 'upcoming' AND c.start_time > NOW())
              OR ($7 = 'past' AND c.end_time < NOW())
          )
        ORDER BY c.pinned DESC, c.start_time DESC, c.id DESC
        LIMIT $8 OFFSET $9
        "#,
    )
    .bind(viewer_id)
    .bind(&lang)
    .bind(can_see_all)
    .bind(search_pattern)
    .bind(tag_filter)
    .bind(format_filter)
    .bind(&category)
    .bind(limit)
    .bind(offset)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(list) => {
            let now = Utc::now();
            let mut data = Vec::with_capacity(list.len());
            for c in list {
                let cid: i32 = c.get("id");
                let org_id: Option<i64> = c.get("organization_id");
                let is_authenticated = auth_user.is_some();
                let can_edit = if let Some(ref u) = auth_user {
                    can_user_edit_contest(&pool, cid, org_id, u).await
                } else {
                    false
                };
                let is_organizer = is_authenticated && can_edit;
                let can_rate = is_authenticated
                    && can_edit
                    && auth_user
                        .as_ref()
                        .is_some_and(|u| is_contest_site_admin(u) || u.has_perm("contest_rating"));
                let can_clone = is_authenticated
                    && can_edit
                    && auth_user.as_ref().is_some_and(|u| {
                        is_contest_site_admin(u) || u.has_perm("clone_contest") || can_edit
                    });
                let can_publish_problems = is_authenticated
                    && can_edit
                    && auth_user.as_ref().is_some_and(|u| {
                        is_contest_site_admin(u)
                            || u.has_perm("edit_all_problem")
                            || u.has_perm("change_public_visibility")
                    });
                data.push(map_contest_list_row(
                    &c,
                    now,
                    ContestRowFlags {
                        is_authenticated,
                        can_edit,
                        is_organizer,
                        can_rate,
                        can_clone,
                        can_publish_problems,
                    },
                ));
            }
            Json(serde_json::json!({ "status": "success", "lang": lang, "data": data }))
                .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `GET /api/v2/contest/{key}`: Full contest detail enforcing visibility, freeze, problem gating, announcements, and roles.
pub async fn get_contest(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(params): Query<ListContestsQuery>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let lang = resolve_lang(
        params.lang.as_deref(),
        &OptionalAuthUser(auth_user.clone()),
        &headers,
    );

    let is_hex_cid = super::entity_lookup::is_hex64_ident(&key);
    let row = sqlx::query(
        r#"
        SELECT c.id, c.contestid, c.key,
               COALESCE(ct.name, c.name) AS localized_name,
               COALESCE(ct.description, c.description) AS localized_description,
               COALESCE(ct.rules, '') AS localized_rules,
               c.summary, c.tags, c.start_time, c.end_time, c.registration_start, c.registration_end,
               c.contest_lock, c.locked_after, c.time_limit_seconds, c.format, c.format_name, c.format_config,
               c.is_frozen, c.freeze_time, c.frozen_last_minutes, c.points_precision,
               c.run_pretests_only, c.enable_pretests, c.auto_system_test,
               c.system_test_pretest_passed_only, c.count_pretest_points,
               c.system_test_status, c.system_test_started_at, c.system_test_finished_at,
               c.system_test_total, c.system_test_completed,
               c.show_resource_usage, c.use_clarifications,
               c.enable_team_formation, c.allow_list_participants,
               c.scoreboard_visibility, c.testcase_visibility, c.scoreboard_cache_duration,
               c.hide_problem_tags, c.hide_problem_authors, c.show_short_display,
               c.is_rated, c.use_rating_floor, c.rating_floor,
               c.rate_all, c.rate_exclude_after_window, c.rate_disqualified,
               c.is_public, c.is_private, c.is_private_users, c.is_organization_private,
               c.organization_id::bigint AS organization_id, c.is_official, c.ranking_access_code, c.access_code,
               c.og_image, c.logo_override_image, c.pinned, c.disallow_common_name,
               c.max_team_size, c.disallow_virtual,
               c.anticheat_enabled, c.anticheat_auto_ban, c.anticheat_similarity_threshold,
               c.anticheat_flag_threshold, c.anticheat_ban_duration_minutes,
               COALESCE(c.lock_external_chat, TRUE) AS lock_external_chat,
               COALESCE(c.contest_chat_mode, 'clarification_only') AS contest_chat_mode,
               o.slug AS org_slug, o.name AS org_name, o.short_name AS org_short_name
        FROM contests c
        LEFT JOIN judge_contesttranslation ct ON ct.contest_id = c.id AND ct.lang = $2
        LEFT JOIN organizations o ON o.id = c.organization_id
        WHERE (c.key = $1 OR ($3 AND c.contestid = $1)) AND c.deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .bind(&lang)
    .bind(is_hex_cid)
    .fetch_optional(&pool)
    .await;

    let c = match row {
        Ok(Some(row)) => row,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    let is_public: bool = c.get("is_public");
    let is_private: bool = c.get("is_private");
    let is_private_users: bool = c.get("is_private_users");
    let is_organization_private: bool = c.get("is_organization_private");
    let org_id: Option<i64> = c.get("organization_id");
    let access_code: String = c.get("access_code");
    let ranking_access_code: String = c.get("ranking_access_code");

    if !can_user_view_contest(
        &pool,
        cid,
        is_public,
        is_private,
        is_private_users,
        is_organization_private,
        org_id,
        &access_code,
        auth_user.as_ref(),
        true,
    )
    .await
    {
        return forbidden("This contest is private or restricted.");
    }

    if let Some(lock_resp) =
        super::contest_lock::enforce_for_contest_id(&pool, auth_user.as_ref(), cid).await
    {
        return lock_resp;
    }

    let is_authenticated = auth_user.is_some();
    let active_temp_ban = if let Some(ref u) = auth_user {
        active_contest_anticheat_ban(&pool, cid, u.id).await
    } else {
        None
    };
    let contest_banned_until = active_temp_ban.as_ref().map(|(ts, _)| *ts);
    let is_banned = if let Some(ref u) = auth_user {
        active_temp_ban.is_some() || is_user_banned_from_contest(&pool, cid, u.id).await
    } else {
        false
    };

    let can_edit = if let Some(ref u) = auth_user {
        can_user_edit_contest(&pool, cid, org_id, u).await
    } else {
        false
    };
    let is_tester = if let Some(ref u) = auth_user {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM contest_testers WHERE contest_id = $1 AND user_id = $2)",
        )
        .bind(cid as i64)
        .bind(u.id as i64)
        .fetch_one(&pool)
        .await
        .unwrap_or(false)
    } else {
        false
    };

    let my_reg = if let Some(ref u) = auth_user {
        sqlx::query(
            "SELECT is_virtual, spectate, is_disqualified, rating_delta, virtual_start_time, participation_start_time, registered_at FROM contest_registrations WHERE active_participant(contest_id,user_id) AND contest_id = $1 AND user_id = $2",
        )
        .bind(cid)
        .bind(u.id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten()
    } else {
        None
    };

    let is_registered = is_authenticated && my_reg.is_some();
    let needs_access_code_unlock =
        !access_code.is_empty() && !can_edit && !is_tester && !is_registered;

    let start_time: DateTime<Utc> = c.get("start_time");
    let end_time: DateTime<Utc> = c.get("end_time");
    let now = Utc::now();

    let can_view_all_problems = is_authenticated && (can_edit || is_tester);
    let unrestricted = is_public && !is_private && !is_private_users && !is_organization_private;
    let show_problems = can_view_all_problems
        || (!needs_access_code_unlock
            && now >= start_time
            && !is_banned
            && (is_registered || unrestricted));

    let hide_problem_tags: bool = c.get("hide_problem_tags");
    let hide_problem_authors: bool = c.get("hide_problem_authors");

    let mut problems_json = Vec::new();
    if show_problems {
        let p_rows = sqlx::query(
            r#"
            SELECT cp.problem_id, p.code, COALESCE(pt.name, p.name) AS name,
                   cp.letter, cp.label, cp.order_index, cp.points, cp.partial, cp.is_pretested,
                   cp.max_submissions, p.time_limit, p.memory_limit, p.difficulty_rating, p.problem_tags
            FROM contest_problems cp
            JOIN problems p ON cp.problem_id = p.id
            LEFT JOIN judge_problemtranslation pt ON pt.problem_id = p.id AND pt.lang = $2
            WHERE cp.contest_id = $1 AND ($3 OR (p.is_public AND NOT p.is_organization_private AND p.publish_date<=now()))
            ORDER BY cp.order_index ASC, cp.problem_id ASC
            "#,
        )
        .bind(cid)
        .bind(&lang)
        .bind(can_view_all_problems || is_registered)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();

        let problem_ids: Vec<i32> = p_rows
            .iter()
            .map(|p| p.get::<i32, _>("problem_id"))
            .collect();

        #[derive(Clone, Default)]
        struct ContestProblemUserProgress {
            my_best_score: f64,
            my_attempts: i64,
            has_pretest_ac: bool,
            has_full_ac: bool,
            user_best_score: f64,
            user_has_attempted: bool,
            user_best_submission_id: Option<String>,
        }

        let mut progress_by_pid: std::collections::HashMap<i32, ContestProblemUserProgress> =
            std::collections::HashMap::new();
        if let Some(ref u) = auth_user
            && !problem_ids.is_empty()
        {
            let srows = sqlx::query(
                r#"
                WITH base_subs AS (
                    SELECT
                        s.id,
                        s.problem_id,
                        s.public_id,
                        s.verdict,
                        s.points,
                        s.max_points,
                        COALESCE(s.grading_phase, 'full') AS grading_phase,
                        s.submitted_at,
                        CASE
                            WHEN NOT cp.partial THEN
                                CASE WHEN s.verdict = 'AC' THEN cp.points ELSE 0.0 END
                            WHEN p.points > 0 AND ABS(cp.points - p.points::double precision) > 1e-9 THEN
                                LEAST(GREATEST((s.points / p.points::double precision) * cp.points, 0.0), cp.points)
                            WHEN p.points <= 0 AND s.max_points > 0 AND ABS(cp.points - s.max_points) > 1e-9 THEN
                                LEAST(GREATEST((s.points / s.max_points) * cp.points, 0.0), cp.points)
                            WHEN cp.points > 0.0 THEN
                                LEAST(GREATEST(s.points, 0.0), cp.points)
                            ELSE
                                GREATEST(s.points, 0.0)
                        END AS scaled_pts
                    FROM submissions s
                    JOIN contest_problems cp ON cp.contest_id = $1 AND cp.problem_id = s.problem_id
                    JOIN problems p ON p.id = s.problem_id
                    WHERE s.contest_id = $1
                      AND s.user_id = $2
                      AND s.problem_id = ANY($3)
                ),
                agg_all AS (
                    SELECT
                        problem_id,
                        COUNT(*)::bigint AS cnt,
                        COALESCE(MAX(points), 0.0)::double precision AS max_pts,
                        BOOL_OR(verdict = 'AC' AND grading_phase = 'pretest') AS has_pretest_ac,
                        BOOL_OR(verdict = 'AC' AND grading_phase = 'full') AS has_full_ac
                    FROM base_subs
                    GROUP BY problem_id
                ),
                full_best AS (
                    SELECT DISTINCT ON (problem_id)
                        problem_id,
                        scaled_pts AS user_best_score,
                        public_id AS user_best_submission_id
                    FROM base_subs
                    WHERE grading_phase = 'full'
                      AND verdict NOT IN ('QU', 'P', 'D')
                    ORDER BY
                        problem_id,
                        scaled_pts DESC,
                        (CASE WHEN verdict = 'AC' THEN 1 ELSE 0 END) DESC,
                        submitted_at DESC,
                        id DESC
                )
                SELECT
                    aa.problem_id,
                    aa.cnt,
                    aa.max_pts,
                    COALESCE(aa.has_pretest_ac, FALSE) AS has_pretest_ac,
                    COALESCE(aa.has_full_ac, FALSE) AS has_full_ac,
                    COALESCE(fb.user_best_score, 0.0)::double precision AS user_best_score,
                    (fb.user_best_submission_id IS NOT NULL) AS user_has_attempted,
                    fb.user_best_submission_id
                FROM agg_all aa
                LEFT JOIN full_best fb ON fb.problem_id = aa.problem_id
                "#,
            )
            .bind(cid)
            .bind(u.id)
            .bind(&problem_ids)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();

            for sr in srows {
                let pid: i32 = sr.get("problem_id");
                progress_by_pid.insert(
                    pid,
                    ContestProblemUserProgress {
                        my_best_score: sr.get("max_pts"),
                        my_attempts: sr.get("cnt"),
                        has_pretest_ac: sr.get("has_pretest_ac"),
                        has_full_ac: sr.get("has_full_ac"),
                        user_best_score: sr.get("user_best_score"),
                        user_has_attempted: sr.get("user_has_attempted"),
                        user_best_submission_id: sr.get("user_best_submission_id"),
                    },
                );
            }
        }

        let mut authors_by_pid: std::collections::HashMap<i32, Vec<String>> =
            std::collections::HashMap::new();
        if !(hide_problem_authors && !can_edit) && !problem_ids.is_empty() {
            let arows = sqlx::query(
                "SELECT pa.problem_id, u.username FROM problem_authors pa JOIN users u ON u.id = pa.user_id WHERE pa.problem_id = ANY($1) ORDER BY pa.problem_id ASC, u.username ASC",
            )
            .bind(&problem_ids)
            .fetch_all(&pool)
            .await
            .unwrap_or_default();
            for ar in arows {
                let pid: i32 = ar.get("problem_id");
                let uname: String = ar.get("username");
                authors_by_pid.entry(pid).or_default().push(uname);
            }
        }

        for (idx, p) in p_rows.into_iter().enumerate() {
            let pid: i32 = p.get("problem_id");
            let p_label: String = p.get("label");
            let p_letter: String = p.get("letter");
            let eff_label = if !p_label.trim().is_empty() {
                p_label
            } else if !p_letter.trim().is_empty() {
                p_letter
            } else {
                format!("{}", idx + 1)
            };
            let cp_points: f64 = p.get("points");

            let (
                my_best_score,
                my_attempts,
                is_solved,
                is_pretest_passed,
                user_best_score,
                user_is_solved,
                user_has_attempted,
                user_best_submission_id,
            ) = if is_authenticated {
                if let Some(prog) = progress_by_pid.get(&pid) {
                    let clean_best = clean_contest_progress_score(prog.user_best_score);
                    let solved = is_contest_problem_solved(prog.has_full_ac, clean_best, cp_points);
                    (
                        prog.my_best_score,
                        prog.my_attempts,
                        solved,
                        prog.has_pretest_ac,
                        Some(clean_best),
                        solved,
                        prog.user_has_attempted,
                        prog.user_best_submission_id.clone(),
                    )
                } else {
                    (0.0, 0, false, false, Some(0.0), false, false, None)
                }
            } else {
                (0.0, 0, false, false, None, false, false, None)
            };

            let p_tags: Vec<String> = if hide_problem_tags && !can_edit {
                vec![]
            } else {
                p.get("problem_tags")
            };
            let p_authors: Vec<String> = if hide_problem_authors && !can_edit {
                vec![]
            } else {
                authors_by_pid.remove(&pid).unwrap_or_default()
            };

            let difficulty_rating =
                super::problem_meta::normalize_db_difficulty_rating(p.get("difficulty_rating"));
            problems_json.push(serde_json::json!({
                "problem_id": pid,
                "code": p.get::<String, _>("code"),
                "name": p.get::<String, _>("name"),
                "letter": eff_label,
                "label": eff_label,
                "order_index": p.get::<i32, _>("order_index"),
                "points": cp_points,
                "partial": p.get::<bool, _>("partial"),
                "is_pretested": p.get::<bool, _>("is_pretested"),
                "max_submissions": p.get::<Option<i32>, _>("max_submissions"),
                "time_limit": p.get::<f64, _>("time_limit"),
                "memory_limit": p.get::<i32, _>("memory_limit"),
                "difficulty_rating": difficulty_rating,
                "difficulty_tier": tyyoj_shared::difficulty::difficulty_tier_opt(difficulty_rating),
                "tags": p_tags,
                "authors": p_authors,
                "my_best_score": my_best_score,
                "my_attempts": my_attempts,
                "is_solved": is_solved,
                "is_pretest_passed": is_pretest_passed,
                "user_best_score": user_best_score,
                "user_is_solved": user_is_solved,
                "user_has_attempted": user_has_attempted,
                "user_best_submission_id": user_best_submission_id,
            }));
        }
    }

    let announcements_rows = sqlx::query(
        r#"
        SELECT ca.id, ca.title, ca.content, ca.date, u.username AS author
        FROM contest_announcements ca
        LEFT JOIN users u ON u.id = ca.author_id
        WHERE ca.contest_id = $1
        ORDER BY ca.date DESC, ca.id DESC
        "#,
    )
    .bind(cid as i64)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let announcements: Vec<_> = announcements_rows
        .into_iter()
        .map(|a| {
            serde_json::json!({
                "id": a.get::<i64, _>("id"),
                "title": a.get::<String, _>("title"),
                "content": a.get::<String, _>("content"),
                "date": a.get::<DateTime<Utc>, _>("date"),
                "author": a.get::<Option<String>, _>("author"),
            })
        })
        .collect();

    let allow_list_participants: bool = c.get("allow_list_participants");
    let participant_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM contest_registrations WHERE active_participant(contest_id,user_id) AND contest_id = $1 AND COALESCE(spectate, FALSE) = FALSE",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let participants_list: Vec<serde_json::Value> = if allow_list_participants || can_edit {
        sqlx::query(
            r#"
            SELECT u.username, COALESCE(pr.rating, 0) AS rating, cr.is_virtual, cr.spectate, cr.is_disqualified
            FROM contest_registrations cr
            JOIN users u ON u.id = cr.user_id
            LEFT JOIN profiles pr ON pr.user_id = u.id
            WHERE active_participant(cr.contest_id,cr.user_id) AND cr.contest_id = $1
            ORDER BY cr.registered_at ASC
            LIMIT 200
            "#,
        )
        .bind(cid)
        .fetch_all(&pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "username": r.get::<String, _>("username"),
                "rating": r.get::<i32, _>("rating"),
                "is_virtual": r.get::<bool, _>("is_virtual"),
                "spectate": r.get::<bool, _>("spectate"),
                "is_disqualified": r.get::<bool, _>("is_disqualified"),
            })
        })
        .collect()
    } else {
        vec![]
    };

    let hide_authors_now =
        needs_access_code_unlock || ((!show_problems || hide_problem_authors) && !can_edit);
    let authors = if hide_authors_now {
        Vec::new()
    } else {
        fetch_usernames_for_join(&pool, "contest_authors", cid).await
    };
    let curators = if hide_authors_now {
        Vec::new()
    } else {
        fetch_usernames_for_join(&pool, "contest_curators", cid).await
    };
    let testers = if can_edit {
        fetch_usernames_for_join(&pool, "contest_testers", cid).await
    } else {
        Vec::new()
    };

    let is_organizer = is_authenticated && can_edit;
    let can_rate = is_authenticated
        && can_edit
        && auth_user
            .as_ref()
            .is_some_and(|u| is_contest_site_admin(u) || u.has_perm("contest_rating"));
    let can_clone = is_authenticated
        && can_edit
        && auth_user
            .as_ref()
            .is_some_and(|u| is_contest_site_admin(u) || u.has_perm("clone_contest") || can_edit);
    let can_publish_problems = is_authenticated
        && can_edit
        && auth_user.as_ref().is_some_and(|u| {
            is_contest_site_admin(u)
                || u.has_perm("edit_all_problem")
                || u.has_perm("change_public_visibility")
        });

    let previous_mode=sqlx::query_as::<_,(bool,bool)>("SELECT is_virtual,spectate FROM contest_registrations WHERE contest_id=$1 AND user_id=$2 AND left_at IS NOT NULL").bind(cid).bind(auth_user.as_ref().map(|u|u.id)).fetch_optional(&pool).await.ok().flatten();
    let my_reg_json = my_reg.map(|r| {
        serde_json::json!({
            "registered": true,
            "is_virtual": r.get::<bool, _>("is_virtual"),
            "spectate": r.get::<bool, _>("spectate"),
            "is_disqualified": r.get::<bool, _>("is_disqualified"),
            "rating_delta": r.get::<Option<i32>, _>("rating_delta"),
            "virtual_start_time": r.get::<Option<DateTime<Utc>>, _>("virtual_start_time"),
            "participation_start_time": r.get::<Option<DateTime<Utc>>, _>("participation_start_time"),
            "registered_at": r.get::<DateTime<Utc>, _>("registered_at"),
        })
    });

    let frozen_last_minutes: i32 = c.get("frozen_last_minutes");
    let is_currently_frozen = if frozen_last_minutes > 0 {
        let cutoff = end_time - chrono::Duration::minutes(frozen_last_minutes as i64);
        now >= cutoff && now < end_time
    } else {
        let is_f: bool = c.get("is_frozen");
        let ft: Option<DateTime<Utc>> = c.get("freeze_time");
        is_f && ft.map(|f| now >= f && now < end_time).unwrap_or(false)
    };

    let mut data_obj = serde_json::Map::new();
    data_obj.insert("id".into(), serde_json::json!(cid));
    data_obj.insert("contestid".into(), serde_json::json!(c.get::<String, _>("contestid")));
    data_obj.insert("key".into(), serde_json::json!(c.get::<String, _>("key")));
    data_obj.insert(
        "name".into(),
        serde_json::json!(c.get::<String, _>("localized_name")),
    );
    data_obj.insert(
        "description".into(),
        serde_json::json!(if needs_access_code_unlock {
            String::new()
        } else {
            c.get::<String, _>("localized_description")
        }),
    );
    data_obj.insert(
        "rules".into(),
        serde_json::json!(c.get::<String, _>("localized_rules")),
    );
    data_obj.insert(
        "summary".into(),
        serde_json::json!(c.get::<String, _>("summary")),
    );
    data_obj.insert(
        "tags".into(),
        serde_json::json!(c.get::<Vec<String>, _>("tags")),
    );
    data_obj.insert("start_time".into(), serde_json::json!(start_time));
    data_obj.insert("end_time".into(), serde_json::json!(end_time));
    data_obj.insert(
        "registration_start".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("registration_start")),
    );
    data_obj.insert(
        "registration_end".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("registration_end")),
    );
    data_obj.insert(
        "contest_lock".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("contest_lock")),
    );
    data_obj.insert(
        "locked_after".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("locked_after")),
    );
    data_obj.insert(
        "time_limit_seconds".into(),
        serde_json::json!(c.get::<Option<f64>, _>("time_limit_seconds")),
    );
    data_obj.insert(
        "format".into(),
        serde_json::json!(c.get::<String, _>("format")),
    );
    data_obj.insert(
        "format_name".into(),
        serde_json::json!(c.get::<String, _>("format_name")),
    );
    data_obj.insert(
        "format_config".into(),
        c.get::<serde_json::Value, _>("format_config"),
    );
    data_obj.insert(
        "is_frozen".into(),
        serde_json::json!(c.get::<bool, _>("is_frozen")),
    );
    data_obj.insert(
        "is_currently_frozen".into(),
        serde_json::json!(is_currently_frozen),
    );
    data_obj.insert(
        "frozen_last_minutes".into(),
        serde_json::json!(frozen_last_minutes),
    );
    data_obj.insert(
        "points_precision".into(),
        serde_json::json!(c.get::<i16, _>("points_precision")),
    );
    let effective_enable_pretests =
        c.get::<bool, _>("enable_pretests") || c.get::<bool, _>("run_pretests_only");
    data_obj.insert(
        "run_pretests_only".into(),
        serde_json::json!(effective_enable_pretests),
    );
    data_obj.insert(
        "enable_pretests".into(),
        serde_json::json!(effective_enable_pretests),
    );
    data_obj.insert(
        "auto_system_test".into(),
        serde_json::json!(c.get::<bool, _>("auto_system_test")),
    );
    data_obj.insert(
        "system_test_pretest_passed_only".into(),
        serde_json::json!(c.get::<bool, _>("system_test_pretest_passed_only")),
    );
    data_obj.insert(
        "count_pretest_points".into(),
        serde_json::json!(c.get::<bool, _>("count_pretest_points")),
    );
    data_obj.insert(
        "system_test_status".into(),
        serde_json::json!(c.get::<String, _>("system_test_status")),
    );
    data_obj.insert(
        "system_test_started_at".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("system_test_started_at")),
    );
    data_obj.insert(
        "system_test_finished_at".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("system_test_finished_at")),
    );
    data_obj.insert(
        "system_test_total".into(),
        serde_json::json!(c.get::<i32, _>("system_test_total")),
    );
    data_obj.insert(
        "system_test_completed".into(),
        serde_json::json!(c.get::<i32, _>("system_test_completed")),
    );
    data_obj.insert(
        "show_resource_usage".into(),
        serde_json::json!(c.get::<bool, _>("show_resource_usage")),
    );
    data_obj.insert(
        "use_clarifications".into(),
        serde_json::json!(c.get::<bool, _>("use_clarifications")),
    );
    data_obj.insert(
        "lock_external_chat".into(),
        serde_json::json!(c.get::<bool, _>("lock_external_chat")),
    );
    let raw_cmode: String = c.get("contest_chat_mode");
    let effective_chat_mode = if Utc::now() < end_time && raw_cmode == "clarification_only" {
        "clarification_only"
    } else {
        "open"
    };
    data_obj.insert("contest_chat_mode".into(), serde_json::json!(raw_cmode));
    data_obj.insert(
        "effective_chat_mode".into(),
        serde_json::json!(effective_chat_mode),
    );
    data_obj.insert(
        "enable_team_formation".into(),
        serde_json::json!(c.get::<bool, _>("enable_team_formation")),
    );
    data_obj.insert(
        "allow_list_participants".into(),
        serde_json::json!(allow_list_participants),
    );
    data_obj.insert(
        "scoreboard_visibility".into(),
        serde_json::json!(c.get::<String, _>("scoreboard_visibility")),
    );
    data_obj.insert(
        "testcase_visibility".into(),
        serde_json::json!(c.get::<String, _>("testcase_visibility")),
    );
    data_obj.insert(
        "scoreboard_cache_duration".into(),
        serde_json::json!(c.get::<i32, _>("scoreboard_cache_duration")),
    );
    data_obj.insert(
        "hide_problem_tags".into(),
        serde_json::json!(hide_problem_tags),
    );
    data_obj.insert(
        "hide_problem_authors".into(),
        serde_json::json!(hide_problem_authors),
    );
    data_obj.insert(
        "show_short_display".into(),
        serde_json::json!(c.get::<bool, _>("show_short_display")),
    );
    data_obj.insert(
        "is_rated".into(),
        serde_json::json!(c.get::<bool, _>("is_rated")),
    );
    data_obj.insert(
        "use_rating_floor".into(),
        serde_json::json!(c.get::<bool, _>("use_rating_floor")),
    );
    data_obj.insert(
        "rating_floor".into(),
        serde_json::json!(c.get::<Option<i32>, _>("rating_floor")),
    );
    data_obj.insert(
        "rate_all".into(),
        serde_json::json!(c.get::<bool, _>("rate_all")),
    );
    data_obj.insert(
        "rate_exclude_after_window".into(),
        serde_json::json!(c.get::<bool, _>("rate_exclude_after_window")),
    );
    data_obj.insert(
        "rate_disqualified".into(),
        serde_json::json!(c.get::<bool, _>("rate_disqualified")),
    );
    data_obj.insert("is_public".into(), serde_json::json!(is_public));
    data_obj.insert("is_private".into(), serde_json::json!(is_private));
    data_obj.insert(
        "is_private_users".into(),
        serde_json::json!(is_private_users),
    );
    data_obj.insert(
        "is_organization_private".into(),
        serde_json::json!(is_organization_private),
    );
    data_obj.insert("organization_id".into(), serde_json::json!(org_id));
    data_obj.insert(
        "org_slug".into(),
        serde_json::json!(c.get::<Option<String>, _>("org_slug")),
    );
    data_obj.insert(
        "org_name".into(),
        serde_json::json!(c.get::<Option<String>, _>("org_name")),
    );
    data_obj.insert(
        "org_short_name".into(),
        serde_json::json!(c.get::<Option<String>, _>("org_short_name")),
    );
    data_obj.insert(
        "is_official".into(),
        serde_json::json!(c.get::<bool, _>("is_official")),
    );
    data_obj.insert(
        "og_image".into(),
        serde_json::json!(c.get::<String, _>("og_image")),
    );
    data_obj.insert(
        "logo_override_image".into(),
        serde_json::json!(c.get::<String, _>("logo_override_image")),
    );
    data_obj.insert(
        "pinned".into(),
        serde_json::json!(c.get::<bool, _>("pinned")),
    );
    data_obj.insert(
        "disallow_common_name".into(),
        serde_json::json!(c.get::<bool, _>("disallow_common_name")),
    );
    data_obj.insert(
        "max_team_size".into(),
        serde_json::json!(c.get::<Option<i32>, _>("max_team_size")),
    );
    data_obj.insert(
        "disallow_virtual".into(),
        serde_json::json!(c.get::<bool, _>("disallow_virtual")),
    );
    data_obj.insert(
        "anticheat_enabled".into(),
        serde_json::json!(c.get::<bool, _>("anticheat_enabled")),
    );
    data_obj.insert(
        "anticheat_auto_ban".into(),
        serde_json::json!(c.get::<bool, _>("anticheat_auto_ban")),
    );
    data_obj.insert(
        "anticheat_similarity_threshold".into(),
        serde_json::json!(c.get::<f64, _>("anticheat_similarity_threshold")),
    );
    data_obj.insert(
        "anticheat_flag_threshold".into(),
        serde_json::json!(c.get::<i32, _>("anticheat_flag_threshold")),
    );
    data_obj.insert(
        "anticheat_ban_duration_minutes".into(),
        serde_json::json!(c.get::<i32, _>("anticheat_ban_duration_minutes")),
    );
    data_obj.insert(
        "access_code_required".into(),
        serde_json::json!(!access_code.is_empty()),
    );
    data_obj.insert(
        "ranking_access_code_required".into(),
        serde_json::json!(!ranking_access_code.is_empty()),
    );
    data_obj.insert(
        "requires_access_code_unlock".into(),
        serde_json::json!(needs_access_code_unlock),
    );
    data_obj.insert("show_problems".into(), serde_json::json!(show_problems));
    data_obj.insert("problems".into(), serde_json::json!(problems_json));
    data_obj.insert("announcements".into(), serde_json::json!(announcements));
    data_obj.insert(
        "participant_count".into(),
        serde_json::json!(participant_count),
    );
    data_obj.insert("participants".into(), serde_json::json!(participants_list));
    data_obj.insert("authors".into(), serde_json::json!(authors));
    data_obj.insert("curators".into(), serde_json::json!(curators));
    data_obj.insert("testers".into(), serde_json::json!(testers));
    data_obj.insert(
        "is_authenticated".into(),
        serde_json::json!(is_authenticated),
    );
    data_obj.insert("is_banned".into(), serde_json::json!(is_banned));
    data_obj.insert(
        "contest_banned_until".into(),
        serde_json::json!(contest_banned_until),
    );
    data_obj.insert("is_organizer".into(), serde_json::json!(is_organizer));
    data_obj.insert("can_edit".into(), serde_json::json!(can_edit));
    data_obj.insert(
        "can_manage_translations".into(),
        serde_json::json!(is_organizer),
    );
    data_obj.insert("can_rate".into(), serde_json::json!(can_rate));
    data_obj.insert("can_clone".into(), serde_json::json!(can_clone));
    data_obj.insert(
        "can_view_all_problems".into(),
        serde_json::json!(can_view_all_problems),
    );
    data_obj.insert("can_download_data".into(), serde_json::json!(is_organizer));
    data_obj.insert(
        "can_publish_problems".into(),
        serde_json::json!(can_publish_problems),
    );
    data_obj.insert(
        "can_post_announcement".into(),
        serde_json::json!(is_organizer),
    );
    data_obj.insert(
        "can_answer_clarification".into(),
        serde_json::json!(is_organizer),
    );
    data_obj.insert("my_registration".into(), serde_json::json!(my_reg_json));
    data_obj.insert(
        "previous_mode".into(),
        serde_json::json!(previous_mode.map(|(v, s)| if v {
            "virtual"
        } else if s {
            "spectate"
        } else {
            "live"
        })),
    );
    data_obj.insert("is_registered".into(), serde_json::json!(is_registered));

    Json(serde_json::json!({
        "status": "success",
        "lang": lang,
        "data": serde_json::Value::Object(data_obj),
    }))
    .into_response()
}

/// Core contest creation logic shared between public creator (`POST /api/v2/contests`)
/// and admin manager (`POST /api/v2/admin/contests`).
pub async fn create_contest_inner(
    user: &AuthUser,
    headers: Option<&HeaderMap>,
    pool: &PgPool,
    payload: ContestFullPayload,
    default_public: bool,
    success_status: StatusCode,
) -> Response {
    let Some(ref raw_key) = payload.key else {
        return bad_req("Contest key is required.");
    };
    let key = match validate_contest_key(raw_key) {
        Ok(k) => k,
        Err(e) => return bad_req(e),
    };
    let name = payload.name.as_deref().unwrap_or("").trim();
    if name.is_empty() || name.len() > 200 {
        return bad_req("Contest name must be between 1 and 200 characters.");
    }

    let start_str = payload.start_time.as_deref().unwrap_or("").trim();
    let end_str = payload.end_time.as_deref().unwrap_or("").trim();
    if start_str.is_empty() || end_str.is_empty() {
        return bad_req("Both start_time and end_time are required.");
    }
    let start_dt = match parse_required_dt(start_str, "start_time") {
        Ok(d) => d,
        Err(e) => return bad_req(&e),
    };
    let end_dt = match parse_required_dt(end_str, "end_time") {
        Ok(d) => d,
        Err(e) => return bad_req(&e),
    };
    if end_dt <= start_dt {
        return bad_req("Contest end_time must be strictly after start_time.");
    }

    let reg_start = match parse_optional_dt_patch(&payload.registration_start, "registration_start")
    {
        Ok(Some(v)) => v,
        Ok(None) => None,
        Err(e) => return bad_req(&e),
    };
    let reg_end = match parse_optional_dt_patch(&payload.registration_end, "registration_end") {
        Ok(Some(v)) => v,
        Ok(None) => None,
        Err(e) => return bad_req(&e),
    };
    let contest_lock = match parse_optional_dt_patch(&payload.contest_lock, "contest_lock") {
        Ok(Some(v)) => v,
        Ok(None) => None,
        Err(e) => return bad_req(&e),
    };
    let locked_after = match parse_optional_dt_patch(&payload.locked_after, "locked_after") {
        Ok(Some(v)) => v,
        Ok(None) => None,
        Err(e) => return bad_req(&e),
    };

    let format_name =
        match normalize_format_name(payload.format_name.as_deref().or(payload.format.as_deref())) {
            Ok(f) => f,
            Err(e) => return bad_req(e),
        };
    let legacy_format = if format_name == "default" {
        "tyyoj".to_string()
    } else {
        truncate_str(&format_name, 20)
    };
    let format_config = match parse_format_config(payload.format_config.as_ref()) {
        Ok(v) => v,
        Err(e) => return bad_req(&e),
    };
    let scoreboard_visibility =
        match validate_scoreboard_visibility(payload.scoreboard_visibility.as_deref()) {
            Ok(v) => v,
            Err(e) => return bad_req(e),
        };
    let testcase_visibility =
        match validate_contest_testcase_visibility(payload.testcase_visibility.as_deref()) {
            Ok(v) => v,
            Err(e) => return bad_req(e),
        };
    let points_precision = payload.points_precision.unwrap_or(3).clamp(0, 6);
    let frozen_last_minutes = payload.frozen_last_minutes.unwrap_or(0).max(0);
    let scoreboard_cache_duration = payload.scoreboard_cache_duration.unwrap_or(0).max(0);

    let og_image =
        match validate_contest_image_url(payload.og_image.as_deref().unwrap_or(""), "og_image")
            .await
        {
            Ok(u) => u,
            Err(e) => return bad_req(&e),
        };
    let logo_override_image = match validate_contest_image_url(
        payload.logo_override_image.as_deref().unwrap_or(""),
        "logo_override_image",
    )
    .await
    {
        Ok(u) => u,
        Err(e) => return bad_req(&e),
    };

    let org_id = payload.organization_id.flatten();
    let is_private = payload.is_private.unwrap_or(false);
    let is_public = payload
        .is_public
        .unwrap_or(if is_private { false } else { default_public });
    let raw_summary = payload.summary.as_deref().unwrap_or("").trim();
    let raw_desc = payload.description.as_deref().unwrap_or("");
    if let Err(err) = crate::utils::sanitize::reject_script_injection(name)
        .and_then(|_| crate::utils::sanitize::reject_script_injection(raw_summary))
        .and_then(|_| crate::utils::sanitize::reject_script_injection(raw_desc))
    {
        return err.into_response();
    }
    let tags = clean_string_list(payload.tags.unwrap_or_default());
    let summary = crate::utils::sanitize::sanitize_rich_text(&truncate_str(raw_summary, 2000));
    let clean_description = crate::utils::sanitize::sanitize_rich_text(raw_desc);
    let time_limit_seconds = payload.time_limit_seconds.flatten().filter(|v| *v > 0.0);
    let rating_floor = payload.rating_floor.flatten();
    let max_team_size = payload.max_team_size.flatten().filter(|v| *v >= 1);
    let enable_pretests = payload
        .enable_pretests
        .or(payload.run_pretests_only)
        .unwrap_or(false);
    let auto_system_test = payload.auto_system_test.unwrap_or(false);
    let system_test_pretest_passed_only = payload.system_test_pretest_passed_only.unwrap_or(true);
    let count_pretest_points = payload.count_pretest_points.unwrap_or(false);
    let lock_external_chat = payload.lock_external_chat.unwrap_or(true);
    let contest_chat_mode = match payload.contest_chat_mode.as_deref() {
        Some(raw) => match tyyoj_shared::ContestChatMode::from_str_opt(raw) {
            Some(m) => m.as_str().to_string(),
            None => return bad_req("contest_chat_mode must be 'clarification_only' or 'open'"),
        },
        None => "clarification_only".to_string(),
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let ins = sqlx::query(
        r#"
        INSERT INTO contests (
            key, name, description, summary, tags, start_time, end_time,
            registration_start, registration_end, contest_lock, locked_after, time_limit_seconds,
            format, format_name, format_config, is_frozen, frozen_last_minutes, points_precision,
            run_pretests_only, enable_pretests, auto_system_test, system_test_pretest_passed_only, count_pretest_points,
            show_resource_usage, use_clarifications, enable_team_formation,
            allow_list_participants, scoreboard_visibility, testcase_visibility, scoreboard_cache_duration,
            hide_problem_tags, hide_problem_authors, show_short_display,
            is_rated, use_rating_floor, rating_floor, rate_all, rate_exclude_after_window, rate_disqualified,
            is_public, is_private, is_private_users, is_organization_private, organization_id,
            is_official, official_ranking_csv, ranking_access_code, access_code,
            og_image, logo_override_image, pinned, disallow_common_name, max_team_size, disallow_virtual,
            anticheat_enabled, anticheat_auto_ban, anticheat_similarity_threshold,
            anticheat_flag_threshold, anticheat_ban_duration_minutes,
            lock_external_chat, contest_chat_mode
        )
        VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17, $18,
            $19, $56, $57, $58, $59,
            $20, $21, $22,
            $23, $24, $25, $26,
            $27, $28, $29,
            $30, $31, $32, $33, $34, $35,
            $36, $37, $38, $39, $40,
            $41, $42, $43, $44,
            $45, $46, $47, $48, $49, $50,
            $51, $52, $53, $54, $55,
            $60, $61
        )
        RETURNING id
        "#,
    )
    .bind(&key)
    .bind(name)
    .bind(&clean_description)
    .bind(&summary)
    .bind(&tags)
    .bind(start_dt)
    .bind(end_dt)
    .bind(reg_start)
    .bind(reg_end)
    .bind(contest_lock)
    .bind(locked_after)
    .bind(time_limit_seconds)
    .bind(&legacy_format)
    .bind(&format_name)
    .bind(&format_config)
    .bind(payload.is_frozen.unwrap_or(false))
    .bind(frozen_last_minutes)
    .bind(points_precision)
    .bind(enable_pretests)
    .bind(payload.show_resource_usage.unwrap_or(true))
    .bind(payload.use_clarifications.unwrap_or(true))
    .bind(payload.enable_team_formation.unwrap_or(false))
    .bind(payload.allow_list_participants.unwrap_or(false))
    .bind(&scoreboard_visibility)
    .bind(&testcase_visibility)
    .bind(scoreboard_cache_duration)
    .bind(payload.hide_problem_tags.unwrap_or(false))
    .bind(payload.hide_problem_authors.unwrap_or(false))
    .bind(payload.show_short_display.unwrap_or(false))
    .bind(payload.is_rated.unwrap_or(false))
    .bind(payload.use_rating_floor.unwrap_or(false))
    .bind(rating_floor)
    .bind(payload.rate_all.unwrap_or(false))
    .bind(payload.rate_exclude_after_window.unwrap_or(false))
    .bind(payload.rate_disqualified.unwrap_or(false))
    .bind(is_public)
    .bind(is_private)
    .bind(payload.is_private_users.unwrap_or(false))
    .bind(payload.is_organization_private.unwrap_or(is_private && org_id.is_some()))
    .bind(org_id)
    .bind(payload.is_official.unwrap_or(false))
    .bind(payload.official_ranking_csv.as_deref().unwrap_or(""))
    .bind(truncate_str(payload.ranking_access_code.as_deref().unwrap_or("").trim(), 64))
    .bind(truncate_str(payload.access_code.as_deref().unwrap_or("").trim(), 64))
    .bind(&og_image)
    .bind(&logo_override_image)
    .bind(payload.pinned.unwrap_or(false))
    .bind(payload.disallow_common_name.unwrap_or(false))
    .bind(max_team_size)
    .bind(payload.disallow_virtual.unwrap_or(false))
    .bind(payload.anticheat_enabled.unwrap_or(true))
    .bind(payload.anticheat_auto_ban.unwrap_or(false))
    .bind(clamp_similarity_threshold(
        payload.anticheat_similarity_threshold.unwrap_or(0.85),
    ))
    .bind(payload.anticheat_flag_threshold.unwrap_or(3).clamp(1, 100))
    .bind(
        payload
            .anticheat_ban_duration_minutes
            .unwrap_or(60)
            .clamp(1, 43200),
    )
    .bind(enable_pretests)
    .bind(auto_system_test)
    .bind(system_test_pretest_passed_only)
    .bind(count_pretest_points)
    .bind(lock_external_chat)
    .bind(&contest_chat_mode)
    .fetch_one(&mut *tx)
    .await;

    let cid: i32 = match ins {
        Ok(r) => r.get("id"),
        Err(e) => {
            let _ = tx.rollback().await;
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
    };

    // Role sync (default author+curator to creator if none explicitly passed)
    let author_ids = match &payload.authors {
        Some(refs) => resolve_user_ids(pool, refs).await,
        None => vec![user.id],
    };
    let curator_ids = match &payload.curators {
        Some(refs) => resolve_user_ids(pool, refs).await,
        None => vec![user.id],
    };
    if let Err(e) = sync_user_join_table(&mut tx, "contest_authors", cid as i64, &author_ids).await
    {
        let _ = tx.rollback().await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if let Err(e) =
        sync_user_join_table(&mut tx, "contest_curators", cid as i64, &curator_ids).await
    {
        let _ = tx.rollback().await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    for (table, list_opt) in [
        ("contest_testers", &payload.testers),
        ("contest_private_users", &payload.private_users),
        ("contest_scoreboard_viewers", &payload.scoreboard_viewers),
        ("contest_excluded_ratings", &payload.excluded_ratings),
        ("contest_banned_users", &payload.banned_users),
    ] {
        if let Some(refs) = list_opt {
            let ids = resolve_user_ids(pool, refs).await;
            if let Err(e) = sync_user_join_table(&mut tx, table, cid as i64, &ids).await {
                let _ = tx.rollback().await;
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
        }
    }

    if let Some(ref judge_refs) = payload.banned_judges {
        let jids = resolve_judge_ids(pool, judge_refs).await;
        if let Err(e) = sync_banned_judges(&mut tx, cid as i64, &jids).await {
            let _ = tx.rollback().await;
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }

    if let Some(ref probs) = payload.problems
        && let Err((status, e)) = sync_contest_problems(&mut tx, pool, cid, user, probs).await
    {
        let _ = tx.rollback().await;
        return err_resp(status, e);
    }

    if let Some(ref anns) = payload.announcements
        && let Err(e) = sync_contest_announcements(&mut tx, cid as i64, user.id as i64, anns).await
    {
        let _ = tx.rollback().await;
        return bad_req(&e);
    }

    // Seed default bilingual translations for immediate convenience
    let _ = sqlx::query(
        r#"
        INSERT INTO judge_contesttranslation (contest_id, lang, name, description, rules)
        VALUES ($1, 'vi', $2, $3, ''), ($1, 'en', $2, $3, '')
        ON CONFLICT (contest_id, lang) DO NOTHING
        "#,
    )
    .bind(cid)
    .bind(name)
    .bind(&clean_description)
    .execute(&mut *tx)
    .await;

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    crate::utils::redis_cache::invalidate_contests_cache().await;
    crate::realtime::emit_contest_update(Some(&key), "created");

    let after_snap = super::audit_logs::snapshot_contest(pool, &key).await;
    let label = after_snap
        .as_ref()
        .and_then(|v| v.get("name").and_then(|n| n.as_str()))
        .filter(|s| !s.is_empty())
        .map(|n| format!("{} — {}", key, n))
        .unwrap_or_else(|| key.clone());
    crate::audit::record_admin_audit_best_effort(
        pool,
        crate::audit::AuditLogInput::for_actor(
            user,
            headers,
            "create",
            "contest",
            key.clone(),
            label,
            format!("Created contest {}", key),
        )
        .with_snapshots(None, after_snap, true),
    )
    .await;

    (
        success_status,
        Json(serde_json::json!({
            "status": "success",
            "message": "Contest created",
            "id": cid,
            "key": key,
        })),
    )
        .into_response()
}

/// `POST /api/v2/contests` & `POST /api/v2/contests/create` (permission/org-admin guarded user contest creation).
pub async fn create_user_contest(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<ContestFullPayload>,
) -> impl IntoResponse {
    let org_id = payload.organization_id.flatten();
    if let Some(oid) = org_id {
        if !is_org_admin_user(&pool, oid as i32, &user).await {
            return forbidden(
                "Organization administrator status required to create a contest under this organization.",
            );
        }
    } else if !user.is_superuser
        && user.admin_tier != "owner"
        && user.admin_tier != "super_admin"
        && !user.has_perm("edit_all_contest")
        && !user.has_perm("edit_own_contest")
    {
        return forbidden(
            "You need 'edit_own_contest' permission or organization administrator status to create a contest.",
        );
    }

    // Non-staff creators default public = false unless explicitly set; allow org admins cleanly
    create_contest_inner(
        &user,
        Some(&headers),
        &pool,
        payload,
        false,
        StatusCode::CREATED,
    )
    .await
}

async fn membership_changed(key: &str, cid: i32, uid: i32) {
    crate::utils::redis_cache::invalidate_scoreboard_cache(key).await;
    crate::realtime::spawn_emit(
        "contest_membership_changed",
        vec![format!("user:{uid}")],
        serde_json::json!({"contest_id":cid}),
    );
    crate::realtime::emit_contest_update(Some(key), "membership");
}

pub async fn active(pool: &PgPool, cid: i32, uid: i32) -> bool {
    sqlx::query_scalar("SELECT active_participant($1,$2)")
        .bind(cid)
        .bind(uid)
        .fetch_one(pool)
        .await
        .unwrap_or(false)
}

pub async fn leave_contest(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(ident): Path<String>,
) -> Response {
    let (resolved_cid, key) = match super::entity_lookup::resolve_contest_ident(&pool, &ident).await {
        Ok(Some(v)) => v,
        Ok(None) => return not_found("Contest registration not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let row=sqlx::query("SELECT c.id,c.key,r.left_at,r.is_virtual,r.spectate,r.is_disqualified FROM contests c JOIN contest_registrations r ON c.id=r.contest_id WHERE c.id=$1 AND c.deleted_at IS NULL AND r.user_id=$2 FOR UPDATE OF r FOR SHARE OF c")
    .bind(resolved_cid).bind(user.id).fetch_optional(&mut *tx).await;
    let r = match row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest registration not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cid: i32 = r.get("id");
    let changed = r.get::<Option<DateTime<Utc>>, _>("left_at").is_none();
    if changed && let Err(e)=sqlx::query("UPDATE contest_registrations SET left_at=clock_timestamp(),leave_count=leave_count+1 WHERE contest_id=$1 AND user_id=$2 AND left_at IS NULL")
 .bind(cid).bind(user.id).execute(&mut *tx).await {return err_resp(StatusCode::INTERNAL_SERVER_ERROR,e)}
    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if changed {
        membership_changed(&key, cid, user.id).await;
    }
    let payload = RegisterContestPayload {
        is_virtual: r.get("is_virtual"),
        spectate: r.get("spectate"),
        organization_id: None,
        access_code: None,
    };
    let can_rejoin = !r.get::<bool, _>("is_disqualified")
        && register_contest_impl(user, pool, key.clone(), payload, true)
            .await
            .status()
            .is_success();
    Json(serde_json::json!({"status":"success","data":{"contest_key":key,"is_registered":false,"has_left":true,"can_rejoin":can_rejoin}})).into_response()
}

async fn register_contest_impl(
    user: AuthUser,
    pool: PgPool,
    key: String,
    payload: RegisterContestPayload,
    check_only: bool,
) -> Response {
    if user.is_banned || (payload.is_virtual && payload.spectate) {
        return forbidden("Participation unavailable");
    }
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let crow = sqlx::query(
        r#"
        SELECT id, start_time, end_time, registration_start, registration_end,
               access_code, is_public, is_private, is_private_users,
               is_organization_private, organization_id::bigint AS organization_id, disallow_virtual
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL FOR SHARE
        "#,
    )
    .bind(&key)
    .fetch_optional(&mut *tx)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    if is_user_banned_from_contest(&pool, cid, user.id).await {
        return forbidden("You are banned from participating in this contest.");
    }

    let is_public: bool = c.get("is_public");
    let is_private: bool = c.get("is_private");
    let is_private_users: bool = c.get("is_private_users");
    let is_org_private: bool = c.get("is_organization_private");
    let org_id: Option<i64> = c.get("organization_id");
    let access_code: String = c.get("access_code");
    let disallow_virtual: bool = c.get("disallow_virtual");
    let start_time: DateTime<Utc> = c.get("start_time");
    let reg_start: Option<DateTime<Utc>> = c.get("registration_start");
    let reg_end: Option<DateTime<Utc>> = c.get("registration_end");

    if !can_user_view_contest(
        &pool,
        cid,
        is_public,
        is_private,
        is_private_users,
        is_org_private,
        org_id,
        &access_code,
        Some(&user),
        true,
    )
    .await
    {
        return forbidden("You do not have access permission for this contest.");
    }

    if let Some(lock_resp) =
        super::contest_lock::enforce_for_contest_id(&pool, Some(&user), cid).await
    {
        return lock_resp;
    }

    let is_staff_or_cur = is_contest_staff_or_curator(&pool, cid, &user).await;

    if !check_only && !access_code.is_empty() && !is_staff_or_cur {
        let provided = payload.access_code.as_deref().unwrap_or("").trim();
        if provided != access_code {
            return forbidden("Invalid contest access code.");
        }
    }

    let now = Utc::now();
    if !is_staff_or_cur {
        if !payload.is_virtual && !payload.spectate && now >= c.get::<DateTime<Utc>, _>("end_time")
        {
            return bad_req("Live participation has ended.");
        }
        if let Some(rs) = reg_start
            && now < rs
        {
            return bad_req("Contest registration has not opened yet.");
        }
        if let Some(re) = reg_end
            && now > re
        {
            return bad_req("Contest registration window has closed.");
        }
    }

    if payload.is_virtual {
        if disallow_virtual {
            return bad_req("Virtual participation is disabled for this contest.");
        }
        if now < start_time && !is_staff_or_cur {
            return bad_req("Virtual participation cannot start before the contest begins.");
        }
    }

    let part_org_id: Option<i64> = if let Some(req_oid) = payload.organization_id {
        if is_org_member_user(&pool, req_oid as i32, user.id).await {
            Some(req_oid)
        } else {
            return forbidden("You can only represent an organization you belong to.");
        }
    } else {
        org_id
    };

    if check_only {
        return StatusCode::OK.into_response();
    }
    let virtual_start = if payload.is_virtual { Some(now) } else { None };
    let participation_start = if payload.is_virtual || now >= start_time {
        now
    } else {
        start_time
    };

    let res = sqlx::query(
        r#"
        INSERT INTO contest_registrations
            (contest_id, user_id, is_virtual, spectate, virtual_start_time, participation_start_time, organization_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (contest_id, user_id) DO UPDATE SET
            left_at=NULL,
            last_rejoined_at=CASE WHEN contest_registrations.left_at IS NOT NULL THEN clock_timestamp() ELSE contest_registrations.last_rejoined_at END
        WHERE NOT contest_registrations.is_disqualified
          AND contest_registrations.spectate=EXCLUDED.spectate
          AND contest_registrations.is_virtual=EXCLUDED.is_virtual
        "#,
    )
    .bind(cid)
    .bind(user.id)
    .bind(payload.is_virtual)
    .bind(payload.spectate)
    .bind(virtual_start)
    .bind(participation_start)
    .bind(part_org_id)
    .execute(&mut *tx)
    .await;

    match res {
        Ok(res) => {
            if res.rows_affected() == 0 {
                return forbidden("Cannot change participation mode or rejoin while disqualified.");
            }
            if let Err(e) = tx.commit().await {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            membership_changed(&key, cid, user.id).await;
            Json(serde_json::json!({
                "status": "success",
                "message": if payload.spectate {
                    "Joined contest as spectator"
                } else if payload.is_virtual {
                    "Virtual participation started"
                } else {
                    "Successfully registered for contest"
                },
                "is_virtual": payload.is_virtual,
                "spectate": payload.spectate,
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v2/contest/{key}/register`
pub async fn register_contest(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<RegisterContestPayload>,
) -> impl IntoResponse {
    register_contest_impl(user, pool, key, payload, false).await
}

/// `POST /api/v2/contest/{key}/virtual`
pub async fn virtual_contest(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let mut inner =
        serde_json::from_slice::<RegisterContestPayload>(&body).unwrap_or(RegisterContestPayload {
            is_virtual: true,
            spectate: false,
            access_code: None,
            organization_id: None,
        });
    inner.is_virtual = true;
    inner.spectate = false;
    register_contest_impl(user, pool, key, inner, false).await
}

/// `POST /api/v2/contest/{key}/spectate`
pub async fn spectate_contest(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let mut inner =
        serde_json::from_slice::<RegisterContestPayload>(&body).unwrap_or(RegisterContestPayload {
            is_virtual: false,
            spectate: true,
            access_code: None,
            organization_id: None,
        });
    inner.is_virtual = false;
    inner.spectate = true;
    register_contest_impl(user, pool, key, inner, false).await
}

/// Builds the JSON scoreboard `data` object for a contest.
async fn build_scoreboard_data_json(
    pool: &PgPool,
    key: &str,
    contest_id: i32,
    viewer_id: Option<i32>,
    can_bypass: bool,
    format_override: Option<&str>,
) -> Result<serde_json::Value, sqlx::Error> {
    let sb = compute_contest_scoreboard(pool, contest_id, viewer_id, can_bypass, format_override)
        .await?;

    let problems_meta: Vec<_> = sb
        .problems
        .iter()
        .map(|p| {
            serde_json::json!({
                "problem_id": p.problem_id,
                "code": p.code,
                "name": p.name,
                "label": p.label,
                "points": p.max_points,
            })
        })
        .collect();

    let standings_json: Vec<_> = sb
        .standings
        .into_iter()
        .enumerate()
        .map(|(idx, s)| {
            serde_json::json!({
                "rank": idx + 1,
                "user": s.username,
                "username": s.username,
                "avatar_url": s.avatar_url,
                "org_short_name": s.org_short_name,
                "total_points": s.total_points,
                "total_score": s.total_points,
                "points": s.total_points,
                "solved_count": s.solved_count,
                "penalty": s.penalty,
                "rating_delta": s.rating_delta,
                "is_virtual": s.is_virtual,
                "is_disqualified": s.is_disqualified,
                "is_official": s.is_official,
                "problem_scores": s.cells,
                "problem": s.primary_problem,
                "verdict": s.primary_verdict,
                "submitted_at": s.last_submitted_at,
            })
        })
        .collect();

    Ok(serde_json::json!({
        "contest_key": key,
        "format": sb.effective_format,
        "format_name": sb.effective_format,
        "points_precision": sb.points_precision,
        "show_short_display": sb.show_short_display,
        "is_currently_frozen": sb.is_currently_frozen,
        "problems": problems_meta,
        "standings": standings_json,
    }))
}

/// `GET /api/v2/contest/{key}/scoreboard`
pub async fn get_contest_scoreboard(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    Query(params): Query<ScoreboardQuery>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, start_time, end_time, format, is_public, is_private, is_private_users, is_organization_private,
               organization_id::bigint AS organization_id, access_code, scoreboard_visibility,
               ranking_access_code, is_frozen, freeze_time, frozen_last_minutes, scoreboard_cache_duration
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    let start_time: DateTime<Utc> = c.get("start_time");
    let end_time: DateTime<Utc> = c.get("end_time");
    let contest_format: String = c.get("format");
    let is_public: bool = c.get("is_public");
    let is_private: bool = c.get("is_private");
    let is_private_users: bool = c.get("is_private_users");
    let is_org_private: bool = c.get("is_organization_private");
    let org_id: Option<i64> = c.get("organization_id");
    let access_code: String = c.get("access_code");
    let sb_vis: String = c.get("scoreboard_visibility");
    let ranking_code: String = c.get("ranking_access_code");
    let is_frozen_flag: bool = c.get("is_frozen");
    let freeze_time: Option<DateTime<Utc>> = c.get("freeze_time");
    let frozen_last_minutes: i32 = c.get("frozen_last_minutes");
    let sb_cache_dur: i32 = c.get("scoreboard_cache_duration");

    if !can_user_view_contest(
        &pool,
        cid,
        is_public,
        is_private,
        is_private_users,
        is_org_private,
        org_id,
        &access_code,
        auth_user.as_ref(),
        false,
    )
    .await
    {
        return forbidden("You do not have permission to view this contest scoreboard.");
    }

    let can_bypass = if let Some(ref u) = auth_user {
        can_user_edit_contest(&pool, cid, org_id, u).await
            || is_contest_role_member(&pool, cid, u.id).await
    } else {
        false
    };

    let is_sb_viewer = if let Some(ref u) = auth_user {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM contest_scoreboard_viewers WHERE contest_id = $1 AND user_id = $2)",
        )
        .bind(cid as i64)
        .bind(u.id as i64)
        .fetch_one(&pool)
        .await
        .unwrap_or(false)
    } else {
        false
    };

    if !ranking_code.is_empty() && !can_bypass && !is_sb_viewer {
        let provided = params.ranking_access_code.as_deref().unwrap_or("").trim();
        if provided != ranking_code {
            return forbidden("Valid ranking_access_code is required to view this scoreboard.");
        }
    }

    if !can_bypass && !is_sb_viewer {
        match sb_vis.as_str() {
            "users" => {
                return forbidden("Scoreboard is restricted to authorized scoreboard viewers.");
            }
            "contest" if Utc::now() < end_time => {
                let is_reg = if let Some(ref u) = auth_user {
                    sqlx::query_scalar::<_, bool>("SELECT active_participant($1,$2)")
                        .bind(cid)
                        .bind(u.id)
                        .fetch_one(&pool)
                        .await
                        .unwrap_or(false)
                } else {
                    false
                };
                if !is_reg {
                    return forbidden("Register for the contest to view the live scoreboard.");
                }
            }
            _ => {}
        }
    }

    let now = Utc::now();
    if now < start_time && !can_bypass && !is_sb_viewer {
        return Json(serde_json::json!({
            "status": "success",
            "data": {
                "format": contest_format,
                "problems": [],
                "standings": [],
                "is_currently_frozen": false,
            }
        }))
        .into_response();
    }

    let is_currently_frozen = now < end_time
        && ((frozen_last_minutes > 0
            && now >= end_time - chrono::Duration::minutes(frozen_last_minutes as i64))
            || is_frozen_flag
            || freeze_time.map(|ft| now >= ft).unwrap_or(false));
    let can_cache_shared = sb_vis == "public"
        && ranking_code.is_empty()
        && is_public
        && !is_private
        && !is_private_users
        && !is_org_private
        && access_code.is_empty()
        && !can_bypass
        && !is_currently_frozen;

    if can_cache_shared {
        let fmt_key = params.format.as_deref().unwrap_or("default").trim();
        let scope = if can_bypass { "bypass" } else { "std" };
        let sb_cache_key = format!(
            "{}{}:{}:{}:{cid}:{}",
            crate::utils::redis_cache::SCOREBOARD_CACHE_PREFIX,
            key,
            fmt_key,
            scope,
            super::shortnames::revision(&pool).await
        );
        let ttl_base = u64::try_from(sb_cache_dur).unwrap_or(0).max(5);
        let pool_ref = &pool;
        let key_ref = &key;
        let fmt_opt = params.format.as_deref();
        if let Some(cached_data) =
            crate::utils::redis_cache::coalesce_cached(&sb_cache_key, || async move {
                match build_scoreboard_data_json(pool_ref, key_ref, cid, None, can_bypass, fmt_opt)
                    .await
                {
                    Ok(data) => Some((data, ttl_base, 5)),
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to compute cached contest scoreboard");
                        None
                    }
                }
            })
            .await
        {
            return Json(serde_json::json!({
                "status": "success",
                "data": cached_data
            }))
            .into_response();
        }
    }

    match build_scoreboard_data_json(
        &pool,
        &key,
        cid,
        auth_user.as_ref().map(|u| u.id),
        can_bypass,
        params.format.as_deref(),
    )
    .await
    {
        Ok(data) => Json(serde_json::json!({
            "status": "success",
            "data": data
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `GET /api/v2/contest/{key}/statistics`: Per-problem AC counts, verdicts, and languages.
pub async fn get_contest_statistics(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, start_time, is_public, is_private, is_private_users, is_organization_private, organization_id::bigint AS organization_id, access_code
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    let start_time: DateTime<Utc> = c.get("start_time");
    let org_id: Option<i64> = c.get("organization_id");
    if !can_user_view_contest(
        &pool,
        cid,
        c.get("is_public"),
        c.get("is_private"),
        c.get("is_private_users"),
        c.get("is_organization_private"),
        org_id,
        &c.get::<String, _>("access_code"),
        auth_user.as_ref(),
        false,
    )
    .await
    {
        return forbidden("Contest statistics are restricted.");
    }

    let can_bypass = if let Some(ref u) = auth_user {
        can_user_edit_contest(&pool, cid, org_id, u).await
            || is_contest_role_member(&pool, cid, u.id).await
    } else {
        false
    };
    if Utc::now() < start_time && !can_bypass {
        return Json(serde_json::json!({
            "status": "success",
            "data": {
                "problems": [],
                "verdicts": [],
                "languages": [],
            }
        }))
        .into_response();
    }

    let prob_stats = sqlx::query(
        r#"
        SELECT p.code, p.name, cp.label, cp.letter,
               COUNT(s.id) AS total_submissions,
               COUNT(*) FILTER (WHERE s.verdict = 'AC' AND COALESCE(s.grading_phase, 'full') = 'full') AS ac_count,
               COUNT(DISTINCT s.user_id) FILTER (WHERE s.verdict = 'AC' AND COALESCE(s.grading_phase, 'full') = 'full') AS ac_users,
               COALESCE(AVG(s.points), 0.0) AS avg_points
        FROM contest_problems cp
        JOIN problems p ON p.id = cp.problem_id
        LEFT JOIN submissions s ON s.contest_id = cp.contest_id AND s.problem_id = cp.problem_id
        WHERE cp.contest_id = $1
        GROUP BY p.code, p.name, cp.label, cp.letter, cp.order_index, cp.problem_id
        ORDER BY cp.order_index ASC, cp.problem_id ASC
        "#,
    )
    .bind(cid)
    .fetch_all(&pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        let total: i64 = r.get("total_submissions");
        let ac: i64 = r.get("ac_count");
        let rate = if total > 0 {
            ((ac as f64 / total as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        let label: String = r.get("label");
        let letter: String = r.get("letter");
        serde_json::json!({
            "code": r.get::<String, _>("code"),
            "name": r.get::<String, _>("name"),
            "label": if label.trim().is_empty() { letter } else { label },
            "total_submissions": total,
            "ac_count": ac,
            "ac_users": r.get::<i64, _>("ac_users"),
            "ac_rate": rate,
            "avg_points": r.get::<f64, _>("avg_points"),
        })
    })
    .collect::<Vec<_>>();

    let verdict_rows = sqlx::query(
        "SELECT verdict, COUNT(*) AS cnt FROM submissions WHERE contest_id = $1 GROUP BY verdict ORDER BY cnt DESC",
    )
    .bind(cid)
    .fetch_all(&pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| serde_json::json!({ "verdict": r.get::<String, _>("verdict"), "count": r.get::<i64, _>("cnt") }))
    .collect::<Vec<_>>();

    let lang_rows = sqlx::query(
        "SELECT language, COUNT(*) AS cnt FROM submissions WHERE contest_id = $1 GROUP BY language ORDER BY cnt DESC",
    )
    .bind(cid)
    .fetch_all(&pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| serde_json::json!({ "language": r.get::<String, _>("language"), "count": r.get::<i64, _>("cnt") }))
    .collect::<Vec<_>>();

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "problems": prob_stats,
            "verdicts": verdict_rows,
            "languages": lang_rows,
        }
    }))
    .into_response()
}

/// `GET /api/v2/contest/{key}/submissions`: Submissions scoped to this contest.
pub async fn list_contest_submissions(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    Query(params): Query<ContestSubmissionsQuery>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, start_time, end_time, freeze_time, is_frozen, frozen_last_minutes,
               is_public, is_private, is_private_users, is_organization_private,
               organization_id::bigint AS organization_id, access_code, show_resource_usage
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    let start_time: DateTime<Utc> = c.get("start_time");
    let org_id: Option<i64> = c.get("organization_id");
    if !can_user_view_contest(
        &pool,
        cid,
        c.get("is_public"),
        c.get("is_private"),
        c.get("is_private_users"),
        c.get("is_organization_private"),
        org_id,
        &c.get::<String, _>("access_code"),
        auth_user.as_ref(),
        false,
    )
    .await
    {
        return forbidden("Contest submissions are restricted.");
    }

    let viewer_id = auth_user.as_ref().map(|u| u.id);
    let can_bypass = if let Some(ref u) = auth_user {
        can_user_edit_contest(&pool, cid, org_id, u).await
            || is_contest_role_member(&pool, cid, u.id).await
    } else {
        false
    };
    if !can_bypass && !active(&pool, cid, viewer_id.unwrap_or(-1)).await {
        let public = c.get::<bool, _>("is_public")
            && !c.get::<bool, _>("is_private")
            && !c.get::<bool, _>("is_private_users")
            && !c.get::<bool, _>("is_organization_private")
            && c.get::<String, _>("access_code").is_empty();
        if !public {
            return forbidden("Contest submissions are restricted.");
        }
    }
    let now = Utc::now();
    if now < start_time && !can_bypass {
        return Json(serde_json::json!({ "status": "success", "data": [] })).into_response();
    }

    let end_time: DateTime<Utc> = c.get("end_time");
    let frozen_last: i32 = c.get("frozen_last_minutes");
    let freeze_cutoff = if frozen_last > 0 {
        Some(end_time - chrono::Duration::minutes(frozen_last as i64))
    } else if c.get::<bool, _>("is_frozen") {
        c.get::<Option<DateTime<Utc>>, _>("freeze_time")
    } else {
        None
    };
    let show_res: bool = c.get("show_resource_usage");
    let (_page, limit, offset) = pagination_bounds(params.page, params.limit, 50, 200);

    let rows = sqlx::query(
        r#"
        SELECT s.id, s.public_id, s.user_id, u.username, p.code AS problem_code, p.points::double precision AS problem_points,
               s.language, s.verdict, s.points, s.max_points, s.case_points, s.case_total,
               s.total_cases, s.passed_cases, s.time_taken, s.memory_taken,
               s.grading_phase, s.pretest_passed, s.include_pretest_points, s.is_virtual,
               s.submitted_at
        FROM submissions s
        JOIN users u ON u.id = s.user_id
        JOIN problems p ON p.id = s.problem_id
        WHERE s.contest_id = $1 AND ($8 OR submission_scope(p.id,s.contest_id,$9::int))
          AND ($2::text IS NULL OR p.code = $2)
          AND ($3::text IS NULL OR u.username = $3)
          AND ($4::text IS NULL OR s.verdict = $4)
          AND ($5::text IS NULL OR s.language = $5)
        ORDER BY s.id DESC
        LIMIT $6 OFFSET $7
        "#,
    )
    .bind(cid)
    .bind(params.problem.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(params.user.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(params.verdict.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(params.language.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .bind(limit)
    .bind(offset).bind(can_bypass).bind(viewer_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let data: Vec<_> = rows
        .into_iter()
        .map(|s| {
            let sub_at: DateTime<Utc> = s.get("submitted_at");
            let uid: i32 = s.get("user_id");
            let masked = !can_bypass
                && viewer_id != Some(uid)
                && freeze_cutoff
                    .map(|cut| now < end_time && sub_at >= cut)
                    .unwrap_or(false);
            let prob_pts: f64 = s.get("problem_points");
            let sub_max: f64 = s.get("max_points");
            let max_pts = if masked {
                0.0
            } else if prob_pts > 0.0 {
                prob_pts
            } else if sub_max > 0.0 {
                sub_max
            } else {
                100.0
            };
            let public_id: String = s.get("public_id");
            let short_id = public_id.get(..7).unwrap_or(public_id.as_str()).to_string();
            serde_json::json!({
                "id": s.get::<i32, _>("id"),
                "public_id": public_id,
                "short_id": short_id,
                "username": s.get::<String, _>("username"),
                "problem": s.get::<String, _>("problem_code"),
                "problem_code": s.get::<String, _>("problem_code"),
                "language": s.get::<String, _>("language"),
                "verdict": if masked { "?".to_string() } else { s.get::<String, _>("verdict") },
                "grading_phase": s.get::<String, _>("grading_phase"),
                "pretest_passed": if masked { None } else { s.get::<Option<bool>, _>("pretest_passed") },
                "include_pretest_points": s.get::<bool, _>("include_pretest_points"),
                "is_virtual": s.get::<bool, _>("is_virtual"),
                "points": if masked { 0.0 } else { s.get::<f64, _>("points") },
                "max_points": max_pts,
                "case_points": if masked { 0.0 } else { s.get::<f64, _>("case_points") },
                "case_total": if masked { 0.0 } else { s.get::<f64, _>("case_total") },
                "total_cases": if masked { 0 } else { s.get::<i32, _>("total_cases") },
                "passed_cases": if masked { 0 } else { s.get::<i32, _>("passed_cases") },
                "time_taken": if show_res && !masked { Some(s.get::<f64, _>("time_taken")) } else { None },
                "memory_taken": if show_res && !masked { Some(s.get::<i32, _>("memory_taken")) } else { None },
                "submitted_at": sub_at,
                "frozen": masked,
            })
        })
        .collect();

    Json(serde_json::json!({ "status": "success", "data": data })).into_response()
}

/// `GET /api/v2/contest/{key}/clarifications`
pub async fn list_clarifications(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, is_public, is_private, is_private_users, is_organization_private, organization_id::bigint AS organization_id, access_code, use_clarifications
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cid: i32 = c.get("id");
    let org_id: Option<i64> = c.get("organization_id");

    if !can_user_view_contest(
        &pool,
        cid,
        c.get("is_public"),
        c.get("is_private"),
        c.get("is_private_users"),
        c.get("is_organization_private"),
        org_id,
        &c.get::<String, _>("access_code"),
        auth_user.as_ref(),
        false,
    )
    .await
    {
        return forbidden("Clarifications are restricted.");
    }

    let can_view_all = if let Some(ref u) = auth_user {
        can_user_edit_contest(&pool, cid, org_id, u).await
            || is_contest_role_member(&pool, cid, u.id).await
    } else {
        false
    };
    let viewer_id = auth_user.as_ref().map(|u| u.id as i64);

    if !can_view_all && !active(&pool, cid, viewer_id.unwrap_or(-1) as i32).await {
        return forbidden("Clarifications are restricted.");
    }
    let rows = sqlx::query(
        r#"
        SELECT cc.id, cc.question, cc.answer, cc.is_public, cc.created_at, cc.answered_at,
               u.username AS author, au.username AS answered_by, p.code AS problem_code
        FROM contest_clarifications cc
        JOIN users u ON u.id = cc.author_id
        LEFT JOIN users au ON au.id = cc.answered_by
        LEFT JOIN problems p ON p.id = cc.problem_id
        WHERE cc.contest_id = $1
          AND ($2::boolean = TRUE OR cc.is_public = TRUE OR ($3::bigint IS NOT NULL AND cc.author_id = $3))
        ORDER BY cc.created_at DESC, cc.id DESC
        "#,
    )
    .bind(cid as i64)
    .bind(can_view_all)
    .bind(viewer_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let data: Vec<_> = rows
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<i64, _>("id"),
                "problem_code": r.get::<Option<String>, _>("problem_code"),
                "author": r.get::<String, _>("author"),
                "question": r.get::<String, _>("question"),
                "answer": r.get::<Option<String>, _>("answer"),
                "answered_by": r.get::<Option<String>, _>("answered_by"),
                "is_public": r.get::<bool, _>("is_public"),
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
                "answered_at": r.get::<Option<DateTime<Utc>>, _>("answered_at"),
            })
        })
        .collect();

    Json(serde_json::json!({
        "status": "success",
        "use_clarifications": c.get::<bool, _>("use_clarifications"),
        "data": data,
    }))
    .into_response()
}

/// `POST /api/v2/contest/{key}/clarifications`
pub async fn create_clarification(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<CreateClarificationPayload>,
) -> impl IntoResponse {
    if user.is_muted || user.is_banned {
        return forbidden("Muted or banned users cannot submit clarifications.");
    }
    let question = payload.question.trim();
    if question.is_empty() || question.len() > 2000 {
        return bad_req("Clarification question must be between 1 and 2000 characters.");
    }

    let crow = sqlx::query(
        r#"
        SELECT id, use_clarifications, is_public, is_private, is_private_users, is_organization_private, organization_id::bigint AS organization_id, access_code
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cid: i32 = c.get("id");
    if !c.get::<bool, _>("use_clarifications") {
        return bad_req("Clarifications are disabled for this contest.");
    }
    if is_user_banned_from_contest(&pool, cid, user.id).await {
        return forbidden("You are banned from this contest.");
    }
    if !can_user_view_contest(
        &pool,
        cid,
        c.get("is_public"),
        c.get("is_private"),
        c.get("is_private_users"),
        c.get("is_organization_private"),
        c.get("organization_id"),
        &c.get::<String, _>("access_code"),
        Some(&user),
        false,
    )
    .await
    {
        return forbidden("Access denied.");
    }

    if !active(&pool, cid, user.id).await
        && !can_user_edit_contest(&pool, cid, c.get("organization_id"), &user).await
        && !is_contest_role_member(&pool, cid, user.id).await
    {
        return forbidden("Clarifications are restricted.");
    }
    let problem_id: Option<i64> = if let Some(ref pcode) = payload.problem_code {
        let pc = pcode.trim();
        if pc.is_empty() {
            None
        } else {
            sqlx::query_scalar::<_, i32>(
                "SELECT p.id FROM problems p JOIN contest_problems cp ON cp.problem_id = p.id WHERE cp.contest_id = $1 AND p.code = $2",
            )
            .bind(cid)
            .bind(pc)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .map(|id| id as i64)
        }
    } else {
        None
    };

    let clean_question = match crate::utils::sanitize::reject_and_sanitize_rich(question) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let res = sqlx::query(
        r#"
        INSERT INTO contest_clarifications (contest_id, problem_id, author_id, question, is_public)
        VALUES ($1, $2, $3, $4, FALSE)
        RETURNING id, created_at
        "#,
    )
    .bind(cid as i64)
    .bind(problem_id)
    .bind(user.id as i64)
    .bind(&clean_question)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(r) => {
            crate::realtime::emit_contest_update(Some(&key), "clarification_created");
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "id": r.get::<i64, _>("id"),
                    "created_at": r.get::<DateTime<Utc>, _>("created_at"),
                })),
            )
                .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v2/contest/{key}/clarifications/{id}/answer`
pub async fn answer_clarification(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((key, clar_id)): Path<(String, i64)>,
    crate::error::AppJson(payload): crate::error::AppJson<AnswerClarificationPayload>,
) -> impl IntoResponse {
    let answer = payload.answer.trim();
    if answer.is_empty() || answer.len() > 4000 {
        return bad_req("Clarification answer must be between 1 and 4000 characters.");
    }

    let crow = sqlx::query("SELECT id, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL")
        .bind(&key)
        .fetch_optional(&pool)
        .await;
    let (cid, org_id) = match crow {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<Option<i64>, _>("organization_id"),
        ),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !can_user_edit_contest(&pool, cid, org_id, &user).await {
        return forbidden("Only contest authors, curators, or staff may answer clarifications.");
    }

    let clean_answer = match crate::utils::sanitize::reject_and_sanitize_rich(answer) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let res = sqlx::query(
        r#"
        UPDATE contest_clarifications
        SET answer = $1,
            is_public = COALESCE($2, is_public),
            answered_by = $3,
            answered_at = NOW()
        WHERE id = $4 AND contest_id = $5
        "#,
    )
    .bind(&clean_answer)
    .bind(payload.is_public)
    .bind(user.id as i64)
    .bind(clar_id)
    .bind(cid as i64)
    .execute(&pool)
    .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => {
            crate::realtime::emit_contest_update(Some(&key), "clarification_answered");
            Json(serde_json::json!({ "status": "success", "message": "Clarification answered" }))
                .into_response()
        }
        Ok(_) => not_found("Clarification not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v2/contest/{key}/rate`
pub async fn rate_contest_public(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    if !is_contest_site_admin(&user) && !user.has_perm("contest_rating") {
        return forbidden("Permission 'contest_rating' required");
    }

    let crow = sqlx::query(
        "SELECT id, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL",
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let Some(c) = crow else {
        return not_found("Contest not found");
    };
    let contest_id: i32 = c.get("id");
    let org_id: Option<i64> = c.get("organization_id");
    if !is_contest_site_admin(&user)
        && !can_user_edit_contest(&pool, contest_id, org_id, &user).await
    {
        return forbidden("You do not have permission to rate this contest.");
    }

    match apply_rating_for_contest_id(&pool, contest_id, &key, user.id).await {
        Ok(count) => Json(serde_json::json!({
            "status": "success",
            "message": format!("Successfully recalculated ratings for contest {}", key),
            "participants_rated": count,
        }))
        .into_response(),
        Err(e) => bad_req(&e),
    }
}

// ---------------------------------------------------------------------------
// ADMIN / CURATOR ENDPOINTS (`/api/v2/admin/contests...`)
// ---------------------------------------------------------------------------

fn has_admin_contest_entry(user: &AuthUser) -> bool {
    is_contest_site_admin(user)
        || user.has_perm("edit_own_contest")
        || user.has_perm("clone_contest")
        || user.has_perm("contest_rating")
}

/// `GET /api/v2/admin/contests`: Admin list with search, month/year filter, soft-delete visibility, and counts.
pub async fn list_admin_contests(
    user: AuthUser,
    State(pool): State<PgPool>,
    Query(params): Query<AdminListContestsQuery>,
) -> impl IntoResponse {
    if !has_admin_contest_entry(&user) {
        return forbidden("Staff or contest management permission required.");
    }

    let include_deleted = matches!(
        params
            .include_deleted
            .as_deref()
            .map(str::to_lowercase)
            .as_deref(),
        Some("1") | Some("true") | Some("yes")
    );
    let can_see_all = user.is_superuser || user.is_staff || user.has_perm("edit_all_contest");
    let search_pattern = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like_pattern(s)));

    let rows = sqlx::query(
        r#"
        SELECT c.id, c.key, c.name, c.description, c.start_time, c.end_time,
               c.format, c.format_name, c.is_frozen, c.frozen_last_minutes,
               c.is_rated, c.is_public, c.is_private, c.is_private_users,
               c.is_organization_private, c.pinned, c.deleted_at,
               (SELECT COUNT(*) FROM contest_registrations cr WHERE active_participant(cr.contest_id,cr.user_id) AND cr.contest_id = c.id AND COALESCE(cr.spectate, FALSE) = FALSE) AS participant_count,
               (SELECT COUNT(*) FROM contest_problems cp WHERE cp.contest_id = c.id) AS problem_count
        FROM contests c
        WHERE ($1::boolean = TRUE OR c.deleted_at IS NULL)
          AND (
              $2::boolean = TRUE
              OR EXISTS(SELECT 1 FROM contest_authors ca WHERE ca.contest_id = c.id AND ca.user_id = $3)
              OR EXISTS(SELECT 1 FROM contest_curators cc WHERE cc.contest_id = c.id AND cc.user_id = $3)
          )
          AND ($4::text IS NULL OR c.key ILIKE $4 ESCAPE '\' OR c.name ILIKE $4 ESCAPE '\')
          AND ($5::int IS NULL OR EXTRACT(MONTH FROM c.start_time AT TIME ZONE 'UTC')::int = $5)
          AND ($6::int IS NULL OR EXTRACT(YEAR FROM c.start_time AT TIME ZONE 'UTC')::int = $6)
        ORDER BY c.deleted_at IS NOT NULL ASC, c.start_time DESC, c.id DESC
        LIMIT 300
        "#,
    )
    .bind(include_deleted)
    .bind(can_see_all)
    .bind(user.id as i64)
    .bind(search_pattern)
    .bind(params.month)
    .bind(params.year)
    .fetch_all(&pool)
    .await;

    match rows {
        Ok(list) => {
            let data: Vec<_> = list
                .into_iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.get::<i32, _>("id"),
                        "key": c.get::<String, _>("key"),
                        "name": c.get::<String, _>("name"),
                        "description": c.get::<String, _>("description"),
                        "start_time": c.get::<DateTime<Utc>, _>("start_time"),
                        "end_time": c.get::<DateTime<Utc>, _>("end_time"),
                        "format": c.get::<String, _>("format"),
                        "format_name": c.get::<String, _>("format_name"),
                        "is_frozen": c.get::<bool, _>("is_frozen"),
                        "frozen_last_minutes": c.get::<i32, _>("frozen_last_minutes"),
                        "is_rated": c.get::<bool, _>("is_rated"),
                        "is_public": c.get::<bool, _>("is_public"),
                        "is_private": c.get::<bool, _>("is_private"),
                        "is_private_users": c.get::<bool, _>("is_private_users"),
                        "is_organization_private": c.get::<bool, _>("is_organization_private"),
                        "pinned": c.get::<bool, _>("pinned"),
                        "deleted_at": c.get::<Option<DateTime<Utc>>, _>("deleted_at"),
                        "participant_count": c.get::<i64, _>("participant_count"),
                        "problem_count": c.get::<i64, _>("problem_count"),
                    })
                })
                .collect();
            Json(serde_json::json!({ "status": "success", "data": data })).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `GET /api/v2/admin/contests/{key}`: Full editor payload for a contest (roles, bans, problems, announcements, settings).
pub async fn get_admin_contest(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let row = sqlx::query(
        r#"
        SELECT id, contestid, key, name, description, summary, tags, start_time, end_time,
               registration_start, registration_end, contest_lock, locked_after, time_limit_seconds,
               format, format_name, format_config, is_frozen, frozen_last_minutes, points_precision,
               run_pretests_only, enable_pretests, auto_system_test,
               system_test_pretest_passed_only, count_pretest_points,
               system_test_status, system_test_started_at, system_test_finished_at,
               system_test_total, system_test_completed,
               show_resource_usage, use_clarifications, enable_team_formation,
               allow_list_participants, scoreboard_visibility, testcase_visibility, scoreboard_cache_duration,
               hide_problem_tags, hide_problem_authors, show_short_display,
               is_rated, use_rating_floor, rating_floor, rate_all, rate_exclude_after_window, rate_disqualified,
               is_public, is_private, is_private_users, is_organization_private, organization_id::bigint AS organization_id,
               is_official, official_ranking_csv, ranking_access_code, access_code,
               og_image, logo_override_image, pinned, disallow_common_name, max_team_size, disallow_virtual,
               anticheat_enabled, anticheat_auto_ban, anticheat_similarity_threshold,
               anticheat_flag_threshold, anticheat_ban_duration_minutes,
               COALESCE(lock_external_chat, TRUE) AS lock_external_chat,
               COALESCE(contest_chat_mode, 'clarification_only') AS contest_chat_mode,
               deleted_at
        FROM contests
        WHERE key = $1
        ORDER BY deleted_at IS NULL DESC, id DESC
        LIMIT 1
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let c = match row {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    let org_id: Option<i64> = c.get("organization_id");
    if !can_user_edit_contest(&pool, cid, org_id, &user).await {
        return forbidden("You do not have permission to edit this contest.");
    }

    let authors = fetch_usernames_for_join(&pool, "contest_authors", cid).await;
    let curators = fetch_usernames_for_join(&pool, "contest_curators", cid).await;
    let testers = fetch_usernames_for_join(&pool, "contest_testers", cid).await;
    let private_users = fetch_usernames_for_join(&pool, "contest_private_users", cid).await;
    let scoreboard_viewers =
        fetch_usernames_for_join(&pool, "contest_scoreboard_viewers", cid).await;
    let excluded_ratings = fetch_usernames_for_join(&pool, "contest_excluded_ratings", cid).await;
    let banned_users = fetch_usernames_for_join(&pool, "contest_banned_users", cid).await;

    let banned_judges = sqlx::query_scalar::<_, String>(
        "SELECT j.name FROM contest_banned_judges cbj JOIN judge_judge j ON j.id = cbj.judge_id WHERE cbj.contest_id = $1 ORDER BY j.name ASC",
    )
    .bind(cid as i64)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let problems: Vec<_> = sqlx::query(
        r#"
        SELECT cp.problem_id,p.uid, p.code, p.name, cp.letter, cp.label, cp.order_index,
               cp.points, cp.partial, cp.is_pretested, cp.max_submissions, cp.output_prefix_override
        FROM contest_problems cp
        JOIN problems p ON p.id = cp.problem_id
        WHERE cp.contest_id = $1
        ORDER BY cp.order_index ASC, cp.problem_id ASC
        "#,
    )
    .bind(cid)
    .fetch_all(&pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|p| {
        serde_json::json!({
            "problem_id": p.get::<i32, _>("problem_id"),"problem_uid":p.get::<String,_>("uid"),
            "code": p.get::<String, _>("code"),
            "name": p.get::<String, _>("name"),
            "letter": p.get::<String, _>("letter"),
            "label": p.get::<String, _>("label"),
            "order_index": p.get::<i32, _>("order_index"),
            "points": p.get::<f64, _>("points"),
            "partial": p.get::<bool, _>("partial"),
            "is_pretested": p.get::<bool, _>("is_pretested"),
            "max_submissions": p.get::<Option<i32>, _>("max_submissions"),
            "output_prefix_override": p.get::<i32, _>("output_prefix_override"),
        })
    })
    .collect();

    let announcements: Vec<_> = sqlx::query(
        r#"
        SELECT id, title, content, date
        FROM contest_announcements
        WHERE contest_id = $1
        ORDER BY date DESC, id DESC
        "#,
    )
    .bind(cid as i64)
    .fetch_all(&pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|a| {
        serde_json::json!({
            "id": a.get::<i64, _>("id"),
            "title": a.get::<String, _>("title"),
            "content": a.get::<String, _>("content"),
            "date": a.get::<DateTime<Utc>, _>("date"),
        })
    })
    .collect();

    let mut data_obj = serde_json::Map::new();
    data_obj.insert("id".into(), serde_json::json!(cid));
    data_obj.insert("contestid".into(), serde_json::json!(c.get::<String, _>("contestid")));
    data_obj.insert("key".into(), serde_json::json!(c.get::<String, _>("key")));
    data_obj.insert("name".into(), serde_json::json!(c.get::<String, _>("name")));
    data_obj.insert(
        "description".into(),
        serde_json::json!(c.get::<String, _>("description")),
    );
    data_obj.insert(
        "summary".into(),
        serde_json::json!(c.get::<String, _>("summary")),
    );
    data_obj.insert(
        "tags".into(),
        serde_json::json!(c.get::<Vec<String>, _>("tags")),
    );
    data_obj.insert(
        "start_time".into(),
        serde_json::json!(c.get::<DateTime<Utc>, _>("start_time")),
    );
    data_obj.insert(
        "end_time".into(),
        serde_json::json!(c.get::<DateTime<Utc>, _>("end_time")),
    );
    data_obj.insert(
        "registration_start".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("registration_start")),
    );
    data_obj.insert(
        "registration_end".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("registration_end")),
    );
    data_obj.insert(
        "contest_lock".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("contest_lock")),
    );
    data_obj.insert(
        "locked_after".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("locked_after")),
    );
    data_obj.insert(
        "time_limit_seconds".into(),
        serde_json::json!(c.get::<Option<f64>, _>("time_limit_seconds")),
    );
    data_obj.insert(
        "format".into(),
        serde_json::json!(c.get::<String, _>("format")),
    );
    data_obj.insert(
        "format_name".into(),
        serde_json::json!(c.get::<String, _>("format_name")),
    );
    data_obj.insert(
        "format_config".into(),
        c.get::<serde_json::Value, _>("format_config"),
    );
    data_obj.insert(
        "is_frozen".into(),
        serde_json::json!(c.get::<bool, _>("is_frozen")),
    );
    data_obj.insert(
        "frozen_last_minutes".into(),
        serde_json::json!(c.get::<i32, _>("frozen_last_minutes")),
    );
    data_obj.insert(
        "points_precision".into(),
        serde_json::json!(c.get::<i16, _>("points_precision")),
    );
    let effective_enable_pretests =
        c.get::<bool, _>("enable_pretests") || c.get::<bool, _>("run_pretests_only");
    data_obj.insert(
        "run_pretests_only".into(),
        serde_json::json!(effective_enable_pretests),
    );
    data_obj.insert(
        "enable_pretests".into(),
        serde_json::json!(effective_enable_pretests),
    );
    data_obj.insert(
        "auto_system_test".into(),
        serde_json::json!(c.get::<bool, _>("auto_system_test")),
    );
    data_obj.insert(
        "system_test_pretest_passed_only".into(),
        serde_json::json!(c.get::<bool, _>("system_test_pretest_passed_only")),
    );
    data_obj.insert(
        "count_pretest_points".into(),
        serde_json::json!(c.get::<bool, _>("count_pretest_points")),
    );
    data_obj.insert(
        "system_test_status".into(),
        serde_json::json!(c.get::<String, _>("system_test_status")),
    );
    data_obj.insert(
        "system_test_started_at".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("system_test_started_at")),
    );
    data_obj.insert(
        "system_test_finished_at".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("system_test_finished_at")),
    );
    data_obj.insert(
        "system_test_total".into(),
        serde_json::json!(c.get::<i32, _>("system_test_total")),
    );
    data_obj.insert(
        "system_test_completed".into(),
        serde_json::json!(c.get::<i32, _>("system_test_completed")),
    );
    data_obj.insert(
        "show_resource_usage".into(),
        serde_json::json!(c.get::<bool, _>("show_resource_usage")),
    );
    data_obj.insert(
        "use_clarifications".into(),
        serde_json::json!(c.get::<bool, _>("use_clarifications")),
    );
    data_obj.insert(
        "lock_external_chat".into(),
        serde_json::json!(c.get::<bool, _>("lock_external_chat")),
    );
    data_obj.insert(
        "contest_chat_mode".into(),
        serde_json::json!(c.get::<String, _>("contest_chat_mode")),
    );
    data_obj.insert(
        "enable_team_formation".into(),
        serde_json::json!(c.get::<bool, _>("enable_team_formation")),
    );
    data_obj.insert(
        "allow_list_participants".into(),
        serde_json::json!(c.get::<bool, _>("allow_list_participants")),
    );
    data_obj.insert(
        "scoreboard_visibility".into(),
        serde_json::json!(c.get::<String, _>("scoreboard_visibility")),
    );
    data_obj.insert(
        "testcase_visibility".into(),
        serde_json::json!(c.get::<String, _>("testcase_visibility")),
    );
    data_obj.insert(
        "scoreboard_cache_duration".into(),
        serde_json::json!(c.get::<i32, _>("scoreboard_cache_duration")),
    );
    data_obj.insert(
        "hide_problem_tags".into(),
        serde_json::json!(c.get::<bool, _>("hide_problem_tags")),
    );
    data_obj.insert(
        "hide_problem_authors".into(),
        serde_json::json!(c.get::<bool, _>("hide_problem_authors")),
    );
    data_obj.insert(
        "show_short_display".into(),
        serde_json::json!(c.get::<bool, _>("show_short_display")),
    );
    data_obj.insert(
        "is_rated".into(),
        serde_json::json!(c.get::<bool, _>("is_rated")),
    );
    data_obj.insert(
        "use_rating_floor".into(),
        serde_json::json!(c.get::<bool, _>("use_rating_floor")),
    );
    data_obj.insert(
        "rating_floor".into(),
        serde_json::json!(c.get::<Option<i32>, _>("rating_floor")),
    );
    data_obj.insert(
        "rate_all".into(),
        serde_json::json!(c.get::<bool, _>("rate_all")),
    );
    data_obj.insert(
        "rate_exclude_after_window".into(),
        serde_json::json!(c.get::<bool, _>("rate_exclude_after_window")),
    );
    data_obj.insert(
        "rate_disqualified".into(),
        serde_json::json!(c.get::<bool, _>("rate_disqualified")),
    );
    data_obj.insert(
        "is_public".into(),
        serde_json::json!(c.get::<bool, _>("is_public")),
    );
    data_obj.insert(
        "is_private".into(),
        serde_json::json!(c.get::<bool, _>("is_private")),
    );
    data_obj.insert(
        "is_private_users".into(),
        serde_json::json!(c.get::<bool, _>("is_private_users")),
    );
    data_obj.insert(
        "is_organization_private".into(),
        serde_json::json!(c.get::<bool, _>("is_organization_private")),
    );
    data_obj.insert("organization_id".into(), serde_json::json!(org_id));
    data_obj.insert(
        "is_official".into(),
        serde_json::json!(c.get::<bool, _>("is_official")),
    );
    data_obj.insert(
        "official_ranking_csv".into(),
        serde_json::json!(c.get::<String, _>("official_ranking_csv")),
    );
    data_obj.insert(
        "ranking_access_code".into(),
        serde_json::json!(c.get::<String, _>("ranking_access_code")),
    );
    data_obj.insert(
        "access_code".into(),
        serde_json::json!(c.get::<String, _>("access_code")),
    );
    data_obj.insert(
        "og_image".into(),
        serde_json::json!(c.get::<String, _>("og_image")),
    );
    data_obj.insert(
        "logo_override_image".into(),
        serde_json::json!(c.get::<String, _>("logo_override_image")),
    );
    data_obj.insert(
        "pinned".into(),
        serde_json::json!(c.get::<bool, _>("pinned")),
    );
    data_obj.insert(
        "disallow_common_name".into(),
        serde_json::json!(c.get::<bool, _>("disallow_common_name")),
    );
    data_obj.insert(
        "max_team_size".into(),
        serde_json::json!(c.get::<Option<i32>, _>("max_team_size")),
    );
    data_obj.insert(
        "disallow_virtual".into(),
        serde_json::json!(c.get::<bool, _>("disallow_virtual")),
    );
    data_obj.insert(
        "anticheat_enabled".into(),
        serde_json::json!(c.get::<bool, _>("anticheat_enabled")),
    );
    data_obj.insert(
        "anticheat_auto_ban".into(),
        serde_json::json!(c.get::<bool, _>("anticheat_auto_ban")),
    );
    data_obj.insert(
        "anticheat_similarity_threshold".into(),
        serde_json::json!(c.get::<f64, _>("anticheat_similarity_threshold")),
    );
    data_obj.insert(
        "anticheat_flag_threshold".into(),
        serde_json::json!(c.get::<i32, _>("anticheat_flag_threshold")),
    );
    data_obj.insert(
        "anticheat_ban_duration_minutes".into(),
        serde_json::json!(c.get::<i32, _>("anticheat_ban_duration_minutes")),
    );
    data_obj.insert(
        "deleted_at".into(),
        serde_json::json!(c.get::<Option<DateTime<Utc>>, _>("deleted_at")),
    );
    data_obj.insert("authors".into(), serde_json::json!(authors));
    data_obj.insert("curators".into(), serde_json::json!(curators));
    data_obj.insert("testers".into(), serde_json::json!(testers));
    data_obj.insert("private_users".into(), serde_json::json!(private_users));
    data_obj.insert(
        "scoreboard_viewers".into(),
        serde_json::json!(scoreboard_viewers),
    );
    data_obj.insert(
        "excluded_ratings".into(),
        serde_json::json!(excluded_ratings),
    );
    data_obj.insert("banned_users".into(), serde_json::json!(banned_users));
    data_obj.insert("banned_judges".into(), serde_json::json!(banned_judges));
    data_obj.insert("problems".into(), serde_json::json!(problems));
    data_obj.insert("announcements".into(), serde_json::json!(announcements));

    Json(serde_json::json!({
        "status": "success",
        "data": serde_json::Value::Object(data_obj),
    }))
    .into_response()
}

/// `POST /api/v2/admin/contests`
pub async fn create_admin_contest(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    crate::error::AppJson(payload): crate::error::AppJson<ContestFullPayload>,
) -> impl IntoResponse {
    if !has_admin_contest_entry(&user) {
        return forbidden("Staff or contest management permission required.");
    }
    create_contest_inner(&user, Some(&headers), &pool, payload, false, StatusCode::OK).await
}

/// `PUT /api/v2/admin/contests/{key}`
pub async fn update_admin_contest(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<ContestFullPayload>,
) -> impl IntoResponse {
    let existing = sqlx::query(
        r#"
        SELECT id, start_time, end_time, organization_id::bigint AS organization_id
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let (cid, cur_start, cur_end, cur_org_id) = match existing {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<DateTime<Utc>, _>("start_time"),
            r.get::<DateTime<Utc>, _>("end_time"),
            r.get::<Option<i64>, _>("organization_id"),
        ),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !can_user_edit_contest(&pool, cid, cur_org_id, &user).await {
        return forbidden("You do not have permission to edit this contest.");
    }
    let before_snap = super::audit_logs::snapshot_contest(&pool, &key).await;
    if let Some(Some(new_oid)) = payload.organization_id
        && !is_org_admin_user(&pool, new_oid as i32, &user).await
    {
        return forbidden(
            "Organization administrator privileges required to assign contest to this organization.",
        );
    }

    let new_key = if let Some(ref k) = payload.key {
        match validate_contest_key(k) {
            Ok(v) => Some(v),
            Err(e) => return bad_req(e),
        }
    } else {
        None
    };

    if super::shortnames::stale(
        &pool,
        "contests",
        &key,
        new_key.as_deref().unwrap_or(&key),
        cid,
        payload.expected_id,
    )
    .await
    {
        return StatusCode::CONFLICT.into_response();
    }
    let new_start = match payload
        .start_time
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => match parse_required_dt(s, "start_time") {
            Ok(dt) => Some(dt),
            Err(e) => return bad_req(&e),
        },
        None => None,
    };
    let new_end = match payload.end_time.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(s) => match parse_required_dt(s, "end_time") {
            Ok(dt) => Some(dt),
            Err(e) => return bad_req(&e),
        },
        None => None,
    };
    if new_end.unwrap_or(cur_end) <= new_start.unwrap_or(cur_start) {
        return bad_req("Contest end_time must be strictly after start_time.");
    }

    let reg_start_patch =
        match parse_optional_dt_patch(&payload.registration_start, "registration_start") {
            Ok(p) => p,
            Err(e) => return bad_req(&e),
        };
    let reg_end_patch = match parse_optional_dt_patch(&payload.registration_end, "registration_end")
    {
        Ok(p) => p,
        Err(e) => return bad_req(&e),
    };
    let lock_patch = match parse_optional_dt_patch(&payload.contest_lock, "contest_lock") {
        Ok(p) => p,
        Err(e) => return bad_req(&e),
    };
    let locked_after_patch = match parse_optional_dt_patch(&payload.locked_after, "locked_after") {
        Ok(p) => p,
        Err(e) => return bad_req(&e),
    };

    let format_name = if let Some(raw) = payload.format_name.as_ref().or(payload.format.as_ref()) {
        match normalize_format_name(Some(raw)) {
            Ok(f) => Some(f),
            Err(e) => return bad_req(e),
        }
    } else {
        None
    };
    let legacy_format = format_name.as_ref().map(|f| {
        if f == "default" {
            "tyyoj".to_string()
        } else {
            truncate_str(f, 20)
        }
    });

    let format_config = if payload.format_config.is_some() {
        match parse_format_config(payload.format_config.as_ref()) {
            Ok(v) => Some(v),
            Err(e) => return bad_req(&e),
        }
    } else {
        None
    };

    let scoreboard_visibility = if let Some(ref sv) = payload.scoreboard_visibility {
        match validate_scoreboard_visibility(Some(sv)) {
            Ok(v) => Some(v),
            Err(e) => return bad_req(e),
        }
    } else {
        None
    };
    let testcase_visibility = if let Some(ref tv) = payload.testcase_visibility {
        match validate_contest_testcase_visibility(Some(tv)) {
            Ok(v) => Some(v),
            Err(e) => return bad_req(e),
        }
    } else {
        None
    };

    let og_image = if let Some(ref u) = payload.og_image {
        match validate_contest_image_url(u, "og_image").await {
            Ok(cleaned) => Some(cleaned),
            Err(e) => return bad_req(&e),
        }
    } else {
        None
    };
    let logo_override_image = if let Some(ref u) = payload.logo_override_image {
        match validate_contest_image_url(u, "logo_override_image").await {
            Ok(cleaned) => Some(cleaned),
            Err(e) => return bad_req(&e),
        }
    } else {
        None
    };

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let tags_cleaned = payload.tags.map(clean_string_list);

    if let Some(ref nm) = payload.name
        && let Err(err) = crate::utils::sanitize::reject_script_injection(nm)
    {
        let _ = tx.rollback().await;
        return err.into_response();
    }
    if let Some(ref d) = payload.description
        && let Err(err) = crate::utils::sanitize::reject_script_injection(d)
    {
        let _ = tx.rollback().await;
        return err.into_response();
    }
    if let Some(ref s) = payload.summary
        && let Err(err) = crate::utils::sanitize::reject_script_injection(s)
    {
        let _ = tx.rollback().await;
        return err.into_response();
    }
    let clean_description = payload
        .description
        .as_deref()
        .map(crate::utils::sanitize::sanitize_rich_text);
    let clean_summary = payload
        .summary
        .as_deref()
        .map(|s| crate::utils::sanitize::sanitize_rich_text(&truncate_str(s.trim(), 2000)));
    let next_enable_pretests = payload.enable_pretests.or(payload.run_pretests_only);
    let next_contest_chat_mode = match payload.contest_chat_mode.as_deref() {
        Some(raw) => match tyyoj_shared::ContestChatMode::from_str_opt(raw) {
            Some(m) => Some(m.as_str().to_string()),
            None => return bad_req("contest_chat_mode must be 'clarification_only' or 'open'"),
        },
        None => None,
    };

    if !matches!(
        sqlx::query(
            "SELECT id FROM contests WHERE id=$1 AND key=$2 AND deleted_at IS NULL FOR UPDATE"
        )
        .bind(cid)
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await,
        Ok(Some(_))
    ) {
        return StatusCode::CONFLICT.into_response();
    }
    let upd = sqlx::query(
        r#"
        UPDATE contests
        SET key = COALESCE($2, key),
            name = COALESCE(NULLIF(TRIM($3), ''), name),
            description = COALESCE($4, description),
            summary = COALESCE($5, summary),
            tags = COALESCE($6, tags),
            start_time = COALESCE($7, start_time),
            end_time = COALESCE($8, end_time),
            format = COALESCE($9, format),
            format_name = COALESCE($10, format_name),
            format_config = COALESCE($11, format_config),
            is_frozen = COALESCE($12, is_frozen),
            frozen_last_minutes = COALESCE($13, frozen_last_minutes),
            points_precision = COALESCE($14, points_precision),
            run_pretests_only = COALESCE($15, run_pretests_only),
            enable_pretests = COALESCE($49, enable_pretests),
            auto_system_test = COALESCE($50, auto_system_test),
            system_test_pretest_passed_only = COALESCE($51, system_test_pretest_passed_only),
            count_pretest_points = COALESCE($52, count_pretest_points),
            show_resource_usage = COALESCE($16, show_resource_usage),
            use_clarifications = COALESCE($17, use_clarifications),
            enable_team_formation = COALESCE($18, enable_team_formation),
            allow_list_participants = COALESCE($19, allow_list_participants),
            scoreboard_visibility = COALESCE($20, scoreboard_visibility),
            scoreboard_cache_duration = COALESCE($21, scoreboard_cache_duration),
            hide_problem_tags = COALESCE($22, hide_problem_tags),
            hide_problem_authors = COALESCE($23, hide_problem_authors),
            show_short_display = COALESCE($24, show_short_display),
            is_rated = COALESCE($25, is_rated),
            use_rating_floor = COALESCE($26, use_rating_floor),
            rate_all = COALESCE($27, rate_all),
            rate_exclude_after_window = COALESCE($28, rate_exclude_after_window),
            rate_disqualified = COALESCE($29, rate_disqualified),
            is_public = COALESCE($30, is_public),
            is_private = COALESCE($31, is_private),
            is_private_users = COALESCE($32, is_private_users),
            is_organization_private = COALESCE($33, is_organization_private),
            is_official = COALESCE($34, is_official),
            official_ranking_csv = COALESCE($35, official_ranking_csv),
            ranking_access_code = COALESCE($36, ranking_access_code),
            access_code = COALESCE($37, access_code),
            og_image = COALESCE($38, og_image),
            logo_override_image = COALESCE($39, logo_override_image),
            pinned = COALESCE($40, pinned),
            disallow_common_name = COALESCE($41, disallow_common_name),
            disallow_virtual = COALESCE($42, disallow_virtual),
            anticheat_enabled = COALESCE($43, anticheat_enabled),
            anticheat_auto_ban = COALESCE($44, anticheat_auto_ban),
            anticheat_similarity_threshold = COALESCE($45, anticheat_similarity_threshold),
            anticheat_flag_threshold = COALESCE($46, anticheat_flag_threshold),
            anticheat_ban_duration_minutes = COALESCE($47, anticheat_ban_duration_minutes),
            testcase_visibility = COALESCE($48, testcase_visibility),
            lock_external_chat = COALESCE($53, lock_external_chat),
            contest_chat_mode = COALESCE($54, contest_chat_mode),
            updated_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(cid)
    .bind(&new_key)
    .bind(payload.name.as_deref())
    .bind(clean_description.as_deref())
    .bind(clean_summary.as_deref())
    .bind(tags_cleaned.as_deref())
    .bind(new_start)
    .bind(new_end)
    .bind(legacy_format.as_deref())
    .bind(format_name.as_deref())
    .bind(format_config.as_ref())
    .bind(payload.is_frozen)
    .bind(payload.frozen_last_minutes.map(|v| v.max(0)))
    .bind(payload.points_precision.map(|v| v.clamp(0, 6)))
    .bind(next_enable_pretests)
    .bind(payload.show_resource_usage)
    .bind(payload.use_clarifications)
    .bind(payload.enable_team_formation)
    .bind(payload.allow_list_participants)
    .bind(scoreboard_visibility.as_deref())
    .bind(payload.scoreboard_cache_duration.map(|v| v.max(0)))
    .bind(payload.hide_problem_tags)
    .bind(payload.hide_problem_authors)
    .bind(payload.show_short_display)
    .bind(payload.is_rated)
    .bind(payload.use_rating_floor)
    .bind(payload.rate_all)
    .bind(payload.rate_exclude_after_window)
    .bind(payload.rate_disqualified)
    .bind(payload.is_public)
    .bind(payload.is_private)
    .bind(payload.is_private_users)
    .bind(payload.is_organization_private)
    .bind(payload.is_official)
    .bind(payload.official_ranking_csv.as_deref())
    .bind(
        payload
            .ranking_access_code
            .as_deref()
            .map(|s| truncate_str(s.trim(), 64)),
    )
    .bind(
        payload
            .access_code
            .as_deref()
            .map(|s| truncate_str(s.trim(), 64)),
    )
    .bind(og_image.as_deref())
    .bind(logo_override_image.as_deref())
    .bind(payload.pinned)
    .bind(payload.disallow_common_name)
    .bind(payload.disallow_virtual)
    .bind(payload.anticheat_enabled)
    .bind(payload.anticheat_auto_ban)
    .bind(
        payload
            .anticheat_similarity_threshold
            .filter(|v| v.is_finite())
            .map(clamp_similarity_threshold),
    )
    .bind(payload.anticheat_flag_threshold.map(|v| v.clamp(1, 100)))
    .bind(
        payload
            .anticheat_ban_duration_minutes
            .map(|v| v.clamp(1, 43200)),
    )
    .bind(testcase_visibility.as_deref())
    .bind(next_enable_pretests)
    .bind(payload.auto_system_test)
    .bind(payload.system_test_pretest_passed_only)
    .bind(payload.count_pretest_points)
    .bind(payload.lock_external_chat)
    .bind(next_contest_chat_mode.as_deref())
    .execute(&mut *tx)
    .await;

    if let Err(e) = upd {
        if e.as_database_error()
            .is_some_and(|d| d.is_unique_violation())
        {
            return StatusCode::CONFLICT.into_response();
        }
        let _ = tx.rollback().await;
        return err_resp(StatusCode::BAD_REQUEST, e);
    }

    // Apply explicit nullable column patches cleanly when key present in JSON
    if let Some(v) = reg_start_patch {
        let _ = sqlx::query("UPDATE contests SET registration_start = $2 WHERE id = $1")
            .bind(cid)
            .bind(v)
            .execute(&mut *tx)
            .await;
    }
    if let Some(v) = reg_end_patch {
        let _ = sqlx::query("UPDATE contests SET registration_end = $2 WHERE id = $1")
            .bind(cid)
            .bind(v)
            .execute(&mut *tx)
            .await;
    }
    if let Some(v) = lock_patch {
        let _ = sqlx::query("UPDATE contests SET contest_lock = $2 WHERE id = $1")
            .bind(cid)
            .bind(v)
            .execute(&mut *tx)
            .await;
    }
    if let Some(v) = locked_after_patch {
        let _ = sqlx::query("UPDATE contests SET locked_after = $2 WHERE id = $1")
            .bind(cid)
            .bind(v)
            .execute(&mut *tx)
            .await;
    }
    if let Some(v) = payload.time_limit_seconds {
        let val = v.filter(|x| *x > 0.0);
        let _ = sqlx::query("UPDATE contests SET time_limit_seconds = $2 WHERE id = $1")
            .bind(cid)
            .bind(val)
            .execute(&mut *tx)
            .await;
    }
    if let Some(v) = payload.rating_floor {
        let _ = sqlx::query("UPDATE contests SET rating_floor = $2 WHERE id = $1")
            .bind(cid)
            .bind(v)
            .execute(&mut *tx)
            .await;
    }
    if let Some(v) = payload.max_team_size {
        let val = v.filter(|x| *x >= 1);
        let _ = sqlx::query("UPDATE contests SET max_team_size = $2 WHERE id = $1")
            .bind(cid)
            .bind(val)
            .execute(&mut *tx)
            .await;
    }
    if let Some(v) = payload.organization_id {
        let _ = sqlx::query("UPDATE contests SET organization_id = $2 WHERE id = $1")
            .bind(cid)
            .bind(v)
            .execute(&mut *tx)
            .await;
    }

    for (table, list_opt) in [
        ("contest_authors", &payload.authors),
        ("contest_curators", &payload.curators),
        ("contest_testers", &payload.testers),
        ("contest_private_users", &payload.private_users),
        ("contest_scoreboard_viewers", &payload.scoreboard_viewers),
        ("contest_excluded_ratings", &payload.excluded_ratings),
        ("contest_banned_users", &payload.banned_users),
    ] {
        if let Some(refs) = list_opt {
            let ids = resolve_user_ids(&pool, refs).await;
            if let Err(e) = sync_user_join_table(&mut tx, table, cid as i64, &ids).await {
                let _ = tx.rollback().await;
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
        }
    }

    if let Some(ref judge_refs) = payload.banned_judges {
        let jids = resolve_judge_ids(&pool, judge_refs).await;
        if let Err(e) = sync_banned_judges(&mut tx, cid as i64, &jids).await {
            let _ = tx.rollback().await;
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
        }
    }

    if let Some(ref probs) = payload.problems
        && let Err((status, e)) = sync_contest_problems(&mut tx, &pool, cid, &user, probs).await
    {
        let _ = tx.rollback().await;
        return err_resp(status, e);
    }

    if let Some(ref anns) = payload.announcements
        && let Err(e) = sync_contest_announcements(&mut tx, cid as i64, user.id as i64, anns).await
    {
        let _ = tx.rollback().await;
        return bad_req(&e);
    }

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    let final_key = new_key.unwrap_or_else(|| key.clone());
    super::shortnames::changed("contest", cid, &key, &final_key).await;
    crate::utils::redis_cache::invalidate_contests_cache().await;
    crate::realtime::emit_contest_update(Some(&final_key), "updated");

    let after_snap = super::audit_logs::snapshot_contest(&pool, &final_key).await;
    let label = after_snap
        .as_ref()
        .and_then(|v| v.get("name").and_then(|n| n.as_str()))
        .filter(|s| !s.is_empty())
        .map(|n| format!("{} — {}", final_key, n))
        .unwrap_or_else(|| final_key.clone());
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "update",
            "contest",
            final_key.clone(),
            label,
            format!("Updated contest {}", final_key),
        )
        .with_snapshots(before_snap, after_snap, true),
    )
    .await;

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Contest {} updated", final_key),
        "key": final_key,
    }))
    .into_response()
}

/// `DELETE /api/v2/admin/contests/{key}` (soft-delete by default; `?hard=true` permanently deletes).
pub async fn delete_admin_contest(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    Query(q): Query<DeleteContestQuery>,
) -> impl IntoResponse {
    let crow = sqlx::query("SELECT id, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL")
        .bind(&key)
        .fetch_optional(&pool)
        .await;
    let (cid, org_id) = match crow {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<Option<i64>, _>("organization_id"),
        ),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !can_user_edit_contest(&pool, cid, org_id, &user).await {
        return forbidden("You do not have permission to delete this contest.");
    }

    let before_snap = super::audit_logs::snapshot_contest(&pool, &key).await;
    let is_hard = q.hard.unwrap_or(false);
    let res = if is_hard {
        sqlx::query("DELETE FROM contests WHERE id = $1")
            .bind(cid)
            .execute(&pool)
            .await
    } else {
        sqlx::query("UPDATE contests SET deleted_at = NOW(), updated_at = NOW() WHERE id = $1")
            .bind(cid)
            .execute(&pool)
            .await
    };

    match res {
        Ok(r) if r.rows_affected() > 0 => {
            crate::realtime::emit_contest_update(Some(&key), "deleted");
            let after_snap = if is_hard {
                None
            } else {
                super::audit_logs::snapshot_contest(&pool, &key).await
            };
            let label = before_snap
                .as_ref()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .filter(|s| !s.is_empty())
                .map(|n| format!("{} — {}", key, n))
                .unwrap_or_else(|| key.clone());
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "delete",
                    "contest",
                    key.clone(),
                    label,
                    if is_hard {
                        format!("Permanently deleted contest {}", key)
                    } else {
                        format!("Soft-deleted contest {}", key)
                    },
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            Json(serde_json::json!({
                "status": "success",
                "message": format!("Contest {} deleted", key)
            }))
            .into_response()
        }
        Ok(_) => not_found("Contest not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v2/admin/contests/recover`: Restore soft-deleted contests (`deleted_at = NULL`).
pub async fn recover_admin_contests(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    if !user.is_staff && !user.is_superuser && !user.has_perm("edit_all_contest") {
        return forbidden(
            "Staff or edit_all_contest permission required to recover deleted contests.",
        );
    }

    let p = serde_json::from_slice::<RecoverContestsPayload>(&body).ok();
    let keys_filter = p
        .as_ref()
        .and_then(|v| v.keys.clone())
        .filter(|v| !v.is_empty());
    let ids_filter = p
        .as_ref()
        .and_then(|v| v.ids.clone())
        .filter(|v| !v.is_empty());

    let deleted_rows = sqlx::query(
        r#"
        SELECT id, key
        FROM contests
        WHERE deleted_at IS NOT NULL
          AND ($1::text[] IS NULL OR key = ANY($1))
          AND ($2::int[] IS NULL OR id = ANY($2))
        ORDER BY deleted_at DESC
        "#,
    )
    .bind(keys_filter.as_deref())
    .bind(ids_filter.as_deref())
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let mut recovered = Vec::new();
    for r in deleted_rows {
        let id: i32 = r.get("id");
        let k: String = r.get("key");
        let conflict: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM contests WHERE key = $1 AND deleted_at IS NULL)",
        )
        .bind(&k)
        .fetch_one(&pool)
        .await
        .unwrap_or(false);

        let restored_key = if conflict {
            truncate_str(&format!("{}_rec_{}", k, id), 50)
        } else {
            k.clone()
        };

        let before_snap = super::audit_logs::snapshot_contest(&pool, &k).await;
        if sqlx::query(
            "UPDATE contests SET key = $2, deleted_at = NULL, updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .bind(&restored_key)
        .execute(&pool)
        .await
        .is_ok()
        {
            let after_snap = super::audit_logs::snapshot_contest(&pool, &restored_key).await;
            let label = after_snap
                .as_ref()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .filter(|s| !s.is_empty())
                .map(|n| format!("{} — {}", restored_key, n))
                .unwrap_or_else(|| restored_key.clone());
            crate::audit::record_admin_audit_best_effort(
                &pool,
                crate::audit::AuditLogInput::for_actor(
                    &user,
                    Some(&headers),
                    "update",
                    "contest",
                    restored_key.clone(),
                    label,
                    format!("Recovered deleted contest {}", restored_key),
                )
                .with_snapshots(before_snap, after_snap, true),
            )
            .await;
            recovered.push(restored_key);
        }
    }

    crate::realtime::emit_contest_update(None, "recovered");

    Json(serde_json::json!({
        "status": "success",
        "recovered_count": recovered.len(),
        "recovered_keys": recovered,
    }))
    .into_response()
}

/// `POST /api/v2/admin/contests/rate-all`: Recalculate Elo ratings across all ended, rated, active contests in order.
pub async fn rate_all_contests(user: AuthUser, State(pool): State<PgPool>) -> impl IntoResponse {
    if !user.has_perm("contest_rating") && !is_contest_site_admin(&user) {
        return forbidden("Permission 'contest_rating' required.");
    }

    let rows = sqlx::query(
        "SELECT id, key FROM contests WHERE deleted_at IS NULL AND is_rated = TRUE AND end_time <= NOW() ORDER BY end_time ASC, id ASC",
    )
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let mut rated_contests = 0usize;
    for r in rows {
        let cid: i32 = r.get("id");
        let ckey: String = r.get("key");
        if apply_rating_for_contest_id(&pool, cid, &ckey, user.id)
            .await
            .is_ok()
        {
            rated_contests += 1;
        }
    }

    Json(serde_json::json!({
        "status": "success",
        "message": format!("Recalculated ratings across {} ratable contests", rated_contests),
        "contests_rated": rated_contests,
    }))
    .into_response()
}

/// `POST /api/v2/admin/contests/{key}/clone`: Duplicate contest metadata, translations, and problem set under a new key.
pub async fn clone_contest(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, name, is_public, is_private, is_private_users, is_organization_private,
               organization_id::bigint AS organization_id, access_code
        FROM contests WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;
    let (src_id, src_name, is_pub, is_priv, is_priv_u, is_org_priv, org_id, acc_code) = match crow {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<String, _>("name"),
            r.get::<bool, _>("is_public"),
            r.get::<bool, _>("is_private"),
            r.get::<bool, _>("is_private_users"),
            r.get::<bool, _>("is_organization_private"),
            r.get::<Option<i64>, _>("organization_id"),
            r.get::<String, _>("access_code"),
        ),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let can_view = can_user_view_contest(
        &pool,
        src_id,
        is_pub,
        is_priv,
        is_priv_u,
        is_org_priv,
        org_id,
        &acc_code,
        Some(&user),
        false,
    )
    .await;
    let can_edit_src = can_user_edit_contest(&pool, src_id, org_id, &user).await;
    if !can_edit_src && !(user.has_perm("clone_contest") && can_view) {
        return forbidden("Permission 'clone_contest' or contest edit access required.");
    }

    let p = serde_json::from_slice::<CloneContestPayload>(&body).ok();
    let requested_key = p
        .as_ref()
        .and_then(|v| v.new_key.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let new_key = if let Some(rk) = requested_key {
        match validate_contest_key(rk) {
            Ok(k) => k,
            Err(e) => return bad_req(e),
        }
    } else {
        let suffix = &uuid::Uuid::new_v4().to_string()[..6];
        truncate_str(&format!("{}_copy_{}", key, suffix), 50)
    };
    let new_name = p
        .as_ref()
        .and_then(|v| v.new_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{} (Copy)", src_name));

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let inserted = sqlx::query(
        r#"
        INSERT INTO contests (
            key, name, description, summary, tags, start_time, end_time,
            registration_start, registration_end, time_limit_seconds,
            format, format_name, format_config, is_frozen, frozen_last_minutes, points_precision,
            run_pretests_only, enable_pretests, auto_system_test, system_test_pretest_passed_only, count_pretest_points,
            show_resource_usage, use_clarifications, enable_team_formation,
            allow_list_participants, scoreboard_visibility, testcase_visibility, scoreboard_cache_duration,
            hide_problem_tags, hide_problem_authors, show_short_display,
            is_rated, use_rating_floor, rating_floor, rate_all, rate_exclude_after_window, rate_disqualified,
            is_public, is_private, is_private_users, is_organization_private, organization_id,
            og_image, logo_override_image, pinned, disallow_common_name, max_team_size, disallow_virtual,
            anticheat_enabled, anticheat_auto_ban, anticheat_similarity_threshold,
            anticheat_flag_threshold, anticheat_ban_duration_minutes
        )
        SELECT
            $2, $3, description, summary, tags, start_time, end_time,
            registration_start, registration_end, time_limit_seconds,
            format, format_name, format_config, is_frozen, frozen_last_minutes, points_precision,
            run_pretests_only, enable_pretests, auto_system_test, system_test_pretest_passed_only, count_pretest_points,
            show_resource_usage, use_clarifications, enable_team_formation,
            allow_list_participants, scoreboard_visibility, testcase_visibility, scoreboard_cache_duration,
            hide_problem_tags, hide_problem_authors, show_short_display,
            FALSE, use_rating_floor, rating_floor, rate_all, rate_exclude_after_window, rate_disqualified,
            FALSE, is_private, is_private_users, is_organization_private, organization_id,
            og_image, logo_override_image, FALSE, disallow_common_name, max_team_size, disallow_virtual,
            anticheat_enabled, anticheat_auto_ban, anticheat_similarity_threshold,
            anticheat_flag_threshold, anticheat_ban_duration_minutes
        FROM contests
        WHERE id = $1
        RETURNING id
        "#,
    )
    .bind(src_id)
    .bind(&new_key)
    .bind(&new_name)
    .fetch_one(&mut *tx)
    .await;

    let new_id: i32 = match inserted {
        Ok(r) => r.get("id"),
        Err(e) => {
            let _ = tx.rollback().await;
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
    };

    let _ = sqlx::query(
        r#"
        INSERT INTO contest_problems
            (contest_id, problem_id, letter, label, order_index, points, partial, is_pretested, max_submissions, output_prefix_override)
        SELECT $1, problem_id, letter, label, order_index, points, partial, is_pretested, max_submissions, output_prefix_override
        FROM contest_problems
        WHERE contest_id = $2
        "#,
    )
    .bind(new_id)
    .bind(src_id)
    .execute(&mut *tx)
    .await;

    let _ = sqlx::query(
        r#"
        INSERT INTO judge_contesttranslation (contest_id, lang, name, description, rules)
        SELECT $1, lang, name || ' (Copy)', description, rules
        FROM judge_contesttranslation
        WHERE contest_id = $2
        ON CONFLICT (contest_id, lang) DO NOTHING
        "#,
    )
    .bind(new_id)
    .bind(src_id)
    .execute(&mut *tx)
    .await;

    let _ = sqlx::query(
        "INSERT INTO contest_authors (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(new_id as i64)
    .bind(user.id as i64)
    .execute(&mut *tx)
    .await;

    let _ = sqlx::query(
        "INSERT INTO contest_curators (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(new_id as i64)
    .bind(user.id as i64)
    .execute(&mut *tx)
    .await;

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    crate::realtime::emit_contest_update(Some(&new_key), "cloned");

    let after_snap = super::audit_logs::snapshot_contest(&pool, &new_key).await;
    crate::audit::record_admin_audit_best_effort(
        &pool,
        crate::audit::AuditLogInput::for_actor(
            &user,
            Some(&headers),
            "create",
            "contest",
            new_key.clone(),
            format!("{} — {}", new_key, new_name),
            format!("Cloned contest {} to {}", key, new_key),
        )
        .with_snapshots(None, after_snap, true)
        .with_metadata(serde_json::json!({ "cloned_from_key": key })),
    )
    .await;

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "status": "success",
            "message": format!("Contest cloned to {}", new_key),
            "id": new_id,
            "key": new_key,
        })),
    )
        .into_response()
}

/// `POST /api/v2/admin/contests/{key}/make-problems-public`: Mark all problems in the contest as `is_public = TRUE`.
pub async fn make_problems_public(
    user: AuthUser,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    if !is_contest_site_admin(&user)
        && !user.has_perm("edit_all_problem")
        && !user.has_perm("change_public_visibility")
    {
        return forbidden("Permission 'edit_all_problem' or 'change_public_visibility' required.");
    }

    let crow = sqlx::query(
        "SELECT id, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL",
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let Some(c) = crow else {
        return not_found("Contest not found");
    };
    let contest_id: i32 = c.get("id");
    let org_id: Option<i64> = c.get("organization_id");
    if !is_contest_site_admin(&user)
        && !can_user_edit_contest(&pool, contest_id, org_id, &user).await
    {
        return forbidden("You do not have permission to publish problems for this contest.");
    }

    let target_codes: Vec<String> = sqlx::query_scalar(
        "SELECT p.code FROM problems p JOIN contest_problems cp ON cp.problem_id = p.id WHERE cp.contest_id = $1 AND p.is_public = FALSE ORDER BY p.code ASC",
    )
    .bind(contest_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();
    let mut before_map = std::collections::HashMap::with_capacity(target_codes.len());
    for c in &target_codes {
        if let Some(snap) = super::audit_logs::snapshot_problem(&pool, c).await {
            before_map.insert(c.clone(), snap);
        }
    }

    let res = sqlx::query_scalar::<_, String>(
        "UPDATE problems SET is_public = TRUE WHERE id IN (SELECT problem_id FROM contest_problems WHERE contest_id = $1) RETURNING code",
    )
    .bind(contest_id)
    .fetch_all(&pool)
    .await;

    match res {
        Ok(codes) => {
            for code in &codes {
                crate::utils::redis_cache::invalidate_problem_cache(code).await;
                if let Some(before_snap) = before_map.remove(code) {
                    let after_snap = super::audit_logs::snapshot_problem(&pool, code).await;
                    let label = after_snap
                        .as_ref()
                        .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                        .filter(|s| !s.is_empty())
                        .map(|n| format!("{} — {}", code, n))
                        .unwrap_or_else(|| code.clone());
                    crate::audit::record_admin_audit_best_effort(
                        &pool,
                        crate::audit::AuditLogInput::for_actor(
                            &user,
                            Some(&headers),
                            "update",
                            "problem",
                            code.clone(),
                            label,
                            format!(
                                "Published problem {} via contest {} make-problems-public",
                                code, key
                            ),
                        )
                        .with_snapshots(
                            Some(before_snap),
                            after_snap,
                            true,
                        ),
                    )
                    .await;
                }
            }
            crate::realtime::emit_contest_update(Some(&key), "problems_public");
            Json(serde_json::json!({
                "status": "success",
                "updated_problems": codes.len(),
                "message": format!("Marked {} contest problem(s) as public", codes.len()),
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `GET /api/v2/admin/contests/{key}/download-data`: Export ZIP archive containing contest metadata, problem statements, and testcase files.
pub async fn download_contest_data(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        "SELECT id, name, description, start_time, end_time, format_name, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL",
    )
    .bind(&key)
    .fetch_optional(&pool)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cid: i32 = c.get("id");
    let org_id: Option<i64> = c.get("organization_id");

    if !can_user_edit_contest(&pool, cid, org_id, &user).await {
        return forbidden("Curator or administrator permission required to download contest data.");
    }

    let probs = sqlx::query(
        r#"
        SELECT p.id, p.uid, p.code, p.name, p.description, p.time_limit, p.memory_limit, cp.label, cp.points
        FROM contest_problems cp
        JOIN problems p ON p.id = cp.problem_id
        WHERE cp.contest_id = $1
        ORDER BY cp.order_index ASC, cp.problem_id ASC
        "#,
    )
    .bind(cid)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let cursor = Cursor::new(Vec::<u8>::new());
    let mut zw = ZipWriter::new(cursor);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    let meta_json = serde_json::json!({
        "key": key,
        "name": c.get::<String, _>("name"),
        "description": c.get::<String, _>("description"),
        "start_time": c.get::<DateTime<Utc>, _>("start_time"),
        "end_time": c.get::<DateTime<Utc>, _>("end_time"),
        "format_name": c.get::<String, _>("format_name"),
        "problems": probs.iter().map(|p| serde_json::json!({
            "code": p.get::<String, _>("code"),
            "name": p.get::<String, _>("name"),
            "label": p.get::<String, _>("label"),
            "points": p.get::<f64, _>("points"),
        })).collect::<Vec<_>>(),
    });
    if zw.start_file("contest.json", opts).is_ok() {
        let _ = zw.write_all(
            serde_json::to_string_pretty(&meta_json)
                .unwrap_or_default()
                .as_bytes(),
        );
    }

    for p in probs {
        let pid: i32 = p.get("id");
        let pcode: String = p.get("code");
        let pname: String = p.get("name");
        let pdesc: String = p.get("description");
        let safe_code = sanitize_problem_code(&pcode).unwrap_or_else(|_| format!("prob_{}", pid));

        let stmt_name = format!("problems/{}/statement.md", safe_code);
        if zw.start_file(&stmt_name, opts).is_ok() {
            let doc = format!(
                "# {} ({})\n\n- Time limit: {}s\n- Memory limit: {} KiB\n\n{}\n",
                pname,
                pcode,
                p.get::<f64, _>("time_limit"),
                p.get::<i32, _>("memory_limit"),
                pdesc
            );
            let _ = zw.write_all(doc.as_bytes());
        }

        if let Ok(pdir) = problem_dir_for(p.get("uid"))
            && pdir.is_dir()
            && let Ok(entries) = fs::read_dir(&pdir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && let Some(fname) = path.file_name().and_then(|n| n.to_str())
                    && let Ok(bytes) = fs::read(&path)
                {
                    let zname = format!("problems/{}/data/{}", safe_code, fname);
                    if zw.start_file(&zname, opts).is_ok() {
                        let _ = zw.write_all(&bytes);
                    }
                }
            }
        }
    }

    let bytes = match zw.finish() {
        Ok(c) => c.into_inner(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let disp = format!(
        "attachment; filename=\"{}-data.zip\"",
        sanitize_problem_code(&key).unwrap_or_else(|_| "contest".to_string())
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_DISPOSITION, disp)
        .body(Body::from(bytes))
        .unwrap_or_else(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))
}

/// `POST /api/v2/admin/contests/{key}/announcements`
pub async fn create_contest_announcement(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    crate::error::AppJson(payload): crate::error::AppJson<CreateAnnouncementPayload>,
) -> impl IntoResponse {
    let title = payload.title.trim();
    if title.is_empty() || title.len() > 255 {
        return bad_req("Announcement title must be between 1 and 255 characters.");
    }

    let crow = sqlx::query("SELECT id, organization_id::bigint AS organization_id FROM contests WHERE key = $1 AND deleted_at IS NULL")
        .bind(&key)
        .fetch_optional(&pool)
        .await;
    let (cid, org_id) = match crow {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<Option<i64>, _>("organization_id"),
        ),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if !can_user_edit_contest(&pool, cid, org_id, &user).await {
        return forbidden("Curator or administrator permission required.");
    }

    let clean_title = match crate::utils::sanitize::reject_and_sanitize_title(title) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let clean_content = match crate::utils::sanitize::reject_and_sanitize_rich(
        payload.content.as_deref().unwrap_or(""),
    ) {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };
    let res = sqlx::query(
        r#"
        INSERT INTO contest_announcements (contest_id, title, content, date, author_id)
        VALUES ($1, $2, $3, NOW(), $4)
        RETURNING id, date
        "#,
    )
    .bind(cid as i64)
    .bind(&clean_title)
    .bind(&clean_content)
    .bind(user.id as i64)
    .fetch_one(&pool)
    .await;

    match res {
        Ok(r) => {
            crate::realtime::emit_contest_update(Some(&key), "announcement");
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "status": "success",
                    "id": r.get::<i64, _>("id"),
                    "date": r.get::<DateTime<Utc>, _>("date"),
                })),
            )
                .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

struct ContestAnticheatRow {
    id: i32,
    org_id: Option<i64>,
    anticheat_enabled: bool,
    anticheat_auto_ban: bool,
    anticheat_similarity_threshold: f64,
    anticheat_flag_threshold: i32,
    anticheat_ban_duration_minutes: i32,
}

async fn fetch_contest_anticheat_row(
    pool: &PgPool,
    key: &str,
) -> Result<Option<ContestAnticheatRow>, Box<Response>> {
    let row = sqlx::query(
        r#"
        SELECT id, organization_id::bigint AS organization_id,
               anticheat_enabled, anticheat_auto_ban, anticheat_similarity_threshold,
               anticheat_flag_threshold, anticheat_ban_duration_minutes
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|e| Box::new(err_resp(StatusCode::INTERNAL_SERVER_ERROR, e)))?;

    Ok(row.map(|r| ContestAnticheatRow {
        id: r.get("id"),
        org_id: r.get("organization_id"),
        anticheat_enabled: r.get("anticheat_enabled"),
        anticheat_auto_ban: r.get("anticheat_auto_ban"),
        anticheat_similarity_threshold: r.get("anticheat_similarity_threshold"),
        anticheat_flag_threshold: r.get("anticheat_flag_threshold"),
        anticheat_ban_duration_minutes: r.get("anticheat_ban_duration_minutes"),
    }))
}

/// `GET /api/v2/contest/{key}/anticheat`: Returns contest anti-cheat settings,
/// similarity flags (including matched submission source snippets), and active/past
/// temporary bans.
pub async fn get_contest_anticheat(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crow = match fetch_contest_anticheat_row(&pool, &key).await {
        Ok(Some(c)) => c,
        Ok(None) => return not_found("Contest not found"),
        Err(resp) => return *resp,
    };

    if !can_user_manage_contest_anticheat(&pool, crow.id, crow.org_id, &user).await {
        return forbidden(
            "You do not have permission to view anti-cheat telemetry for this contest.",
        );
    }

    let flag_rows = match sqlx::query(
        r#"
        SELECT f.id, f.contest_id, f.problem_id, p.code AS problem_code, p.name AS problem_name,
               f.submission_id, f.matched_submission_id, f.user_id, u1.username,
               f.matched_user_id, u2.username AS matched_username,
               f.language, f.similarity, f.matched_fingerprints, f.status,
               f.created_at, f.reviewed_at, f.reviewed_by,
               s1.source_code, s2.source_code AS matched_source_code
        FROM contest_anticheat_flags f
        JOIN problems p ON p.id = f.problem_id
        JOIN submissions s1 ON s1.id = f.submission_id
        JOIN submissions s2 ON s2.id = f.matched_submission_id
        JOIN users u1 ON u1.id = f.user_id
        JOIN users u2 ON u2.id = f.matched_user_id
        WHERE f.contest_id = $1
        ORDER BY f.created_at DESC, f.id DESC
        LIMIT 200
        "#,
    )
    .bind(crow.id)
    .fetch_all(&pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let flags: Vec<serde_json::Value> = flag_rows
        .into_iter()
        .map(|f| {
            serde_json::json!({
                "id": f.get::<i32, _>("id"),
                "contest_id": f.get::<i32, _>("contest_id"),
                "problem_id": f.get::<i32, _>("problem_id"),
                "problem_code": f.get::<String, _>("problem_code"),
                "problem_name": f.get::<String, _>("problem_name"),
                "submission_id": f.get::<i32, _>("submission_id"),
                "matched_submission_id": f.get::<i32, _>("matched_submission_id"),
                "user_id": f.get::<i32, _>("user_id"),
                "username": f.get::<String, _>("username"),
                "matched_user_id": f.get::<i32, _>("matched_user_id"),
                "matched_username": f.get::<String, _>("matched_username"),
                "language": f.get::<String, _>("language"),
                "similarity": f.get::<f64, _>("similarity"),
                "matched_fingerprints": f.get::<i32, _>("matched_fingerprints"),
                "status": f.get::<String, _>("status"),
                "created_at": f.get::<DateTime<Utc>, _>("created_at"),
                "reviewed_at": f.get::<Option<DateTime<Utc>>, _>("reviewed_at"),
                "reviewed_by": f.get::<Option<i32>, _>("reviewed_by"),
                "source_code": f.get::<String, _>("source_code"),
                "matched_source_code": f.get::<String, _>("matched_source_code"),
            })
        })
        .collect();

    let ban_rows = match sqlx::query(
        r#"
        SELECT b.id, b.contest_id, b.user_id, u.username, b.reason, b.flag_count,
               b.banned_at, b.banned_until, b.is_active
        FROM contest_anticheat_bans b
        JOIN users u ON u.id = b.user_id
        WHERE b.contest_id = $1
        ORDER BY b.is_active DESC, b.banned_until DESC, b.id DESC
        LIMIT 200
        "#,
    )
    .bind(crow.id)
    .fetch_all(&pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let bans: Vec<serde_json::Value> = ban_rows
        .into_iter()
        .map(|b| {
            serde_json::json!({
                "id": b.get::<i32, _>("id"),
                "contest_id": b.get::<i32, _>("contest_id"),
                "user_id": b.get::<i32, _>("user_id"),
                "username": b.get::<String, _>("username"),
                "reason": b.get::<String, _>("reason"),
                "flag_count": b.get::<i32, _>("flag_count"),
                "banned_at": b.get::<DateTime<Utc>, _>("banned_at"),
                "banned_until": b.get::<DateTime<Utc>, _>("banned_until"),
                "is_active": b.get::<bool, _>("is_active"),
            })
        })
        .collect();

    Json(serde_json::json!({
        "status": "success",
        "data": {
            "config": {
                "anticheat_enabled": crow.anticheat_enabled,
                "anticheat_auto_ban": crow.anticheat_auto_ban,
                "anticheat_similarity_threshold": crow.anticheat_similarity_threshold,
                "anticheat_flag_threshold": crow.anticheat_flag_threshold,
                "anticheat_ban_duration_minutes": crow.anticheat_ban_duration_minutes,
            },
            "flags": flags,
            "bans": bans,
        }
    }))
    .into_response()
}

/// `POST /api/v2/contest/{key}/anticheat/flags/{flag_id}/dismiss`: Marks a similarity
/// flag as `'dismissed'` and records reviewer attribution.
pub async fn dismiss_anticheat_flag(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((key, flag_id)): Path<(String, i32)>,
) -> impl IntoResponse {
    let crow = match fetch_contest_anticheat_row(&pool, &key).await {
        Ok(Some(c)) => c,
        Ok(None) => return not_found("Contest not found"),
        Err(resp) => return *resp,
    };

    if !can_user_manage_contest_anticheat(&pool, crow.id, crow.org_id, &user).await {
        return forbidden("You do not have permission to dismiss anti-cheat flags.");
    }

    let res = sqlx::query(
        r#"
        UPDATE contest_anticheat_flags
        SET status = 'dismissed', reviewed_at = NOW(), reviewed_by = $3
        WHERE id = $1 AND contest_id = $2
        RETURNING id
        "#,
    )
    .bind(flag_id)
    .bind(crow.id)
    .bind(user.id)
    .fetch_optional(&pool)
    .await;

    match res {
        Ok(Some(_)) => Json(serde_json::json!({
            "status": "success",
            "message": "Flag dismissed."
        }))
        .into_response(),
        Ok(None) => not_found("Anti-cheat flag not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v2/contest/{key}/anticheat/bans/{user_id}/unban` and
/// `DELETE /api/v2/contest/{key}/anticheat/bans/{user_id}`: Deactivates any active
/// temporary anti-cheat bans for `user_id` in this contest.
pub async fn unban_anticheat_user(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((key, target_user_id)): Path<(String, i32)>,
) -> impl IntoResponse {
    let crow = match fetch_contest_anticheat_row(&pool, &key).await {
        Ok(Some(c)) => c,
        Ok(None) => return not_found("Contest not found"),
        Err(resp) => return *resp,
    };

    if !can_user_manage_contest_anticheat(&pool, crow.id, crow.org_id, &user).await {
        return forbidden("You do not have permission to unban contestants.");
    }

    let res = sqlx::query(
        r#"
        UPDATE contest_anticheat_bans
        SET is_active = FALSE, unbanned_at = NOW(), unbanned_by = $3
        WHERE contest_id = $1 AND user_id = $2 AND is_active = TRUE
        "#,
    )
    .bind(crow.id)
    .bind(target_user_id)
    .bind(user.id)
    .execute(&pool)
    .await;

    match res {
        Ok(_) => Json(serde_json::json!({
            "status": "success",
            "message": "User unbanned."
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `POST /api/v2/contest/{key}/anticheat/bans/{user_id}/ban`: Issues a manual
/// temporary submission ban against `user_id` for the configured or requested duration.
pub async fn manual_anticheat_ban(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path((key, target_user_id)): Path<(String, i32)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let crow = match fetch_contest_anticheat_row(&pool, &key).await {
        Ok(Some(c)) => c,
        Ok(None) => return not_found("Contest not found"),
        Err(resp) => return *resp,
    };

    if !can_user_manage_contest_anticheat(&pool, crow.id, crow.org_id, &user).await {
        return forbidden("You do not have permission to ban contestants.");
    }

    let payload = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ManualBanPayload::default()
    } else {
        match serde_json::from_slice::<ManualBanPayload>(&body) {
            Ok(p) => p,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
        }
    };

    let raw_reason = payload.reason.as_deref().unwrap_or("").trim();
    let clean_reason = if raw_reason.is_empty() {
        "Manual anti-cheat temporary ban".to_string()
    } else {
        if let Err(err) = crate::utils::sanitize::reject_script_injection(raw_reason) {
            return err.into_response();
        }
        truncate_str(raw_reason, 500)
    };

    let target_username: String =
        match sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE id = $1")
            .bind(target_user_id)
            .fetch_optional(&pool)
            .await
        {
            Ok(Some(uname)) => uname,
            Ok(None) => return not_found("User not found"),
            Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
        };

    let duration_minutes = payload
        .duration_minutes
        .unwrap_or(crow.anticheat_ban_duration_minutes)
        .clamp(1, 43200);
    let banned_until = Utc::now() + chrono::Duration::minutes(duration_minutes as i64);

    let open_flags: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM contest_anticheat_flags WHERE contest_id = $1 AND user_id = $2 AND status IN ('open', 'confirmed')",
    )
    .bind(crow.id)
    .bind(target_user_id)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    if let Err(e) = sqlx::query(
        r#"
        UPDATE contest_anticheat_bans
        SET is_active = FALSE, unbanned_at = NOW(), unbanned_by = $3
        WHERE contest_id = $1 AND user_id = $2 AND is_active = TRUE
        "#,
    )
    .bind(crow.id)
    .bind(target_user_id)
    .bind(user.id)
    .execute(&mut *tx)
    .await
    {
        let _ = tx.rollback().await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO contest_anticheat_bans (
            contest_id, user_id, reason, flag_count, banned_until, is_active
        )
        VALUES ($1, $2, $3, $4, $5, TRUE)
        "#,
    )
    .bind(crow.id)
    .bind(target_user_id)
    .bind(&clean_reason)
    .bind(open_flags.min(i32::MAX as i64) as i32)
    .bind(banned_until)
    .execute(&mut *tx)
    .await
    {
        let _ = tx.rollback().await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    if let Err(e) = tx.commit().await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    crate::realtime::emit_contest_anticheat_ban(
        crow.id,
        target_user_id,
        serde_json::json!({
            "contest_id": crow.id,
            "contest_key": key,
            "user_id": target_user_id,
            "username": target_username,
            "flag_count": open_flags,
            "banned_until": banned_until,
            "reason": clean_reason,
            "is_active": true,
        }),
    );

    Json(serde_json::json!({
        "status": "success",
        "banned_until": banned_until,
    }))
    .into_response()
}

/// Summary report produced after initiating or finishing contest full system testing.
#[derive(Debug, Clone)]
struct SystemTestExecutionReport {
    contest_key: String,
    queued_count: usize,
    skipped_failed_pretests: usize,
    submission_ids: Vec<i32>,
    status: String,
    pretest_passed_only: bool,
    count_pretest_points: bool,
}

fn build_system_test_status_json(
    contest_key: &str,
    status: &str,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    total: i32,
    completed: i32,
    skipped_failed_pretests: usize,
) -> serde_json::Value {
    let clamped_completed = if total > 0 {
        completed.clamp(0, total)
    } else {
        0
    };
    let progress_percent = if total > 0 {
        ((clamped_completed as f64 / total as f64) * 100.0)
            .clamp(0.0, 100.0)
            .round() as i32
    } else if status == "completed" {
        100
    } else {
        0
    };
    serde_json::json!({
        "contest_key": contest_key,
        "status": status,
        "system_test_status": status,
        "started_at": started_at,
        "system_test_started_at": started_at,
        "finished_at": finished_at,
        "system_test_finished_at": finished_at,
        "total": total,
        "system_test_total": total,
        "completed": clamped_completed,
        "system_test_completed": clamped_completed,
        "skipped_failed_pretests": skipped_failed_pretests,
        "progress_percent": progress_percent,
    })
}

/// Evaluates whether a contest submission row should be selected by system testing.
/// Virtual submissions are strictly excluded (`is_virtual == true` always returns `false`).
pub fn should_enqueue_for_system_test(
    is_virtual: bool,
    pretest_passed_only: bool,
    pretest_passed: Option<bool>,
    grading_phase: &str,
    verdict: &str,
) -> bool {
    if is_virtual {
        return false;
    }
    if !pretest_passed_only {
        return true;
    }
    pretest_passed.unwrap_or_else(|| grading_phase == "pretest" && verdict == "AC")
}

/// Marks a failed system test run and records a structured contest subsystem error log.
async fn mark_system_test_failed(
    pool: &PgPool,
    contest_id: i32,
    contest_key: &str,
    actor_id: Option<i32>,
    err_detail: &str,
) {
    let _ = sqlx::query(
        r#"
        UPDATE contests
        SET system_test_status = 'failed', system_test_finished_at = NOW()
        WHERE id = $1 AND system_test_status = 'running'
        "#,
    )
    .bind(contest_id)
    .execute(pool)
    .await;

    crate::middleware::error_logger::persist_error_log(
        pool,
        &crate::error::generate_error_id(),
        "error",
        "contest",
        "BG",
        &format!("/api/v2/contest/{}/system-test", contest_key),
        500,
        actor_id.map(i64::from),
        "",
        "127.0.0.1",
        "Contest full system test execution failed.",
        err_detail,
        &serde_json::json!({
            "contest_id": contest_id,
            "contest_key": contest_key,
            "stage": "system_test",
        }),
    )
    .await;
}

/// Updates contest system test completion progress whenever an official contest submission
/// finishes judging, atomically transitioning `'running'` -> `'completed'` when all finish.
pub async fn on_contest_submission_finished(pool: &PgPool, contest_id: i32) {
    let row = sqlx::query(
        r#"
        SELECT key, system_test_status, system_test_started_at, system_test_finished_at,
               system_test_total
        FROM contests
        WHERE id = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(contest_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some(c) = row else {
        return;
    };
    let st_status: String = c.get("system_test_status");
    if st_status != "running" {
        return;
    }

    let contest_key: String = c.get("key");
    let st_total: i32 = c.get("system_test_total");
    let st_started_at: Option<DateTime<Utc>> = c.get("system_test_started_at");

    let remaining: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM submissions
        WHERE contest_id = $1
          AND COALESCE(is_virtual, FALSE) = FALSE
          AND COALESCE(grading_phase, 'full') = 'full'
          AND verdict = 'QU'
        "#,
    )
    .bind(contest_id)
    .fetch_one(pool)
    .await
    .unwrap_or(1);

    if remaining == 0 {
        let done_row = sqlx::query(
            r#"
            UPDATE contests
            SET system_test_completed = system_test_total,
                system_test_status = 'completed',
                system_test_finished_at = NOW()
            WHERE id = $1 AND system_test_status = 'running'
            RETURNING system_test_started_at, system_test_finished_at,
                      system_test_total, system_test_completed
            "#,
        )
        .bind(contest_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if let Some(dr) = done_row {
            let final_started: Option<DateTime<Utc>> = dr.get("system_test_started_at");
            let final_finished: Option<DateTime<Utc>> = dr.get("system_test_finished_at");
            let final_total: i32 = dr.get("system_test_total");
            let final_completed: i32 = dr.get("system_test_completed");

            crate::utils::redis_cache::invalidate_scoreboard_cache(&contest_key).await;
            crate::realtime::emit_contest_system_test_status(
                &contest_key,
                build_system_test_status_json(
                    &contest_key,
                    "completed",
                    final_started,
                    final_finished,
                    final_total,
                    final_completed,
                    0,
                ),
            );
            crate::realtime::emit_contest_update(Some(&contest_key), "system_test_completed");
            crate::realtime::emit_scoreboard_update(&contest_key);
        }
    } else {
        let completed = ((st_total as i64) - remaining).clamp(0, st_total.max(0) as i64) as i32;
        let _ = sqlx::query(
            r#"
            UPDATE contests
            SET system_test_completed = GREATEST(system_test_completed, $2)
            WHERE id = $1 AND system_test_status = 'running'
            "#,
        )
        .bind(contest_id)
        .bind(completed)
        .execute(pool)
        .await;

        crate::realtime::emit_contest_system_test_status(
            &contest_key,
            build_system_test_status_json(
                &contest_key,
                "running",
                st_started_at,
                None,
                st_total,
                completed,
                0,
            ),
        );
    }
}

/// Dispatches full-testcase system testing for an already-claimed (`system_test_status = 'running'`)
/// contest, strictly excluding virtual registrations and honoring `pretest_passed_only` and
/// `count_pretest_points`.
async fn execute_contest_system_test(
    pool: &PgPool,
    contest_id: i32,
    pretest_passed_only_override: Option<bool>,
    actor_id: Option<i32>,
) -> Result<SystemTestExecutionReport, String> {
    let crow = sqlx::query(
        r#"
        SELECT key, system_test_pretest_passed_only, count_pretest_points, system_test_started_at
        FROM contests
        WHERE id = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(contest_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "Contest not found".to_string())?;

    let contest_key: String = crow.get("key");
    let cfg_pretest_passed_only: bool = crow.get("system_test_pretest_passed_only");
    let count_pretest_points: bool = crow.get("count_pretest_points");
    let started_at: Option<DateTime<Utc>> = crow.get("system_test_started_at");
    let pretest_passed_only = pretest_passed_only_override.unwrap_or(cfg_pretest_passed_only);

    let sub_candidates = sqlx::query(
        r#"
        SELECT id, COALESCE(is_virtual, FALSE) AS is_virtual,
               pretest_passed, COALESCE(grading_phase, 'full') AS grading_phase, verdict
        FROM submissions
        WHERE contest_id = $1
        ORDER BY id ASC
        "#,
    )
    .bind(contest_id)
    .fetch_all(pool)
    .await;

    let sub_candidates = match sub_candidates {
        Ok(rows) => rows,
        Err(e) => {
            let msg = e.to_string();
            mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
            return Err(msg);
        }
    };

    let mut target_ids: Vec<i32> = Vec::new();
    let mut skipped_pretest_ids: Vec<i32> = Vec::new();

    for row in sub_candidates {
        let sid: i32 = row.get("id");
        let is_virtual: bool = row.get("is_virtual");
        let pretest_passed: Option<bool> = row.get("pretest_passed");
        let grading_phase: String = row.get("grading_phase");
        let verdict: String = row.get("verdict");
        if is_virtual {
            continue;
        }
        if should_enqueue_for_system_test(
            is_virtual,
            pretest_passed_only,
            pretest_passed,
            &grading_phase,
            &verdict,
        ) {
            target_ids.push(sid);
        } else if grading_phase == "pretest" {
            skipped_pretest_ids.push(sid);
        }
    }

    let skipped_failed_pretests = skipped_pretest_ids.len();
    let total_count = target_ids.len() as i32;

    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            let msg = e.to_string();
            mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
            return Err(msg);
        }
    };

    if !skipped_pretest_ids.is_empty()
        && let Err(e) = sqlx::query(
            r#"
            UPDATE submissions
            SET grading_phase = 'full',
                include_pretest_points = $2,
                points = 0.0,
                pretest_passed = COALESCE(pretest_passed, FALSE)
            WHERE id = ANY($1::int[])
            "#,
        )
        .bind(&skipped_pretest_ids)
        .bind(count_pretest_points)
        .execute(&mut *tx)
        .await
    {
        let _ = tx.rollback().await;
        let msg = e.to_string();
        mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
        return Err(msg);
    }

    if !target_ids.is_empty() {
        if let Err(e) =
            sqlx::query("DELETE FROM submission_testcases WHERE submission_id = ANY($1::int[])")
                .bind(&target_ids)
                .execute(&mut *tx)
                .await
        {
            let _ = tx.rollback().await;
            let msg = e.to_string();
            mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
            return Err(msg);
        }

        if let Err(e) = sqlx::query(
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
                grading_phase = 'full',
                include_pretest_points = $2,
                pretest_passed = NULL,
                max_points = COALESCE(NULLIF(p.points::double precision, 0.0), 100.0),
                rejudged_at = NOW()
            FROM problems p
            WHERE s.id = ANY($1::int[]) AND p.id = s.problem_id
            "#,
        )
        .bind(&target_ids)
        .bind(count_pretest_points)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            let msg = e.to_string();
            mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
            return Err(msg);
        }

        if let Err(e) = sqlx::query(
            r#"
            UPDATE contests
            SET system_test_total = $2,
                system_test_completed = 0
            WHERE id = $1
            "#,
        )
        .bind(contest_id)
        .bind(total_count)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            let msg = e.to_string();
            mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
            return Err(msg);
        }
    }

    if let Err(e) = tx.commit().await {
        let msg = e.to_string();
        mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
        return Err(msg);
    }

    if target_ids.is_empty() {
        let done_row = sqlx::query(
            r#"
            UPDATE contests
            SET system_test_status = 'completed',
                system_test_total = 0,
                system_test_completed = 0,
                system_test_finished_at = NOW()
            WHERE id = $1
            RETURNING system_test_started_at, system_test_finished_at
            "#,
        )
        .bind(contest_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        let final_started = done_row
            .as_ref()
            .and_then(|r| r.get::<Option<DateTime<Utc>>, _>("system_test_started_at"))
            .or(started_at);
        let final_finished = done_row
            .as_ref()
            .and_then(|r| r.get::<Option<DateTime<Utc>>, _>("system_test_finished_at"))
            .or_else(|| Some(Utc::now()));

        crate::utils::redis_cache::invalidate_scoreboard_cache(&contest_key).await;
        crate::realtime::emit_contest_system_test_status(
            &contest_key,
            build_system_test_status_json(
                &contest_key,
                "completed",
                final_started,
                final_finished,
                0,
                0,
                skipped_failed_pretests,
            ),
        );
        crate::realtime::emit_contest_update(Some(&contest_key), "system_test_completed");
        crate::realtime::emit_scoreboard_update(&contest_key);

        return Ok(SystemTestExecutionReport {
            contest_key,
            queued_count: 0,
            skipped_failed_pretests,
            submission_ids: Vec::new(),
            status: "completed".to_string(),
            pretest_passed_only,
            count_pretest_points,
        });
    }

    let meta_rows = match sqlx::query(
        r#"
        SELECT s.id, s.problem_id, p.uid, p.code AS problem_code,
               p.points::double precision AS problem_points,
               s.language, s.source_code
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        WHERE s.id = ANY($1::int[])
        ORDER BY s.id ASC
        "#,
    )
    .bind(&target_ids)
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            let msg = e.to_string();
            mark_system_test_failed(pool, contest_id, &contest_key, actor_id, &msg).await;
            return Err(msg);
        }
    };

    crate::utils::redis_cache::invalidate_scoreboard_cache(&contest_key).await;
    crate::realtime::emit_contest_system_test_status(
        &contest_key,
        build_system_test_status_json(
            &contest_key,
            "running",
            started_at,
            None,
            total_count,
            0,
            skipped_failed_pretests,
        ),
    );
    crate::realtime::emit_contest_update(Some(&contest_key), "system_test_started");

    for m in meta_rows {
        let sid: i32 = m.get("id");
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
            "full",
        )
        .await;
        let total_cases = job.testcases.len() as i32;
        let case_total = crate::api::v2_routes::compute_policy_case_total(
            &job.testcases,
            "full",
            count_pretest_points,
        );

        let _ = sqlx::query(
            "UPDATE submissions SET total_cases = $2, case_total = $3, max_points = $4 WHERE id = $1",
        )
        .bind(sid)
        .bind(total_cases)
        .bind(case_total)
        .bind(max_points)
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
            grading_phase: "full".to_string(),
            pretest_passed: None,
            include_pretest_points: count_pretest_points,
            is_virtual: false,
        };
        crate::realtime::emit_submission_progress(pool, &queued_progress).await;

        crate::api::v2_routes::enqueue_or_fallback_submission(
            pool,
            "p3",
            sid,
            &problem_code,
            Some(&contest_key),
            job,
        )
        .await;
    }

    if let Some(aid) = actor_id {
        let _ = sqlx::query(
            "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'contest_system_test', 'contest', $2, $3)",
        )
        .bind(aid)
        .bind(contest_id)
        .bind(serde_json::json!({
            "contest_key": contest_key,
            "queued_count": target_ids.len(),
            "skipped_failed_pretests": skipped_failed_pretests,
            "pretest_passed_only": pretest_passed_only,
            "count_pretest_points": count_pretest_points,
        }))
        .execute(pool)
        .await;
    }

    Ok(SystemTestExecutionReport {
        contest_key,
        queued_count: target_ids.len(),
        skipped_failed_pretests,
        submission_ids: target_ids,
        status: "running".to_string(),
        pretest_passed_only,
        count_pretest_points,
    })
}

/// Spawns the lightweight background scheduler that automatically initiates full system
/// testing once a pretest contest finishes (`end_time <= NOW()`).
pub fn spawn_contest_system_test_scheduler(pool: PgPool) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3));
        loop {
            interval.tick().await;

            // 1. Reconcile any active system tests in case a backend restart happened mid-run
            let running_cids: Vec<i32> = sqlx::query_scalar(
                r#"
                SELECT id
                FROM contests
                WHERE deleted_at IS NULL
                  AND system_test_status = 'running'
                  AND system_test_started_at IS NOT NULL
                  AND system_test_started_at < NOW() - INTERVAL '3 seconds'
                "#,
            )
            .fetch_all(&pool)
            .await
            .unwrap_or_default();
            for rcid in running_cids {
                on_contest_submission_finished(&pool, rcid).await;
            }

            // 2. Atomically claim ended auto-system-test contests ready to run
            loop {
                let claimed_cid: Option<i32> = match sqlx::query_scalar(
                    r#"
                    UPDATE contests
                    SET system_test_status = 'running',
                        system_test_started_at = NOW(),
                        system_test_finished_at = NULL,
                        system_test_total = 0,
                        system_test_completed = 0
                    WHERE id = (
                        SELECT id
                        FROM contests
                        WHERE deleted_at IS NULL
                          AND enable_pretests = TRUE
                          AND auto_system_test = TRUE
                          AND end_time <= NOW()
                          AND system_test_status IN ('idle', 'pending')
                          AND NOT EXISTS (
                              SELECT 1 FROM submissions s
                              WHERE s.contest_id = contests.id
                                AND COALESCE(s.is_virtual, FALSE) = FALSE
                                AND s.grading_phase = 'pretest'
                                AND s.verdict = 'QU'
                                AND s.submitted_at > NOW() - INTERVAL '60 seconds'
                          )
                        ORDER BY end_time ASC
                        LIMIT 1
                        FOR UPDATE SKIP LOCKED
                    )
                    RETURNING id
                    "#,
                )
                .fetch_optional(&pool)
                .await
                {
                    Ok(cid) => cid,
                    Err(e) => {
                        tracing::error!("Auto system test claim query failed: {}", e);
                        crate::middleware::error_logger::persist_error_log(
                            &pool,
                            &crate::error::generate_error_id(),
                            "error",
                            "contest",
                            "BG",
                            "/internal/scheduler/contest-system-test",
                            500,
                            None,
                            "",
                            "127.0.0.1",
                            "Auto system test scheduler query failed.",
                            &e.to_string(),
                            &serde_json::json!({ "stage": "claim_auto_system_test" }),
                        )
                        .await;
                        None
                    }
                };

                let Some(cid) = claimed_cid else {
                    break;
                };

                let sched_pool = pool.clone();
                tokio::spawn(async move {
                    if let Err(err) =
                        execute_contest_system_test(&sched_pool, cid, None, None).await
                    {
                        tracing::error!(
                            contest_id = cid,
                            error = %err,
                            "Scheduled contest auto system test failed"
                        );
                    }
                });
            }
        }
    });
}

/// `POST /api/v2/contest/{key}/system-test`: Initiates manual full system testing for a contest.
pub async fn run_contest_system_test(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let payload = if body.iter().all(|b| b.is_ascii_whitespace()) {
        SystemTestRequestPayload::default()
    } else {
        match serde_json::from_slice::<SystemTestRequestPayload>(&body) {
            Ok(p) => p,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
        }
    };

    let clean_key = key.trim().to_string();
    let crow = sqlx::query(
        r#"
        SELECT id, organization_id::bigint AS organization_id, contest_lock, system_test_status
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(&clean_key)
    .fetch_optional(&pool)
    .await;

    let (cid, org_id, contest_lock, _cur_status) = match crow {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<Option<i64>, _>("organization_id"),
            r.get::<Option<DateTime<Utc>>, _>("contest_lock"),
            r.get::<String, _>("system_test_status"),
        ),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let allowed = user.has_perm("rejudge_submission")
        || is_contest_site_admin(&user)
        || can_user_edit_contest(&pool, cid, org_id, &user).await;
    if !allowed {
        return forbidden("Permission 'rejudge_submission' or contest organizer role required.");
    }

    if let Some(lock_ts) = contest_lock
        && Utc::now() >= lock_ts
    {
        return forbidden(
            "Contest submissions are locked against system testing after contest_lock.",
        );
    }

    let claimed = sqlx::query_scalar::<_, i32>(
        r#"
        UPDATE contests
        SET system_test_status = 'running',
            system_test_started_at = NOW(),
            system_test_finished_at = NULL,
            system_test_total = 0,
            system_test_completed = 0
        WHERE id = $1 AND system_test_status <> 'running'
        RETURNING id
        "#,
    )
    .bind(cid)
    .fetch_optional(&pool)
    .await;

    match claimed {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "System testing is already running for this contest.",
                    "status": "running",
                })),
            )
                .into_response();
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }

    match execute_contest_system_test(&pool, cid, payload.pretest_passed_only, Some(user.id)).await {
        Ok(report) => Json(serde_json::json!({
            "status": "success",
            "contest_key": report.contest_key,
            "system_test_status": report.status,
            "queued_count": report.queued_count,
            "skipped_failed_pretests": report.skipped_failed_pretests,
            "pretest_passed_only": report.pretest_passed_only,
            "count_pretest_points": report.count_pretest_points,
            "submission_ids": report.submission_ids,
            "message": format!("Started full system test for {} submission(s)", report.queued_count),
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// `GET /api/v2/contest/{key}/system-test/status`: Returns live system-testing progress and counts.
pub async fn get_contest_system_test_status(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, key, is_public, is_private, is_private_users, is_organization_private,
               organization_id::bigint AS organization_id, access_code,
               system_test_status, system_test_started_at, system_test_finished_at,
               system_test_total, system_test_completed
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(key.trim())
    .fetch_optional(&pool)
    .await;

    let c = match crow {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    let is_public: bool = c.get("is_public");
    let is_private: bool = c.get("is_private");
    let is_private_users: bool = c.get("is_private_users");
    let is_organization_private: bool = c.get("is_organization_private");
    let org_id: Option<i64> = c.get("organization_id");
    let access_code: String = c.get("access_code");

    if !can_user_view_contest(
        &pool,
        cid,
        is_public,
        is_private,
        is_private_users,
        is_organization_private,
        org_id,
        &access_code,
        auth_user.as_ref(),
        true,
    )
    .await
    {
        return forbidden("You do not have permission to view this contest.");
    }

    let ckey: String = c.get("key");
    let status: String = c.get("system_test_status");
    let started_at: Option<DateTime<Utc>> = c.get("system_test_started_at");
    let finished_at: Option<DateTime<Utc>> = c.get("system_test_finished_at");
    let total: i32 = c.get("system_test_total");
    let completed: i32 = c.get("system_test_completed");

    let payload =
        build_system_test_status_json(&ckey, &status, started_at, finished_at, total, completed, 0);
    let mut response_obj = payload.as_object().cloned().unwrap_or_default();
    response_obj.insert("status".into(), serde_json::json!("success"));
    response_obj.insert("data".into(), payload);
    Json(serde_json::Value::Object(response_obj)).into_response()
}

pub async fn rejudge_contest(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let crow = sqlx::query(
        r#"
        SELECT id, organization_id::bigint AS organization_id, contest_lock
        FROM contests
        WHERE key = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(key.trim())
    .fetch_optional(&pool)
    .await;

    let (cid, org_id, contest_lock) = match crow {
        Ok(Some(r)) => (
            r.get::<i32, _>("id"),
            r.get::<Option<i64>, _>("organization_id"),
            r.get::<Option<DateTime<Utc>>, _>("contest_lock"),
        ),
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let allowed = user.has_perm("rejudge_submission")
        || is_contest_site_admin(&user)
        || can_user_edit_contest(&pool, cid, org_id, &user).await;
    if !allowed {
        return forbidden("Permission 'rejudge_submission' or contest organizer role required.");
    }

    if let Some(lock_ts) = contest_lock
        && Utc::now() >= lock_ts
    {
        return forbidden("Contest submissions are locked against rejudging after contest_lock.");
    }

    let sub_ids: Vec<i32> = match sqlx::query_scalar(
        "SELECT id FROM submissions WHERE contest_id = $1 ORDER BY id ASC",
    )
    .bind(cid)
    .fetch_all(&pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    match crate::api::admin_routes::queue_submissions_for_rejudge(&pool, &sub_ids).await {
        Ok(queued) => {
            let _ = sqlx::query(
                "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details) VALUES ($1, 'rejudge_contest', 'contest', $2, $3)",
            )
            .bind(user.id)
            .bind(cid)
            .bind(serde_json::json!({ "contest_key": key, "count": queued.len() }))
            .execute(&pool)
            .await;

            Json(serde_json::json!({
                "status": "success",
                "contest_key": key,
                "queued_count": queued.len(),
                "submission_ids": queued,
                "message": format!("Queued {} contest submission(s) for rejudging", queued.len()),
            }))
            .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Resolves standard vs file-based `input_file` / `output_file` labels for PDF export.
pub(crate) fn resolve_export_io_files(
    io_method: &str,
    io_input_file: &str,
    io_output_file: &str,
) -> (String, String) {
    let is_file = io_method.trim().eq_ignore_ascii_case("file");
    let input_file = if is_file && !io_input_file.trim().is_empty() {
        io_input_file.trim().to_string()
    } else {
        "stdin".to_string()
    };
    let output_file = if is_file && !io_output_file.trim().is_empty() {
        io_output_file.trim().to_string()
    } else {
        "stdout".to_string()
    };
    (input_file, output_file)
}

/// Evaluates whether a caller may export full contest problem statements.
#[allow(clippy::too_many_arguments)]
pub(crate) fn can_export_contest_statements(
    can_view_contest: bool,
    is_privileged_organizer: bool,
    needs_access_code_unlock: bool,
    is_registered: bool,
    is_public: bool,
    personal_started: bool,
    has_started: bool,
    has_ended: bool,
) -> bool {
    if !can_view_contest {
        return false;
    }
    if is_privileged_organizer {
        return true;
    }
    if needs_access_code_unlock {
        return false;
    }
    (has_started || personal_started) && (is_registered || has_ended || is_public)
}

/// `GET /api/v2/contest/{key}/export-statements`: Exports ordered contest metadata & statements
/// (without editorials) in one authorized packet for Olympiad/LaTeX-style A4 vector PDF export.
pub async fn export_contest_statements(
    OptionalAuthUser(auth_user): OptionalAuthUser,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Query(params): Query<ListContestsQuery>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let lang = resolve_lang(
        params.lang.as_deref(),
        &OptionalAuthUser(auth_user.clone()),
        &headers,
    );

    let row = sqlx::query(
        r#"
        SELECT c.id, c.key,
               COALESCE(ct.name, c.name) AS localized_name,
               COALESCE(ct.description, c.description) AS localized_description,
               COALESCE(ct.rules, '') AS localized_rules,
               c.start_time, c.end_time,
               c.format, c.format_name, c.is_rated, c.run_pretests_only, c.enable_pretests,
               c.is_public, c.is_private, c.is_private_users, c.is_organization_private,
               c.organization_id::bigint AS organization_id, c.access_code,
               o.name AS org_name
        FROM contests c
        LEFT JOIN judge_contesttranslation ct ON ct.contest_id = c.id AND ct.lang = $2
        LEFT JOIN organizations o ON o.id = c.organization_id
        WHERE c.key = $1 AND c.deleted_at IS NULL
        "#,
    )
    .bind(&key)
    .bind(&lang)
    .fetch_optional(&pool)
    .await;

    let c = match row {
        Ok(Some(row)) => row,
        Ok(None) => return not_found("Contest not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let cid: i32 = c.get("id");
    let is_public: bool = c.get("is_public");
    let is_private: bool = c.get("is_private");
    let is_private_users: bool = c.get("is_private_users");
    let is_organization_private: bool = c.get("is_organization_private");
    let org_id: Option<i64> = c.get("organization_id");
    let access_code: String = c.get("access_code");

    let can_view = can_user_view_contest(
        &pool,
        cid,
        is_public,
        is_private,
        is_private_users,
        is_organization_private,
        org_id,
        &access_code,
        auth_user.as_ref(),
        false,
    )
    .await;

    let can_edit = match auth_user.as_ref() {
        Some(u) => can_user_edit_contest(&pool, cid, org_id, u).await,
        None => false,
    };
    let is_tester = match auth_user.as_ref() {
        Some(u) => sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM contest_testers WHERE contest_id = $1 AND user_id = $2)",
        )
        .bind(cid as i64)
        .bind(u.id as i64)
        .fetch_one(&pool)
        .await
        .unwrap_or(false),
        None => false,
    };
    let is_privileged_organizer = auth_user
        .as_ref()
        .is_some_and(|u| can_edit || is_tester || is_contest_site_admin(u));

    let my_reg = match auth_user.as_ref() {
        Some(u) => sqlx::query(
            "SELECT participation_start_time FROM contest_registrations WHERE active_participant(contest_id,user_id) AND contest_id = $1 AND user_id = $2",
        )
        .bind(cid)
        .bind(u.id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten(),
        None => None,
    };
    let is_registered = auth_user.is_some() && my_reg.is_some();
    let needs_access_code_unlock =
        !access_code.is_empty() && !can_edit && !is_tester && !is_registered;

    let start_time: DateTime<Utc> = c.get("start_time");
    let end_time: DateTime<Utc> = c.get("end_time");
    let now = Utc::now();
    let personal_started = my_reg
        .as_ref()
        .and_then(|r| r.get::<Option<DateTime<Utc>>, _>("participation_start_time"))
        .is_some_and(|ps| now >= ps);

    if !is_privileged_organizer && !is_registered {
        let restricted=sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM contest_problems cp JOIN problems p ON p.id=cp.problem_id WHERE cp.contest_id=$1 AND (NOT p.is_public OR p.is_organization_private OR p.publish_date>now()))").bind(cid).fetch_one(&pool).await.unwrap_or(true);
        if restricted {
            return forbidden("Contest statements are restricted.");
        }
    }
    if !can_export_contest_statements(
        can_view,
        is_privileged_organizer,
        needs_access_code_unlock,
        is_registered,
        is_public,
        personal_started,
        now >= start_time,
        now >= end_time,
    ) {
        return forbidden("Contest statements are not available for export yet.");
    }

    let p_rows = sqlx::query(
        r#"
        SELECT cp.problem_id, cp.letter, cp.label, cp.order_index, cp.points, cp.partial,
               p.code, p.name AS base_name, p.description AS base_description,
               p.time_limit, p.memory_limit, p.pdf_url, p.testcase_visibility,
               p.allow_full_markdown
        FROM contest_problems cp
        JOIN problems p ON cp.problem_id = p.id
        WHERE cp.contest_id = $1
        ORDER BY cp.order_index ASC, cp.problem_id ASC
        "#,
    )
    .bind(cid)
    .fetch_all(&pool)
    .await;

    let p_rows = match p_rows {
        Ok(rows) => rows,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let mut problems_out = Vec::with_capacity(p_rows.len());
    for (idx, p) in p_rows.into_iter().enumerate() {
        let pid: i32 = p.get("problem_id");
        let code: String = p.get("code");
        let p_label: String = p.get("label");
        let p_letter: String = p.get("letter");
        let eff_label = if !p_label.trim().is_empty() {
            p_label
        } else if !p_letter.trim().is_empty() {
            p_letter
        } else {
            format!("{}", idx + 1)
        };

        let trans_rows = sqlx::query(
            r#"
            SELECT lang, name, description, input_format, output_format, constraints, notes
            FROM judge_problemtranslation
            WHERE problem_id = $1
            "#,
        )
        .bind(pid)
        .fetch_all(&pool)
        .await
        .unwrap_or_default();

        let mut active_trans: Option<&sqlx::postgres::PgRow> = None;
        let mut fallback_trans: Option<&sqlx::postgres::PgRow> = None;
        for tr in &trans_rows {
            if tr.get::<String, _>("lang") == lang {
                active_trans = Some(tr);
                break;
            }
            if fallback_trans.is_none() {
                fallback_trans = Some(tr);
            }
        }
        let chosen = active_trans.or(fallback_trans);

        let name: String = chosen
            .map(|r| r.get::<String, _>("name"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| p.get("base_name"));
        let statement: String = chosen
            .map(|r| r.get::<String, _>("description"))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| p.get("base_description"));
        let input_format: String = chosen
            .map(|r| r.get::<String, _>("input_format"))
            .unwrap_or_default();
        let output_format: String = chosen
            .map(|r| r.get::<String, _>("output_format"))
            .unwrap_or_default();
        let constraints: String = chosen
            .map(|r| r.get::<String, _>("constraints"))
            .unwrap_or_default();
        let notes: String = chosen
            .map(|r| r.get::<String, _>("notes"))
            .unwrap_or_default();

        let (io_method, io_input_file, io_output_file) =
            super::v2_routes::fetch_problem_io_info(&pool, pid).await;
        let (input_file, output_file) =
            resolve_export_io_files(&io_method, &io_input_file, &io_output_file);
        let tc_vis: String = p.get("testcase_visibility");
        let samples = super::v2_routes::load_problem_samples(&pool, pid, &code, &tc_vis).await;

        problems_out.push(serde_json::json!({
            "label": eff_label,
            "order_index": p.get::<i32, _>("order_index"),
            "code": code,
            "name": name,
            "points": p.get::<f64, _>("points"),
            "partial_points": p.get::<bool, _>("partial"),
            "time_limit": p.get::<f64, _>("time_limit"),
            "memory_limit": p.get::<i32, _>("memory_limit"),
            "io_method": io_method,
            "input_file": input_file,
            "output_file": output_file,
            "statement": statement,
            "description": statement,
            "input_format": input_format,
            "output_format": output_format,
            "constraints": constraints,
            "notes": notes,
            "samples": samples,
            "pdf_url": p.get::<String, _>("pdf_url"),
            "allow_full_markdown": p.get::<bool, _>("allow_full_markdown"),
        }));
    }

    let duration_minutes = ((end_time - start_time).num_seconds().max(0) / 60).max(1);
    let site_name = super::admin_routes::current_site_name();
    let org_name: Option<String> = c.get("org_name");
    let format_raw: String = c.get("format");
    let format_name_raw: String = c.get("format_name");
    let format_display = if !format_name_raw.trim().is_empty() && format_name_raw != "default" {
        format_name_raw
    } else {
        format_raw
    };

    Json(serde_json::json!({
        "status": "success",
        "contest": {
            "key": c.get::<String, _>("key"),
            "name": c.get::<String, _>("localized_name"),
            "description": c.get::<String, _>("localized_description"),
            "start_time": start_time,
            "end_time": end_time,
            "duration_minutes": duration_minutes,
            "format_name": format_display,
            "organization_name": org_name,
            "site_name": site_name,
            "rules_markdown": c.get::<String, _>("localized_rules"),
            "is_rated": c.get::<bool, _>("is_rated"),
            "run_pretests_only": c.get::<bool, _>("run_pretests_only") || c.get::<bool, _>("enable_pretests"),
        },
        "problems": problems_out,
    }))
    .into_response()
}

fn clean_contest_progress_score(score: f64) -> f64 {
    let rounded = (score * 1_000_000.0).round() / 1_000_000.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn is_contest_problem_solved(has_full_ac: bool, best_score: f64, max_points: f64) -> bool {
    has_full_ac || (max_points > 0.0 && best_score + 1e-9 >= max_points)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anticheat_threshold_clamping() {
        assert_eq!(clamp_similarity_threshold(0.05), 0.1);
        assert_eq!(clamp_similarity_threshold(0.85), 0.85);
        assert_eq!(clamp_similarity_threshold(1.5), 1.0);
        assert_eq!(clamp_similarity_threshold(f64::NAN), 0.85);
    }

    #[test]
    fn system_test_selection_excludes_virtual_and_filters_pretest_passed() {
        // Virtual submissions are never enqueued for system test
        assert!(!should_enqueue_for_system_test(
            true,
            false,
            Some(true),
            "full",
            "AC"
        ));
        assert!(!should_enqueue_for_system_test(
            true,
            true,
            Some(true),
            "pretest",
            "AC"
        ));

        // With pretest_passed_only = true, only pretest-passing official submissions qualify
        assert!(should_enqueue_for_system_test(
            false,
            true,
            Some(true),
            "pretest",
            "AC"
        ));
        assert!(!should_enqueue_for_system_test(
            false,
            true,
            Some(false),
            "pretest",
            "WA"
        ));
        assert!(!should_enqueue_for_system_test(
            false,
            true,
            Some(false),
            "pretest",
            "AC"
        ));
        assert!(should_enqueue_for_system_test(
            false, true, None, "pretest", "AC"
        ));
        assert!(!should_enqueue_for_system_test(
            false, true, None, "pretest", "TLE"
        ));

        // With pretest_passed_only = false, every official submission qualifies
        assert!(should_enqueue_for_system_test(
            false,
            false,
            Some(false),
            "pretest",
            "WA"
        ));
        assert!(should_enqueue_for_system_test(
            false,
            false,
            Some(true),
            "pretest",
            "AC"
        ));
        assert!(should_enqueue_for_system_test(
            false, false, None, "full", "CE"
        ));
    }

    #[test]
    fn system_test_status_payload_computes_bounds_and_progress_percent() {
        let running = build_system_test_status_json("c1", "running", None, None, 4, 2, 1);
        assert_eq!(running["system_test_status"], "running");
        assert_eq!(running["total"], 4);
        assert_eq!(running["completed"], 2);
        assert_eq!(running["skipped_failed_pretests"], 1);
        assert_eq!(running["progress_percent"], 50);

        let done_empty = build_system_test_status_json("c1", "completed", None, None, 0, 0, 3);
        assert_eq!(done_empty["progress_percent"], 100);
    }

    #[test]
    fn export_statements_authorization_and_io_file_resolution() {
        assert_eq!(
            resolve_export_io_files("file", "OVUONG.INP", "OVUONG.OUT"),
            ("OVUONG.INP".to_string(), "OVUONG.OUT".to_string())
        );
        assert_eq!(
            resolve_export_io_files("standard", "IGNORED.INP", "IGNORED.OUT"),
            ("stdin".to_string(), "stdout".to_string())
        );
        assert_eq!(
            resolve_export_io_files("file", "", ""),
            ("stdin".to_string(), "stdout".to_string())
        );

        // Private / inaccessible contest is always denied.
        assert!(!can_export_contest_statements(
            false, true, false, true, true, true, true, false
        ));
        // Organizer can export ahead of start_time.
        assert!(can_export_contest_statements(
            true, true, false, false, false, false, false, false
        ));
        // Regular user / guest cannot export before start_time or while locked behind access code.
        assert!(!can_export_contest_statements(
            true, false, false, true, true, false, false, false
        ));
        assert!(!can_export_contest_statements(
            true, false, true, false, true, true, true, false
        ));
        // Registered user or live public contest can export once started.
        assert!(can_export_contest_statements(
            true, false, false, true, false, false, true, false
        ));
        assert!(can_export_contest_statements(
            true, false, false, false, true, false, true, false
        ));
    }

    #[test]
    fn contest_problem_progress_score_and_solved_logic() {
        assert_eq!(clean_contest_progress_score(-0.0), 0.0);
        assert_eq!(clean_contest_progress_score(3.500000001), 3.5);
        assert!(!is_contest_problem_solved(false, 0.0, 0.0));
        assert!(is_contest_problem_solved(true, 0.0, 0.0));
        assert!(!is_contest_problem_solved(false, 3.5, 7.0));
        assert!(is_contest_problem_solved(false, 7.0, 7.0));
        assert!(is_contest_problem_solved(true, 3.5, 7.0));
    }
}
