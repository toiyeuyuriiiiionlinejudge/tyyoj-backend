//! Owner & Super-Admin Audit Log read, field-diff preview, and safe transactional revert endpoints.
//!
//! Strictly gated behind [`RequireGlobalAdmin`] (`owner` / `super_admin` / `is_superuser`).
//! The underlying `admin_audit_logs` table is strictly append-only (no delete/purge endpoints),
//! and every revert writes a new `action = 'revert'` entry linked via `reverted_from_audit_id`.

use crate::audit::{
    AuditFieldDiff, AuditLogInput, compute_field_diffs, record_admin_audit, sanitize_audit_snapshot,
};
use crate::error::{AppError, pagination_bounds};
use crate::permissions::RequireGlobalAdmin;
use crate::problems::archive_parser::{
    ProblemTestcaseRow, SynthesizeManifestConfig, normalize_and_synthesize_yaml, problem_dir_for,
};
use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, QueryBuilder, Row};
use std::collections::HashSet;
use std::fs;

use super::admin_routes::{
    SiteConfig, get_dynamic_base_url, get_site_config_in_memory, is_registration_open,
    set_site_config_in_memory,
};
use super::problem_data::{AuthorizedProblem, compile_and_store_problem_checker};

// Query / Response DTOs

#[derive(Debug, Default, Deserialize)]
pub struct AdminAuditLogsQuery {
    pub q: Option<String>,
    pub actor: Option<String>,
    pub entity_type: Option<String>,
    pub action: Option<String>,
    pub revertible: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RevertAuditPayload {
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogSummaryDto {
    pub id: i64,
    pub audit_id: String,
    pub actor_user_id: Option<i64>,
    pub actor_username: String,
    pub actor_role: String,
    pub client_ip: String,
    pub action: String,
    pub entity_type: String,
    pub entity_id: String,
    pub entity_label: String,
    pub summary: String,
    pub changed_fields: Vec<String>,
    pub revertible: bool,
    pub reverted_from_audit_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogDetailDto {
    #[serde(flatten)]
    pub base: AuditLogSummaryDto,
    pub before_snapshot: Option<Value>,
    pub after_snapshot: Option<Value>,
    pub diffs: Vec<AuditFieldDiff>,
    pub metadata_json: Value,
    pub child_reverts: Vec<AuditLogSummaryDto>,
}

fn row_to_summary_dto(r: &sqlx::postgres::PgRow) -> AuditLogSummaryDto {
    let changed_val: Value = r.get("changed_fields");
    let changed_fields = changed_val
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    AuditLogSummaryDto {
        id: r.get("id"),
        audit_id: r.get("audit_id"),
        actor_user_id: r.get("actor_user_id"),
        actor_username: r.get("actor_username"),
        actor_role: r.get("actor_role"),
        client_ip: r.get("client_ip"),
        action: r.get("action"),
        entity_type: r.get("entity_type"),
        entity_id: r.get("entity_id"),
        entity_label: r.get("entity_label"),
        summary: r.get("summary"),
        changed_fields,
        revertible: r.get("revertible"),
        reverted_from_audit_id: r.get("reverted_from_audit_id"),
        created_at: r.get("created_at"),
    }
}

fn parse_filter_timestamp(
    raw: Option<&str>,
    end_of_day: bool,
) -> Result<Option<DateTime<Utc>>, &'static str> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    if let Ok(d) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive = if end_of_day {
            d.and_hms_micro_opt(23, 59, 59, 999_999)
        } else {
            d.and_hms_opt(0, 0, 0)
        }
        .ok_or("Invalid calendar date.")?;
        return Ok(Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)));
    }
    Err("Invalid timestamp filter (use RFC3339 or YYYY-MM-DD).")
}

fn normalize_action_filter(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "all" => Ok(None),
        "create" | "update" | "delete" | "revert" => Ok(Some(lower)),
        _ => Err("Invalid audit action filter."),
    }
}

fn normalize_entity_filter(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = trimmed.to_ascii_lowercase();
    if lower == "all" {
        return Ok(None);
    }
    if lower.len() <= 64
        && lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        Ok(Some(lower))
    } else {
        Err("Invalid entity_type filter.")
    }
}

struct AuditFilterParams<'a> {
    search_pat: &'a Option<String>,
    actor_pat: &'a Option<String>,
    entity_type: &'a Option<String>,
    action: &'a Option<String>,
    revertible: Option<bool>,
    from_ts: Option<DateTime<Utc>>,
    to_ts: Option<DateTime<Utc>>,
}

fn push_audit_filters<'a>(qb: &mut QueryBuilder<'a, sqlx::Postgres>, f: &AuditFilterParams<'a>) {
    qb.push(" WHERE 1=1");
    if let Some(pat) = f.search_pat {
        qb.push(" AND (aal.audit_id ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR aal.actor_username ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR aal.entity_id ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR aal.entity_label ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\' OR aal.summary ILIKE ")
            .push_bind(pat.as_str())
            .push(" ESCAPE '\\')");
    }
    if let Some(actor) = f.actor_pat {
        qb.push(" AND aal.actor_username ILIKE ")
            .push_bind(actor.as_str())
            .push(" ESCAPE '\\'");
    }
    if let Some(et) = f.entity_type {
        qb.push(" AND aal.entity_type = ").push_bind(et.as_str());
    }
    if let Some(act) = f.action {
        qb.push(" AND aal.action = ").push_bind(act.as_str());
    }
    if let Some(rev) = f.revertible {
        qb.push(" AND aal.revertible = ").push_bind(rev);
    }
    if let Some(from_dt) = f.from_ts {
        qb.push(" AND aal.created_at >= ").push_bind(from_dt);
    }
    if let Some(to_dt) = f.to_ts {
        qb.push(" AND aal.created_at <= ").push_bind(to_dt);
    }
}

async fn fetch_audit_row_by_ref(
    pool: &PgPool,
    id_or_audit_id: &str,
) -> Result<Option<sqlx::postgres::PgRow>, sqlx::Error> {
    let trimmed = id_or_audit_id.trim();
    if let Ok(num_id) = trimmed.parse::<i64>()
        && num_id > 0
    {
        return sqlx::query(
            r#"
            SELECT id, audit_id, actor_user_id, actor_username, actor_role, client_ip,
                   action, entity_type, entity_id, entity_label, summary,
                   before_snapshot, after_snapshot, changed_fields,
                   revertible, reverted_from_audit_id, metadata_json, created_at
            FROM admin_audit_logs
            WHERE id = $1
            "#,
        )
        .bind(num_id)
        .fetch_optional(pool)
        .await;
    }

    sqlx::query(
        r#"
        SELECT id, audit_id, actor_user_id, actor_username, actor_role, client_ip,
               action, entity_type, entity_id, entity_label, summary,
               before_snapshot, after_snapshot, changed_fields,
               revertible, reverted_from_audit_id, metadata_json, created_at
        FROM admin_audit_logs
        WHERE audit_id = $1
        "#,
    )
    .bind(trimmed)
    .fetch_optional(pool)
    .await
}

// Entity Snapshot Builders (shared across mutation handlers and revert engine)

/// Captures a redacted JSON snapshot of a problem + M2M role/staff sets.
pub(crate) async fn snapshot_problem(pool: &PgPool, code: &str) -> Option<Value> {
    let row = sqlx::query(
        r#"
        SELECT id, uid, code, name, description, time_limit, memory_limit, points,
               is_public, author_id, difficulty_rating, is_manually_managed, publish_date,
               is_organization_private, organization_id, allow_source_access,
               submission_source_visibility, testcase_visibility, testcase_result_visibility,
               allow_view_feedback, allow_full_markdown, pdf_url, source, license,
               partial_points, short_circuit, problem_group, problem_types, problem_tags,
               allowed_languages
        FROM problems
        WHERE code = $1
        "#,
    )
    .bind(code)
    .fetch_optional(pool)
    .await
    .ok()??;

    let problem_id: i32 = row.get("id");
    let author_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT user_id FROM problem_authors WHERE problem_id = $1 ORDER BY user_id ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let curator_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT user_id FROM problem_curators WHERE problem_id = $1 ORDER BY user_id ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let tester_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT user_id FROM problem_testers WHERE problem_id = $1 ORDER BY user_id ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let banned_user_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT user_id FROM problem_banned_users WHERE problem_id = $1 ORDER BY user_id ASC",
    )
    .bind(problem_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    Some(sanitize_audit_snapshot(json!({
        "id": problem_id,"uid":row.get::<String,_>("uid"),
        "code": row.get::<String, _>("code"),
        "name": row.get::<String, _>("name"),
        "description": row.get::<String, _>("description"),
        "time_limit": row.get::<f64, _>("time_limit"),
        "memory_limit": row.get::<i32, _>("memory_limit"),
        "points": row.get::<i32, _>("points"),
        "is_public": row.get::<bool, _>("is_public"),
        "author_id": row.get::<Option<i32>, _>("author_id"),
        "difficulty_rating": row.get::<Option<i32>, _>("difficulty_rating"),
        "is_manually_managed": row.get::<bool, _>("is_manually_managed"),
        "publish_date": row.get::<DateTime<Utc>, _>("publish_date"),
        "is_organization_private": row.get::<bool, _>("is_organization_private"),
        "organization_id": row.get::<Option<i64>, _>("organization_id"),
        "allow_source_access": row.get::<bool, _>("allow_source_access"),
        "submission_source_visibility": row.get::<String, _>("submission_source_visibility"),
        "testcase_visibility": row.get::<String, _>("testcase_visibility"),
        "testcase_result_visibility": row.get::<String, _>("testcase_result_visibility"),
        "allow_view_feedback": row.get::<bool, _>("allow_view_feedback"),
        "allow_full_markdown": row.get::<bool, _>("allow_full_markdown"),
        "pdf_url": row.get::<String, _>("pdf_url"),
        "source": row.get::<String, _>("source"),
        "license": row.get::<String, _>("license"),
        "partial_points": row.get::<bool, _>("partial_points"),
        "short_circuit": row.get::<bool, _>("short_circuit"),
        "problem_group": row.get::<String, _>("problem_group"),
        "problem_types": row.get::<Vec<String>, _>("problem_types"),
        "problem_tags": row.get::<Vec<String>, _>("problem_tags"),
        "allowed_languages": row.get::<Vec<String>, _>("allowed_languages"),
        "author_ids": author_ids,
        "curator_ids": curator_ids,
        "tester_ids": tester_ids,
        "banned_user_ids": banned_user_ids,
    })))
}

/// Captures a problem translation snapshot for `(code, lang)`.
pub(crate) async fn snapshot_problem_translation(
    pool: &PgPool,
    code: &str,
    lang: &str,
) -> Option<Value> {
    let row = sqlx::query(
        r#"
        SELECT p.id AS problem_id, p.code, pt.lang, pt.name, pt.description,
               pt.input_format, pt.output_format, pt.constraints, pt.notes, pt.editorial
        FROM judge_problemtranslation pt
        JOIN problems p ON p.id = pt.problem_id
        WHERE p.code = $1 AND pt.lang = $2
        "#,
    )
    .bind(code)
    .bind(lang)
    .fetch_optional(pool)
    .await
    .ok()??;

    Some(sanitize_audit_snapshot(json!({
        "problem_id": row.get::<i32, _>("problem_id"),
        "code": row.get::<String, _>("code"),
        "lang": row.get::<String, _>("lang"),
        "name": row.get::<String, _>("name"),
        "description": row.get::<String, _>("description"),
        "input_format": row.get::<String, _>("input_format"),
        "output_format": row.get::<String, _>("output_format"),
        "constraints": row.get::<String, _>("constraints"),
        "notes": row.get::<String, _>("notes"),
        "editorial": row.get::<String, _>("editorial"),
    })))
}

/// Captures a problem's checker & execution configuration, including `checker_source` on disk.
pub(crate) async fn snapshot_problem_checker(pool: &PgPool, code: &str) -> Option<Value> {
    let p_row = sqlx::query(
        "SELECT id, uid, code, partial_points, short_circuit FROM problems WHERE code = $1",
    )
    .bind(code)
    .fetch_optional(pool)
    .await
    .ok()??;

    let problem_id: i32 = p_row.get("id");
    let problem_code: String = p_row.get("code");
    let pd = sqlx::query(
        r#"
        SELECT grader, io_method, io_input_file, io_output_file,
               checker, checker_args, custom_checker_file, checker_status,
               output_limit_length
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
        checker_status,
        output_limit_length,
    ) = match pd {
        Some(r) => (
            r.get::<String, _>("grader"),
            r.get::<String, _>("io_method"),
            r.get::<String, _>("io_input_file"),
            r.get::<String, _>("io_output_file"),
            r.get::<String, _>("checker"),
            r.get::<String, _>("checker_args"),
            r.get::<String, _>("custom_checker_file"),
            r.get::<String, _>("checker_status"),
            r.get::<Option<i64>, _>("output_limit_length"),
        ),
        None => (
            "standard".to_string(),
            "standard".to_string(),
            String::new(),
            String::new(),
            "standard".to_string(),
            String::new(),
            String::new(),
            "none".to_string(),
            None,
        ),
    };

    let checker_source: Option<String> = if !custom_checker_file.trim().is_empty() {
        problem_dir_for(p_row.get("uid")).ok().and_then(|dir| {
            let safe_name = std::path::Path::new(&custom_checker_file).file_name()?;
            fs::read_to_string(dir.join(safe_name)).ok()
        })
    } else {
        None
    };

    Some(sanitize_audit_snapshot(json!({
        "problem_id": problem_id,
        "problem_code": problem_code,
        "grader": grader,
        "io_method": io_method,
        "io_input_file": io_input_file,
        "io_output_file": io_output_file,
        "checker": checker,
        "checker_args": checker_args,
        "custom_checker_file": custom_checker_file,
        "checker_status": checker_status,
        "output_limit_length": output_limit_length,
        "partial_points": p_row.get::<bool, _>("partial_points"),
        "short_circuit": p_row.get::<bool, _>("short_circuit"),
        "checker_source": checker_source,
    })))
}

/// Captures a contest snapshot including ordered problem bindings and role/access sets.
pub(crate) async fn snapshot_contest(pool: &PgPool, key: &str) -> Option<Value> {
    let row = sqlx::query(
        r#"
        SELECT id, key, name, description, summary, tags, start_time, end_time,
               time_limit_seconds, format, format_name, format_config,
               is_frozen, frozen_last_minutes, freeze_time, points_precision, is_rated,
               run_pretests_only, enable_pretests, auto_system_test,
               system_test_pretest_passed_only, count_pretest_points,
               show_resource_usage, use_clarifications, enable_team_formation,
               allow_list_participants, scoreboard_visibility, scoreboard_cache_duration,
               hide_problem_tags, hide_problem_authors, show_short_display,
               use_rating_floor, rating_floor, rate_all, rate_exclude_after_window,
               rate_disqualified, is_public, is_private, is_private_users,
               is_organization_private, organization_id, is_official,
               og_image, logo_override_image, pinned, disallow_common_name,
               max_team_size, disallow_virtual, contest_lock, locked_after,
               registration_start, registration_end, deleted_at,
               COALESCE(lock_external_chat, TRUE) AS lock_external_chat,
               COALESCE(contest_chat_mode, 'clarification_only') AS contest_chat_mode
        FROM contests
        WHERE key = $1
        "#,
    )
    .bind(key)
    .fetch_optional(pool)
    .await
    .ok()??;

    let contest_id: i32 = row.get("id");

    let cp_rows = sqlx::query(
        r#"
        SELECT p.uid,p.code AS problem_code, cp.letter, cp.label, cp.order_index,
               cp.points, cp.partial, cp.is_pretested, cp.max_submissions, cp.output_prefix_override
        FROM contest_problems cp
        JOIN problems p ON p.id = cp.problem_id
        WHERE cp.contest_id = $1
        ORDER BY cp.order_index ASC, cp.letter ASC
        "#,
    )
    .bind(contest_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let problems_json: Vec<Value> = cp_rows
        .into_iter()
        .map(|r| {
            json!({
                "problem_code": r.get::<String, _>("problem_code"), "problem_uid":r.get::<String,_>("uid"),
                "letter": r.get::<String, _>("letter"),
                "label": r.get::<String, _>("label"),
                "order_index": r.get::<i32, _>("order_index"),
                "points": r.get::<f64, _>("points"),
                "partial": r.get::<bool, _>("partial"),
                "is_pretested": r.get::<bool, _>("is_pretested"),
                "max_submissions": r.get::<Option<i32>, _>("max_submissions"),
                "output_prefix_override": r.get::<i32, _>("output_prefix_override"),
            })
        })
        .collect();

    let fetch_ids = |q: &'static str| async move {
        sqlx::query_scalar::<_, i64>(q)
            .bind(contest_id as i64)
            .fetch_all(pool)
            .await
            .unwrap_or_default()
    };

    let author_ids =
        fetch_ids("SELECT user_id FROM contest_authors WHERE contest_id = $1 ORDER BY user_id ASC")
            .await;
    let curator_ids = fetch_ids(
        "SELECT user_id FROM contest_curators WHERE contest_id = $1 ORDER BY user_id ASC",
    )
    .await;
    let tester_ids =
        fetch_ids("SELECT user_id FROM contest_testers WHERE contest_id = $1 ORDER BY user_id ASC")
            .await;
    let private_user_ids = fetch_ids(
        "SELECT user_id FROM contest_private_users WHERE contest_id = $1 ORDER BY user_id ASC",
    )
    .await;
    let scoreboard_viewer_ids = fetch_ids(
        "SELECT user_id FROM contest_scoreboard_viewers WHERE contest_id = $1 ORDER BY user_id ASC",
    )
    .await;
    let excluded_rating_ids = fetch_ids(
        "SELECT user_id FROM contest_excluded_ratings WHERE contest_id = $1 ORDER BY user_id ASC",
    )
    .await;
    let banned_user_ids = fetch_ids(
        "SELECT user_id FROM contest_banned_users WHERE contest_id = $1 ORDER BY user_id ASC",
    )
    .await;
    let banned_judge_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT judge_id FROM contest_banned_judges WHERE contest_id = $1 ORDER BY judge_id ASC",
    )
    .bind(contest_id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut map = serde_json::Map::new();
    map.insert("id".into(), json!(contest_id));
    map.insert("key".into(), json!(row.get::<String, _>("key")));
    map.insert("name".into(), json!(row.get::<String, _>("name")));
    map.insert(
        "description".into(),
        json!(row.get::<String, _>("description")),
    );
    map.insert("summary".into(), json!(row.get::<String, _>("summary")));
    map.insert("tags".into(), json!(row.get::<Vec<String>, _>("tags")));
    map.insert(
        "start_time".into(),
        json!(row.get::<DateTime<Utc>, _>("start_time")),
    );
    map.insert(
        "end_time".into(),
        json!(row.get::<DateTime<Utc>, _>("end_time")),
    );
    map.insert(
        "time_limit_seconds".into(),
        json!(row.get::<Option<f64>, _>("time_limit_seconds")),
    );
    map.insert("format".into(), json!(row.get::<String, _>("format")));
    map.insert(
        "format_name".into(),
        json!(row.get::<String, _>("format_name")),
    );
    map.insert("format_config".into(), row.get::<Value, _>("format_config"));
    map.insert("is_frozen".into(), json!(row.get::<bool, _>("is_frozen")));
    map.insert(
        "frozen_last_minutes".into(),
        json!(row.get::<i32, _>("frozen_last_minutes")),
    );
    map.insert(
        "freeze_time".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("freeze_time")),
    );
    map.insert(
        "points_precision".into(),
        json!(row.get::<i16, _>("points_precision")),
    );
    map.insert("is_rated".into(), json!(row.get::<bool, _>("is_rated")));
    map.insert(
        "run_pretests_only".into(),
        json!(row.get::<bool, _>("run_pretests_only")),
    );
    map.insert(
        "enable_pretests".into(),
        json!(row.get::<bool, _>("enable_pretests")),
    );
    map.insert(
        "auto_system_test".into(),
        json!(row.get::<bool, _>("auto_system_test")),
    );
    map.insert(
        "system_test_pretest_passed_only".into(),
        json!(row.get::<bool, _>("system_test_pretest_passed_only")),
    );
    map.insert(
        "count_pretest_points".into(),
        json!(row.get::<bool, _>("count_pretest_points")),
    );
    map.insert(
        "show_resource_usage".into(),
        json!(row.get::<bool, _>("show_resource_usage")),
    );
    map.insert(
        "use_clarifications".into(),
        json!(row.get::<bool, _>("use_clarifications")),
    );
    map.insert(
        "enable_team_formation".into(),
        json!(row.get::<bool, _>("enable_team_formation")),
    );
    map.insert(
        "allow_list_participants".into(),
        json!(row.get::<bool, _>("allow_list_participants")),
    );
    map.insert(
        "scoreboard_visibility".into(),
        json!(row.get::<String, _>("scoreboard_visibility")),
    );
    map.insert(
        "scoreboard_cache_duration".into(),
        json!(row.get::<i32, _>("scoreboard_cache_duration")),
    );
    map.insert(
        "hide_problem_tags".into(),
        json!(row.get::<bool, _>("hide_problem_tags")),
    );
    map.insert(
        "hide_problem_authors".into(),
        json!(row.get::<bool, _>("hide_problem_authors")),
    );
    map.insert(
        "show_short_display".into(),
        json!(row.get::<bool, _>("show_short_display")),
    );
    map.insert(
        "use_rating_floor".into(),
        json!(row.get::<bool, _>("use_rating_floor")),
    );
    map.insert(
        "rating_floor".into(),
        json!(row.get::<Option<i32>, _>("rating_floor")),
    );
    map.insert("rate_all".into(), json!(row.get::<bool, _>("rate_all")));
    map.insert(
        "rate_exclude_after_window".into(),
        json!(row.get::<bool, _>("rate_exclude_after_window")),
    );
    map.insert(
        "rate_disqualified".into(),
        json!(row.get::<bool, _>("rate_disqualified")),
    );
    map.insert("is_public".into(), json!(row.get::<bool, _>("is_public")));
    map.insert("is_private".into(), json!(row.get::<bool, _>("is_private")));
    map.insert(
        "is_private_users".into(),
        json!(row.get::<bool, _>("is_private_users")),
    );
    map.insert(
        "is_organization_private".into(),
        json!(row.get::<bool, _>("is_organization_private")),
    );
    map.insert(
        "organization_id".into(),
        json!(row.get::<Option<i64>, _>("organization_id")),
    );
    map.insert(
        "is_official".into(),
        json!(row.get::<bool, _>("is_official")),
    );
    map.insert("og_image".into(), json!(row.get::<String, _>("og_image")));
    map.insert(
        "logo_override_image".into(),
        json!(row.get::<String, _>("logo_override_image")),
    );
    map.insert("pinned".into(), json!(row.get::<bool, _>("pinned")));
    map.insert(
        "disallow_common_name".into(),
        json!(row.get::<bool, _>("disallow_common_name")),
    );
    map.insert(
        "max_team_size".into(),
        json!(row.get::<Option<i32>, _>("max_team_size")),
    );
    map.insert(
        "disallow_virtual".into(),
        json!(row.get::<bool, _>("disallow_virtual")),
    );
    map.insert(
        "contest_lock".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("contest_lock")),
    );
    map.insert(
        "locked_after".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("locked_after")),
    );
    map.insert(
        "registration_start".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("registration_start")),
    );
    map.insert(
        "registration_end".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("registration_end")),
    );
    map.insert(
        "lock_external_chat".into(),
        json!(row.get::<bool, _>("lock_external_chat")),
    );
    map.insert(
        "contest_chat_mode".into(),
        json!(row.get::<String, _>("contest_chat_mode")),
    );
    map.insert(
        "deleted_at".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("deleted_at")),
    );
    map.insert("problems".into(), Value::Array(problems_json));
    map.insert("author_ids".into(), json!(author_ids));
    map.insert("curator_ids".into(), json!(curator_ids));
    map.insert("tester_ids".into(), json!(tester_ids));
    map.insert("private_user_ids".into(), json!(private_user_ids));
    map.insert("scoreboard_viewer_ids".into(), json!(scoreboard_viewer_ids));
    map.insert("excluded_rating_ids".into(), json!(excluded_rating_ids));
    map.insert("banned_user_ids".into(), json!(banned_user_ids));
    map.insert("banned_judge_ids".into(), json!(banned_judge_ids));

    Some(sanitize_audit_snapshot(Value::Object(map)))
}

/// Captures a safe user/tier/permission snapshot (strictly excludes password hashes & 2FA secrets).
pub(crate) async fn snapshot_user_by_id(pool: &PgPool, user_id: i32) -> Option<Value> {
    let row = sqlx::query(
        r#"
        SELECT u.id, u.username, u.email, u.is_active, u.is_staff, u.is_superuser,
               u.is_banned, u.is_muted, u.admin_tier, u.media_quota_bytes,
               u.is_verified, u.verified_at, u.verified_method, u.storage_quota_bytes,
               u.chat_allow_dm, u.chat_muted_until, u.chat_mute_reason,
               u.pvp_points, u.checkin_streak, u.checkin_best_streak, u.last_checkin_date,
               u.pvp_ready_miss_count, u.pvp_queue_ban_until,
               COALESCE(p.display_rank, 'user') AS display_rank,
               COALESCE(p.rating, 0) AS rating,
               COALESCE(p.about, '') AS about
        FROM users u
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE u.id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()??;

    let perms: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT p.codename
        FROM user_permissions up
        JOIN permissions p ON p.id = up.permission_id
        WHERE up.user_id = $1
        ORDER BY p.codename ASC
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut snap = serde_json::Map::new();
    snap.insert("id".into(), json!(row.get::<i32, _>("id")));
    snap.insert("username".into(), json!(row.get::<String, _>("username")));
    snap.insert("email".into(), json!(row.get::<String, _>("email")));
    snap.insert("is_active".into(), json!(row.get::<bool, _>("is_active")));
    snap.insert("is_staff".into(), json!(row.get::<bool, _>("is_staff")));
    snap.insert(
        "is_superuser".into(),
        json!(row.get::<bool, _>("is_superuser")),
    );
    snap.insert("is_banned".into(), json!(row.get::<bool, _>("is_banned")));
    snap.insert("is_muted".into(), json!(row.get::<bool, _>("is_muted")));
    snap.insert(
        "admin_tier".into(),
        json!(row.get::<String, _>("admin_tier")),
    );
    snap.insert(
        "media_quota_bytes".into(),
        json!(row.get::<Option<i64>, _>("media_quota_bytes")),
    );
    snap.insert(
        "storage_quota_bytes".into(),
        json!(row.get::<Option<i64>, _>("storage_quota_bytes")),
    );
    snap.insert(
        "is_verified".into(),
        json!(row.get::<bool, _>("is_verified")),
    );
    snap.insert(
        "verified_at".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("verified_at")),
    );
    snap.insert(
        "verified_method".into(),
        json!(row.get::<String, _>("verified_method")),
    );
    snap.insert(
        "chat_allow_dm".into(),
        json!(row.get::<String, _>("chat_allow_dm")),
    );
    snap.insert(
        "chat_muted_until".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("chat_muted_until")),
    );
    snap.insert(
        "chat_mute_reason".into(),
        json!(row.get::<String, _>("chat_mute_reason")),
    );
    snap.insert("pvp_points".into(), json!(row.get::<i32, _>("pvp_points")));
    snap.insert(
        "checkin_streak".into(),
        json!(row.get::<i32, _>("checkin_streak")),
    );
    snap.insert(
        "checkin_best_streak".into(),
        json!(row.get::<i32, _>("checkin_best_streak")),
    );
    snap.insert(
        "last_checkin_date".into(),
        json!(
            row.get::<Option<NaiveDate>, _>("last_checkin_date")
                .map(|d| d.format("%Y-%m-%d").to_string())
        ),
    );
    snap.insert(
        "pvp_ready_miss_count".into(),
        json!(row.get::<i32, _>("pvp_ready_miss_count")),
    );
    snap.insert(
        "pvp_queue_ban_until".into(),
        json!(row.get::<Option<DateTime<Utc>>, _>("pvp_queue_ban_until")),
    );
    snap.insert(
        "display_rank".into(),
        json!(row.get::<String, _>("display_rank")),
    );
    snap.insert("rating".into(), json!(row.get::<i32, _>("rating")));
    snap.insert("about".into(), json!(row.get::<String, _>("about")));
    snap.insert("permissions".into(), json!(perms));
    Some(sanitize_audit_snapshot(Value::Object(snap)))
}

/// Captures a user snapshot by username.
pub(crate) async fn snapshot_user_by_username(pool: &PgPool, username: &str) -> Option<Value> {
    let uid: Option<i32> = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(username)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    match uid {
        Some(id) => snapshot_user_by_id(pool, id).await,
        None => None,
    }
}

/// Captures combined in-memory `SITE_CONFIG` + persisted `misc_config` site settings.
pub(crate) async fn snapshot_site_settings(pool: &PgPool) -> Value {
    let mut cfg = get_site_config_in_memory();
    cfg.registration_open = is_registration_open(pool).await;
    let media_base_url = super::media::get_media_base_url(pool).await;
    let (configured_base_url, effective_base_url) = get_dynamic_base_url(pool).await;
    let pvp_cfg = super::pvp::load_pvp_settings(pool).await;
    let chat_cfg = super::chat::load_chat_settings(pool).await;
    let verified_quota = super::media::get_verified_storage_quota_bytes(pool).await;
    cfg.media_base_url = Some(media_base_url.clone());
    cfg.base_url = Some(effective_base_url.clone());

    let mut snap = serde_json::Map::new();
    snap.insert("site_name".into(), json!(cfg.site_name));
    snap.insert("site_code".into(), json!(cfg.site_code));
    snap.insert("default_time_limit".into(), json!(cfg.default_time_limit));
    snap.insert(
        "default_memory_limit".into(),
        json!(cfg.default_memory_limit),
    );
    snap.insert("registration_open".into(), json!(cfg.registration_open));
    snap.insert("submissions_open".into(), json!(cfg.submissions_open));
    snap.insert("theme_default".into(), json!(cfg.theme_default));
    snap.insert(
        "max_submission_size_kb".into(),
        json!(cfg.max_submission_size_kb),
    );
    snap.insert("media_base_url".into(), json!(media_base_url));
    snap.insert("configured_base_url".into(), json!(configured_base_url));
    snap.insert("base_url".into(), json!(effective_base_url));
    snap.insert("pvp_enabled".into(), json!(pvp_cfg.enabled));
    snap.insert("checkin_enabled".into(), json!(pvp_cfg.checkin_enabled));
    snap.insert("pvp_1v1_stake_points".into(), json!(pvp_cfg.stake_points));
    snap.insert(
        "pvp_1v1_draw_penalty_points".into(),
        json!(pvp_cfg.draw_penalty_points),
    );
    snap.insert("pvp_1v1_duration_secs".into(), json!(pvp_cfg.duration_secs));
    snap.insert(
        "pvp_disconnect_grace_secs".into(),
        json!(pvp_cfg.disconnect_grace_secs),
    );
    snap.insert(
        "pvp_wrong_sub_penalty_secs".into(),
        json!(pvp_cfg.wrong_sub_penalty_secs),
    );
    snap.insert(
        "pvp_ready_check_secs".into(),
        json!(pvp_cfg.ready_check_secs),
    );
    snap.insert(
        "pvp_ready_penalty_base_secs".into(),
        json!(pvp_cfg.ready_penalty_base_secs),
    );
    snap.insert(
        "pvp_ready_penalty_max_secs".into(),
        json!(pvp_cfg.ready_penalty_max_secs),
    );
    snap.insert(
        "daily_checkin_rewards".into(),
        json!(pvp_cfg.daily_checkin_rewards),
    );
    snap.insert("verified_storage_quota_bytes".into(), json!(verified_quota));
    snap.insert("chat_enabled".into(), json!(chat_cfg.chat_enabled));
    snap.insert(
        "chat_global_enabled".into(),
        json!(chat_cfg.chat_global_enabled),
    );
    snap.insert("chat_dm_enabled".into(), json!(chat_cfg.chat_dm_enabled));
    snap.insert("chat_org_enabled".into(), json!(chat_cfg.chat_org_enabled));
    snap.insert("chat_pvp_enabled".into(), json!(chat_cfg.chat_pvp_enabled));
    snap.insert(
        "chat_contest_enabled".into(),
        json!(chat_cfg.chat_contest_enabled),
    );
    snap.insert(
        "chat_max_message_len".into(),
        json!(chat_cfg.chat_max_message_len),
    );
    snap.insert(
        "chat_rate_limit_count".into(),
        json!(chat_cfg.chat_rate_limit_count),
    );
    snap.insert(
        "chat_rate_limit_window_secs".into(),
        json!(chat_cfg.chat_rate_limit_window_secs),
    );
    sanitize_audit_snapshot(Value::Object(snap))
}

/// Captures judge configuration snapshot (strictly excluding `auth_key*` secret fields).
pub(crate) async fn snapshot_judge_by_id(pool: &PgPool, judge_id: i32) -> Option<Value> {
    let row = sqlx::query(
        r#"
        SELECT id, name, description, is_blocked, grading_slots, languages,
               auto_start, container_name, auto_start_disabled_by_crash, storage_roots
        FROM judge_judge
        WHERE id = $1
        "#,
    )
    .bind(judge_id)
    .fetch_optional(pool)
    .await
    .ok()??;

    Some(sanitize_audit_snapshot(json!({
        "id": row.get::<i32, _>("id"),
        "name": row.get::<String, _>("name"),
        "description": row.get::<String, _>("description"),
        "is_blocked": row.get::<bool, _>("is_blocked"),
        "grading_slots": row.get::<i32, _>("grading_slots"),
        "languages": row.get::<Value, _>("languages"),
        "auto_start": row.get::<bool, _>("auto_start"),
        "container_name": row.get::<String, _>("container_name"),
        "auto_start_disabled_by_crash": row.get::<bool, _>("auto_start_disabled_by_crash"),
        "storage_roots": row.get::<String, _>("storage_roots"),
    })))
}

/// Captures a judge snapshot by judge name.
pub(crate) async fn snapshot_judge_by_name(pool: &PgPool, name: &str) -> Option<Value> {
    let id: Option<i32> = sqlx::query_scalar("SELECT id FROM judge_judge WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    match id {
        Some(jid) => snapshot_judge_by_id(pool, jid).await,
        None => None,
    }
}

/// Captures a language definition snapshot.
pub(crate) async fn snapshot_language(pool: &PgPool, key: &str) -> Option<Value> {
    let row = sqlx::query(
        "SELECT id, key, name, short_name, common_name, ace_mode FROM languages WHERE key = $1",
    )
    .bind(key)
    .fetch_optional(pool)
    .await
    .ok()??;

    Some(sanitize_audit_snapshot(json!({
        "id": row.get::<i32, _>("id"),
        "key": row.get::<String, _>("key"),
        "name": row.get::<String, _>("name"),
        "short_name": row.get::<String, _>("short_name"),
        "common_name": row.get::<String, _>("common_name"),
        "ace_mode": row.get::<String, _>("ace_mode"),
    })))
}

/// Captures a blog post snapshot with ordered author IDs and tag IDs.
pub(crate) async fn snapshot_blog(pool: &PgPool, id_or_slug: &str) -> Option<Value> {
    let row = if let Ok(num_id) = id_or_slug.trim().parse::<i32>() {
        sqlx::query(
            r#"
            SELECT id, user_id, slug, title, summary, content, organization_id,
                   is_public, is_global, is_sticky, is_pinned, publish_after, og_image, deleted_at
            FROM blogs
            WHERE id = $1
            "#,
        )
        .bind(num_id)
        .fetch_optional(pool)
        .await
        .ok()?
    } else {
        sqlx::query(
            r#"
            SELECT id, user_id, slug, title, summary, content, organization_id,
                   is_public, is_global, is_sticky, is_pinned, publish_after, og_image, deleted_at
            FROM blogs
            WHERE slug = $1
            "#,
        )
        .bind(id_or_slug.trim())
        .fetch_optional(pool)
        .await
        .ok()?
    }?;

    let blog_id: i32 = row.get("id");
    let author_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT user_id FROM blog_post_authors WHERE blog_id = $1 ORDER BY author_order ASC, user_id ASC",
    )
    .bind(blog_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    let tag_ids: Vec<i32> = sqlx::query_scalar(
        "SELECT tag_id FROM blog_post_tags WHERE blog_id = $1 ORDER BY tag_id ASC",
    )
    .bind(blog_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    Some(sanitize_audit_snapshot(json!({
        "id": blog_id,
        "user_id": row.get::<i32, _>("user_id"),
        "slug": row.get::<String, _>("slug"),
        "title": row.get::<String, _>("title"),
        "summary": row.get::<String, _>("summary"),
        "content": row.get::<String, _>("content"),
        "organization_id": row.get::<Option<i64>, _>("organization_id"),
        "is_public": row.get::<bool, _>("is_public"),
        "is_global": row.get::<bool, _>("is_global"),
        "is_sticky": row.get::<bool, _>("is_sticky"),
        "is_pinned": row.get::<bool, _>("is_pinned"),
        "publish_after": row.get::<DateTime<Utc>, _>("publish_after"),
        "og_image": row.get::<String, _>("og_image"),
        "deleted_at": row.get::<Option<DateTime<Utc>>, _>("deleted_at"),
        "author_ids": author_ids,
        "tag_ids": tag_ids,
    })))
}

/// Captures an organization snapshot by slug.
pub(crate) async fn snapshot_organization(pool: &PgPool, slug: &str) -> Option<Value> {
    let row = sqlx::query(
        r#"
        SELECT id, slug, name, short_name, about, notice, logo_override_image,
               is_open, is_unlisted, max_size, max_members, max_problems,
               max_monthly_submissions, paid_credit
        FROM organizations
        WHERE slug = $1
        "#,
    )
    .bind(slug)
    .fetch_optional(pool)
    .await
    .ok()??;

    Some(sanitize_audit_snapshot(json!({
        "id": row.get::<i32, _>("id"),
        "slug": row.get::<String, _>("slug"),
        "name": row.get::<String, _>("name"),
        "short_name": row.get::<String, _>("short_name"),
        "about": row.get::<String, _>("about"),
        "notice": row.get::<String, _>("notice"),
        "logo_override_image": row.get::<String, _>("logo_override_image"),
        "is_open": row.get::<bool, _>("is_open"),
        "is_unlisted": row.get::<bool, _>("is_unlisted"),
        "max_size": row.get::<Option<i32>, _>("max_size"),
        "max_members": row.get::<i32, _>("max_members"),
        "max_problems": row.get::<i32, _>("max_problems"),
        "max_monthly_submissions": row.get::<i32, _>("max_monthly_submissions"),
        "paid_credit": row.get::<f64, _>("paid_credit"),
    })))
}

/// Fetches the current live state snapshot matching `(entity_type, entity_id)`.
async fn load_current_entity_snapshot(
    pool: &PgPool,
    entity_type: &str,
    entity_id: &str,
) -> Option<Value> {
    match entity_type {
        "problem_group" => {
            sqlx::query_scalar("SELECT to_jsonb(g) FROM problem_groups g WHERE id=$1")
                .bind(entity_id.parse::<i32>().ok()?)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten()
        }
        "problem" => snapshot_problem(pool, entity_id).await,
        "problem_translation" => {
            let (code, lang) = entity_id.rsplit_once(':')?;
            snapshot_problem_translation(pool, code, lang).await
        }
        "problem_checker" => snapshot_problem_checker(pool, entity_id).await,
        "contest" => snapshot_contest(pool, entity_id).await,
        "user" => {
            if let Ok(uid) = entity_id.parse::<i32>() {
                snapshot_user_by_id(pool, uid).await
            } else {
                snapshot_user_by_username(pool, entity_id).await
            }
        }
        "site_settings" => Some(snapshot_site_settings(pool).await),
        "judge" => {
            if let Ok(jid) = entity_id.parse::<i32>() {
                snapshot_judge_by_id(pool, jid).await
            } else {
                snapshot_judge_by_name(pool, entity_id).await
            }
        }
        "language" => snapshot_language(pool, entity_id).await,
        "blog" => snapshot_blog(pool, entity_id).await,
        "organization" => snapshot_organization(pool, entity_id).await,
        _ => None,
    }
}

// HTTP Read & Filter Endpoints (strictly owner / super_admin)

/// `GET /api/v2/admin/audit-logs`: Paginated immutable audit log viewer strictly for `owner` / `super_admin`.
pub async fn list_audit_logs(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Query(query): Query<AdminAuditLogsQuery>,
) -> impl IntoResponse {
    let action = match normalize_action_filter(query.action.as_deref()) {
        Ok(v) => v,
        Err(msg) => return AppError::bad_request("admin", msg, msg).into_response(),
    };
    let entity_type = match normalize_entity_filter(query.entity_type.as_deref()) {
        Ok(v) => v,
        Err(msg) => return AppError::bad_request("admin", msg, msg).into_response(),
    };
    let revertible = match query
        .revertible
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("") | Some("all") => None,
        Some("true") | Some("1") | Some("yes") => Some(true),
        Some("false") | Some("0") | Some("no") => Some(false),
        Some(_) => {
            return AppError::bad_request("admin", "Invalid revertible filter.", "Invalid bool")
                .into_response();
        }
    };
    let from_ts = match parse_filter_timestamp(query.from.as_deref(), false) {
        Ok(v) => v,
        Err(msg) => return AppError::bad_request("admin", msg, msg).into_response(),
    };
    let to_ts = match parse_filter_timestamp(query.to.as_deref(), true) {
        Ok(v) => v,
        Err(msg) => return AppError::bad_request("admin", msg, msg).into_response(),
    };

    let search_pat = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));
    let actor_pat = query
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", super::v2_routes::escape_like_pattern(s)));

    let (page, per_page, offset) = pagination_bounds(query.page, query.per_page, 25, 100);
    let filters = AuditFilterParams {
        search_pat: &search_pat,
        actor_pat: &actor_pat,
        entity_type: &entity_type,
        action: &action,
        revertible,
        from_ts,
        to_ts,
    };

    let mut count_qb =
        QueryBuilder::<sqlx::Postgres>::new("SELECT COUNT(*)::bigint FROM admin_audit_logs aal");
    push_audit_filters(&mut count_qb, &filters);
    let total: i64 = match count_qb.build_query_scalar().fetch_one(&pool).await {
        Ok(v) => v,
        Err(e) => {
            return AppError::internal(
                "database",
                format!("Failed counting admin_audit_logs: {}", e),
                Some("count_admin_audit_logs"),
                Some("Verify admin_audit_logs migration was applied."),
            )
            .into_response();
        }
    };

    let mut data_qb = QueryBuilder::<sqlx::Postgres>::new(
        r#"
        SELECT aal.id, aal.audit_id, aal.actor_user_id, aal.actor_username, aal.actor_role,
               aal.client_ip, aal.action, aal.entity_type, aal.entity_id, aal.entity_label,
               aal.summary, aal.changed_fields, aal.revertible, aal.reverted_from_audit_id,
               aal.created_at
        FROM admin_audit_logs aal
        "#,
    );
    push_audit_filters(&mut data_qb, &filters);
    data_qb
        .push(" ORDER BY aal.created_at DESC, aal.id DESC LIMIT ")
        .push_bind(per_page)
        .push(" OFFSET ")
        .push_bind(offset);

    let rows = match data_qb.build().fetch_all(&pool).await {
        Ok(r) => r,
        Err(e) => {
            return AppError::internal(
                "database",
                format!("Failed fetching admin_audit_logs: {}", e),
                Some("list_admin_audit_logs"),
                None,
            )
            .into_response();
        }
    };

    let summary_row = sqlx::query(
        r#"
        SELECT
            COUNT(*)::bigint AS total_all,
            COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours')::bigint AS changes_24h,
            COUNT(*) FILTER (WHERE action = 'revert')::bigint AS reverts_count,
            COUNT(*) FILTER (WHERE revertible = TRUE)::bigint AS revertible_count
        FROM admin_audit_logs
        "#,
    )
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let (total_all, changes_24h, reverts_count, revertible_count) = match summary_row {
        Some(r) => (
            r.get::<i64, _>("total_all"),
            r.get::<i64, _>("changes_24h"),
            r.get::<i64, _>("reverts_count"),
            r.get::<i64, _>("revertible_count"),
        ),
        None => (0, 0, 0, 0),
    };

    let items: Vec<AuditLogSummaryDto> = rows.iter().map(row_to_summary_dto).collect();
    let total_pages = if total == 0 {
        1
    } else {
        (total + per_page - 1) / per_page
    };

    Json(json!({
        "status": "success",
        "data": items,
        "summary": {
            "total": total_all,
            "changes_24h": changes_24h,
            "reverts_count": reverts_count,
            "revertible_count": revertible_count,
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

/// `GET /api/v2/admin/audit-logs/{id}`: Full snapshots, field diffs, metadata, and linked reverts.
pub async fn get_audit_log_detail(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Path(id_or_audit_id): Path<String>,
) -> impl IntoResponse {
    let row = match fetch_audit_row_by_ref(&pool, &id_or_audit_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(
                StatusCode::NOT_FOUND,
                "Audit log entry not found",
            )
            .into_response();
        }
        Err(e) => {
            return AppError::internal(
                "database",
                format!("Failed querying admin_audit_logs detail: {}", e),
                Some("get_audit_log_detail"),
                None,
            )
            .into_response();
        }
    };

    let base = row_to_summary_dto(&row);
    let before_snapshot: Option<Value> = row.get("before_snapshot");
    let after_snapshot: Option<Value> = row.get("after_snapshot");
    let metadata_json: Value = row.get("metadata_json");
    let diffs = compute_field_diffs(before_snapshot.as_ref(), after_snapshot.as_ref());

    let child_rows = sqlx::query(
        r#"
        SELECT id, audit_id, actor_user_id, actor_username, actor_role, client_ip,
               action, entity_type, entity_id, entity_label, summary,
               changed_fields, revertible, reverted_from_audit_id, created_at
        FROM admin_audit_logs
        WHERE reverted_from_audit_id = $1
        ORDER BY created_at DESC, id DESC
        "#,
    )
    .bind(&base.audit_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let child_reverts = child_rows.iter().map(row_to_summary_dto).collect();
    let detail = AuditLogDetailDto {
        base,
        before_snapshot,
        after_snapshot,
        diffs,
        metadata_json,
        child_reverts,
    };

    Json(json!({
        "status": "success",
        "data": detail,
    }))
    .into_response()
}

// Revert Safety Analysis & Preview

#[derive(Debug)]
struct RevertPlan {
    audit_db_id: i64,
    audit_id: String,
    action: String,
    entity_type: String,
    entity_id: String,
    entity_label: String,
    before_snapshot: Option<Value>,
    current_snapshot: Option<Value>,
    diffs: Vec<AuditFieldDiff>,
    can_revert: bool,
    blocked_reason: Option<String>,
    warnings: Vec<String>,
}

async fn check_user_revert_safety(
    pool: &PgPool,
    admin_user_id: i32,
    entity_id: &str,
    target_user: &Value,
) -> Option<String> {
    let target_id = target_user
        .get("id")
        .and_then(|v| v.as_i64())
        .or_else(|| entity_id.parse::<i64>().ok())?;
    let target_tier = target_user
        .get("admin_tier")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let target_active = target_user
        .get("is_active")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let target_banned = target_user
        .get("is_banned")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let target_staff = target_user
        .get("is_staff")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Prevent self-lockout / self-demotion out of global admin privileges.
    if target_id == admin_user_id as i64 {
        let keeps_global = matches!(target_tier, "owner" | "super_admin")
            || target_user
                .get("is_superuser")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if !target_active || target_banned || !target_staff || !keeps_global {
            return Some(
                "Cannot revert your own account into a banned, inactive, or lower-privilege state."
                    .to_string(),
            );
        }
    }

    // Prevent leaving the platform with zero active unbanned owners.
    let target_is_active_owner = target_tier == "owner" && target_active && !target_banned;
    if !target_is_active_owner {
        let current_is_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND admin_tier = 'owner' AND is_active = TRUE AND is_banned = FALSE)",
        )
        .bind(target_id as i32)
        .fetch_one(pool)
        .await
        .unwrap_or(false);

        if current_is_owner {
            let remaining_owners: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM users WHERE id <> $1 AND admin_tier = 'owner' AND is_active = TRUE AND is_banned = FALSE",
            )
            .bind(target_id as i32)
            .fetch_one(pool)
            .await
            .unwrap_or(0);

            if remaining_owners == 0 {
                return Some(
                    "Cannot revert the last remaining active owner account out of the owner tier."
                        .to_string(),
                );
            }
        }
    }

    None
}

struct NameSql {
    lookup: &'static str,
    lock: &'static str,
    lock_table: &'static str,
    occupied: &'static str,
    rename: &'static str,
}

fn shortname_columns(kind: &str) -> Option<(NameSql, &'static str)> {
    match kind {
        "problem" | "problem_checker" | "problem_translation" => Some((
            NameSql {
                lookup: "SELECT code FROM problems WHERE id=$1",
                lock: "SELECT code FROM problems WHERE id=$1 FOR UPDATE",
                lock_table: "LOCK TABLE problems IN SHARE ROW EXCLUSIVE MODE",
                occupied: "SELECT EXISTS(SELECT FROM problems WHERE code=$1)",
                rename: "UPDATE problems SET code=$1 WHERE id=$2",
            },
            "code",
        )),
        "organization" => Some((
            NameSql {
                lookup: "SELECT slug FROM organizations WHERE id=$1",
                lock: "SELECT slug FROM organizations WHERE id=$1 FOR UPDATE",
                lock_table: "LOCK TABLE organizations IN SHARE ROW EXCLUSIVE MODE",
                occupied: "SELECT EXISTS(SELECT FROM organizations WHERE slug=$1)",
                rename: "UPDATE organizations SET slug=$1 WHERE id=$2",
            },
            "slug",
        )),
        "contest" => Some((
            NameSql {
                lookup: "SELECT key FROM contests WHERE id=$1",
                lock: "SELECT key FROM contests WHERE id=$1 FOR UPDATE",
                lock_table: "LOCK TABLE contests IN SHARE ROW EXCLUSIVE MODE",
                occupied: "SELECT EXISTS(SELECT FROM contests WHERE key=$1)",
                rename: "UPDATE contests SET key=$1 WHERE id=$2",
            },
            "key",
        )),
        "blog" => Some((
            NameSql {
                lookup: "SELECT slug FROM blogs WHERE id=$1",
                lock: "SELECT slug FROM blogs WHERE id=$1 FOR UPDATE",
                lock_table: "LOCK TABLE blogs IN SHARE ROW EXCLUSIVE MODE",
                occupied: "SELECT EXISTS(SELECT FROM blogs WHERE slug=$1)",
                rename: "UPDATE blogs SET slug=$1 WHERE id=$2",
            },
            "slug",
        )),
        "problem_group" => Some((
            NameSql {
                lookup: "SELECT shortname FROM problem_groups WHERE id=$1",
                lock: "SELECT shortname FROM problem_groups WHERE id=$1 FOR UPDATE",
                lock_table: "LOCK TABLE problem_groups IN SHARE ROW EXCLUSIVE MODE",
                occupied: "SELECT EXISTS(SELECT FROM problem_groups WHERE shortname=$1)",
                rename: "UPDATE problem_groups SET shortname=$1 WHERE id=$2",
            },
            "shortname",
        )),
        _ => None,
    }
}

async fn build_revert_plan(
    pool: &PgPool,
    admin: &RequireGlobalAdmin,
    id_or_audit_id: &str,
) -> Result<RevertPlan, Box<Response>> {
    let row = match fetch_audit_row_by_ref(pool, id_or_audit_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Err(Box::new(
                crate::error::sanitized_error(StatusCode::NOT_FOUND, "Audit log entry not found")
                    .into_response(),
            ));
        }
        Err(e) => {
            return Err(Box::new(
                AppError::internal(
                    "database",
                    format!("Failed loading audit log for revert: {}", e),
                    Some("build_revert_plan"),
                    None,
                )
                .into_response(),
            ));
        }
    };

    let audit_db_id: i64 = row.get("id");
    let audit_id: String = row.get("audit_id");
    let action: String = row.get("action");
    let entity_type: String = row.get("entity_type");
    let entity_id: String = row.get("entity_id");
    let entity_label: String = row.get("entity_label");
    let revertible: bool = row.get("revertible");
    let before_snapshot: Option<Value> = row.get("before_snapshot");

    let mut entity_id = entity_id;
    let after: Option<Value> = row.get("after_snapshot");
    if let Some((sql, _)) = shortname_columns(&entity_type)
        && entity_type != "problem_group"
    {
        let snapshot = before_snapshot
            .as_ref()
            .or(after.as_ref())
            .ok_or_else(|| Box::new(StatusCode::CONFLICT.into_response()))?;
        let original = snapshot["id"]
            .as_i64()
            .or_else(|| snapshot["problem_id"].as_i64())
            .ok_or_else(|| Box::new(StatusCode::CONFLICT.into_response()))?
            as i32;
        let name = sqlx::query_scalar::<_, String>(sql.lookup)
            .bind(original)
            .fetch_optional(pool)
            .await
            .map_err(|_| Box::new(StatusCode::INTERNAL_SERVER_ERROR.into_response()))?;
        match name {
            Some(current) => {
                entity_id = if entity_type == "problem_translation" {
                    format!("{}:{}", current, entity_id.rsplit(':').next().unwrap_or(""))
                } else {
                    current
                }
            }
            None if action == "delete" && before_snapshot.is_some() => {}
            None => return Err(Box::new(StatusCode::CONFLICT.into_response())),
        }
    }
    let current_snapshot = load_current_entity_snapshot(pool, &entity_type, &entity_id).await;
    let mut diffs = compute_field_diffs(current_snapshot.as_ref(), before_snapshot.as_ref());
    let mut can_revert = revertible;
    let mut blocked_reason: Option<String> = None;
    let mut warnings: Vec<String> = Vec::new();

    if !revertible {
        blocked_reason = Some(format!(
            "Audit entry {} ({}) is marked non-revertible to protect binary/secret/destructive state.",
            audit_id, entity_type
        ));
    } else if action != "create" && before_snapshot.is_none() {
        can_revert = false;
        blocked_reason = Some(
            "This audit entry does not have a before_snapshot available for restoration."
                .to_string(),
        );
    }

    if can_revert {
        match entity_type.as_str() {
            "user" => {
                if let Some(ref target) = before_snapshot {
                    if let Some(reason) =
                        check_user_revert_safety(pool, admin.0.id, &entity_id, target).await
                    {
                        can_revert = false;
                        blocked_reason = Some(reason);
                    }
                } else {
                    can_revert = false;
                    blocked_reason = Some(
                        "Cannot revert user creation cleanly without a prior snapshot.".to_string(),
                    );
                }
            }
            "problem_checker" => {
                if current_snapshot.is_none() {
                    can_revert = false;
                    blocked_reason = Some(format!(
                        "Problem '{}' no longer exists on the platform.",
                        entity_id
                    ));
                } else {
                    warnings.push(
                        "Reverting checker configuration will restore checker source on disk and automatically recompile if configured for a custom checker."
                            .to_string(),
                    );
                }
            }
            "problem" | "contest" | "blog" | "organization" | "judge" | "problem_translation" => {
                if before_snapshot.is_none() && current_snapshot.is_some() {
                    warnings.push(format!(
                        "Target {} '{}' had no prior snapshot (this will remove the created entity if no blocking references exist).",
                        entity_type, entity_id
                    ));
                    if entity_type == "problem" {
                        let sub_cnt: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*)::bigint FROM submissions s JOIN problems p ON p.id = s.problem_id WHERE p.code = $1",
                        )
                        .bind(&entity_id)
                        .fetch_one(pool)
                        .await
                        .unwrap_or(0);
                        if sub_cnt > 0 {
                            can_revert = false;
                            blocked_reason = Some(format!(
                                "Cannot delete newly created problem '{}' because {} submission(s) already reference it.",
                                entity_id, sub_cnt
                            ));
                        }
                    } else if entity_type == "contest" {
                        let sub_cnt: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*)::bigint FROM submissions s JOIN contests c ON c.id = s.contest_id WHERE c.key = $1",
                        )
                        .bind(&entity_id)
                        .fetch_one(pool)
                        .await
                        .unwrap_or(0);
                        if sub_cnt > 0 {
                            can_revert = false;
                            blocked_reason = Some(format!(
                                "Cannot delete newly created contest '{}' because {} submission(s) already reference it.",
                                entity_id, sub_cnt
                            ));
                        }
                    }
                }
            }
            "site_settings" | "language" | "problem_group" => {}
            other => {
                can_revert = false;
                blocked_reason = Some(format!(
                    "Unsupported revert target entity type '{}'.",
                    other
                ));
            }
        }
    }

    // Also include prior child reverts warning if already reverted once.
    let prior_revert_id: Option<String> = sqlx::query_scalar(
        "SELECT audit_id FROM admin_audit_logs WHERE reverted_from_audit_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&audit_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    if let Some(prev_rev) = prior_revert_id {
        warnings.push(format!(
            "A revert entry ({}) already targeted {}; reverting again will compute diffs against the live current state.",
            prev_rev, audit_id
        ));
    }

    if diffs.is_empty() && can_revert && before_snapshot.is_some() {
        warnings.push("Current live state already matches the target snapshot.".to_string());
    }
    diffs.truncate(500);

    Ok(RevertPlan {
        audit_db_id,
        audit_id,
        action,
        entity_type,
        entity_id,
        entity_label,
        before_snapshot,
        current_snapshot,
        diffs,
        can_revert,
        blocked_reason,
        warnings,
    })
}

/// `GET /api/v2/admin/audit-logs/{id}/revert-preview`: Diffs `current live -> target before_snapshot` + safety checks.
pub async fn get_audit_revert_preview(
    admin: RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Path(id_or_audit_id): Path<String>,
) -> impl IntoResponse {
    let plan = match build_revert_plan(&pool, &admin, &id_or_audit_id).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    Json(json!({
        "status": "success",
        "data": {
            "id": plan.audit_db_id,
            "audit_id": plan.audit_id,
            "action": plan.action,
            "entity_type": plan.entity_type,
            "entity_id": plan.entity_id,
            "entity_label": plan.entity_label,
            "can_revert": plan.can_revert,
            "blocked_reason": plan.blocked_reason,
            "warnings": plan.warnings,
            "current_snapshot": plan.current_snapshot,
            "target_snapshot": plan.before_snapshot,
            "diffs": plan.diffs,
        }
    }))
    .into_response()
}

// Transactional Entity Revert Executors

fn json_str_vec(obj: &Value, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn json_i32_vec(obj: &Value, key: &str) -> Vec<i32> {
    obj.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_i64().map(|n| n as i32))
                .collect()
        })
        .unwrap_or_default()
}

fn json_i64_vec(obj: &Value, key: &str) -> Vec<i64> {
    obj.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_i64()).collect())
        .unwrap_or_default()
}

fn json_dt_opt(obj: &Value, key: &str) -> Option<DateTime<Utc>> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

async fn filter_existing_user_ids(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ids: &[i32],
) -> Vec<i32> {
    if ids.is_empty() {
        return Vec::new();
    }
    let existing: Vec<i32> = sqlx::query_scalar("SELECT id FROM users WHERE id = ANY($1)")
        .bind(ids)
        .fetch_all(&mut **tx)
        .await
        .unwrap_or_default();
    let allowed: HashSet<i32> = existing.into_iter().collect();
    ids.iter()
        .copied()
        .filter(|id| allowed.contains(id))
        .collect()
}

async fn filter_existing_user_i64_ids(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ids: &[i64],
) -> Vec<i64> {
    if ids.is_empty() {
        return Vec::new();
    }
    let i32_ids: Vec<i32> = ids.iter().map(|&id| id as i32).collect();
    let existing: Vec<i32> = sqlx::query_scalar("SELECT id FROM users WHERE id = ANY($1)")
        .bind(&i32_ids)
        .fetch_all(&mut **tx)
        .await
        .unwrap_or_default();
    let allowed: HashSet<i64> = existing.into_iter().map(|id| id as i64).collect();
    ids.iter()
        .copied()
        .filter(|id| allowed.contains(id))
        .collect()
}

async fn sync_problem_m2m(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    table: &str,
    problem_id: i32,
    ids: &[i32],
) -> Result<(), sqlx::Error> {
    let (del_sql, ins_sql): (&'static str, &'static str) = match table {
        "problem_authors" => (
            "DELETE FROM problem_authors WHERE problem_id = $1",
            "INSERT INTO problem_authors (problem_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "problem_curators" => (
            "DELETE FROM problem_curators WHERE problem_id = $1",
            "INSERT INTO problem_curators (problem_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "problem_testers" => (
            "DELETE FROM problem_testers WHERE problem_id = $1",
            "INSERT INTO problem_testers (problem_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "problem_banned_users" => (
            "DELETE FROM problem_banned_users WHERE problem_id = $1",
            "INSERT INTO problem_banned_users (problem_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        _ => return Ok(()),
    };
    let valid_ids = filter_existing_user_ids(tx, ids).await;
    sqlx::query(del_sql)
        .bind(problem_id)
        .execute(&mut **tx)
        .await?;
    for uid in valid_ids {
        sqlx::query(ins_sql)
            .bind(problem_id)
            .bind(uid)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn revert_problem_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity_id: &str,
    target: Option<&Value>,
) -> Result<(), String> {
    let Some(t) = target else {
        sqlx::query("DELETE FROM problems WHERE code = $1")
            .bind(entity_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed deleting problem during create revert: {}", e))?;
        return Ok(());
    };

    let code = t
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or(entity_id)
        .to_string();
    let name = t
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&code)
        .to_string();
    let description = t
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let time_limit = t.get("time_limit").and_then(|v| v.as_f64()).unwrap_or(1.0);
    let memory_limit = t
        .get("memory_limit")
        .and_then(|v| v.as_i64())
        .unwrap_or(65536) as i32;
    let points = t.get("points").and_then(|v| v.as_i64()).unwrap_or(100) as i32;
    let is_public = t.get("is_public").and_then(|v| v.as_bool()).unwrap_or(true);
    let raw_author_id = t
        .get("author_id")
        .and_then(|v| v.as_i64())
        .map(|n| n as i32);
    let author_id = match raw_author_id {
        Some(uid) => {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
                    .bind(uid)
                    .fetch_one(&mut **tx)
                    .await
                    .unwrap_or(false);
            if exists { Some(uid) } else { None }
        }
        None => None,
    };
    let difficulty_rating = t
        .get("difficulty_rating")
        .and_then(|v| v.as_i64())
        .map(|n| n as i32);
    let is_manually_managed = t
        .get("is_manually_managed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let publish_date = json_dt_opt(t, "publish_date").unwrap_or_else(Utc::now);
    let is_organization_private = t
        .get("is_organization_private")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let raw_org_id = t.get("organization_id").and_then(|v| v.as_i64());
    let organization_id = match raw_org_id {
        Some(oid) => {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organizations WHERE id = $1)")
                    .bind(oid as i32)
                    .fetch_one(&mut **tx)
                    .await
                    .unwrap_or(false);
            if exists { Some(oid) } else { None }
        }
        None => None,
    };
    let allow_source_access = t
        .get("allow_source_access")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let submission_source_visibility = t
        .get("submission_source_visibility")
        .and_then(|v| v.as_str())
        .unwrap_or("global")
        .to_string();
    let testcase_visibility = t
        .get("testcase_visibility")
        .and_then(|v| v.as_str())
        .unwrap_or("authors")
        .to_string();
    let testcase_result_visibility = t
        .get("testcase_result_visibility")
        .and_then(|v| v.as_str())
        .unwrap_or("all")
        .to_string();
    let allow_view_feedback = t
        .get("allow_view_feedback")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let allow_full_markdown = t
        .get("allow_full_markdown")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let pdf_url = t
        .get("pdf_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let source = t
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let license = t
        .get("license")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let partial_points = t
        .get("partial_points")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let short_circuit = t
        .get("short_circuit")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let problem_group = t
        .get("problem_group")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let problem_types = json_str_vec(t, "problem_types");
    let problem_tags = json_str_vec(t, "problem_tags");
    let allowed_languages = json_str_vec(t, "allowed_languages");

    let existing_id: Option<i32> = sqlx::query_scalar("SELECT id FROM problems WHERE code = $1")
        .bind(&code)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| format!("Failed checking problem existence: {}", e))?;

    let problem_id: i32 = if let Some(pid) = existing_id {
        sqlx::query(
            r#"
            UPDATE problems
            SET name = $2, description = $3, time_limit = $4, memory_limit = $5, points = $6,
                is_public = $7, author_id = $8, difficulty_rating = $9,
                is_manually_managed = $10, publish_date = $11, is_organization_private = $12,
                organization_id = $13, allow_source_access = $14,
                submission_source_visibility = $15, testcase_visibility = $16,
                testcase_result_visibility = $17, allow_view_feedback = $18,
                allow_full_markdown = $19, pdf_url = $20, source = $21, license = $22,
                partial_points = $23, short_circuit = $24, problem_group = $25,
                problem_types = $26, problem_tags = $27, allowed_languages = $28
            WHERE id = $1
            "#,
        )
        .bind(pid)
        .bind(&name)
        .bind(&description)
        .bind(time_limit)
        .bind(memory_limit)
        .bind(points)
        .bind(is_public)
        .bind(author_id)
        .bind(difficulty_rating)
        .bind(is_manually_managed)
        .bind(publish_date)
        .bind(is_organization_private)
        .bind(organization_id)
        .bind(allow_source_access)
        .bind(&submission_source_visibility)
        .bind(&testcase_visibility)
        .bind(&testcase_result_visibility)
        .bind(allow_view_feedback)
        .bind(allow_full_markdown)
        .bind(&pdf_url)
        .bind(&source)
        .bind(&license)
        .bind(partial_points)
        .bind(short_circuit)
        .bind(&problem_group)
        .bind(&problem_types)
        .bind(&problem_tags)
        .bind(&allowed_languages)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed restoring problem '{}': {}", code, e))?;
        pid
    } else {
        let original_id = t["id"].as_i64().ok_or("Missing original ID")? as i32;
        let original_uid: String =
            sqlx::query_scalar("SELECT uid FROM problem_identity WHERE problem_id=$1")
                .bind(original_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| "Missing original identity")?;
        let inserted_id: i32 = sqlx::query_scalar(
            r#"
            INSERT INTO problems (
                code, name, description, time_limit, memory_limit, points,
                is_public, author_id, difficulty_rating, is_manually_managed, publish_date,
                is_organization_private, organization_id, allow_source_access,
                submission_source_visibility, testcase_visibility, testcase_result_visibility,
                allow_view_feedback, allow_full_markdown, pdf_url, source, license,
                partial_points, short_circuit, problem_group, problem_types, problem_tags,
                allowed_languages,id,uid
            )
            VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11,
                $12, $13, $14,
                $15, $16, $17,
                $18, $19, $20, $21, $22,
                $23, $24, $25, $26, $27,
                $28,$29,$30
            )
            RETURNING id
            "#,
        )
        .bind(&code)
        .bind(&name)
        .bind(&description)
        .bind(time_limit)
        .bind(memory_limit)
        .bind(points)
        .bind(is_public)
        .bind(author_id)
        .bind(difficulty_rating)
        .bind(is_manually_managed)
        .bind(publish_date)
        .bind(is_organization_private)
        .bind(organization_id)
        .bind(allow_source_access)
        .bind(&submission_source_visibility)
        .bind(&testcase_visibility)
        .bind(&testcase_result_visibility)
        .bind(allow_view_feedback)
        .bind(allow_full_markdown)
        .bind(&pdf_url)
        .bind(&source)
        .bind(&license)
        .bind(partial_points)
        .bind(short_circuit)
        .bind(&problem_group)
        .bind(&problem_types)
        .bind(&problem_tags)
        .bind(&allowed_languages)
        .bind(original_id)
        .bind(original_uid)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| format!("Failed recreating deleted problem '{}': {}", code, e))?;
        inserted_id
    };

    if t.get("author_ids").is_some() {
        sync_problem_m2m(
            tx,
            "problem_authors",
            problem_id,
            &json_i32_vec(t, "author_ids"),
        )
        .await
        .map_err(|e| format!("Failed restoring problem_authors: {}", e))?;
    }
    if t.get("curator_ids").is_some() {
        sync_problem_m2m(
            tx,
            "problem_curators",
            problem_id,
            &json_i32_vec(t, "curator_ids"),
        )
        .await
        .map_err(|e| format!("Failed restoring problem_curators: {}", e))?;
    }
    if t.get("tester_ids").is_some() {
        sync_problem_m2m(
            tx,
            "problem_testers",
            problem_id,
            &json_i32_vec(t, "tester_ids"),
        )
        .await
        .map_err(|e| format!("Failed restoring problem_testers: {}", e))?;
    }
    if t.get("banned_user_ids").is_some() {
        sync_problem_m2m(
            tx,
            "problem_banned_users",
            problem_id,
            &json_i32_vec(t, "banned_user_ids"),
        )
        .await
        .map_err(|e| format!("Failed restoring problem_banned_users: {}", e))?;
    }

    Ok(())
}

async fn revert_problem_translation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity_id: &str,
    target: Option<&Value>,
) -> Result<String, String> {
    let (code, lang) = entity_id
        .rsplit_once(':')
        .ok_or_else(|| "Malformed problem_translation entity_id".to_string())?;
    let problem_id: i32 = sqlx::query_scalar("SELECT id FROM problems WHERE code = $1")
        .bind(code)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| format!("Failed resolving problem '{}': {}", code, e))?
        .ok_or_else(|| format!("Problem '{}' no longer exists", code))?;

    let Some(t) = target else {
        sqlx::query("DELETE FROM judge_problemtranslation WHERE problem_id = $1 AND lang = $2")
            .bind(problem_id)
            .bind(lang)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed deleting problem translation: {}", e))?;
        return Ok(code.to_string());
    };

    sqlx::query(
        r#"
        INSERT INTO judge_problemtranslation (
            problem_id, lang, name, description, input_format, output_format, constraints, notes, editorial, updated_at
        )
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
    .bind(problem_id)
    .bind(t.get("lang").and_then(|v| v.as_str()).unwrap_or(lang))
    .bind(t.get("name").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("description").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("input_format").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("output_format").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("constraints").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("notes").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("editorial").and_then(|v| v.as_str()).unwrap_or(""))
    .execute(&mut **tx)
    .await
    .map_err(|e| format!("Failed restoring problem translation: {}", e))?;

    Ok(code.to_string())
}

async fn revert_problem_checker_flow(
    pool: &PgPool,
    code: &str,
    target: &Value,
) -> Result<Value, String> {
    let row = sqlx::query(
        "SELECT id, uid, code, name, partial_points, short_circuit, testcase_visibility FROM problems WHERE code = $1",
    )
    .bind(code)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("Failed querying problem '{}': {}", code, e))?
    .ok_or_else(|| format!("Problem '{}' not found", code))?;

    let prob_id: i32 = row.get("id");
    let auth_prob = AuthorizedProblem {
        uid: row.get("uid"),
        id: prob_id,
        code: row.get("code"),
        name: row.get("name"),
        partial_points: target
            .get("partial_points")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| row.get("partial_points")),
        short_circuit: target
            .get("short_circuit")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| row.get("short_circuit")),
        testcase_visibility: row.get("testcase_visibility"),
    };

    let grader = target
        .get("grader")
        .and_then(|v| v.as_str())
        .unwrap_or("standard");
    let io_method = target
        .get("io_method")
        .and_then(|v| v.as_str())
        .unwrap_or("standard");
    let io_input_file = target
        .get("io_input_file")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let io_output_file = target
        .get("io_output_file")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let checker = target
        .get("checker")
        .and_then(|v| v.as_str())
        .unwrap_or("standard");
    let checker_args = target
        .get("checker_args")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let custom_checker_file = target
        .get("custom_checker_file")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let output_limit_length = target.get("output_limit_length").and_then(|v| v.as_i64());

    sqlx::query("UPDATE problems SET partial_points = $2, short_circuit = $3 WHERE id = $1")
        .bind(prob_id)
        .bind(auth_prob.partial_points)
        .bind(auth_prob.short_circuit)
        .execute(pool)
        .await
        .map_err(|e| format!("Failed restoring problem scoring flags: {}", e))?;

    sqlx::query(
        r#"
        INSERT INTO problem_data (
            problem_id, grader, io_method, io_input_file, io_output_file,
            checker, checker_args, custom_checker_file, output_limit_length, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
        ON CONFLICT (problem_id) DO UPDATE SET
            grader = EXCLUDED.grader,
            io_method = EXCLUDED.io_method,
            io_input_file = EXCLUDED.io_input_file,
            io_output_file = EXCLUDED.io_output_file,
            checker = EXCLUDED.checker,
            checker_args = EXCLUDED.checker_args,
            custom_checker_file = EXCLUDED.custom_checker_file,
            output_limit_length = EXCLUDED.output_limit_length,
            updated_at = NOW()
        "#,
    )
    .bind(prob_id as i64)
    .bind(grader)
    .bind(io_method)
    .bind(io_input_file)
    .bind(io_output_file)
    .bind(checker)
    .bind(checker_args)
    .bind(custom_checker_file)
    .bind(output_limit_length)
    .execute(pool)
    .await
    .map_err(|e| format!("Failed restoring problem_data checker fields: {}", e))?;

    let dest_dir = problem_dir_for(&auth_prob.uid)
        .map_err(|msg| format!("Invalid problem code directory: {}", msg))?;
    fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("Failed ensuring problem data directory: {}", e))?;

    let mut compile_meta = Value::Null;
    if checker == "custom" && !custom_checker_file.trim().is_empty() {
        let Some(src) = target.get("checker_source").and_then(|v| v.as_str()) else {
            return Err("Target snapshot is missing custom checker source code.".to_string());
        };
        let compiled = compile_and_store_problem_checker(
            pool,
            &auth_prob,
            &dest_dir,
            custom_checker_file,
            src.as_bytes(),
        )
        .await
        .map_err(|_resp| {
            "Failed writing or invoking compiler while restoring custom checker.".to_string()
        })?;
        compile_meta = json!({
            "valid": compiled.valid,
            "status": compiled.status,
            "compile_time_ms": compiled.compile_time_ms,
            "compiler_output": compiled.compiler_output,
            "checker_file": compiled.checker_file,
        });
    } else {
        let _ = fs::remove_file(dest_dir.join("checker_bin"));
        let _ = sqlx::query(
            r#"
            UPDATE problem_data
            SET checker_status = 'none',
                checker_compile_log = '',
                checker_updated_at = NOW(),
                updated_at = NOW()
            WHERE problem_id = $1
            "#,
        )
        .bind(prob_id as i64)
        .execute(pool)
        .await;
    }

    // Resynthesize init.yml from DB testcases + restored checker config.
    let zip_filename: String =
        sqlx::query_scalar("SELECT zip_filename FROM problem_data WHERE problem_id = $1")
            .bind(prob_id as i64)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();

    let tcs_rows: Vec<ProblemTestcaseRow> = sqlx::query(
        r#"
        SELECT id, order_index, case_type, input_file, output_file, points, is_pretest, batch_number
        FROM problem_testcases
        WHERE problem_id = $1
        ORDER BY order_index ASC, id ASC
        "#,
    )
    .bind(prob_id as i64)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| ProblemTestcaseRow {
        id: r.get("id"),
        order_index: r.get("order_index"),
        case_type: r.get("case_type"),
        input_file: r.get("input_file"),
        output_file: r.get("output_file"),
        points: r.get("points"),
        is_pretest: r.get("is_pretest"),
        batch_number: r.get("batch_number"),
    })
    .collect();

    if let Ok((_, yaml)) = normalize_and_synthesize_yaml(
        SynthesizeManifestConfig {
            zip_filename: &zip_filename,
            grader,
            io_method,
            io_input_file,
            io_output_file,
            checker,
            checker_args,
            custom_checker_file,
            output_limit_length,
            short_circuit: auth_prob.short_circuit,
            partial_points: auth_prob.partial_points,
        },
        tcs_rows,
    ) {
        let _ = fs::write(dest_dir.join("init.yml"), &yaml);
        let _ = sqlx::query(
            "UPDATE problem_data SET generated_yaml = $2, updated_at = NOW() WHERE problem_id = $1",
        )
        .bind(prob_id as i64)
        .bind(&yaml)
        .execute(pool)
        .await;
    }

    if let Some(dispatcher) = crate::bridge::get_judge_dispatcher() {
        dispatcher.notify_problem_updated(&auth_prob.uid);
    }

    Ok(compile_meta)
}

async fn sync_contest_user_m2m(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    table: &str,
    contest_id: i64,
    ids: &[i64],
) -> Result<(), sqlx::Error> {
    let (del_sql, ins_sql): (&'static str, &'static str) = match table {
        "contest_authors" => (
            "DELETE FROM contest_authors WHERE contest_id = $1",
            "INSERT INTO contest_authors (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "contest_curators" => (
            "DELETE FROM contest_curators WHERE contest_id = $1",
            "INSERT INTO contest_curators (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "contest_testers" => (
            "DELETE FROM contest_testers WHERE contest_id = $1",
            "INSERT INTO contest_testers (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "contest_private_users" => (
            "DELETE FROM contest_private_users WHERE contest_id = $1",
            "INSERT INTO contest_private_users (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "contest_scoreboard_viewers" => (
            "DELETE FROM contest_scoreboard_viewers WHERE contest_id = $1",
            "INSERT INTO contest_scoreboard_viewers (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "contest_excluded_ratings" => (
            "DELETE FROM contest_excluded_ratings WHERE contest_id = $1",
            "INSERT INTO contest_excluded_ratings (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        "contest_banned_users" => (
            "DELETE FROM contest_banned_users WHERE contest_id = $1",
            "INSERT INTO contest_banned_users (contest_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        ),
        _ => return Ok(()),
    };
    let valid_ids = filter_existing_user_i64_ids(tx, ids).await;
    sqlx::query(del_sql)
        .bind(contest_id)
        .execute(&mut **tx)
        .await?;
    for uid in valid_ids {
        sqlx::query(ins_sql)
            .bind(contest_id)
            .bind(uid)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn revert_contest_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity_id: &str,
    target: Option<&Value>,
) -> Result<(), String> {
    let Some(t) = target else {
        sqlx::query("DELETE FROM contests WHERE key = $1")
            .bind(entity_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed deleting contest during create revert: {}", e))?;
        return Ok(());
    };

    let key = t
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or(entity_id)
        .to_string();
    let name = t
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&key)
        .to_string();
    let description = t
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let summary = t
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tags = json_str_vec(t, "tags");
    let start_time = json_dt_opt(t, "start_time").unwrap_or_else(Utc::now);
    let end_time = json_dt_opt(t, "end_time").unwrap_or_else(Utc::now);
    let time_limit_seconds = t.get("time_limit_seconds").and_then(|v| v.as_f64());
    let format = t
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or("tyyoj")
        .to_string();
    let format_name = t
        .get("format_name")
        .and_then(|v| v.as_str())
        .unwrap_or("default")
        .to_string();
    let format_config = t.get("format_config").cloned().unwrap_or_else(|| json!({}));
    let is_frozen = t
        .get("is_frozen")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let frozen_last_minutes = t
        .get("frozen_last_minutes")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let freeze_time = json_dt_opt(t, "freeze_time");
    let points_precision = t
        .get("points_precision")
        .and_then(|v| v.as_i64())
        .unwrap_or(3) as i16;
    let is_rated = t.get("is_rated").and_then(|v| v.as_bool()).unwrap_or(true);
    let run_pretests_only = t
        .get("run_pretests_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let enable_pretests = t
        .get("enable_pretests")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let auto_system_test = t
        .get("auto_system_test")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let system_test_pretest_passed_only = t
        .get("system_test_pretest_passed_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let count_pretest_points = t
        .get("count_pretest_points")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let show_resource_usage = t
        .get("show_resource_usage")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let use_clarifications = t
        .get("use_clarifications")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let enable_team_formation = t
        .get("enable_team_formation")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let allow_list_participants = t
        .get("allow_list_participants")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let scoreboard_visibility = t
        .get("scoreboard_visibility")
        .and_then(|v| v.as_str())
        .unwrap_or("contest")
        .to_string();
    let scoreboard_cache_duration = t
        .get("scoreboard_cache_duration")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let hide_problem_tags = t
        .get("hide_problem_tags")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let hide_problem_authors = t
        .get("hide_problem_authors")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let show_short_display = t
        .get("show_short_display")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let use_rating_floor = t
        .get("use_rating_floor")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let rating_floor = t
        .get("rating_floor")
        .and_then(|v| v.as_i64())
        .map(|n| n as i32);
    let rate_all = t.get("rate_all").and_then(|v| v.as_bool()).unwrap_or(false);
    let rate_exclude_after_window = t
        .get("rate_exclude_after_window")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let rate_disqualified = t
        .get("rate_disqualified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_public = t
        .get("is_public")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_private = t
        .get("is_private")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_private_users = t
        .get("is_private_users")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_organization_private = t
        .get("is_organization_private")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let organization_id = match t.get("organization_id").and_then(|v| v.as_i64()) {
        Some(oid) => {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organizations WHERE id = $1)")
                    .bind(oid as i32)
                    .fetch_one(&mut **tx)
                    .await
                    .unwrap_or(false);
            if exists { Some(oid) } else { None }
        }
        None => None,
    };
    let is_official = t
        .get("is_official")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let og_image = t
        .get("og_image")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let logo_override_image = t
        .get("logo_override_image")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let pinned = t.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);
    let disallow_common_name = t
        .get("disallow_common_name")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let max_team_size = t
        .get("max_team_size")
        .and_then(|v| v.as_i64())
        .map(|n| n as i32);
    let disallow_virtual = t
        .get("disallow_virtual")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let contest_lock = json_dt_opt(t, "contest_lock");
    let locked_after = json_dt_opt(t, "locked_after");
    let registration_start = json_dt_opt(t, "registration_start");
    let registration_end = json_dt_opt(t, "registration_end");
    let deleted_at = json_dt_opt(t, "deleted_at");
    let lock_external_chat = t
        .get("lock_external_chat")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let contest_chat_mode = t
        .get("contest_chat_mode")
        .and_then(|v| v.as_str())
        .and_then(tyyoj_shared::ContestChatMode::from_str_opt)
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| "clarification_only".to_string());

    let existing_id: Option<i32> = sqlx::query_scalar(
        "SELECT id FROM contests WHERE key = $1 ORDER BY deleted_at NULLS FIRST, id DESC LIMIT 1",
    )
    .bind(&key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| format!("Failed checking contest existence: {}", e))?;

    let contest_id: i32 = if let Some(cid) = existing_id {
        sqlx::query(
            r#"
            UPDATE contests
            SET name = $2, description = $3, summary = $4, tags = $5, start_time = $6,
                end_time = $7, time_limit_seconds = $8, format = $9, format_name = $10,
                format_config = $11, is_frozen = $12, frozen_last_minutes = $13,
                freeze_time = $14, points_precision = $15, is_rated = $16,
                run_pretests_only = $17, enable_pretests = $18, auto_system_test = $19,
                system_test_pretest_passed_only = $20, count_pretest_points = $21,
                show_resource_usage = $22, use_clarifications = $23,
                enable_team_formation = $24, allow_list_participants = $25,
                scoreboard_visibility = $26, scoreboard_cache_duration = $27,
                hide_problem_tags = $28, hide_problem_authors = $29,
                show_short_display = $30, use_rating_floor = $31, rating_floor = $32,
                rate_all = $33, rate_exclude_after_window = $34, rate_disqualified = $35,
                is_public = $36, is_private = $37, is_private_users = $38,
                is_organization_private = $39, organization_id = $40, is_official = $41,
                og_image = $42, logo_override_image = $43, pinned = $44,
                disallow_common_name = $45, max_team_size = $46, disallow_virtual = $47,
                contest_lock = $48, locked_after = $49, registration_start = $50,
                registration_end = $51, deleted_at = $52,
                lock_external_chat = $53, contest_chat_mode = $54,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(cid)
        .bind(&name)
        .bind(&description)
        .bind(&summary)
        .bind(&tags)
        .bind(start_time)
        .bind(end_time)
        .bind(time_limit_seconds)
        .bind(&format)
        .bind(&format_name)
        .bind(&format_config)
        .bind(is_frozen)
        .bind(frozen_last_minutes)
        .bind(freeze_time)
        .bind(points_precision)
        .bind(is_rated)
        .bind(run_pretests_only)
        .bind(enable_pretests)
        .bind(auto_system_test)
        .bind(system_test_pretest_passed_only)
        .bind(count_pretest_points)
        .bind(show_resource_usage)
        .bind(use_clarifications)
        .bind(enable_team_formation)
        .bind(allow_list_participants)
        .bind(&scoreboard_visibility)
        .bind(scoreboard_cache_duration)
        .bind(hide_problem_tags)
        .bind(hide_problem_authors)
        .bind(show_short_display)
        .bind(use_rating_floor)
        .bind(rating_floor)
        .bind(rate_all)
        .bind(rate_exclude_after_window)
        .bind(rate_disqualified)
        .bind(is_public)
        .bind(is_private)
        .bind(is_private_users)
        .bind(is_organization_private)
        .bind(organization_id)
        .bind(is_official)
        .bind(&og_image)
        .bind(&logo_override_image)
        .bind(pinned)
        .bind(disallow_common_name)
        .bind(max_team_size)
        .bind(disallow_virtual)
        .bind(contest_lock)
        .bind(locked_after)
        .bind(registration_start)
        .bind(registration_end)
        .bind(deleted_at)
        .bind(lock_external_chat)
        .bind(&contest_chat_mode)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed updating contest '{}': {}", key, e))?;
        cid
    } else {
        sqlx::query_scalar(
            r#"
            INSERT INTO contests (
                key, name, description, summary, tags, start_time, end_time,
                time_limit_seconds, format, format_name, format_config,
                is_frozen, frozen_last_minutes, freeze_time, points_precision, is_rated,
                run_pretests_only, enable_pretests, auto_system_test,
                system_test_pretest_passed_only, count_pretest_points,
                show_resource_usage, use_clarifications, enable_team_formation,
                allow_list_participants, scoreboard_visibility, scoreboard_cache_duration,
                hide_problem_tags, hide_problem_authors, show_short_display,
                use_rating_floor, rating_floor, rate_all, rate_exclude_after_window,
                rate_disqualified, is_public, is_private, is_private_users,
                is_organization_private, organization_id, is_official,
                og_image, logo_override_image, pinned, disallow_common_name,
                max_team_size, disallow_virtual, contest_lock, locked_after,
                registration_start, registration_end, deleted_at,
                lock_external_chat, contest_chat_mode
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11,
                $12, $13, $14, $15, $16,
                $17, $18, $19,
                $20, $21,
                $22, $23, $24,
                $25, $26, $27,
                $28, $29, $30,
                $31, $32, $33, $34,
                $35, $36, $37, $38,
                $39, $40, $41,
                $42, $43, $44, $45,
                $46, $47, $48, $49,
                $50, $51, $52,
                $53, $54
            )
            RETURNING id
            "#,
        )
        .bind(&key)
        .bind(&name)
        .bind(&description)
        .bind(&summary)
        .bind(&tags)
        .bind(start_time)
        .bind(end_time)
        .bind(time_limit_seconds)
        .bind(&format)
        .bind(&format_name)
        .bind(&format_config)
        .bind(is_frozen)
        .bind(frozen_last_minutes)
        .bind(freeze_time)
        .bind(points_precision)
        .bind(is_rated)
        .bind(run_pretests_only)
        .bind(enable_pretests)
        .bind(auto_system_test)
        .bind(system_test_pretest_passed_only)
        .bind(count_pretest_points)
        .bind(show_resource_usage)
        .bind(use_clarifications)
        .bind(enable_team_formation)
        .bind(allow_list_participants)
        .bind(&scoreboard_visibility)
        .bind(scoreboard_cache_duration)
        .bind(hide_problem_tags)
        .bind(hide_problem_authors)
        .bind(show_short_display)
        .bind(use_rating_floor)
        .bind(rating_floor)
        .bind(rate_all)
        .bind(rate_exclude_after_window)
        .bind(rate_disqualified)
        .bind(is_public)
        .bind(is_private)
        .bind(is_private_users)
        .bind(is_organization_private)
        .bind(organization_id)
        .bind(is_official)
        .bind(&og_image)
        .bind(&logo_override_image)
        .bind(pinned)
        .bind(disallow_common_name)
        .bind(max_team_size)
        .bind(disallow_virtual)
        .bind(contest_lock)
        .bind(locked_after)
        .bind(registration_start)
        .bind(registration_end)
        .bind(deleted_at)
        .bind(lock_external_chat)
        .bind(&contest_chat_mode)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| format!("Failed recreating contest '{}': {}", key, e))?
    };

    if let Some(arr) = t.get("problems").and_then(|v| v.as_array()) {
        sqlx::query("DELETE FROM contest_problems WHERE contest_id = $1")
            .bind(contest_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed resetting contest_problems: {}", e))?;

        for item in arr {
            let pid:i32=sqlx::query_scalar("SELECT id FROM problems WHERE uid=$1 OR ($1 IS NULL AND code=$2 AND NOT EXISTS(SELECT FROM released_shortnames WHERE kind='problems' AND previous=$2)) FOR SHARE")
             .bind(item["problem_uid"].as_str()).bind(item["problem_code"].as_str()).fetch_one(&mut **tx).await.map_err(|_|"Missing or ambiguous problem reference".to_string())?;
            sqlx::query(
                r#"
                INSERT INTO contest_problems (
                    contest_id, problem_id, letter, label, order_index, points,
                    partial, is_pretested, max_submissions, output_prefix_override
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                ON CONFLICT (contest_id, problem_id) DO NOTHING
                "#,
            )
            .bind(contest_id)
            .bind(pid)
            .bind(item.get("letter").and_then(|v| v.as_str()).unwrap_or("A"))
            .bind(item.get("label").and_then(|v| v.as_str()).unwrap_or(""))
            .bind(
                item.get("order_index")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0) as i32,
            )
            .bind(item.get("points").and_then(|v| v.as_f64()).unwrap_or(100.0))
            .bind(
                item.get("partial")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true),
            )
            .bind(
                item.get("is_pretested")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            )
            .bind(
                item.get("max_submissions")
                    .and_then(|v| v.as_i64())
                    .map(|n| n as i32),
            )
            .bind(
                item.get("output_prefix_override")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0) as i32,
            )
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed restoring contest problem '{}': {}", pid, e))?;
        }
    }

    let cid64 = contest_id as i64;
    for (field, table) in [
        ("author_ids", "contest_authors"),
        ("curator_ids", "contest_curators"),
        ("tester_ids", "contest_testers"),
        ("private_user_ids", "contest_private_users"),
        ("scoreboard_viewer_ids", "contest_scoreboard_viewers"),
        ("excluded_rating_ids", "contest_excluded_ratings"),
        ("banned_user_ids", "contest_banned_users"),
    ] {
        if t.get(field).is_some() {
            sync_contest_user_m2m(tx, table, cid64, &json_i64_vec(t, field))
                .await
                .map_err(|e| format!("Failed restoring {}: {}", table, e))?;
        }
    }
    if t.get("banned_judge_ids").is_some() {
        let jids = json_i64_vec(t, "banned_judge_ids");
        sqlx::query("DELETE FROM contest_banned_judges WHERE contest_id = $1")
            .bind(cid64)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed resetting contest_banned_judges: {}", e))?;
        for jid in jids {
            sqlx::query(
                "INSERT INTO contest_banned_judges (contest_id, judge_id) SELECT $1, id FROM judge_judge WHERE id = $2 ON CONFLICT DO NOTHING",
            )
            .bind(cid64)
            .bind(jid as i32)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed restoring contest_banned_judges: {}", e))?;
        }
    }

    Ok(())
}

async fn revert_user_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    admin_user_id: i32,
    entity_id: &str,
    target: &Value,
) -> Result<(), (StatusCode, String)> {
    let target_id = target
        .get("id")
        .and_then(|v| v.as_i64())
        .or_else(|| entity_id.parse::<i64>().ok())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "Invalid user id in snapshot.".to_string(),
            )
        })? as i32;

    let admin_tier = target
        .get("admin_tier")
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    let is_active = target
        .get("is_active")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let is_staff = target
        .get("is_staff")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_superuser = target
        .get("is_superuser")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_banned = target
        .get("is_banned")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_muted = target
        .get("is_muted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let email = target
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let media_quota_bytes = target.get("media_quota_bytes").and_then(|v| v.as_i64());

    // Lock the user row to guarantee self-lockout / last-owner check is race-free.
    let current_row = sqlx::query(
        "SELECT id, admin_tier, is_active, is_banned FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(target_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("DB error locking user: {}", e),
        )
    })?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("User {} no longer exists on the platform.", target_id),
        )
    })?;

    if target_id == admin_user_id {
        let keeps_global = matches!(admin_tier.as_str(), "owner" | "super_admin") || is_superuser;
        if !is_active || is_banned || !is_staff || !keeps_global {
            return Err((
                StatusCode::CONFLICT,
                "Cannot revert your own account into an inactive, banned, or lower-privilege state."
                    .to_string(),
            ));
        }
    }

    let current_is_active_owner = current_row.get::<String, _>("admin_tier") == "owner"
        && current_row.get::<bool, _>("is_active")
        && !current_row.get::<bool, _>("is_banned");
    let target_is_active_owner = admin_tier == "owner" && is_active && !is_banned;
    if current_is_active_owner && !target_is_active_owner {
        let remaining_owners: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::bigint FROM users WHERE id <> $1 AND admin_tier = 'owner' AND is_active = TRUE AND is_banned = FALSE",
        )
        .bind(target_id)
        .fetch_one(&mut **tx)
        .await
        .unwrap_or(0);
        if remaining_owners == 0 {
            return Err((
                StatusCode::CONFLICT,
                "Cannot revert the last remaining active owner out of the owner tier.".to_string(),
            ));
        }
    }

    sqlx::query(
        r#"
        UPDATE users
        SET email = $2, is_active = $3, is_staff = $4, is_superuser = $5,
            is_banned = $6, is_muted = $7, admin_tier = $8, media_quota_bytes = $9
        WHERE id = $1
        "#,
    )
    .bind(target_id)
    .bind(&email)
    .bind(is_active)
    .bind(is_staff)
    .bind(is_superuser)
    .bind(is_banned)
    .bind(is_muted)
    .bind(&admin_tier)
    .bind(media_quota_bytes)
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed restoring user attributes: {}", e),
        )
    })?;

    if let Some(is_verified) = target.get("is_verified").and_then(|v| v.as_bool()) {
        let verified_at: Option<DateTime<Utc>> = target
            .get("verified_at")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let verified_method = target
            .get("verified_method")
            .and_then(|v| v.as_str())
            .unwrap_or(if is_verified { "manual_admin" } else { "" });
        let storage_quota_bytes = target.get("storage_quota_bytes").and_then(|v| v.as_i64());
        sqlx::query(
            r#"
            UPDATE users
            SET is_verified = $2,
                verified_at = $3,
                verified_method = $4,
                storage_quota_bytes = $5
            WHERE id = $1
            "#,
        )
        .bind(target_id)
        .bind(is_verified)
        .bind(verified_at)
        .bind(verified_method)
        .bind(storage_quota_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed restoring verified state: {}", e),
            )
        })?;
    }

    if let (Some(pvp_pts), Some(streak), Some(best_streak)) = (
        target
            .get("pvp_points")
            .and_then(|v| v.as_i64())
            .and_then(|n| i32::try_from(n).ok()),
        target
            .get("checkin_streak")
            .and_then(|v| v.as_i64())
            .and_then(|n| i32::try_from(n).ok()),
        target
            .get("checkin_best_streak")
            .and_then(|v| v.as_i64())
            .and_then(|n| i32::try_from(n).ok()),
    ) {
        let last_checkin: Option<NaiveDate> = target
            .get("last_checkin_date")
            .and_then(|v| v.as_str())
            .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok());
        let miss_count = target
            .get("pvp_ready_miss_count")
            .and_then(|v| v.as_i64())
            .and_then(|n| i32::try_from(n).ok())
            .unwrap_or(0);
        let ban_until: Option<DateTime<Utc>> = target
            .get("pvp_queue_ban_until")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        sqlx::query(
            r#"
            UPDATE users
            SET pvp_points = $2,
                checkin_streak = $3,
                checkin_best_streak = $4,
                last_checkin_date = $5,
                pvp_ready_miss_count = $6,
                pvp_queue_ban_until = $7
            WHERE id = $1
            "#,
        )
        .bind(target_id)
        .bind(pvp_pts.max(0))
        .bind(streak.max(0))
        .bind(best_streak.max(0))
        .bind(last_checkin)
        .bind(miss_count.max(0))
        .bind(ban_until)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed restoring PvP/check-in state: {}", e),
            )
        })?;
    }

    if target.get("display_rank").is_some()
        || target.get("rating").is_some()
        || target.get("about").is_some()
    {
        sqlx::query(
            r#"
            UPDATE profiles
            SET display_rank = $2, rating = $3, about = $4
            WHERE user_id = $1
            "#,
        )
        .bind(target_id)
        .bind(
            target
                .get("display_rank")
                .and_then(|v| v.as_str())
                .unwrap_or("user"),
        )
        .bind(target.get("rating").and_then(|v| v.as_i64()).unwrap_or(0) as i32)
        .bind(target.get("about").and_then(|v| v.as_str()).unwrap_or(""))
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed restoring user profile: {}", e),
            )
        })?;
    }

    if target.get("permissions").is_some() {
        let perms = json_str_vec(target, "permissions");
        sqlx::query("DELETE FROM user_permissions WHERE user_id = $1")
            .bind(target_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed clearing user_permissions: {}", e),
                )
            })?;
        if !perms.is_empty() {
            sqlx::query(
                r#"
                INSERT INTO user_permissions (user_id, permission_id)
                SELECT $1, p.id FROM permissions p WHERE p.codename = ANY($2)
                ON CONFLICT DO NOTHING
                "#,
            )
            .bind(target_id)
            .bind(&perms)
            .execute(&mut **tx)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed restoring user_permissions: {}", e),
                )
            })?;
        }
    }

    Ok(())
}

async fn revert_site_settings_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    target: &Value,
) -> Result<SiteConfig, String> {
    let cur = get_site_config_in_memory();
    let media_base = target
        .get("media_base_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let configured_base = target
        .get("configured_base_url")
        .and_then(|v| v.as_str())
        .or_else(|| target.get("base_url").and_then(|v| v.as_str()))
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let reg_open = target
        .get("registration_open")
        .and_then(|v| v.as_bool())
        .unwrap_or(cur.registration_open);

    for (key, val) in [
        ("media_base_url", media_base.as_str()),
        ("base_url", configured_base.as_str()),
        (
            "allow_registration",
            if reg_open { "true" } else { "false" },
        ),
    ] {
        sqlx::query(
            r#"
            INSERT INTO misc_config (key, value, updated_at)
            VALUES ($1, $2, NOW())
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
            "#,
        )
        .bind(key)
        .bind(val)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed restoring misc_config '{}': {}", key, e))?;
    }

    if let Some(rewards_arr) = target
        .get("daily_checkin_rewards")
        .and_then(|v| v.as_array())
        && rewards_arr.len() == 7
    {
        let existing_pvp = super::pvp::load_pvp_settings(&mut **tx).await;
        let vec_i32: Vec<i32> = rewards_arr
            .iter()
            .filter_map(|v| v.as_i64().and_then(|n| i32::try_from(n).ok()))
            .collect();
        if vec_i32.len() == 7 {
            let restored_pvp = tyyoj_shared::pvp::PvpSettings {
                enabled: target
                    .get("pvp_enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(existing_pvp.enabled),
                checkin_enabled: target
                    .get("checkin_enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(existing_pvp.checkin_enabled),
                stake_points: target
                    .get("pvp_1v1_stake_points")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.stake_points),
                draw_penalty_points: target
                    .get("pvp_1v1_draw_penalty_points")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.draw_penalty_points),
                duration_secs: target
                    .get("pvp_1v1_duration_secs")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.duration_secs),
                disconnect_grace_secs: target
                    .get("pvp_disconnect_grace_secs")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.disconnect_grace_secs),
                wrong_sub_penalty_secs: target
                    .get("pvp_wrong_sub_penalty_secs")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.wrong_sub_penalty_secs),
                ready_check_secs: target
                    .get("pvp_ready_check_secs")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.ready_check_secs),
                ready_penalty_base_secs: target
                    .get("pvp_ready_penalty_base_secs")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.ready_penalty_base_secs),
                ready_penalty_max_secs: target
                    .get("pvp_ready_penalty_max_secs")
                    .and_then(|v| v.as_i64())
                    .and_then(|n| i32::try_from(n).ok())
                    .unwrap_or(existing_pvp.ready_penalty_max_secs),
                daily_checkin_rewards: [
                    vec_i32[0], vec_i32[1], vec_i32[2], vec_i32[3], vec_i32[4], vec_i32[5],
                    vec_i32[6],
                ],
            };
            restored_pvp.validate()?;
            super::pvp::persist_pvp_settings_tx(tx, &restored_pvp)
                .await
                .map_err(|e| format!("Failed restoring PvP settings: {}", e))?;
        }
    }

    if target.get("chat_enabled").is_some() {
        let existing_chat = super::chat::load_chat_settings(&mut **tx).await;
        let restored_chat = super::chat::ChatSettings {
            chat_enabled: target
                .get("chat_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_chat.chat_enabled),
            chat_global_enabled: target
                .get("chat_global_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_chat.chat_global_enabled),
            chat_dm_enabled: target
                .get("chat_dm_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_chat.chat_dm_enabled),
            chat_org_enabled: target
                .get("chat_org_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_chat.chat_org_enabled),
            chat_pvp_enabled: target
                .get("chat_pvp_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_chat.chat_pvp_enabled),
            chat_contest_enabled: target
                .get("chat_contest_enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_chat.chat_contest_enabled),
            chat_max_message_len: target
                .get("chat_max_message_len")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(existing_chat.chat_max_message_len),
            chat_rate_limit_count: target
                .get("chat_rate_limit_count")
                .and_then(|v| v.as_u64())
                .map(|n| n as u32)
                .unwrap_or(existing_chat.chat_rate_limit_count),
            chat_rate_limit_window_secs: target
                .get("chat_rate_limit_window_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(existing_chat.chat_rate_limit_window_secs),
        };
        super::chat::persist_chat_settings_tx(tx, &restored_chat).await?;
    }

    let next_cfg = SiteConfig {
        site_name: target
            .get("site_name")
            .and_then(|v| v.as_str())
            .unwrap_or(&cur.site_name)
            .to_string(),
        site_code: target
            .get("site_code")
            .and_then(|v| v.as_str())
            .unwrap_or(&cur.site_code)
            .to_string(),
        default_time_limit: target
            .get("default_time_limit")
            .and_then(|v| v.as_f64())
            .unwrap_or(cur.default_time_limit),
        default_memory_limit: target
            .get("default_memory_limit")
            .and_then(|v| v.as_i64())
            .unwrap_or(cur.default_memory_limit),
        registration_open: reg_open,
        submissions_open: target
            .get("submissions_open")
            .and_then(|v| v.as_bool())
            .unwrap_or(cur.submissions_open),
        theme_default: target
            .get("theme_default")
            .and_then(|v| v.as_str())
            .unwrap_or(&cur.theme_default)
            .to_string(),
        max_submission_size_kb: target
            .get("max_submission_size_kb")
            .and_then(|v| v.as_i64())
            .unwrap_or(cur.max_submission_size_kb),
        media_base_url: Some(media_base),
        base_url: Some(
            target
                .get("base_url")
                .and_then(|v| v.as_str())
                .unwrap_or(&configured_base)
                .to_string(),
        ),
    };

    Ok(next_cfg)
}

async fn revert_judge_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity_id: &str,
    target: Option<&Value>,
) -> Result<(), String> {
    let Some(t) = target else {
        if let Ok(jid) = entity_id.parse::<i32>() {
            sqlx::query("DELETE FROM judge_judge WHERE id = $1")
                .bind(jid)
                .execute(&mut **tx)
                .await
                .map_err(|e| format!("Failed deleting judge: {}", e))?;
        } else {
            sqlx::query("DELETE FROM judge_judge WHERE name = $1")
                .bind(entity_id)
                .execute(&mut **tx)
                .await
                .map_err(|e| format!("Failed deleting judge: {}", e))?;
        }
        return Ok(());
    };

    let name = t
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(entity_id)
        .to_string();
    let description = t
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("Primary Linux Sandbox Judge (ptrace/seccomp)")
        .to_string();
    let is_blocked = t
        .get("is_blocked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let grading_slots = t.get("grading_slots").and_then(|v| v.as_i64()).unwrap_or(2) as i32;
    let languages = t
        .get("languages")
        .cloned()
        .unwrap_or_else(|| json!(["c", "cpp", "python3", "rust", "go", "java"]));
    let auto_start = t
        .get("auto_start")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let container_name = t
        .get("container_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let auto_start_disabled_by_crash = t
        .get("auto_start_disabled_by_crash")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let storage_roots = t
        .get("storage_roots")
        .and_then(|v| v.as_str())
        .unwrap_or("/var/problems")
        .to_string();

    let updated = if let Ok(jid) = entity_id.parse::<i32>() {
        sqlx::query(
            r#"
            UPDATE judge_judge
            SET name = $2, description = $3, is_blocked = $4, grading_slots = $5,
                languages = $6, auto_start = $7, container_name = $8,
                auto_start_disabled_by_crash = $9, storage_roots = $10
            WHERE id = $1
            "#,
        )
        .bind(jid)
        .bind(&name)
        .bind(&description)
        .bind(is_blocked)
        .bind(grading_slots)
        .bind(&languages)
        .bind(auto_start)
        .bind(&container_name)
        .bind(auto_start_disabled_by_crash)
        .bind(&storage_roots)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed restoring judge: {}", e))?
    } else {
        sqlx::query(
            r#"
            UPDATE judge_judge
            SET description = $2, is_blocked = $3, grading_slots = $4,
                languages = $5, auto_start = $6, container_name = $7,
                auto_start_disabled_by_crash = $8, storage_roots = $9
            WHERE name = $1
            "#,
        )
        .bind(&name)
        .bind(&description)
        .bind(is_blocked)
        .bind(grading_slots)
        .bind(&languages)
        .bind(auto_start)
        .bind(&container_name)
        .bind(auto_start_disabled_by_crash)
        .bind(&storage_roots)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed restoring judge '{}': {}", name, e))?
    };

    if updated.rows_affected() == 0 {
        let fresh_key = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query(
            r#"
            INSERT INTO judge_judge (
                name, auth_key, description, is_blocked, grading_slots, languages,
                auto_start, container_name, auto_start_disabled_by_crash, storage_roots
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            "#,
        )
        .bind(&name)
        .bind(&fresh_key)
        .bind(&description)
        .bind(is_blocked)
        .bind(grading_slots)
        .bind(&languages)
        .bind(auto_start)
        .bind(&container_name)
        .bind(auto_start_disabled_by_crash)
        .bind(&storage_roots)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed recreating deleted judge '{}': {}", name, e))?;
    }

    Ok(())
}

async fn revert_language_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity_id: &str,
    target: Option<&Value>,
) -> Result<(), String> {
    let Some(t) = target else {
        sqlx::query("DELETE FROM languages WHERE key = $1")
            .bind(entity_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed deleting language: {}", e))?;
        return Ok(());
    };
    sqlx::query(
        r#"
        INSERT INTO languages (key, name, short_name, common_name, ace_mode)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (key) DO UPDATE SET
            name = EXCLUDED.name,
            short_name = EXCLUDED.short_name,
            common_name = EXCLUDED.common_name,
            ace_mode = EXCLUDED.ace_mode
        "#,
    )
    .bind(t.get("key").and_then(|v| v.as_str()).unwrap_or(entity_id))
    .bind(t.get("name").and_then(|v| v.as_str()).unwrap_or(entity_id))
    .bind(
        t.get("short_name")
            .and_then(|v| v.as_str())
            .unwrap_or(entity_id),
    )
    .bind(
        t.get("common_name")
            .and_then(|v| v.as_str())
            .unwrap_or(entity_id),
    )
    .bind(
        t.get("ace_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("c_cpp"),
    )
    .execute(&mut **tx)
    .await
    .map_err(|e| format!("Failed restoring language: {}", e))?;
    Ok(())
}

async fn revert_blog_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity_id: &str,
    target: Option<&Value>,
) -> Result<(), String> {
    let Some(t) = target else {
        if let Ok(bid) = entity_id.parse::<i32>() {
            sqlx::query("DELETE FROM blogs WHERE id = $1")
                .bind(bid)
                .execute(&mut **tx)
                .await
                .map_err(|e| format!("Failed deleting blog: {}", e))?;
        } else {
            sqlx::query("DELETE FROM blogs WHERE slug = $1")
                .bind(entity_id)
                .execute(&mut **tx)
                .await
                .map_err(|e| format!("Failed deleting blog: {}", e))?;
        }
        return Ok(());
    };

    let target_id = t.get("id").and_then(|v| v.as_i64()).map(|n| n as i32);
    let user_id = t.get("user_id").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
    let slug = t
        .get("slug")
        .and_then(|v| v.as_str())
        .unwrap_or(entity_id)
        .to_string();
    let title = t
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or(&slug)
        .to_string();
    let summary = t
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let content = t
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let organization_id = t.get("organization_id").and_then(|v| v.as_i64());
    let is_public = t.get("is_public").and_then(|v| v.as_bool()).unwrap_or(true);
    let is_global = t
        .get("is_global")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_sticky = t
        .get("is_sticky")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_pinned = t
        .get("is_pinned")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let publish_after = json_dt_opt(t, "publish_after").unwrap_or_else(Utc::now);
    let og_image = t
        .get("og_image")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let deleted_at = json_dt_opt(t, "deleted_at");

    let existing_id: Option<i32> = if let Some(bid) = target_id {
        sqlx::query_scalar("SELECT id FROM blogs WHERE id = $1")
            .bind(bid)
            .fetch_optional(&mut **tx)
            .await
            .unwrap_or(None)
    } else {
        sqlx::query_scalar("SELECT id FROM blogs WHERE slug = $1")
            .bind(&slug)
            .fetch_optional(&mut **tx)
            .await
            .unwrap_or(None)
    };

    let blog_id = if let Some(bid) = existing_id {
        sqlx::query(
            r#"
            UPDATE blogs
            SET slug = $2, title = $3, summary = $4, content = $5,
                organization_id = $6, is_public = $7, is_global = $8,
                is_sticky = $9, is_pinned = $10, publish_after = $11,
                og_image = $12, deleted_at = $13, updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(bid)
        .bind(&slug)
        .bind(&title)
        .bind(&summary)
        .bind(&content)
        .bind(organization_id)
        .bind(is_public)
        .bind(is_global)
        .bind(is_sticky)
        .bind(is_pinned)
        .bind(publish_after)
        .bind(&og_image)
        .bind(deleted_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| format!("Failed restoring blog: {}", e))?;
        bid
    } else {
        sqlx::query_scalar(
            r#"
            INSERT INTO blogs (
                user_id, slug, title, summary, content, organization_id,
                is_public, is_global, is_sticky, is_pinned, publish_after, og_image, deleted_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            RETURNING id
            "#,
        )
        .bind(user_id)
        .bind(&slug)
        .bind(&title)
        .bind(&summary)
        .bind(&content)
        .bind(organization_id)
        .bind(is_public)
        .bind(is_global)
        .bind(is_sticky)
        .bind(is_pinned)
        .bind(publish_after)
        .bind(&og_image)
        .bind(deleted_at)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| format!("Failed recreating blog: {}", e))?
    };

    if t.get("author_ids").is_some() {
        let valid = filter_existing_user_ids(tx, &json_i32_vec(t, "author_ids")).await;
        sqlx::query("DELETE FROM blog_post_authors WHERE blog_id = $1")
            .bind(blog_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed resetting blog authors: {}", e))?;
        for (idx, uid) in valid.into_iter().enumerate() {
            sqlx::query(
                "INSERT INTO blog_post_authors (blog_id, user_id, author_order) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(blog_id)
            .bind(uid)
            .bind(idx as i32)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed restoring blog author: {}", e))?;
        }
    }

    if t.get("tag_ids").is_some() {
        sqlx::query("DELETE FROM blog_post_tags WHERE blog_id = $1")
            .bind(blog_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed resetting blog tags: {}", e))?;
        for tid in json_i32_vec(t, "tag_ids") {
            sqlx::query(
                "INSERT INTO blog_post_tags (blog_id, tag_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(blog_id)
            .bind(tid)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed restoring blog tag: {}", e))?;
        }
    }

    Ok(())
}

async fn revert_organization_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entity_id: &str,
    target: Option<&Value>,
) -> Result<(), String> {
    let Some(t) = target else {
        sqlx::query("DELETE FROM organizations WHERE slug = $1")
            .bind(entity_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| format!("Failed deleting organization: {}", e))?;
        return Ok(());
    };

    let slug = t
        .get("slug")
        .and_then(|v| v.as_str())
        .unwrap_or(entity_id)
        .to_string();
    sqlx::query(
        r#"
        INSERT INTO organizations (
            slug, name, short_name, about, notice, logo_override_image,
            is_open, is_unlisted, max_size, max_members, max_problems,
            max_monthly_submissions, paid_credit
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (slug) DO UPDATE SET
            name = EXCLUDED.name,
            short_name = EXCLUDED.short_name,
            about = EXCLUDED.about,
            notice = EXCLUDED.notice,
            logo_override_image = EXCLUDED.logo_override_image,
            is_open = EXCLUDED.is_open,
            is_unlisted = EXCLUDED.is_unlisted,
            max_size = EXCLUDED.max_size,
            max_members = EXCLUDED.max_members,
            max_problems = EXCLUDED.max_problems,
            max_monthly_submissions = EXCLUDED.max_monthly_submissions,
            paid_credit = EXCLUDED.paid_credit
        "#,
    )
    .bind(&slug)
    .bind(t.get("name").and_then(|v| v.as_str()).unwrap_or(&slug))
    .bind(t.get("short_name").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("about").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(t.get("notice").and_then(|v| v.as_str()).unwrap_or(""))
    .bind(
        t.get("logo_override_image")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )
    .bind(t.get("is_open").and_then(|v| v.as_bool()).unwrap_or(false))
    .bind(
        t.get("is_unlisted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    )
    .bind(t.get("max_size").and_then(|v| v.as_i64()).map(|n| n as i32))
    .bind(t.get("max_members").and_then(|v| v.as_i64()).unwrap_or(100) as i32)
    .bind(t.get("max_problems").and_then(|v| v.as_i64()).unwrap_or(50) as i32)
    .bind(
        t.get("max_monthly_submissions")
            .and_then(|v| v.as_i64())
            .unwrap_or(1000) as i32,
    )
    .bind(t.get("paid_credit").and_then(|v| v.as_f64()).unwrap_or(0.0))
    .execute(&mut **tx)
    .await
    .map_err(|e| format!("Failed restoring organization: {}", e))?;

    Ok(())
}

/// `POST /api/v2/admin/audit-logs/{id}/revert`: Safely restores `before_snapshot` in a transaction
/// and writes a new `action = 'revert'` immutable entry linked via `reverted_from_audit_id`.
pub async fn revert_audit_log(
    admin: RequireGlobalAdmin,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id_or_audit_id): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let payload: RevertAuditPayload = if body.is_empty() {
        RevertAuditPayload::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return crate::error::sanitized_error(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid revert payload JSON: {}", e),
                )
                .into_response();
            }
        }
    };

    let plan = match build_revert_plan(&pool, &admin, &id_or_audit_id).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };

    if !plan.can_revert {
        let msg = plan
            .blocked_reason
            .unwrap_or_else(|| "This audit entry cannot be reverted.".to_string());
        let status = if msg.contains("last remaining")
            || msg.contains("your own account")
            || msg.contains("submission")
        {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        };
        return crate::error::sanitized_error(status, msg).into_response();
    }

    let revert_note = payload
        .note
        .map(|s| s.trim().chars().take(500).collect::<String>())
        .filter(|s| !s.is_empty());

    let before_for_revert_entry = plan.current_snapshot.clone();
    let target_ref = plan.before_snapshot.as_ref();

    let mut checker_compile_result = Value::Null;
    let mut reverted_site_cfg: Option<SiteConfig> = None;

    if plan.entity_type == "problem_checker" {
        let Some(target) = target_ref else {
            return crate::error::sanitized_error(
                StatusCode::BAD_REQUEST,
                "Problem checker revert requires a non-empty prior snapshot.",
            )
            .into_response();
        };
        match revert_problem_checker_flow(&pool, &plan.entity_id, target).await {
            Ok(meta) => checker_compile_result = meta,
            Err(err_msg) => {
                return AppError::internal(
                    "problem",
                    err_msg,
                    Some("revert_problem_checker"),
                    Some("Check checker source snapshot and ide_runner connectivity."),
                )
                .into_response();
            }
        }
    } else {
        let mut tx = match pool.begin().await {
            Ok(t) => t,
            Err(e) => {
                return AppError::internal(
                    "database",
                    format!("Failed opening revert transaction: {}", e),
                    Some("begin_revert_tx"),
                    None,
                )
                .into_response();
            }
        };

        if let Some((sql, field)) = shortname_columns(&plan.entity_type) {
            let snap = target_ref.or(plan.current_snapshot.as_ref());
            let Some(id) = snap.and_then(|v| v["id"].as_i64().or_else(|| v["problem_id"].as_i64()))
            else {
                return StatusCode::CONFLICT.into_response();
            };
            let current = sqlx::query_scalar::<_, String>(sql.lock)
                .bind(id as i32)
                .fetch_optional(&mut *tx)
                .await;
            let Ok(current) = current else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            if plan.entity_type != "problem_group"
                && current
                    .as_deref()
                    .is_some_and(|n| n != plan.entity_id.split(':').next().unwrap_or(""))
            {
                return StatusCode::CONFLICT.into_response();
            }
            if let Some(name) = target_ref.and_then(|v| v[field].as_str())
                && plan.entity_type != "problem_translation"
            {
                if current.is_none() {
                    // Serialize recreation with ordinary inserts to avoid upserting another owner.
                    if sqlx::query(sql.lock_table).execute(&mut *tx).await.is_err()
                        || sqlx::query_scalar::<_, bool>(sql.occupied)
                            .bind(name)
                            .fetch_one(&mut *tx)
                            .await
                            .unwrap_or(true)
                    {
                        return StatusCode::CONFLICT.into_response();
                    }
                } else if sqlx::query(sql.rename)
                    .bind(name)
                    .bind(id as i32)
                    .execute(&mut *tx)
                    .await
                    .is_err()
                {
                    return StatusCode::CONFLICT.into_response();
                }
            } else if current.is_none() {
                return StatusCode::CONFLICT.into_response();
            }
        }
        let tx_res: Result<(), (StatusCode, String)> = match plan.entity_type.as_str() {
            "problem_group" => {
                if let Some(v) = target_ref {
                    sqlx::query("UPDATE problem_groups SET name=$1, description=$2 WHERE id=$3")
                        .bind(v["name"].as_str())
                        .bind(v["description"].as_str())
                        .bind(v["id"].as_i64().map(|i| i as i32))
                        .execute(&mut *tx)
                        .await
                        .map(|_| ())
                        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))
                } else {
                    Err((StatusCode::CONFLICT, "Group snapshot missing".into()))
                }
            }
            "problem" => revert_problem_tx(&mut tx, &plan.entity_id, target_ref)
                .await
                .map_err(|m| (StatusCode::BAD_REQUEST, m)),
            "problem_translation" => {
                revert_problem_translation_tx(&mut tx, &plan.entity_id, target_ref)
                    .await
                    .map(|_| ())
                    .map_err(|m| (StatusCode::BAD_REQUEST, m))
            }
            "contest" => revert_contest_tx(&mut tx, &plan.entity_id, target_ref)
                .await
                .map_err(|m| (StatusCode::BAD_REQUEST, m)),
            "user" => {
                let target = target_ref.ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "User revert requires before_snapshot".to_string(),
                    )
                });
                match target {
                    Ok(t) => revert_user_tx(&mut tx, admin.0.id, &plan.entity_id, t).await,
                    Err(e) => Err(e),
                }
            }
            "site_settings" => {
                let target = target_ref.ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        "Site settings revert requires before_snapshot".to_string(),
                    )
                });
                match target {
                    Ok(t) => match revert_site_settings_tx(&mut tx, t).await {
                        Ok(cfg) => {
                            reverted_site_cfg = Some(cfg);
                            Ok(())
                        }
                        Err(m) => Err((StatusCode::INTERNAL_SERVER_ERROR, m)),
                    },
                    Err(e) => Err(e),
                }
            }
            "judge" => revert_judge_tx(&mut tx, &plan.entity_id, target_ref)
                .await
                .map_err(|m| (StatusCode::BAD_REQUEST, m)),
            "language" => revert_language_tx(&mut tx, &plan.entity_id, target_ref)
                .await
                .map_err(|m| (StatusCode::BAD_REQUEST, m)),
            "blog" => revert_blog_tx(&mut tx, &plan.entity_id, target_ref)
                .await
                .map_err(|m| (StatusCode::BAD_REQUEST, m)),
            "organization" => revert_organization_tx(&mut tx, &plan.entity_id, target_ref)
                .await
                .map_err(|m| (StatusCode::BAD_REQUEST, m)),
            other => Err((
                StatusCode::BAD_REQUEST,
                format!("Unsupported revert entity_type '{}'.", other),
            )),
        };

        if let Err((status, msg)) = tx_res {
            let _ = tx.rollback().await;
            return crate::error::sanitized_error(status, msg).into_response();
        }

        if let Err(e) = tx.commit().await {
            return AppError::internal(
                "database",
                format!("Failed committing audit revert transaction: {}", e),
                Some("commit_revert_tx"),
                None,
            )
            .into_response();
        }
    }

    // Apply in-memory updates and cache invalidation AFTER DB transaction succeeds.
    if let Some(cfg) = reverted_site_cfg {
        set_site_config_in_memory(cfg);
    }
    match plan.entity_type.as_str() {
        "problem" | "problem_checker" => {
            crate::utils::redis_cache::invalidate_problem_cache(&plan.entity_id).await;
        }
        "problem_translation" => {
            if let Some((code, _)) = plan.entity_id.rsplit_once(':') {
                crate::utils::redis_cache::invalidate_problem_cache(code).await;
            }
        }
        "contest" => {
            crate::utils::redis_cache::invalidate_scoreboard_cache(&plan.entity_id).await;
        }
        "blog" => {
            super::blog::invalidate_blog_cache().await;
        }
        _ => {}
    }

    let mut canonical = plan.entity_id.clone();
    if let Some((_, field)) = shortname_columns(&plan.entity_type)
        && let Some(snapshot) = target_ref
        && let Some(name) = snapshot[field].as_str()
        && plan.entity_type != "problem_translation"
    {
        let previous = plan
            .current_snapshot
            .as_ref()
            .and_then(|v| v[field].as_str())
            .unwrap_or(&plan.entity_id);
        super::shortnames::changed(
            &plan.entity_type,
            snapshot["id"].as_i64().unwrap_or_default() as i32,
            previous,
            name,
        )
        .await;
        if plan.entity_type != "problem_group" {
            canonical = name.to_owned();
        }
    }
    let after_for_revert_entry =
        load_current_entity_snapshot(&pool, &plan.entity_type, &canonical).await;
    let revert_summary = match revert_note {
        Some(ref note) => format!(
            "Reverted {} '{}' from {} ({})",
            plan.entity_type, plan.entity_label, plan.audit_id, note
        ),
        None => format!(
            "Reverted {} '{}' from {}",
            plan.entity_type, plan.entity_label, plan.audit_id
        ),
    };

    let mut input = AuditLogInput::for_actor(
        &admin.0,
        Some(&headers),
        "revert",
        plan.entity_type.clone(),
        plan.entity_id.clone(),
        plan.entity_label.clone(),
        revert_summary,
    );
    input.before_snapshot = before_for_revert_entry;
    input.after_snapshot = after_for_revert_entry.clone();
    input.revertible = plan.before_snapshot.is_some();
    input.reverted_from_audit_id = Some(plan.audit_id.clone());
    input.metadata = Some(json!({
        "reverted_from_db_id": plan.audit_db_id,
        "reverted_from_audit_id": plan.audit_id,
        "checker_compile": checker_compile_result,
        "note": revert_note,
    }));

    let new_audit_id = match record_admin_audit(&pool, input).await {
        Ok(id) => id,
        Err(e) => {
            crate::middleware::error_logger::persist_error_log(
                &pool,
                &crate::error::generate_error_id(),
                "error",
                "admin",
                "POST",
                &format!("/api/v2/admin/audit-logs/{}/revert", id_or_audit_id),
                500,
                Some(admin.0.id as i64),
                &admin.0.username,
                &crate::permissions::extract_client_ip(&headers)
                    .unwrap_or_else(|| "127.0.0.1".to_string()),
                "Entity reverted, but writing revert audit record failed.",
                &e.to_string(),
                &json!({ "reverted_from": plan.audit_id }),
            )
            .await;
            String::new()
        }
    };

    Json(json!({
        "status": "success",
        "message": format!("Reverted {} '{}' to prior state.", plan.entity_type, plan.entity_label),
        "data": {
            "revert_audit_id": new_audit_id,
            "reverted_from_audit_id": plan.audit_id,
            "entity_type": plan.entity_type,
            "entity_id": plan.entity_id,
            "entity_label": plan.entity_label,
            "current_snapshot": after_for_revert_entry,
            "checker_compile": checker_compile_result,
        }
    }))
    .into_response()
}
