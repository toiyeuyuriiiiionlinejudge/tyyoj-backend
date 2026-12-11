//! PvP Arena (1v1 Matchmaking, Rating-Based Problem Selection, 5-Min Disconnect
//! Countdown, 1-Hour Tiebreaker Settlement, Points Ledger, Leaderboard, Admin
//! Settings) and Daily Check-In Streak (UTC+7 `Asia/Ho_Chi_Minh`).

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, FixedOffset, NaiveDate, TimeZone, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Executor, PgPool, Postgres, Row};
use std::collections::HashMap;
use uuid::Uuid;

use crate::audit::{actor_role_label, record_admin_audit, AuditLogInput};
use crate::error::pagination_bounds;
use crate::permissions::{extract_client_ip, AuthUser, RequireGlobalAdmin};
use tyyoj_shared::pvp::{
    calc_win_rate_pct, compute_average_target_rating, compute_checkin_claim,
    compute_ready_check_penalty, effective_checkin_display_streak, is_queue_pair_compatible,
    preview_checkin_reward, resolve_pvp_timeout_winner, PvpSettings, PvpTiebreakParticipant,
    PvpTimeoutOutcome, DEFAULT_CHECKIN_ENABLED, DEFAULT_DAILY_CHECKIN_REWARDS,
    DEFAULT_PVP_1V1_DRAW_PENALTY_POINTS, DEFAULT_PVP_1V1_DURATION_SECS,
    DEFAULT_PVP_1V1_STAKE_POINTS, DEFAULT_PVP_DISCONNECT_GRACE_SECS, DEFAULT_PVP_ENABLED,
    DEFAULT_PVP_READY_CHECK_SECS, DEFAULT_PVP_READY_PENALTY_BASE_SECS,
    DEFAULT_PVP_READY_PENALTY_MAX_SECS, DEFAULT_PVP_WRONG_SUB_PENALTY_SECS,
};

fn escape_like_str(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

const PVP_QUEUE_HEARTBEAT_STALE_SECS: i64 = 30;
const PVP_MATCH_HEARTBEAT_STALE_SECS: i64 = 15;

// ============================================================================
// UTC+7 Helpers & Settings Loader
// ============================================================================

fn vn_offset() -> FixedOffset {
    FixedOffset::east_opt(7 * 3600).expect("valid +07:00 offset")
}

/// Returns `(today_vn_date, next_reset_at_utc)` strictly in `Asia/Ho_Chi_Minh` (UTC+7).
fn vn_today_and_reset_utc() -> (NaiveDate, DateTime<Utc>) {
    let tz = vn_offset();
    let now_vn = Utc::now().with_timezone(&tz);
    let today_vn = now_vn.date_naive();
    let next_vn_date = today_vn.succ_opt().unwrap_or(today_vn);
    let next_midnight_utc = tz
        .from_local_datetime(&next_vn_date.and_hms_opt(0, 0, 0).expect("valid midnight"))
        .single()
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| Utc::now() + chrono::Duration::days(1));
    (today_vn, next_midnight_utc)
}

fn parse_pvp_settings_from_rows(rows: &[(String, String)]) -> PvpSettings {
    let mut map: HashMap<&str, &str> = HashMap::with_capacity(rows.len());
    for (k, v) in rows {
        map.insert(k.as_str(), v.as_str());
    }
    let parse_bool = |key: &str, default: bool| -> bool {
        map.get(key)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
            .unwrap_or(default)
    };
    let parse_i32 = |key: &str, default: i32| -> i32 {
        map.get(key)
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(default)
    };
    let rewards = map
        .get("daily_checkin_rewards")
        .and_then(|raw| serde_json::from_str::<Vec<i32>>(raw).ok())
        .and_then(|vec| {
            if vec.len() == 7 && vec.iter().all(|&x| (1..=10_000).contains(&x)) {
                Some([vec[0], vec[1], vec[2], vec[3], vec[4], vec[5], vec[6]])
            } else {
                None
            }
        })
        .unwrap_or(DEFAULT_DAILY_CHECKIN_REWARDS);

    let candidate = PvpSettings {
        enabled: parse_bool("pvp_enabled", DEFAULT_PVP_ENABLED),
        checkin_enabled: parse_bool("checkin_enabled", DEFAULT_CHECKIN_ENABLED),
        stake_points: parse_i32("pvp_1v1_stake_points", DEFAULT_PVP_1V1_STAKE_POINTS),
        draw_penalty_points: parse_i32(
            "pvp_1v1_draw_penalty_points",
            DEFAULT_PVP_1V1_DRAW_PENALTY_POINTS,
        ),
        duration_secs: parse_i32("pvp_1v1_duration_secs", DEFAULT_PVP_1V1_DURATION_SECS),
        disconnect_grace_secs: parse_i32(
            "pvp_disconnect_grace_secs",
            DEFAULT_PVP_DISCONNECT_GRACE_SECS,
        ),
        wrong_sub_penalty_secs: parse_i32(
            "pvp_wrong_sub_penalty_secs",
            DEFAULT_PVP_WRONG_SUB_PENALTY_SECS,
        ),
        ready_check_secs: parse_i32("pvp_ready_check_secs", DEFAULT_PVP_READY_CHECK_SECS),
        ready_penalty_base_secs: parse_i32(
            "pvp_ready_penalty_base_secs",
            DEFAULT_PVP_READY_PENALTY_BASE_SECS,
        ),
        ready_penalty_max_secs: parse_i32(
            "pvp_ready_penalty_max_secs",
            DEFAULT_PVP_READY_PENALTY_MAX_SECS,
        ),
        daily_checkin_rewards: rewards,
    };
    if candidate.validate().is_ok() {
        candidate
    } else {
        PvpSettings::default()
    }
}

/// Loads persisted PvP & Daily Check-In settings from `misc_config`.
pub async fn load_pvp_settings<'e, E>(executor: E) -> PvpSettings
where
    E: Executor<'e, Database = Postgres>,
{
    let rows = sqlx::query(
        r#"
        SELECT key, value
        FROM misc_config
        WHERE key IN (
            'pvp_enabled',
            'checkin_enabled',
            'pvp_1v1_stake_points',
            'pvp_1v1_draw_penalty_points',
            'pvp_1v1_duration_secs',
            'pvp_disconnect_grace_secs',
            'pvp_wrong_sub_penalty_secs',
            'pvp_ready_check_secs',
            'pvp_ready_penalty_base_secs',
            'pvp_ready_penalty_max_secs',
            'daily_checkin_rewards'
        )
        "#,
    )
    .fetch_all(executor)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| (r.get::<String, _>("key"), r.get::<String, _>("value")))
    .collect::<Vec<_>>();

    parse_pvp_settings_from_rows(&rows)
}

pub(crate) async fn persist_pvp_settings_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    cfg: &PvpSettings,
) -> Result<(), sqlx::Error> {
    let rewards_json = serde_json::to_string(&cfg.daily_checkin_rewards)
        .unwrap_or_else(|_| "[10,15,20,25,30,40,60]".to_string());
    let enabled_s = if cfg.enabled { "true" } else { "false" };
    let checkin_enabled_s = if cfg.checkin_enabled { "true" } else { "false" };
    let stake_s = cfg.stake_points.to_string();
    let draw_s = cfg.draw_penalty_points.to_string();
    let dur_s = cfg.duration_secs.to_string();
    let grace_s = cfg.disconnect_grace_secs.to_string();
    let wrong_s = cfg.wrong_sub_penalty_secs.to_string();
    let ready_s = cfg.ready_check_secs.to_string();
    let pen_base_s = cfg.ready_penalty_base_secs.to_string();
    let pen_max_s = cfg.ready_penalty_max_secs.to_string();

    for (key, val) in [
        ("pvp_enabled", enabled_s),
        ("checkin_enabled", checkin_enabled_s),
        ("pvp_1v1_stake_points", stake_s.as_str()),
        ("pvp_1v1_draw_penalty_points", draw_s.as_str()),
        ("pvp_1v1_duration_secs", dur_s.as_str()),
        ("pvp_disconnect_grace_secs", grace_s.as_str()),
        ("pvp_wrong_sub_penalty_secs", wrong_s.as_str()),
        ("pvp_ready_check_secs", ready_s.as_str()),
        ("pvp_ready_penalty_base_secs", pen_base_s.as_str()),
        ("pvp_ready_penalty_max_secs", pen_max_s.as_str()),
        ("daily_checkin_rewards", rewards_json.as_str()),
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
        .await?;
    }
    Ok(())
}

// ============================================================================
// Admin PvP & Daily Check-In Settings Endpoints (Owner / Super Admin Only)
// ============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct UpdateAdminPvpSettingsPayload {
    pub enabled: Option<bool>,
    pub pvp_enabled: Option<bool>,
    pub checkin_enabled: Option<bool>,
    pub stake_points: Option<i32>,
    pub pvp_1v1_stake_points: Option<i32>,
    pub draw_penalty_points: Option<i32>,
    pub pvp_1v1_draw_penalty_points: Option<i32>,
    pub duration_secs: Option<i32>,
    pub pvp_1v1_duration_secs: Option<i32>,
    pub disconnect_grace_secs: Option<i32>,
    pub pvp_disconnect_grace_secs: Option<i32>,
    pub wrong_sub_penalty_secs: Option<i32>,
    pub pvp_wrong_sub_penalty_secs: Option<i32>,
    pub ready_check_secs: Option<i32>,
    pub pvp_ready_check_secs: Option<i32>,
    pub ready_penalty_base_secs: Option<i32>,
    pub pvp_ready_penalty_base_secs: Option<i32>,
    pub ready_penalty_max_secs: Option<i32>,
    pub pvp_ready_penalty_max_secs: Option<i32>,
    pub daily_checkin_rewards: Option<Vec<i32>>,
}

/// `GET /api/v2/admin/pvp/settings` — returns configured PvP Arena & Daily Check-In settings.
pub async fn get_admin_pvp_settings(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let settings = load_pvp_settings(&pool).await;
    Json(json!({
        "status": "success",
        "data": settings,
    }))
}

/// `PUT /api/v2/admin/pvp/settings` — updates PvP & Check-In configuration with audit logging.
pub async fn update_admin_pvp_settings(
    RequireGlobalAdmin(admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateAdminPvpSettingsPayload>,
) -> impl IntoResponse {
    let current = load_pvp_settings(&pool).await;
    let rewards = if let Some(vec) = payload.daily_checkin_rewards {
        if vec.len() != 7 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "daily_checkin_rewards must contain exactly 7 daily reward integers." })),
            )
                .into_response();
        }
        [vec[0], vec[1], vec[2], vec[3], vec[4], vec[5], vec[6]]
    } else {
        current.daily_checkin_rewards
    };

    let next = PvpSettings {
        enabled: payload.enabled.or(payload.pvp_enabled).unwrap_or(current.enabled),
        checkin_enabled: payload.checkin_enabled.unwrap_or(current.checkin_enabled),
        stake_points: payload
            .stake_points
            .or(payload.pvp_1v1_stake_points)
            .unwrap_or(current.stake_points),
        draw_penalty_points: payload
            .draw_penalty_points
            .or(payload.pvp_1v1_draw_penalty_points)
            .unwrap_or(current.draw_penalty_points),
        duration_secs: payload
            .duration_secs
            .or(payload.pvp_1v1_duration_secs)
            .unwrap_or(current.duration_secs),
        disconnect_grace_secs: payload
            .disconnect_grace_secs
            .or(payload.pvp_disconnect_grace_secs)
            .unwrap_or(current.disconnect_grace_secs),
        wrong_sub_penalty_secs: payload
            .wrong_sub_penalty_secs
            .or(payload.pvp_wrong_sub_penalty_secs)
            .unwrap_or(current.wrong_sub_penalty_secs),
        ready_check_secs: payload
            .ready_check_secs
            .or(payload.pvp_ready_check_secs)
            .unwrap_or(current.ready_check_secs),
        ready_penalty_base_secs: payload
            .ready_penalty_base_secs
            .or(payload.pvp_ready_penalty_base_secs)
            .unwrap_or(current.ready_penalty_base_secs),
        ready_penalty_max_secs: payload
            .ready_penalty_max_secs
            .or(payload.pvp_ready_penalty_max_secs)
            .unwrap_or(current.ready_penalty_max_secs),
        daily_checkin_rewards: rewards,
    };

    if let Err(err) = next.validate() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response();
    }

    let before_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    if let Err(e) = persist_pvp_settings_tx(&mut tx, &next).await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }
    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    let after_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    let actor_role = actor_role_label(&admin);
    let client_ip = extract_client_ip(&headers).unwrap_or_default();
    let _ = record_admin_audit(
        &pool,
        AuditLogInput {
            actor_user_id: Some(i64::from(admin.id)),
            actor_username: admin.username,
            actor_role,
            client_ip,
            action: "update",
            entity_type: "site_settings".to_string(),
            entity_id: "global".to_string(),
            entity_label: "PvP & Daily Check-In Settings".to_string(),
            summary: format!(
                "Updated PvP settings (enabled={}, stake={}, draw_penalty={})",
                next.enabled, next.stake_points, next.draw_penalty_points
            ),
            before_snapshot: Some(before_snap),
            after_snapshot: Some(after_snap),
            revertible: true,
            reverted_from_audit_id: None,
            metadata: Some(json!({
                "scope": "pvp_and_checkin",
                "daily_checkin_rewards": next.daily_checkin_rewards,
            })),
        },
    )
    .await;

    Json(json!({
        "status": "success",
        "data": next,
    }))
    .into_response()
}

// ============================================================================
// Daily Check-In Streak Endpoints (UTC+7 Asia/Ho_Chi_Minh)
// ============================================================================

/// `GET /api/v2/checkin/status` — returns caller's UTC+7 check-in status & 7-day reward preview.
pub async fn get_checkin_status(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let settings = load_pvp_settings(&pool).await;
    let (today_vn, next_reset_at_utc) = vn_today_and_reset_utc();

    let row = sqlx::query(
        "SELECT pvp_points, checkin_streak, checkin_best_streak, last_checkin_date FROM users WHERE id = $1",
    )
    .bind(user.id)
    .fetch_optional(&pool)
    .await;

    let Ok(Some(r)) = row else {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
            .into_response();
    };

    let pvp_points: i32 = r.get("pvp_points");
    let stored_streak: i32 = r.get("checkin_streak");
    let best_streak: i32 = r.get("checkin_best_streak");
    let last_date: Option<NaiveDate> = r.get("last_checkin_date");
    let days_since = last_date.map(|d| (today_vn - d).num_days());
    let checked_in_today = days_since == Some(0);
    let eff_streak = effective_checkin_display_streak(days_since, stored_streak);
    let (next_cycle_day, today_reward) =
        preview_checkin_reward(days_since, stored_streak, &settings.daily_checkin_rewards);

    Json(json!({
        "status": "success",
        "data": {
            "checkin_enabled": settings.checkin_enabled,
            "checked_in_today": checked_in_today,
            "current_streak": stored_streak,
            "best_streak": best_streak,
            "effective_display_streak": eff_streak,
            "next_cycle_day": next_cycle_day,
            "today_reward": today_reward,
            "rewards_7d": settings.daily_checkin_rewards,
            "pvp_points": pvp_points,
            "last_checkin_date": last_date.map(|d| d.format("%Y-%m-%d").to_string()),
            "today_vn": today_vn.format("%Y-%m-%d").to_string(),
            "next_reset_at_utc": next_reset_at_utc,
        }
    }))
    .into_response()
}

/// `POST /api/v2/checkin/claim` — claims today's Daily Check-In reward atomically in UTC+7.
pub async fn claim_daily_checkin(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let settings = load_pvp_settings(&pool).await;
    if !settings.checkin_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "Daily Check-In is currently disabled by administrators.",
                "code": "CHECKIN_DISABLED",
            })),
        )
            .into_response();
    }
    let (today_vn, next_reset_at_utc) = vn_today_and_reset_utc();

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let row = sqlx::query(
        "SELECT pvp_points, checkin_streak, checkin_best_streak, last_checkin_date FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user.id)
    .fetch_optional(&mut *tx)
    .await;

    let urow = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let stored_streak: i32 = urow.get("checkin_streak");
    let stored_best: i32 = urow.get("checkin_best_streak");
    let last_date: Option<NaiveDate> = urow.get("last_checkin_date");
    let days_since = last_date.map(|d| (today_vn - d).num_days());

    let claim = match compute_checkin_claim(
        days_since,
        stored_streak,
        stored_best,
        &settings.daily_checkin_rewards,
    ) {
        Ok(c) => c,
        Err(msg) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": msg, "checked_in_today": true })),
            )
                .into_response();
        }
    };

    let inserted = sqlx::query(
        r#"
        INSERT INTO user_daily_checkins (user_id, checkin_date, streak_day, cycle_day, points_awarded)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (user_id, checkin_date) DO NOTHING
        "#,
    )
    .bind(i64::from(user.id))
    .bind(today_vn)
    .bind(claim.new_streak)
    .bind(claim.cycle_day)
    .bind(claim.points_awarded)
    .execute(&mut *tx)
    .await;

    match inserted {
        Ok(res) if res.rows_affected() == 1 => {}
        Ok(_) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "Already checked in today.", "checked_in_today": true })),
            )
                .into_response();
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    }

    let new_pvp_points: i32 = match sqlx::query_scalar(
        r#"
        UPDATE users
        SET pvp_points = pvp_points + $2,
            checkin_streak = $3,
            checkin_best_streak = $4,
            last_checkin_date = $5
        WHERE id = $1
        RETURNING pvp_points
        "#,
    )
    .bind(user.id)
    .bind(claim.points_awarded)
    .bind(claim.new_streak)
    .bind(claim.new_best_streak)
    .bind(today_vn)
    .fetch_one(&mut *tx)
    .await
    {
        Ok(pts) => pts,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }
    };

    let _ = sqlx::query(
        r#"
        INSERT INTO pvp_point_ledger (user_id, delta, balance_after, reason, match_id, metadata_json)
        VALUES ($1, $2, $3, 'daily_checkin', NULL, $4)
        "#,
    )
    .bind(i64::from(user.id))
    .bind(claim.points_awarded)
    .bind(new_pvp_points)
    .bind(json!({
        "checkin_date": today_vn.format("%Y-%m-%d").to_string(),
        "streak_day": claim.new_streak,
        "cycle_day": claim.cycle_day,
    }))
    .execute(&mut *tx)
    .await;

    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    Json(json!({
        "status": "success",
        "data": {
            "claimed": true,
            "points_awarded": claim.points_awarded,
            "new_pvp_points": new_pvp_points,
            "new_streak": claim.new_streak,
            "new_best_streak": claim.new_best_streak,
            "cycle_day": claim.cycle_day,
            "checkin_date": today_vn.format("%Y-%m-%d").to_string(),
            "next_reset_at_utc": next_reset_at_utc,
        }
    }))
    .into_response()
}

// ============================================================================
// Rating Resolution, Problem Selection & Active Match Queries
// ============================================================================

async fn resolve_user_effective_rating<'e, E>(executor: E, user_id: i64) -> i32
where
    E: Executor<'e, Database = Postgres> + Copy,
{
    let prof_rating: i32 = sqlx::query_scalar(
        "SELECT COALESCE(rating, 0) FROM profiles WHERE user_id = $1",
    )
    .bind(user_id as i32)
    .fetch_optional(executor)
    .await
    .ok()
    .flatten()
    .unwrap_or(0);
    if prof_rating > 0 {
        return prof_rating;
    }

    let solved_avg: Option<f64> = sqlx::query_scalar(
        r#"
        SELECT AVG(sub.difficulty_rating)::double precision
        FROM (
            SELECT DISTINCT p.id, p.difficulty_rating
            FROM submissions s
            JOIN problems p ON p.id = s.problem_id
            WHERE s.user_id = $1
              AND s.verdict = 'AC'
              AND COALESCE(s.grading_phase, 'full') = 'full'
              AND p.is_public = TRUE
              AND p.is_organization_private = FALSE
              AND p.publish_date <= NOW()
              AND p.difficulty_rating IS NOT NULL
              AND p.difficulty_rating > 0
        ) sub
        "#,
    )
    .bind(user_id as i32)
    .fetch_optional(executor)
    .await
    .ok()
    .flatten()
    .flatten();

    solved_avg
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.round() as i32)
        .unwrap_or(0)
}

/// Deterministic PvP 1v1 problem selection adhering to profile rating / solved-problem fallback
/// and expanding bands `[±200, ±400, ±800, any]` while excluding problems either player already AC'd.
pub(crate) async fn select_pvp_1v1_problem_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    u1_id: i64,
    u2_id: i64,
) -> Result<(i64, Option<i32>, i32, i32), sqlx::Error> {
    let r1: i32 = sqlx::query_scalar(
        "SELECT COALESCE(p.rating, 0) FROM users u LEFT JOIN profiles p ON p.user_id = u.id WHERE u.id = $1",
    )
    .bind(u1_id as i32)
    .fetch_optional(&mut **tx)
    .await?
    .unwrap_or(0)
    .max(0);

    let r2: i32 = sqlx::query_scalar(
        "SELECT COALESCE(p.rating, 0) FROM users u LEFT JOIN profiles p ON p.user_id = u.id WHERE u.id = $1",
    )
    .bind(u2_id as i32)
    .fetch_optional(&mut **tx)
    .await?
    .unwrap_or(0)
    .max(0);

    let solved_avg: Option<f64> = if r1 == 0 && r2 == 0 {
        sqlx::query_scalar(
            r#"
            SELECT AVG(sub.difficulty_rating)::double precision
            FROM (
                SELECT DISTINCT p.id, p.difficulty_rating
                FROM submissions s
                JOIN problems p ON p.id = s.problem_id
                WHERE s.user_id IN ($1, $2)
                  AND s.verdict = 'AC'
                  AND COALESCE(s.grading_phase, 'full') = 'full'
                  AND p.difficulty_rating IS NOT NULL
                  AND p.difficulty_rating > 0
            ) sub
            "#,
        )
        .bind(u1_id as i32)
        .bind(u2_id as i32)
        .fetch_optional(&mut **tx)
        .await?
        .flatten()
    } else {
        None
    };

    let target_rating = compute_average_target_rating(r1, r2, solved_avg);

    if let Some(target) = target_rating {
        for half_band in [200, 400, 800] {
            let low = (target - half_band).max(1);
            let high = (target + half_band).min(4000);
            if let Some(pid) = sqlx::query_scalar::<_, i32>(
                r#"
                SELECT p.id
                FROM problems p
                WHERE p.is_public = TRUE
                  AND p.is_organization_private = FALSE
                  AND p.publish_date <= NOW()
                  AND p.difficulty_rating IS NOT NULL
                  AND p.difficulty_rating BETWEEN $3 AND $4
                  AND NOT EXISTS (
                      SELECT 1 FROM submissions s
                      WHERE s.problem_id = p.id
                        AND s.user_id IN ($1, $2)
                        AND s.verdict = 'AC'
                        AND COALESCE(s.grading_phase, 'full') = 'full'
                  )
                ORDER BY RANDOM()
                LIMIT 1
                "#,
            )
            .bind(u1_id as i32)
            .bind(u2_id as i32)
            .bind(low)
            .bind(high)
            .fetch_optional(&mut **tx)
            .await?
            {
                return Ok((i64::from(pid), Some(target), r1, r2));
            }
        }
    }

    // Any unsolved eligible public problem
    if let Some(pid) = sqlx::query_scalar::<_, i32>(
        r#"
        SELECT p.id
        FROM problems p
        WHERE p.is_public = TRUE
          AND p.is_organization_private = FALSE
          AND p.publish_date <= NOW()
          AND NOT EXISTS (
              SELECT 1 FROM submissions s
              WHERE s.problem_id = p.id
                AND s.user_id IN ($1, $2)
                AND s.verdict = 'AC'
                AND COALESCE(s.grading_phase, 'full') = 'full'
          )
        ORDER BY RANDOM()
        LIMIT 1
        "#,
    )
    .bind(u1_id as i32)
    .bind(u2_id as i32)
    .fetch_optional(&mut **tx)
    .await?
    {
        return Ok((i64::from(pid), target_rating, r1, r2));
    }

    // Safety fallback if both users solved every public problem in DB (e.g., minimal test fixtures)
    if let Some(pid) = sqlx::query_scalar::<_, i32>(
        r#"
        SELECT p.id
        FROM problems p
        WHERE p.is_public = TRUE
          AND p.is_organization_private = FALSE
          AND p.publish_date <= NOW()
        ORDER BY RANDOM()
        LIMIT 1
        "#,
    )
    .fetch_optional(&mut **tx)
    .await?
    {
        return Ok((i64::from(pid), target_rating, r1, r2));
    }

    let any_pid: i32 = sqlx::query_scalar("SELECT id FROM problems ORDER BY RANDOM() LIMIT 1")
        .fetch_one(&mut **tx)
        .await?;
    Ok((i64::from(any_pid), target_rating, r1, r2))
}

async fn fetch_active_match_summary<'e, E>(executor: E, user_id: i64) -> Option<Value>
where
    E: Executor<'e, Database = Postgres>,
{
    let row = sqlx::query(
        r#"
        SELECT
            pm.id AS match_id,
            pm.mode,
            pm.started_at,
            pm.expires_at,
            pm.duration_secs,
            pm.disconnect_grace_secs,
            p.code AS problem_code,
            p.name AS problem_name,
            me.disconnected_at AS my_disconnected_at,
            me.forfeit_deadline AS my_forfeit_deadline,
            opp.user_id AS opponent_user_id,
            uopp.username AS opponent_username,
            COALESCE(prof.avatar_url, '') AS opponent_avatar_url,
            opp.is_connected AS opponent_connected,
            opp.forfeit_deadline AS opponent_forfeit_deadline
        FROM pvp_match_participants me
        JOIN pvp_matches pm ON pm.id = me.match_id
        JOIN problems p ON p.id = pm.problem_id
        JOIN pvp_match_participants opp ON opp.match_id = pm.id AND opp.user_id <> me.user_id
        JOIN users uopp ON uopp.id = opp.user_id
        LEFT JOIN profiles prof ON prof.user_id = uopp.id
        WHERE me.user_id = $1
          AND pm.status = 'active'
        ORDER BY pm.started_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .ok()
    .flatten()?;

    Some(json!({
        "match_id": row.get::<Uuid, _>("match_id"),
        "mode": row.get::<String, _>("mode"),
        "problem_code": row.get::<String, _>("problem_code"),
        "problem_name": row.get::<String, _>("problem_name"),
        "opponent_user_id": row.get::<i64, _>("opponent_user_id"),
        "opponent_username": row.get::<String, _>("opponent_username"),
        "opponent_avatar_url": row.get::<String, _>("opponent_avatar_url"),
        "started_at": row.get::<DateTime<Utc>, _>("started_at"),
        "expires_at": row.get::<DateTime<Utc>, _>("expires_at"),
        "duration_secs": row.get::<i32, _>("duration_secs"),
        "disconnect_grace_secs": row.get::<i32, _>("disconnect_grace_secs"),
        "my_disconnected_at": row.get::<Option<DateTime<Utc>>, _>("my_disconnected_at"),
        "my_forfeit_deadline": row.get::<Option<DateTime<Utc>>, _>("my_forfeit_deadline"),
        "opponent_connected": row.get::<bool, _>("opponent_connected"),
        "opponent_forfeit_deadline": row.get::<Option<DateTime<Utc>>, _>("opponent_forfeit_deadline"),
    }))
}

fn pvp_user_rooms(u1: i64, u2: i64) -> Vec<String> {
    vec![
        format!("user:{}", u1),
        format!("user:{}", u2),
        format!("pvp:user:{}", u1),
        format!("pvp:user:{}", u2),
    ]
}

fn pvp_match_rooms(match_id: Uuid, u1: i64, u2: i64) -> Vec<String> {
    let mut rooms = vec![format!("pvp:match:{}", match_id)];
    rooms.extend(pvp_user_rooms(u1, u2));
    rooms
}

fn ready_check_user_rooms(uid: i64) -> Vec<String> {
    vec![format!("user:{}", uid), format!("pvp:user:{}", uid)]
}

pub(crate) async fn fetch_user_queue_ban_status<'e, E>(
    executor: E,
    user_id: i64,
) -> (i32, Option<DateTime<Utc>>, i64)
where
    E: Executor<'e, Database = Postgres>,
{
    let (today_vn, _) = vn_today_and_reset_utc();
    let row = sqlx::query(
        r#"
        SELECT
            pvp_ready_miss_count,
            pvp_ready_miss_date,
            pvp_queue_ban_until,
            CASE
                WHEN pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW()
                THEN GREATEST(0::bigint, CEIL(EXTRACT(EPOCH FROM (pvp_queue_ban_until - NOW())))::bigint)
                ELSE 0::bigint
            END AS remaining_secs
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user_id as i32)
    .fetch_optional(executor)
    .await
    .ok()
    .flatten();

    let Some(r) = row else {
        return (0, None, 0);
    };
    let raw_count: i32 = r.get("pvp_ready_miss_count");
    let miss_date: Option<NaiveDate> = r.get("pvp_ready_miss_date");
    let effective_count = if miss_date == Some(today_vn) {
        raw_count.max(0)
    } else {
        0
    };
    let remaining_secs: i64 = r.get("remaining_secs");
    let ban_until = if remaining_secs > 0 {
        r.get::<Option<DateTime<Utc>>, _>("pvp_queue_ban_until")
    } else {
        None
    };
    (effective_count, ban_until, remaining_secs)
}

#[derive(Clone, Copy)]
struct ReadyCheckSnapshot<'a> {
    rc_id: Uuid,
    mode: &'a str,
    status: &'a str,
    u1_id: i64,
    u1_status: &'a str,
    u2_id: i64,
    u2_status: &'a str,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    match_id: Option<Uuid>,
}

impl ReadyCheckSnapshot<'_> {
    fn payload_for_user(&self, target_user_id: i64) -> Value {
        let (my_status, opponent_status) = if target_user_id == self.u1_id {
            (self.u1_status, self.u2_status)
        } else {
            (self.u2_status, self.u1_status)
        };
        let ready_count =
            i32::from(self.u1_status == "ready") + i32::from(self.u2_status == "ready");
        let remaining_secs = (self.expires_at - Utc::now()).num_seconds().max(0);
        json!({
            "ready_check_id": self.rc_id,
            "id": self.rc_id,
            "mode": self.mode,
            "status": self.status,
            "my_status": my_status,
            "opponent_status": opponent_status,
            "opponent_ready": opponent_status == "ready",
            "ready_count": ready_count,
            "total_players": 2,
            "match_id": self.match_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "remaining_secs": remaining_secs,
        })
    }

    fn emit_to_pair(&self, event: &str) {
        let p1 = self.payload_for_user(self.u1_id);
        let p2 = self.payload_for_user(self.u2_id);
        crate::realtime::spawn_emit(event, ready_check_user_rooms(self.u1_id), p1);
        crate::realtime::spawn_emit(event, ready_check_user_rooms(self.u2_id), p2);
    }
}

pub(crate) async fn fetch_pending_ready_check_summary<'e, E>(
    executor: E,
    user_id: i64,
) -> Option<Value>
where
    E: Executor<'e, Database = Postgres>,
{
    let row = sqlx::query(
        r#"
        SELECT
            id, mode, status, user1_id, user2_id,
            user1_status, user2_status, match_id, created_at, expires_at
        FROM pvp_ready_checks
        WHERE status = 'pending'
          AND (user1_id = $1 OR user2_id = $1)
        ORDER BY created_at DESC
        LIMIT 1
        "#,
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .ok()
    .flatten()?;

    let rc_id: Uuid = row.get("id");
    let mode: String = row.get("mode");
    let status: String = row.get("status");
    let u1_id: i64 = row.get("user1_id");
    let u2_id: i64 = row.get("user2_id");
    let u1_status: String = row.get("user1_status");
    let u2_status: String = row.get("user2_status");
    let match_id: Option<Uuid> = row.get("match_id");
    let created_at: DateTime<Utc> = row.get("created_at");
    let expires_at: DateTime<Utc> = row.get("expires_at");

    Some(
        ReadyCheckSnapshot {
            rc_id,
            mode: &mode,
            status: &status,
            u1_id,
            u1_status: &u1_status,
            u2_id,
            u2_status: &u2_status,
            created_at,
            expires_at,
            match_id,
        }
        .payload_for_user(user_id),
    )
}

async fn apply_ready_check_penalty_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    user_id: i64,
    today_vn: NaiveDate,
    settings: &PvpSettings,
) -> Result<(i32, i64, DateTime<Utc>), sqlx::Error> {
    let row = sqlx::query(
        "SELECT pvp_ready_miss_count, pvp_ready_miss_date FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id as i32)
    .fetch_one(&mut **tx)
    .await?;

    let prev_count: i32 = row.get("pvp_ready_miss_count");
    let prev_date: Option<NaiveDate> = row.get("pvp_ready_miss_date");
    let same_day = prev_date == Some(today_vn);
    let (new_count, penalty_secs) = compute_ready_check_penalty(
        same_day,
        prev_count,
        settings.ready_penalty_base_secs,
        settings.ready_penalty_max_secs,
    );

    let ban_until: DateTime<Utc> = sqlx::query_scalar(
        r#"
        UPDATE users
        SET pvp_ready_miss_count = $2,
            pvp_ready_miss_date = $3,
            pvp_queue_ban_until = NOW() + make_interval(secs => $4)
        WHERE id = $1
        RETURNING pvp_queue_ban_until
        "#,
    )
    .bind(user_id as i32)
    .bind(new_count)
    .bind(today_vn)
    .bind(penalty_secs as i32)
    .fetch_one(&mut **tx)
    .await?;

    Ok((new_count, penalty_secs, ban_until))
}

async fn priority_requeue_user_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    user_id: i64,
    rating: i32,
    original_queued_at: DateTime<Utc>,
    settings: &PvpSettings,
) -> Result<bool, sqlx::Error> {
    let eligible_row = sqlx::query(
        r#"
        SELECT
            is_active,
            is_banned,
            pvp_points,
            (pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW()) AS is_queue_banned,
            EXISTS (
                SELECT 1
                FROM pvp_match_participants pmp
                JOIN pvp_matches pm ON pm.id = pmp.match_id
                WHERE pmp.user_id = $1 AND pm.status = 'active'
            ) AS in_active_match,
            EXISTS (
                SELECT 1
                FROM pvp_ready_checks rc
                WHERE rc.status = 'pending' AND (rc.user1_id = $1 OR rc.user2_id = $1)
            ) AS in_pending_rc
        FROM users
        WHERE id = $2
        FOR UPDATE
        "#,
    )
    .bind(user_id)
    .bind(user_id as i32)
    .fetch_optional(&mut **tx)
    .await?;

    let Some(r) = eligible_row else {
        return Ok(false);
    };
    let is_active: bool = r.get("is_active");
    let is_banned: bool = r.get("is_banned");
    let pvp_points: i32 = r.get("pvp_points");
    let is_queue_banned: bool = r.get("is_queue_banned");
    let in_active_match: bool = r.get("in_active_match");
    let in_pending_rc: bool = r.get("in_pending_rc");

    if !is_active
        || is_banned
        || is_queue_banned
        || in_active_match
        || in_pending_rc
        || pvp_points < settings.stake_points
    {
        return Ok(false);
    }

    sqlx::query(
        r#"
        INSERT INTO pvp_queue_entries (user_id, mode, effective_rating, queued_at, last_heartbeat_at, priority_boost)
        VALUES ($1, '1v1', $2, $3, NOW(), 1)
        ON CONFLICT (user_id) DO UPDATE
        SET mode = '1v1',
            effective_rating = EXCLUDED.effective_rating,
            queued_at = LEAST(pvp_queue_entries.queued_at, EXCLUDED.queued_at),
            last_heartbeat_at = NOW(),
            priority_boost = GREATEST(pvp_queue_entries.priority_boost, 1)
        "#,
    )
    .bind(user_id)
    .bind(rating)
    .bind(original_queued_at)
    .execute(&mut **tx)
    .await?;

    Ok(true)
}

async fn promote_ready_check_to_match_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    rc_id: Uuid,
    u1_id: i64,
    r1: i32,
    u2_id: i64,
    r2: i32,
    settings: &PvpSettings,
) -> Result<Option<(Uuid, DateTime<Utc>, DateTime<Utc>)>, sqlx::Error> {
    let (low_id, high_id) = if u1_id < u2_id {
        (u1_id, u2_id)
    } else {
        (u2_id, u1_id)
    };
    let bal_rows = sqlx::query(
        r#"
        SELECT id, pvp_points, is_active, is_banned
        FROM users
        WHERE id IN ($1, $2)
        ORDER BY id ASC
        FOR UPDATE
        "#,
    )
    .bind(low_id as i32)
    .bind(high_id as i32)
    .fetch_all(&mut **tx)
    .await?;

    if bal_rows.len() != 2
        || bal_rows.iter().any(|r| {
            !r.get::<bool, _>("is_active")
                || r.get::<bool, _>("is_banned")
                || r.get::<i32, _>("pvp_points") < settings.stake_points
        })
    {
        return Ok(None);
    }

    let (prob_id, target_rating, prof_r1, prof_r2) =
        select_pvp_1v1_problem_tx(tx, u1_id, u2_id).await?;
    let eff_r1 = if prof_r1 > 0 { prof_r1 } else { r1 };
    let eff_r2 = if prof_r2 > 0 { prof_r2 } else { r2 };

    let mr = sqlx::query(
        r#"
        INSERT INTO pvp_matches (
            mode, status, problem_id, target_rating,
            stake_points, draw_penalty_points, wrong_sub_penalty_secs,
            duration_secs, disconnect_grace_secs, started_at, expires_at
        )
        VALUES (
            '1v1', 'active', $1, $2,
            $3, $4, $5,
            $6, $7, NOW(), NOW() + make_interval(secs => $6)
        )
        RETURNING id, started_at, expires_at
        "#,
    )
    .bind(prob_id)
    .bind(target_rating)
    .bind(settings.stake_points)
    .bind(settings.draw_penalty_points)
    .bind(settings.wrong_sub_penalty_secs)
    .bind(settings.duration_secs)
    .bind(settings.disconnect_grace_secs)
    .fetch_one(&mut **tx)
    .await?;

    let match_id: Uuid = mr.get("id");
    let started_at: DateTime<Utc> = mr.get("started_at");
    let expires_at: DateTime<Utc> = mr.get("expires_at");

    sqlx::query(
        r#"
        INSERT INTO pvp_match_participants (match_id, user_id, slot, effective_rating)
        VALUES ($1, $2, 1, $3), ($1, $4, 2, $5)
        "#,
    )
    .bind(match_id)
    .bind(u1_id)
    .bind(eff_r1)
    .bind(u2_id)
    .bind(eff_r2)
    .execute(&mut **tx)
    .await?;

    sqlx::query("DELETE FROM pvp_queue_entries WHERE user_id IN ($1, $2)")
        .bind(u1_id)
        .bind(u2_id)
        .execute(&mut **tx)
        .await?;

    sqlx::query(
        r#"
        UPDATE pvp_ready_checks
        SET status = 'accepted',
            match_id = $2,
            resolved_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(rc_id)
    .bind(match_id)
    .execute(&mut **tx)
    .await?;

    Ok(Some((match_id, started_at, expires_at)))
}

async fn build_participant_snapshots(
    pool: &PgPool,
    match_id: Uuid,
) -> Vec<(i64, Value)> {
    sqlx::query(
        r#"
        SELECT
            pmp.user_id,
            u.username,
            COALESCE(pr.avatar_url, '') AS avatar_url,
            u.pvp_points,
            pmp.slot,
            pmp.effective_rating,
            pmp.best_score,
            pmp.best_score_at,
            pmp.ac_at,
            pmp.submission_count,
            pmp.wrong_subs_before_best,
            pmp.penalty_secs,
            pmp.is_connected,
            pmp.last_seen_at,
            pmp.disconnected_at,
            pmp.forfeit_deadline,
            pmp.surrendered,
            pmp.points_delta
        FROM pvp_match_participants pmp
        JOIN users u ON u.id = pmp.user_id
        LEFT JOIN profiles pr ON pr.user_id = u.id
        WHERE pmp.match_id = $1
        ORDER BY pmp.slot ASC, pmp.user_id ASC
        "#,
    )
    .bind(match_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| {
        let uid: i64 = r.get("user_id");
        let item = json!({
            "user_id": uid,
            "username": r.get::<String, _>("username"),
            "avatar_url": r.get::<String, _>("avatar_url"),
            "pvp_points": r.get::<i32, _>("pvp_points"),
            "slot": r.get::<i16, _>("slot"),
            "effective_rating": r.get::<i32, _>("effective_rating"),
            "best_score": r.get::<f64, _>("best_score"),
            "best_score_at": r.get::<Option<DateTime<Utc>>, _>("best_score_at"),
            "ac_at": r.get::<Option<DateTime<Utc>>, _>("ac_at"),
            "submission_count": r.get::<i32, _>("submission_count"),
            "wrong_subs_before_best": r.get::<i32, _>("wrong_subs_before_best"),
            "penalty_secs": r.get::<i32, _>("penalty_secs"),
            "is_connected": r.get::<bool, _>("is_connected"),
            "last_seen_at": r.get::<DateTime<Utc>, _>("last_seen_at"),
            "disconnected_at": r.get::<Option<DateTime<Utc>>, _>("disconnected_at"),
            "forfeit_deadline": r.get::<Option<DateTime<Utc>>, _>("forfeit_deadline"),
            "surrendered": r.get::<bool, _>("surrendered"),
            "points_delta": r.get::<i32, _>("points_delta"),
        });
        (uid, item)
    })
    .collect()
}

pub(crate) async fn broadcast_pvp_match_snapshot(
    pool: &PgPool,
    match_id: Uuid,
    finished: bool,
) {
    let mrow = sqlx::query(
        r#"
        SELECT id, mode, status, winner_user_id, finish_reason, started_at, expires_at,
               finished_at, stake_points, draw_penalty_points, settlement_json
        FROM pvp_matches
        WHERE id = $1
        "#,
    )
    .bind(match_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some(mr) = mrow else {
        return;
    };
    let parts = build_participant_snapshots(pool, match_id).await;
    if parts.len() < 2 {
        return;
    }
    let u1 = parts[0].0;
    let u2 = parts[1].0;
    let part_values: Vec<Value> = parts.into_iter().map(|(_, v)| v).collect();
    let payload = json!({
        "match_id": match_id,
        "mode": mr.get::<String, _>("mode"),
        "status": mr.get::<String, _>("status"),
        "winner_user_id": mr.get::<Option<i64>, _>("winner_user_id"),
        "finish_reason": mr.get::<Option<String>, _>("finish_reason"),
        "started_at": mr.get::<DateTime<Utc>, _>("started_at"),
        "expires_at": mr.get::<DateTime<Utc>, _>("expires_at"),
        "finished_at": mr.get::<Option<DateTime<Utc>>, _>("finished_at"),
        "stake_points": mr.get::<i32, _>("stake_points"),
        "draw_penalty_points": mr.get::<i32, _>("draw_penalty_points"),
        "settlement_json": mr.get::<Value, _>("settlement_json"),
        "participants": part_values,
    });
    let rooms = pvp_match_rooms(match_id, u1, u2);
    crate::realtime::spawn_emit("pvp_match_update", rooms.clone(), payload.clone());
    if finished {
        crate::realtime::spawn_emit("pvp_match_finished", rooms, payload);
    }
}

// ============================================================================
// Matchmaking & Atomic Settlement Engine
// ============================================================================

/// Attempts one atomic `1v1` matchmaking pass over queued players using `FOR UPDATE SKIP LOCKED`,
/// creating a `15s` (configurable) pending Ready-Check rather than an immediate active match.
pub(crate) async fn try_matchmaking_pass(
    pool: &PgPool,
    settings: &PvpSettings,
) -> Vec<Uuid> {
    if !settings.enabled {
        return Vec::new();
    }

    let mut ready_check_ids = Vec::new();

    for _ in 0..16 {
        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(_) => break,
        };

        let queue_rows = sqlx::query(
            r#"
            SELECT
                qe.user_id,
                qe.effective_rating,
                qe.queued_at,
                qe.priority_boost,
                EXTRACT(EPOCH FROM (NOW() - qe.queued_at))::bigint AS wait_secs,
                u.pvp_points,
                (u.pvp_queue_ban_until IS NOT NULL AND u.pvp_queue_ban_until > NOW()) AS is_queue_banned,
                EXISTS (
                    SELECT 1
                    FROM pvp_match_participants pmp
                    JOIN pvp_matches pm ON pm.id = pmp.match_id
                    WHERE pmp.user_id = qe.user_id AND pm.status = 'active'
                ) AS in_active_match,
                EXISTS (
                    SELECT 1
                    FROM pvp_ready_checks rc
                    WHERE rc.status = 'pending' AND (rc.user1_id = qe.user_id OR rc.user2_id = qe.user_id)
                ) AS in_pending_rc
            FROM pvp_queue_entries qe
            JOIN users u ON u.id = qe.user_id
            WHERE qe.mode = '1v1'
              AND u.is_active = TRUE
              AND u.is_banned = FALSE
            ORDER BY qe.priority_boost DESC, qe.queued_at ASC
            FOR UPDATE OF qe SKIP LOCKED
            "#,
        )
        .fetch_all(&mut *tx)
        .await
        .unwrap_or_default();

        if queue_rows.is_empty() {
            let _ = tx.rollback().await;
            break;
        }

        #[derive(Clone, Copy)]
        struct QueueCand {
            user_id: i64,
            rating: i32,
            queued_at: DateTime<Utc>,
            priority_boost: i32,
            wait_secs: i64,
        }

        let mut invalid_uids = Vec::new();
        let mut valid: Vec<QueueCand> = Vec::new();
        for r in queue_rows {
            let uid: i64 = r.get("user_id");
            let pts: i32 = r.get("pvp_points");
            let is_queue_banned: bool = r.get("is_queue_banned");
            let in_active: bool = r.get("in_active_match");
            let in_pending_rc: bool = r.get("in_pending_rc");
            if in_active || in_pending_rc || is_queue_banned || pts < settings.stake_points {
                invalid_uids.push(uid);
                continue;
            }
            valid.push(QueueCand {
                user_id: uid,
                rating: r.get("effective_rating"),
                queued_at: r.get("queued_at"),
                priority_boost: r.get("priority_boost"),
                wait_secs: r.get("wait_secs"),
            });
        }

        if !invalid_uids.is_empty() {
            let _ = sqlx::query("DELETE FROM pvp_queue_entries WHERE user_id = ANY($1)")
                .bind(&invalid_uids)
                .execute(&mut *tx)
                .await;
        }

        let mut best_pair: Option<(usize, usize, i32, i32)> = None;
        for i in 0..valid.len() {
            for j in (i + 1)..valid.len() {
                if is_queue_pair_compatible(
                    valid[i].rating,
                    valid[i].wait_secs,
                    valid[j].rating,
                    valid[j].wait_secs,
                ) {
                    let priority_tier =
                        i32::from(valid[i].priority_boost > 0) + i32::from(valid[j].priority_boost > 0);
                    let diff = (valid[i].rating - valid[j].rating).abs();
                    if best_pair.is_none_or(|(_, _, bp, bd)| {
                        priority_tier > bp || (priority_tier == bp && diff < bd)
                    }) {
                        best_pair = Some((i, j, priority_tier, diff));
                    }
                }
            }
        }

        let Some((idx_a, idx_b, _, _)) = best_pair else {
            let _ = tx.commit().await;
            break;
        };

        let cand_a = valid[idx_a];
        let cand_b = valid[idx_b];

        // Lock both users in deterministic ID order and re-verify balance & ban state
        let (low_id, high_id) = if cand_a.user_id < cand_b.user_id {
            (cand_a.user_id, cand_b.user_id)
        } else {
            (cand_b.user_id, cand_a.user_id)
        };
        let bal_rows = sqlx::query(
            r#"
            SELECT
                id,
                pvp_points,
                (pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW()) AS is_queue_banned
            FROM users
            WHERE id IN ($1, $2)
            ORDER BY id ASC
            FOR UPDATE
            "#,
        )
        .bind(low_id as i32)
        .bind(high_id as i32)
        .fetch_all(&mut *tx)
        .await
        .unwrap_or_default();

        if bal_rows.len() != 2
            || bal_rows.iter().any(|r| {
                r.get::<bool, _>("is_queue_banned")
                    || r.get::<i32, _>("pvp_points") < settings.stake_points
            })
        {
            let _ = tx.rollback().await;
            break;
        }

        let rc_row = sqlx::query(
            r#"
            INSERT INTO pvp_ready_checks (
                mode, status, user1_id, user2_id,
                user1_rating, user2_rating, user1_queued_at, user2_queued_at,
                user1_status, user2_status, expires_at
            )
            VALUES (
                '1v1', 'pending', $1, $2,
                $3, $4, $5, $6,
                'pending', 'pending', NOW() + make_interval(secs => $7)
            )
            RETURNING id, created_at, expires_at
            "#,
        )
        .bind(cand_a.user_id)
        .bind(cand_b.user_id)
        .bind(cand_a.rating)
        .bind(cand_b.rating)
        .bind(cand_a.queued_at)
        .bind(cand_b.queued_at)
        .bind(settings.ready_check_secs)
        .fetch_one(&mut *tx)
        .await;

        let Ok(rcr) = rc_row else {
            let _ = tx.rollback().await;
            break;
        };
        let rc_id: Uuid = rcr.get("id");
        let created_at: DateTime<Utc> = rcr.get("created_at");
        let expires_at: DateTime<Utc> = rcr.get("expires_at");

        let _ = sqlx::query("DELETE FROM pvp_queue_entries WHERE user_id IN ($1, $2)")
            .bind(cand_a.user_id)
            .bind(cand_b.user_id)
            .execute(&mut *tx)
            .await;

        if tx.commit().await.is_err() {
            break;
        }

        ready_check_ids.push(rc_id);

        ReadyCheckSnapshot {
            rc_id,
            mode: "1v1",
            status: "pending",
            u1_id: cand_a.user_id,
            u1_status: "pending",
            u2_id: cand_b.user_id,
            u2_status: "pending",
            created_at,
            expires_at,
            match_id: None,
        }
        .emit_to_pair("pvp_ready_check_created");
    }

    ready_check_ids
}

#[derive(Debug, Clone)]
struct ParticipantSettleRow {
    user_id: i64,
    slot: i16,
    best_score: f64,
    best_score_at: Option<DateTime<Utc>>,
    ac_at: Option<DateTime<Utc>>,
    submission_count: i32,
    wrong_subs_before_best: i32,
    penalty_secs: i32,
    surrendered: bool,
    current_pvp_points: i32,
}

/// Atomically settles an active PvP match inside `tx`, updating balances, win/loss/draw stats,
/// `pvp_point_ledger`, participant `points_delta`, and `settlement_json`.
pub(crate) async fn settle_pvp_match_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    match_id: Uuid,
    outcome: PvpTimeoutOutcome,
    finish_reason: &str,
) -> Result<bool, sqlx::Error> {
    let mrow = sqlx::query(
        "SELECT id, status, stake_points, draw_penalty_points FROM pvp_matches WHERE id = $1 FOR UPDATE",
    )
    .bind(match_id)
    .fetch_optional(&mut **tx)
    .await?;

    let Some(mr) = mrow else {
        return Ok(false);
    };
    if mr.get::<String, _>("status") != "active" {
        return Ok(false);
    }
    let stake_points: i32 = mr.get("stake_points");
    let draw_penalty_points: i32 = mr.get("draw_penalty_points");

    let prows = sqlx::query(
        r#"
        SELECT
            pmp.user_id, pmp.slot, pmp.best_score, pmp.best_score_at, pmp.ac_at,
            pmp.submission_count, pmp.wrong_subs_before_best, pmp.penalty_secs, pmp.surrendered,
            u.pvp_points
        FROM pvp_match_participants pmp
        JOIN users u ON u.id = pmp.user_id
        WHERE pmp.match_id = $1
        ORDER BY pmp.user_id ASC
        FOR UPDATE OF pmp, u
        "#,
    )
    .bind(match_id)
    .fetch_all(&mut **tx)
    .await?;

    if prows.len() != 2 {
        return Ok(false);
    }

    let parts: Vec<ParticipantSettleRow> = prows
        .into_iter()
        .map(|r| ParticipantSettleRow {
            user_id: r.get("user_id"),
            slot: r.get("slot"),
            best_score: r.get("best_score"),
            best_score_at: r.get("best_score_at"),
            ac_at: r.get("ac_at"),
            submission_count: r.get("submission_count"),
            wrong_subs_before_best: r.get("wrong_subs_before_best"),
            penalty_secs: r.get("penalty_secs"),
            surrendered: r.get("surrendered"),
            current_pvp_points: r.get("pvp_points"),
        })
        .collect();

    let winner_uid = match outcome {
        PvpTimeoutOutcome::Winner(w) => Some(w),
        PvpTimeoutOutcome::Draw => None,
    };

    let mut deltas: HashMap<i64, (i32, i32, &str)> = HashMap::with_capacity(2);
    for p in &parts {
        match winner_uid {
            Some(w) if p.user_id == w => {
                let delta = stake_points.max(0);
                let after = p.current_pvp_points + delta;
                deltas.insert(p.user_id, (delta, after, "pvp_win"));
                sqlx::query(
                    "UPDATE users SET pvp_points = $2, pvp_wins = pvp_wins + 1 WHERE id = $1",
                )
                .bind(p.user_id as i32)
                .bind(after)
                .execute(&mut **tx)
                .await?;
            }
            Some(_) => {
                let ded = p.current_pvp_points.min(stake_points.max(0));
                let delta = -ded;
                let after = p.current_pvp_points - ded;
                deltas.insert(p.user_id, (delta, after, "pvp_loss"));
                sqlx::query(
                    "UPDATE users SET pvp_points = $2, pvp_losses = pvp_losses + 1 WHERE id = $1",
                )
                .bind(p.user_id as i32)
                .bind(after)
                .execute(&mut **tx)
                .await?;
            }
            None => {
                let ded = p.current_pvp_points.min(draw_penalty_points.max(0));
                let delta = -ded;
                let after = p.current_pvp_points - ded;
                deltas.insert(p.user_id, (delta, after, "pvp_draw_penalty"));
                sqlx::query(
                    "UPDATE users SET pvp_points = $2, pvp_draws = pvp_draws + 1 WHERE id = $1",
                )
                .bind(p.user_id as i32)
                .bind(after)
                .execute(&mut **tx)
                .await?;
            }
        }
    }

    let mut breakdown = Vec::with_capacity(2);
    for p in &parts {
        let (delta, after, reason) = deltas[&p.user_id];
        sqlx::query(
            "UPDATE pvp_match_participants SET points_delta = $3 WHERE match_id = $1 AND user_id = $2",
        )
        .bind(match_id)
        .bind(p.user_id)
        .bind(delta)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO pvp_point_ledger (user_id, delta, balance_after, reason, match_id, metadata_json)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(p.user_id)
        .bind(delta)
        .bind(after)
        .bind(reason)
        .bind(match_id)
        .bind(json!({ "finish_reason": finish_reason }))
        .execute(&mut **tx)
        .await?;

        breakdown.push(json!({
            "user_id": p.user_id,
            "slot": p.slot,
            "best_score": p.best_score,
            "best_score_at": p.best_score_at,
            "ac_at": p.ac_at,
            "submission_count": p.submission_count,
            "wrong_subs_before_best": p.wrong_subs_before_best,
            "penalty_secs": p.penalty_secs,
            "surrendered": p.surrendered,
            "points_delta": delta,
            "balance_after": after,
        }));
    }

    let settlement_json = json!({
        "finish_reason": finish_reason,
        "winner_user_id": winner_uid,
        "stake_points": stake_points,
        "draw_penalty_points": draw_penalty_points,
        "participants": breakdown,
    });

    sqlx::query(
        r#"
        UPDATE pvp_matches
        SET status = 'finished',
            finished_at = NOW(),
            winner_user_id = $2,
            finish_reason = $3,
            settlement_json = $4
        WHERE id = $1
        "#,
    )
    .bind(match_id)
    .bind(winner_uid)
    .bind(finish_reason)
    .bind(settlement_json)
    .execute(&mut **tx)
    .await?;

    Ok(true)
}

// ============================================================================
// Submission Completion Hook (`on_submission_graded`)
// ============================================================================

/// Recomputes participant match metrics deterministically from all finalized submissions
/// in `pvp_match_id`, settling immediately with `'ac'` upon full solve.
pub async fn on_submission_graded(pool: &PgPool, submission_id: i32) {
    let sub_meta = sqlx::query(
        r#"
        SELECT s.pvp_match_id, s.user_id, p.points::double precision AS problem_points
        FROM submissions s
        JOIN problems p ON p.id = s.problem_id
        WHERE s.id = $1
        "#,
    )
    .bind(submission_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some(sm) = sub_meta else {
        return;
    };
    let Some(match_id) = sm.get::<Option<Uuid>, _>("pvp_match_id") else {
        return;
    };
    let sub_uid = i64::from(sm.get::<i32, _>("user_id"));
    let raw_prob_pts: f64 = sm.get("problem_points");
    let prob_max_pts = if raw_prob_pts > 0.0 { raw_prob_pts } else { 100.0 };

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return,
    };

    let mrow = sqlx::query(
        "SELECT status, wrong_sub_penalty_secs FROM pvp_matches WHERE id = $1 FOR UPDATE",
    )
    .bind(match_id)
    .fetch_optional(&mut *tx)
    .await
    .ok()
    .flatten();

    let Some(mr) = mrow else {
        return;
    };
    if mr.get::<String, _>("status") != "active" {
        return;
    }
    let wrong_penalty_secs: i32 = mr.get("wrong_sub_penalty_secs");

    let all_subs = sqlx::query(
        r#"
        SELECT id, verdict, points, submitted_at
        FROM submissions
        WHERE pvp_match_id = $1
          AND user_id = $2
          AND verdict NOT IN ('QU', 'P', 'D')
        ORDER BY submitted_at ASC, id ASC
        "#,
    )
    .bind(match_id)
    .bind(sub_uid as i32)
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default();

    let submission_count = all_subs.len() as i32;
    let mut best_score = 0.0_f64;
    let mut best_score_at: Option<DateTime<Utc>> = None;
    let mut best_sub_id: Option<i32> = None;
    let mut ac_at: Option<DateTime<Utc>> = None;

    for r in &all_subs {
        let sid: i32 = r.get("id");
        let verdict: String = r.get("verdict");
        let pts: f64 = r.get("points");
        let ts: DateTime<Utc> = r.get("submitted_at");
        let is_ac = verdict == "AC" || (raw_prob_pts > 0.0 && pts + 1e-9 >= raw_prob_pts);
        let eff_pts = if is_ac && raw_prob_pts > 0.0 {
            raw_prob_pts
        } else {
            pts.clamp(0.0, prob_max_pts)
        };

        if ac_at.is_none() && is_ac {
            ac_at = Some(ts);
        }
        if eff_pts > best_score + 1e-9 || (best_sub_id.is_none() && eff_pts > 1e-9) {
            best_score = eff_pts;
            best_score_at = Some(ts);
            best_sub_id = Some(sid);
        }
    }

    let wrong_subs_before_best: i32 = if let (Some(b_at), Some(b_id)) = (best_score_at, best_sub_id) {
        all_subs
            .iter()
            .filter(|r| {
                let sid: i32 = r.get("id");
                let verdict: String = r.get("verdict");
                let ts: DateTime<Utc> = r.get("submitted_at");
                verdict != "AC" && (ts < b_at || (ts == b_at && sid < b_id))
            })
            .count() as i32
    } else {
        all_subs
            .iter()
            .filter(|r| r.get::<String, _>("verdict") != "AC")
            .count() as i32
    };

    let penalty_secs = wrong_subs_before_best.saturating_mul(wrong_penalty_secs.max(0));
    let clean_best = ((best_score * 1_000_000.0).round() / 1_000_000.0).max(0.0);

    let _ = sqlx::query(
        r#"
        UPDATE pvp_match_participants
        SET best_score = $3,
            best_score_at = $4,
            ac_at = $5,
            submission_count = $6,
            wrong_subs_before_best = $7,
            penalty_secs = $8
        WHERE match_id = $1 AND user_id = $2
        "#,
    )
    .bind(match_id)
    .bind(sub_uid)
    .bind(clean_best)
    .bind(best_score_at)
    .bind(ac_at)
    .bind(submission_count)
    .bind(wrong_subs_before_best)
    .bind(penalty_secs)
    .execute(&mut *tx)
    .await;

    let mut settled_now = false;
    if ac_at.is_some()
        && let Ok(true) = settle_pvp_match_tx(
            &mut tx,
            match_id,
            PvpTimeoutOutcome::Winner(sub_uid),
            "ac",
        )
        .await
    {
        settled_now = true;
    }

    if tx.commit().await.is_ok() {
        broadcast_pvp_match_snapshot(pool, match_id, settled_now).await;
    }
}

// ============================================================================
// Watchdog Loop (3s interval: Matchmaking Expansion, Stale Disconnect, Expiry)
// ============================================================================

pub(crate) async fn resolve_expired_ready_checks(pool: &PgPool, settings: &PvpSettings) -> bool {
    let expired_rcs = sqlx::query_scalar::<_, Uuid>(
        r#"
        SELECT id
        FROM pvp_ready_checks
        WHERE status = 'pending'
          AND expires_at <= NOW()
        ORDER BY expires_at ASC
        LIMIT 25
        "#,
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let (today_vn, _) = vn_today_and_reset_utc();
    let mut any_requeued = false;

    for rc_id in expired_rcs {
        let Ok(mut tx) = pool.begin().await else {
            continue;
        };
        let row = sqlx::query(
            r#"
            SELECT
                id, status, user1_id, user2_id, user1_rating, user2_rating,
                user1_queued_at, user2_queued_at, user1_status, user2_status
            FROM pvp_ready_checks
            WHERE id = $1
            FOR UPDATE
            "#,
        )
        .bind(rc_id)
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten();

        let Some(r) = row else {
            let _ = tx.rollback().await;
            continue;
        };
        if r.get::<String, _>("status") != "pending" {
            let _ = tx.rollback().await;
            continue;
        }

        let u1_id: i64 = r.get("user1_id");
        let u2_id: i64 = r.get("user2_id");
        let r1: i32 = r.get("user1_rating");
        let r2: i32 = r.get("user2_rating");
        let q1_at: DateTime<Utc> = r.get("user1_queued_at");
        let q2_at: DateTime<Utc> = r.get("user2_queued_at");
        let u1_prev: String = r.get("user1_status");
        let u2_prev: String = r.get("user2_status");

        let next_u1 = if u1_prev == "pending" { "timeout" } else { u1_prev.as_str() };
        let next_u2 = if u2_prev == "pending" { "timeout" } else { u2_prev.as_str() };

        if sqlx::query(
            r#"
            UPDATE pvp_ready_checks
            SET status = 'cancelled',
                user1_status = $2,
                user2_status = $3,
                resolved_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(rc_id)
        .bind(next_u1)
        .bind(next_u2)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            let _ = tx.rollback().await;
            continue;
        }

        let mut u1_pen: Option<(i32, i64, DateTime<Utc>)> = None;
        let mut u2_pen: Option<(i32, i64, DateTime<Utc>)> = None;
        let mut u1_requeued = false;
        let mut u2_requeued = false;

        // Lock user rows deterministically by user_id ascending to prevent deadlocks
        let first_is_u1 = u1_id <= u2_id;
        let mut aborted = false;
        for is_u1 in [first_is_u1, !first_is_u1] {
            let (uid, st, rating, queued_at) = if is_u1 {
                (u1_id, next_u1, r1, q1_at)
            } else {
                (u2_id, next_u2, r2, q2_at)
            };
            if st == "timeout" {
                match apply_ready_check_penalty_tx(&mut tx, uid, today_vn, settings).await {
                    Ok(res) => {
                        if is_u1 {
                            u1_pen = Some(res);
                        } else {
                            u2_pen = Some(res);
                        }
                    }
                    Err(_) => {
                        u1_pen = None;
                        u2_pen = None;
                        aborted = true;
                        break;
                    }
                }
            } else if st == "ready" {
                let req = priority_requeue_user_tx(&mut tx, uid, rating, queued_at, settings)
                    .await
                    .unwrap_or(false);
                if is_u1 {
                    u1_requeued = req;
                } else {
                    u2_requeued = req;
                }
            }
        }

        if !aborted && tx.commit().await.is_ok() {
            if u1_requeued || u2_requeued {
                any_requeued = true;
            }
            let make_cancel_payload =
                |next_st: &str, pen: Option<(i32, i64, DateTime<Utc>)>, requeued: bool| {
                    if let Some((miss_count, pen_secs, ban_until)) = pen {
                        json!({
                            "ready_check_id": rc_id,
                            "status": "cancelled",
                            "reason": "you_timeout",
                            "my_status": next_st,
                            "requeued": false,
                            "penalty_secs": pen_secs,
                            "ban_until": ban_until,
                            "daily_miss_count": miss_count,
                        })
                    } else {
                        json!({
                            "ready_check_id": rc_id,
                            "status": "cancelled",
                            "reason": "opponent_timeout",
                            "my_status": next_st,
                            "requeued": requeued,
                        })
                    }
                };
            crate::realtime::spawn_emit(
                "pvp_ready_check_cancelled",
                ready_check_user_rooms(u1_id),
                make_cancel_payload(next_u1, u1_pen, u1_requeued),
            );
            crate::realtime::spawn_emit(
                "pvp_ready_check_cancelled",
                ready_check_user_rooms(u2_id),
                make_cancel_payload(next_u2, u2_pen, u2_requeued),
            );
        }
    }

    any_requeued
}

/// Runs one full cycle of the PvP Arena watchdog (useful both in loop & unit/E2E triggers).
pub(crate) async fn run_pvp_watchdog_tick(pool: &PgPool) {
    let settings = load_pvp_settings(pool).await;

    // 1. Prune stale queue entries (> 30s without heartbeat) & settle expired ready-checks first
    let _ = sqlx::query(
        "DELETE FROM pvp_queue_entries WHERE last_heartbeat_at < NOW() - make_interval(secs => $1)",
    )
    .bind(PVP_QUEUE_HEARTBEAT_STALE_SECS)
    .execute(pool)
    .await;

    let _ = resolve_expired_ready_checks(pool, &settings).await;

    if settings.enabled {
        let _ = try_matchmaking_pass(pool, &settings).await;
    }

    // 2. Mark participants with stale heartbeat (> 15s) as disconnected & start 5-min forfeit clock
    let marked = sqlx::query(
        r#"
        UPDATE pvp_match_participants pmp
        SET is_connected = FALSE,
            disconnected_at = COALESCE(pmp.disconnected_at, NOW()),
            forfeit_deadline = COALESCE(
                pmp.forfeit_deadline,
                NOW() + make_interval(secs => pm.disconnect_grace_secs)
            )
        FROM pvp_matches pm
        WHERE pm.id = pmp.match_id
          AND pm.status = 'active'
          AND pmp.is_connected = TRUE
          AND pmp.last_seen_at < NOW() - make_interval(secs => $1)
        RETURNING pmp.match_id
        "#,
    )
    .bind(PVP_MATCH_HEARTBEAT_STALE_SECS)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for r in marked {
        let mid: Uuid = r.get("match_id");
        broadcast_pvp_match_snapshot(pool, mid, false).await;
    }

    // 3. Settle expired disconnect forfeits (single disconnect win vs both-disconnected draw)
    let forfeit_candidates = sqlx::query_scalar::<_, Uuid>(
        r#"
        SELECT DISTINCT pm.id
        FROM pvp_matches pm
        JOIN pvp_match_participants pmp ON pmp.match_id = pm.id
        WHERE pm.status = 'active'
          AND pmp.forfeit_deadline IS NOT NULL
          AND pmp.forfeit_deadline <= NOW()
        LIMIT 25
        "#,
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for mid in forfeit_candidates {
        if let Ok(mut tx) = pool.begin().await {
            let rows = sqlx::query(
                r#"
                SELECT user_id, (forfeit_deadline IS NOT NULL AND forfeit_deadline <= NOW()) AS expired
                FROM pvp_match_participants
                WHERE match_id = $1
                ORDER BY user_id ASC
                FOR UPDATE
                "#,
            )
            .bind(mid)
            .fetch_all(&mut *tx)
            .await
            .unwrap_or_default();

            if rows.len() == 2 {
                let u0: i64 = rows[0].get("user_id");
                let e0: bool = rows[0].get("expired");
                let u1: i64 = rows[1].get("user_id");
                let e1: bool = rows[1].get("expired");

                let settled = match (e0, e1) {
                    (true, true) => {
                        settle_pvp_match_tx(
                            &mut tx,
                            mid,
                            PvpTimeoutOutcome::Draw,
                            "draw_both_disconnect",
                        )
                        .await
                        .unwrap_or(false)
                    }
                    (true, false) => {
                        settle_pvp_match_tx(
                            &mut tx,
                            mid,
                            PvpTimeoutOutcome::Winner(u1),
                            "forfeit_disconnect",
                        )
                        .await
                        .unwrap_or(false)
                    }
                    (false, true) => {
                        settle_pvp_match_tx(
                            &mut tx,
                            mid,
                            PvpTimeoutOutcome::Winner(u0),
                            "forfeit_disconnect",
                        )
                        .await
                        .unwrap_or(false)
                    }
                    (false, false) => false,
                };
                if settled && tx.commit().await.is_ok() {
                    broadcast_pvp_match_snapshot(pool, mid, true).await;
                }
            }
        }
    }

    // 4. Settle expired 1-hour matches via deterministic tiebreaker cascade
    let expired_matches = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM pvp_matches WHERE status = 'active' AND expires_at <= NOW() LIMIT 25",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    for mid in expired_matches {
        if let Ok(mut tx) = pool.begin().await {
            let rows = sqlx::query(
                r#"
                SELECT user_id, best_score, best_score_at, submission_count, penalty_secs
                FROM pvp_match_participants
                WHERE match_id = $1
                ORDER BY user_id ASC
                FOR UPDATE
                "#,
            )
            .bind(mid)
            .fetch_all(&mut *tx)
            .await
            .unwrap_or_default();

            if rows.len() == 2 {
                let p0 = PvpTiebreakParticipant {
                    user_id: rows[0].get("user_id"),
                    best_score: rows[0].get("best_score"),
                    best_score_at_ms: rows[0]
                        .get::<Option<DateTime<Utc>>, _>("best_score_at")
                        .map(|t| t.timestamp_millis()),
                    submission_count: rows[0].get("submission_count"),
                    penalty_secs: rows[0].get("penalty_secs"),
                };
                let p1 = PvpTiebreakParticipant {
                    user_id: rows[1].get("user_id"),
                    best_score: rows[1].get("best_score"),
                    best_score_at_ms: rows[1]
                        .get::<Option<DateTime<Utc>>, _>("best_score_at")
                        .map(|t| t.timestamp_millis()),
                    submission_count: rows[1].get("submission_count"),
                    penalty_secs: rows[1].get("penalty_secs"),
                };

                let outcome = resolve_pvp_timeout_winner(p0, p1);
                let reason = match outcome {
                    PvpTimeoutOutcome::Winner(_) => "timeout_tiebreak",
                    PvpTimeoutOutcome::Draw => "draw_timeout",
                };
                if settle_pvp_match_tx(&mut tx, mid, outcome, reason)
                    .await
                    .unwrap_or(false)
                    && tx.commit().await.is_ok()
                {
                    broadcast_pvp_match_snapshot(pool, mid, true).await;
                }
            }
        }
    }
}

/// Spawns the background PvP Arena watchdog polling every 1 second.
pub fn spawn_pvp_watchdog(pool: PgPool) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            run_pvp_watchdog_tick(&pool).await;
        }
    });
}

// ============================================================================
// Public / Authenticated PvP API Handlers
// ============================================================================

/// `GET /api/v2/pvp/overview` — returns caller PvP stats, active match, pending ready-check,
/// queue status, and daily ready-check dodge penalty info.
pub async fn get_pvp_overview(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let settings = load_pvp_settings(&pool).await;
    let uid = i64::from(user.id);

    // Refresh queue heartbeat when polling /pvp/overview so active lobby users stay queued.
    let _ = sqlx::query(
        "UPDATE pvp_queue_entries SET last_heartbeat_at = NOW() WHERE user_id = $1",
    )
    .bind(uid)
    .execute(&pool)
    .await;

    let _ = resolve_expired_ready_checks(&pool, &settings).await;

    let urow = sqlx::query(
        "SELECT pvp_points, pvp_wins, pvp_losses, pvp_draws, checkin_streak, checkin_best_streak FROM users WHERE id = $1",
    )
    .bind(user.id)
    .fetch_optional(&pool)
    .await;

    let Ok(Some(ur)) = urow else {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
            .into_response();
    };

    let active_match = fetch_active_match_summary(&pool, uid).await;
    let pending_ready_check = fetch_pending_ready_check_summary(&pool, uid).await;
    let (daily_miss_count, ban_until, ban_remaining_secs) =
        fetch_user_queue_ban_status(&pool, uid).await;

    let qrow = sqlx::query(
        "SELECT mode, effective_rating, queued_at, priority_boost FROM pvp_queue_entries WHERE user_id = $1",
    )
    .bind(uid)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();
    let queue_size: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pvp_queue_entries WHERE mode = '1v1'")
            .fetch_one(&pool)
            .await
            .unwrap_or(0);

    let wins = ur.get::<i32, _>("pvp_wins");
    let losses = ur.get::<i32, _>("pvp_losses");
    let draws = ur.get::<i32, _>("pvp_draws");

    Json(json!({
        "status": "success",
        "data": {
            "user": {
                "id": user.id,
                "username": user.username,
                "pvp_points": ur.get::<i32, _>("pvp_points"),
                "pvp_wins": wins,
                "pvp_losses": losses,
                "pvp_draws": draws,
                "win_rate": calc_win_rate_pct(wins, losses, draws),
                "checkin_streak": ur.get::<i32, _>("checkin_streak"),
                "checkin_best_streak": ur.get::<i32, _>("checkin_best_streak"),
                "pvp_ready_miss_count": daily_miss_count,
            },
            "in_queue": qrow.is_some(),
            "queue_entry": qrow.map(|qr| json!({
                "mode": qr.get::<String, _>("mode"),
                "effective_rating": qr.get::<i32, _>("effective_rating"),
                "queued_at": qr.get::<DateTime<Utc>, _>("queued_at"),
                "priority_boost": qr.get::<i32, _>("priority_boost"),
            })),
            "queue_size": queue_size,
            "active_match": active_match,
            "pending_ready_check": pending_ready_check,
            "queue_ban_until": ban_until,
            "queue_ban_remaining_secs": ban_remaining_secs,
            "daily_ready_miss_count": daily_miss_count,
            "settings": settings,
        }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct QueueJoinPayload {
    pub mode: Option<String>,
}

/// `POST /api/v2/pvp/queue/join` — enforces ready-check dodge ban & balance, queues caller,
/// and triggers matchmaking pass (creating a pending Ready-Check when paired).
pub async fn join_pvp_queue(
    user: AuthUser,
    State(pool): State<PgPool>,
    body: Bytes,
) -> impl IntoResponse {
    let payload: QueueJoinPayload = if body.is_empty() {
        QueueJoinPayload::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let mode = payload
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1v1");
    if mode != "1v1" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Only 1v1 mode is currently available." })),
        )
            .into_response();
    }

    let settings = load_pvp_settings(&pool).await;
    if !settings.enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "PvP Arena is currently disabled by administrators." })),
        )
            .into_response();
    }

    let uid = i64::from(user.id);
    let _ = resolve_expired_ready_checks(&pool, &settings).await;

    if let Some(active) = fetch_active_match_summary(&pool, uid).await {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "You already have an active PvP match.",
                "code": "PVP_ACTIVE_MATCH",
                "active_match_id": active.get("match_id").cloned().unwrap_or(Value::Null),
                "active_match": active,
            })),
        )
            .into_response();
    }

    if let Some(pending_rc) = fetch_pending_ready_check_summary(&pool, uid).await {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "You already have a pending match ready check.",
                "code": "PVP_READY_CHECK_PENDING",
                "ready_check_id": pending_rc.get("ready_check_id").cloned().unwrap_or(Value::Null),
                "ready_check": pending_rc,
            })),
        )
            .into_response();
    }

    let (daily_miss_count, ban_until, remaining_secs) =
        fetch_user_queue_ban_status(&pool, uid).await;
    if remaining_secs > 0 {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": format!(
                    "Queue temporarily restricted due to missed ready checks ({}s remaining).",
                    remaining_secs
                ),
                "code": "PVP_QUEUE_BANNED",
                "ban_until": ban_until,
                "remaining_secs": remaining_secs,
                "daily_miss_count": daily_miss_count,
            })),
        )
            .into_response();
    }

    let pvp_points: i32 =
        sqlx::query_scalar("SELECT pvp_points FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap_or(0);
    if pvp_points < settings.stake_points {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "Insufficient PvP points ({} available, {} required). Claim Daily Check-In points first!",
                    pvp_points, settings.stake_points
                ),
                "code": "PVP_INSUFFICIENT_POINTS",
                "pvp_points": pvp_points,
                "required_points": settings.stake_points,
            })),
        )
            .into_response();
    }

    let eff_rating = resolve_user_effective_rating(&pool, uid).await;

    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO pvp_queue_entries (user_id, mode, effective_rating, queued_at, last_heartbeat_at, priority_boost)
        VALUES ($1, '1v1', $2, NOW(), NOW(), 0)
        ON CONFLICT (user_id) DO UPDATE
        SET mode = '1v1',
            effective_rating = EXCLUDED.effective_rating,
            last_heartbeat_at = NOW(),
            priority_boost = GREATEST(pvp_queue_entries.priority_boost, 0)
        "#,
    )
    .bind(uid)
    .bind(eff_rating)
    .execute(&pool)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    let _ = try_matchmaking_pass(&pool, &settings).await;

    if let Some(active) = fetch_active_match_summary(&pool, uid).await {
        return Json(json!({
            "status": "success",
            "data": {
                "state": "matched",
                "match_id": active.get("match_id").cloned().unwrap_or(Value::Null),
                "active_match": active,
            }
        }))
        .into_response();
    }

    if let Some(rc) = fetch_pending_ready_check_summary(&pool, uid).await {
        return Json(json!({
            "status": "success",
            "data": {
                "state": "ready_check",
                "ready_check_id": rc.get("ready_check_id").cloned().unwrap_or(Value::Null),
                "ready_check": rc,
            }
        }))
        .into_response();
    }

    let queue_size: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pvp_queue_entries WHERE mode = '1v1'")
            .fetch_one(&pool)
            .await
            .unwrap_or(1);

    Json(json!({
        "status": "success",
        "data": {
            "state": "queued",
            "mode": "1v1",
            "effective_rating": eff_rating,
            "queue_size": queue_size,
        }
    }))
    .into_response()
}

/// `POST /api/v2/pvp/queue/leave` — removes caller from matchmaking queue.
pub async fn leave_pvp_queue(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let _ = sqlx::query("DELETE FROM pvp_queue_entries WHERE user_id = $1")
        .bind(i64::from(user.id))
        .execute(&pool)
        .await;
    Json(json!({
        "status": "success",
        "data": { "in_queue": false }
    }))
}

/// `GET /api/v2/pvp/active` — lightweight check powering global Ready-Check modal & Rejoin/Surrender card.
pub async fn get_active_pvp_match(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let uid = i64::from(user.id);
    let settings = load_pvp_settings(&pool).await;
    let _ = resolve_expired_ready_checks(&pool, &settings).await;

    let active_match = fetch_active_match_summary(&pool, uid).await;
    let pending_ready_check = fetch_pending_ready_check_summary(&pool, uid).await;
    let in_queue: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pvp_queue_entries WHERE user_id = $1)")
            .bind(uid)
            .fetch_one(&pool)
            .await
            .unwrap_or(false);
    let (daily_ready_miss_count, queue_ban_until, queue_ban_remaining_secs) =
        fetch_user_queue_ban_status(&pool, uid).await;

    Json(json!({
        "status": "success",
        "data": {
            "active_match": active_match,
            "pending_ready_check": pending_ready_check,
            "in_queue": in_queue,
            "queue_ban_until": queue_ban_until,
            "queue_ban_remaining_secs": queue_ban_remaining_secs,
            "daily_ready_miss_count": daily_ready_miss_count,
        }
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct ReadyCheckRespondPayload {
    pub action: Option<String>,
}

/// `POST /api/v2/pvp/ready-check/{id}/respond` — handles participant `"accept"` or `"decline"`.
pub async fn respond_pvp_ready_check(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(rc_id): Path<Uuid>,
    crate::error::AppJson(payload): crate::error::AppJson<ReadyCheckRespondPayload>,
) -> impl IntoResponse {
    let action = payload
        .action
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if action != "accept" && action != "decline" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "action must be 'accept' or 'decline'." })),
        )
            .into_response();
    }

    let uid = i64::from(user.id);
    let settings = load_pvp_settings(&pool).await;
    let (today_vn, _) = vn_today_and_reset_utc();

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let row = sqlx::query(
        r#"
        SELECT
            id, mode, status, user1_id, user2_id, user1_rating, user2_rating,
            user1_queued_at, user2_queued_at, user1_status, user2_status,
            match_id, created_at, expires_at
        FROM pvp_ready_checks
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(rc_id)
    .fetch_optional(&mut *tx)
    .await;

    let Ok(Some(r)) = row else {
        let _ = tx.rollback().await;
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "Ready check not found")
            .into_response();
    };

    let u1_id: i64 = r.get("user1_id");
    let u2_id: i64 = r.get("user2_id");
    if uid != u1_id && uid != u2_id {
        let _ = tx.rollback().await;
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "You are not a participant of this ready check",
        )
        .into_response();
    }

    let status: String = r.get("status");
    let mode: String = r.get("mode");
    let u1_rating: i32 = r.get("user1_rating");
    let u2_rating: i32 = r.get("user2_rating");
    let u1_queued_at: DateTime<Utc> = r.get("user1_queued_at");
    let u2_queued_at: DateTime<Utc> = r.get("user2_queued_at");
    let mut u1_status: String = r.get("user1_status");
    let mut u2_status: String = r.get("user2_status");
    let existing_match_id: Option<Uuid> = r.get("match_id");
    let created_at: DateTime<Utc> = r.get("created_at");
    let expires_at: DateTime<Utc> = r.get("expires_at");

    if status != "pending" {
        let _ = tx.rollback().await;
        return Json(json!({
            "status": "success",
            "data": {
                "already_resolved": true,
                "ready_check_id": rc_id,
                "state": status,
                "match_id": existing_match_id,
                "ready_check": ReadyCheckSnapshot {
                    rc_id,
                    mode: &mode,
                    status: &status,
                    u1_id,
                    u1_status: &u1_status,
                    u2_id,
                    u2_status: &u2_status,
                    created_at,
                    expires_at,
                    match_id: existing_match_id,
                }
                .payload_for_user(uid),
            }
        }))
        .into_response();
    }

    let caller_is_u1 = uid == u1_id;
    if action == "accept" {
        if caller_is_u1 {
            u1_status = "ready".to_string();
        } else {
            u2_status = "ready".to_string();
        }

        if let Err(e) = sqlx::query(
            r#"
            UPDATE pvp_ready_checks
            SET user1_status = $2,
                user2_status = $3
            WHERE id = $1
            "#,
        )
        .bind(rc_id)
        .bind(&u1_status)
        .bind(&u2_status)
        .execute(&mut *tx)
        .await
        {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }

        if u1_status == "ready" && u2_status == "ready" {
            match promote_ready_check_to_match_tx(
                &mut tx, rc_id, u1_id, u1_rating, u2_id, u2_rating, &settings,
            )
            .await
            {
                Ok(Some((match_id, started_at, match_expires_at))) => {
                    if let Err(e) = tx.commit().await {
                        return crate::error::sanitized_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            e,
                        )
                        .into_response();
                    }
                    ReadyCheckSnapshot {
                        rc_id,
                        mode: &mode,
                        status: "accepted",
                        u1_id,
                        u1_status: &u1_status,
                        u2_id,
                        u2_status: &u2_status,
                        created_at,
                        expires_at,
                        match_id: Some(match_id),
                    }
                    .emit_to_pair("pvp_ready_check_update");
                    let rooms = pvp_user_rooms(u1_id, u2_id);
                    crate::realtime::spawn_emit(
                        "pvp_match_found",
                        rooms,
                        json!({
                            "match_id": match_id,
                            "mode": "1v1",
                            "started_at": started_at,
                            "expires_at": match_expires_at,
                            "participants": [u1_id, u2_id],
                        }),
                    );
                    let active = fetch_active_match_summary(&pool, uid).await;
                    return Json(json!({
                        "status": "success",
                        "data": {
                            "state": "matched",
                            "ready_check_id": rc_id,
                            "match_id": match_id,
                            "active_match": active,
                        }
                    }))
                    .into_response();
                }
                Ok(None) => {
                    let _ = sqlx::query(
                        "UPDATE pvp_ready_checks SET status = 'cancelled', resolved_at = NOW() WHERE id = $1",
                    )
                    .bind(rc_id)
                    .execute(&mut *tx)
                    .await;
                    let _ = tx.commit().await;
                    for target_uid in [u1_id, u2_id] {
                        crate::realtime::spawn_emit(
                            "pvp_ready_check_cancelled",
                            ready_check_user_rooms(target_uid),
                            json!({
                                "ready_check_id": rc_id,
                                "status": "cancelled",
                                "reason": "ineligible",
                                "requeued": false,
                            }),
                        );
                    }
                    return (
                        StatusCode::CONFLICT,
                        Json(json!({ "error": "Match could not start because a player became ineligible." })),
                    )
                        .into_response();
                }
                Err(e) => {
                    return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                        .into_response();
                }
            }
        }

        if let Err(e) = tx.commit().await {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response();
        }

        let snapshot = ReadyCheckSnapshot {
            rc_id,
            mode: &mode,
            status: "pending",
            u1_id,
            u1_status: &u1_status,
            u2_id,
            u2_status: &u2_status,
            created_at,
            expires_at,
            match_id: None,
        };
        snapshot.emit_to_pair("pvp_ready_check_update");

        return Json(json!({
            "status": "success",
            "data": {
                "state": "waiting_opponent",
                "ready_check_id": rc_id,
                "ready_check": snapshot.payload_for_user(uid),
            }
        }))
        .into_response();
    }

    // "decline": penalize decliner linearly and priority-requeue innocent opponent
    if caller_is_u1 {
        u1_status = "declined".to_string();
    } else {
        u2_status = "declined".to_string();
    }

    if let Err(e) = sqlx::query(
        r#"
        UPDATE pvp_ready_checks
        SET status = 'cancelled',
            user1_status = $2,
            user2_status = $3,
            resolved_at = NOW()
        WHERE id = $1
        "#,
    )
    .bind(rc_id)
    .bind(&u1_status)
    .bind(&u2_status)
    .execute(&mut *tx)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    let (innocent_id, innocent_rating, innocent_queued_at) = if caller_is_u1 {
        (u2_id, u2_rating, u2_queued_at)
    } else {
        (u1_id, u1_rating, u1_queued_at)
    };

    let (miss_count, penalty_secs, ban_until, requeued_ok) = if uid <= innocent_id {
        let pen = match apply_ready_check_penalty_tx(&mut tx, uid, today_vn, &settings).await {
            Ok(p) => p,
            Err(e) => {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
        };
        let req = priority_requeue_user_tx(
            &mut tx,
            innocent_id,
            innocent_rating,
            innocent_queued_at,
            &settings,
        )
        .await
        .unwrap_or(false);
        (pen.0, pen.1, pen.2, req)
    } else {
        let req = priority_requeue_user_tx(
            &mut tx,
            innocent_id,
            innocent_rating,
            innocent_queued_at,
            &settings,
        )
        .await
        .unwrap_or(false);
        let pen = match apply_ready_check_penalty_tx(&mut tx, uid, today_vn, &settings).await {
            Ok(p) => p,
            Err(e) => {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
        };
        (pen.0, pen.1, pen.2, req)
    };

    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    crate::realtime::spawn_emit(
        "pvp_ready_check_cancelled",
        ready_check_user_rooms(uid),
        json!({
            "ready_check_id": rc_id,
            "status": "cancelled",
            "reason": "you_declined",
            "my_status": "declined",
            "requeued": false,
            "penalty_secs": penalty_secs,
            "ban_until": ban_until,
            "daily_miss_count": miss_count,
        }),
    );
    crate::realtime::spawn_emit(
        "pvp_ready_check_cancelled",
        ready_check_user_rooms(innocent_id),
        json!({
            "ready_check_id": rc_id,
            "status": "cancelled",
            "reason": "opponent_declined",
            "requeued": requeued_ok,
        }),
    );

    if requeued_ok {
        let _ = try_matchmaking_pass(&pool, &settings).await;
    }

    Json(json!({
        "status": "success",
        "data": {
            "state": "declined",
            "ready_check_id": rc_id,
            "reason": "you_declined",
            "penalty_secs": penalty_secs,
            "ban_until": ban_until,
            "daily_miss_count": miss_count,
            "opponent_requeued": requeued_ok,
        }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct MatchLangQuery {
    pub lang: Option<String>,
}

/// `GET /api/v2/pvp/match/{id}` — strict participant-only match workspace payload (isolated problem statement,
/// opponent live progress without source code, and caller's own match submissions).
pub async fn get_pvp_match_detail(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(match_id): Path<Uuid>,
    headers: HeaderMap,
    Query(q): Query<MatchLangQuery>,
) -> impl IntoResponse {
    let resolved_lang =
        super::v2_routes::resolve_lang(q.lang.as_deref(), &crate::permissions::OptionalAuthUser(Some(user.clone())), &headers);

    let mrow = sqlx::query(
        r#"
        SELECT
            pm.id, pm.mode, pm.status, pm.problem_id, pm.target_rating,
            pm.stake_points, pm.draw_penalty_points, pm.wrong_sub_penalty_secs,
            pm.duration_secs, pm.disconnect_grace_secs,
            pm.started_at, pm.expires_at, pm.finished_at, pm.winner_user_id,
            pm.finish_reason, pm.settlement_json,
            p.code AS prob_code, p.name AS prob_name, p.description AS prob_desc,
            p.points AS prob_points, p.time_limit AS prob_tl, p.memory_limit AS prob_ml,
            p.difficulty_rating AS prob_rating, p.allowed_languages AS prob_langs,
            p.testcase_visibility AS prob_tc_vis
        FROM pvp_matches pm
        JOIN problems p ON p.id = pm.problem_id
        WHERE pm.id = $1
        "#,
    )
    .bind(match_id)
    .fetch_optional(&pool)
    .await;

    let Ok(Some(mr)) = mrow else {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "PvP match not found")
            .into_response();
    };

    let caller_uid = i64::from(user.id);
    let is_participant: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pvp_match_participants WHERE match_id = $1 AND user_id = $2)",
    )
    .bind(match_id)
    .bind(caller_uid)
    .fetch_one(&pool)
    .await
    .unwrap_or(false);

    let is_global_admin =
        user.is_superuser || user.admin_tier == "owner" || user.admin_tier == "super_admin";
    let status_str: String = mr.get("status");
    if !is_participant && !(is_global_admin && status_str != "active") {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Only participants of this PvP match may access the match room.",
        )
        .into_response();
    }

    let prob_id: i32 = mr.get::<i64, _>("problem_id") as i32;
    let prob_code: String = mr.get("prob_code");
    let prob_tc_vis: String = mr.get("prob_tc_vis");

    let trans = sqlx::query(
        r#"
        SELECT lang, name, description, input_format, output_format, constraints, notes
        FROM judge_problemtranslation
        WHERE problem_id = $1
        "#,
    )
    .bind(prob_id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let mut chosen_trans: Option<(String, String, String, String, String, String)> = None;
    let mut fallback_trans: Option<(String, String, String, String, String, String)> = None;
    for t in trans {
        let l: String = t.get("lang");
        let tuple = (
            t.get::<String, _>("name"),
            t.get::<String, _>("description"),
            t.get::<String, _>("input_format"),
            t.get::<String, _>("output_format"),
            t.get::<String, _>("constraints"),
            t.get::<String, _>("notes"),
        );
        if l == resolved_lang {
            chosen_trans = Some(tuple);
            break;
        } else if fallback_trans.is_none() {
            fallback_trans = Some(tuple);
        }
    }
    let active_t = chosen_trans.or(fallback_trans);
    let (pname, pdesc, p_in, p_out, p_cons, p_notes) = match active_t {
        Some((n, d, inf, outf, c, nt)) => (
            if n.trim().is_empty() { mr.get::<String, _>("prob_name") } else { n },
            if d.trim().is_empty() { mr.get::<String, _>("prob_desc") } else { d },
            inf,
            outf,
            c,
            nt,
        ),
        None => (
            mr.get::<String, _>("prob_name"),
            mr.get::<String, _>("prob_desc"),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ),
    };

    let samples = super::v2_routes::load_problem_samples(&pool, prob_id, &prob_code, &prob_tc_vis).await;
    let (io_method, io_input_file, io_output_file) =
        super::v2_routes::fetch_problem_io_info(&pool, prob_id).await;
    let parts = build_participant_snapshots(&pool, match_id).await;

    // Fetch strictly caller's own submissions for this PvP match (never opponent's)
    let my_subs = sqlx::query(
        r#"
        SELECT id, public_id, language, verdict, points, max_points, time_taken, memory_taken,
               passed_cases, total_cases, compile_error, submitted_at
        FROM submissions
        WHERE pvp_match_id = $1 AND user_id = $2
        ORDER BY submitted_at DESC, id DESC
        LIMIT 50
        "#,
    )
    .bind(match_id)
    .bind(user.id)
    .fetch_all(&pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|s| {
        let pub_id: String = s.get("public_id");
        let verdict: String = s.get("verdict");
        let short_id = super::v2_routes::submission_short_id(&pub_id).to_string();
        let result = crate::utils::redis_cache::map_db_verdict_to_result(&verdict);
        json!({
            "id": s.get::<i32, _>("id"),
            "public_id": pub_id,
            "short_id": short_id,
            "language": s.get::<String, _>("language"),
            "verdict": verdict,
            "result": result,
            "points": s.get::<f64, _>("points"),
            "max_points": s.get::<f64, _>("max_points"),
            "time_taken": s.get::<f64, _>("time_taken"),
            "memory_taken": s.get::<i32, _>("memory_taken"),
            "passed_cases": s.get::<i32, _>("passed_cases"),
            "total_cases": s.get::<i32, _>("total_cases"),
            "compile_error": s.get::<String, _>("compile_error"),
            "submitted_at": s.get::<DateTime<Utc>, _>("submitted_at"),
        })
    })
    .collect::<Vec<_>>();

    Json(json!({
        "status": "success",
        "data": {
            "match": {
                "id": mr.get::<Uuid, _>("id"),
                "mode": mr.get::<String, _>("mode"),
                "status": status_str,
                "target_rating": mr.get::<Option<i32>, _>("target_rating"),
                "stake_points": mr.get::<i32, _>("stake_points"),
                "draw_penalty_points": mr.get::<i32, _>("draw_penalty_points"),
                "wrong_sub_penalty_secs": mr.get::<i32, _>("wrong_sub_penalty_secs"),
                "duration_secs": mr.get::<i32, _>("duration_secs"),
                "disconnect_grace_secs": mr.get::<i32, _>("disconnect_grace_secs"),
                "started_at": mr.get::<DateTime<Utc>, _>("started_at"),
                "expires_at": mr.get::<DateTime<Utc>, _>("expires_at"),
                "finished_at": mr.get::<Option<DateTime<Utc>>, _>("finished_at"),
                "winner_user_id": mr.get::<Option<i64>, _>("winner_user_id"),
                "finish_reason": mr.get::<Option<String>, _>("finish_reason"),
                "settlement_json": mr.get::<Value, _>("settlement_json"),
            },
            "problem": {
                "id": prob_id,
                "code": prob_code,
                "name": pname,
                "description": pdesc,
                "input_format": p_in,
                "output_format": p_out,
                "constraints": p_cons,
                "notes": p_notes,
                "points": mr.get::<i32, _>("prob_points"),
                "time_limit": mr.get::<f64, _>("prob_tl"),
                "memory_limit": mr.get::<i32, _>("prob_ml"),
                "difficulty_rating": super::problem_meta::normalize_db_difficulty_rating(mr.get("prob_rating")),
                "allowed_languages": mr.get::<Vec<String>, _>("prob_langs"),
                "io_method": io_method,
                "io_input_file": io_input_file,
                "io_output_file": io_output_file,
                "samples": samples,
            },
            "participants": parts.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
            "my_submissions": my_subs,
        }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct PresencePayload {
    pub state: Option<String>,
}

/// `POST /api/v2/pvp/match/{id}/presence` — updates participant `"connected"` or `"left"` presence.
/// Uses raw `Bytes` parsing so both `application/json` requests and `navigator.sendBeacon` (`text/plain`) succeed.
pub async fn update_pvp_presence(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(match_id): Path<Uuid>,
    body: Bytes,
) -> impl IntoResponse {
    let payload: PresencePayload = if body.is_empty() {
        PresencePayload::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let state = payload
        .state
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase);

    let uid = i64::from(user.id);
    let active_match_grace: Option<i32> = sqlx::query_scalar(
        r#"
        SELECT pm.disconnect_grace_secs
        FROM pvp_matches pm
        JOIN pvp_match_participants pmp ON pmp.match_id = pm.id
        WHERE pm.id = $1 AND pmp.user_id = $2 AND pm.status = 'active'
        "#,
    )
    .bind(match_id)
    .bind(uid)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let Some(grace_secs) = active_match_grace else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Active PvP match not found for participant." })),
        )
            .into_response();
    };

    match state.as_deref() {
        Some("connected") => {
            let row = sqlx::query(
                r#"
                UPDATE pvp_match_participants
                SET is_connected = TRUE,
                    last_seen_at = NOW(),
                    disconnected_at = NULL,
                    forfeit_deadline = NULL
                WHERE match_id = $1 AND user_id = $2
                RETURNING is_connected, disconnected_at, forfeit_deadline
                "#,
            )
            .bind(match_id)
            .bind(uid)
            .fetch_one(&pool)
            .await;

            match row {
                Ok(r) => {
                    broadcast_pvp_match_snapshot(&pool, match_id, false).await;
                    Json(json!({
                        "status": "success",
                        "data": {
                            "state": "connected",
                            "is_connected": r.get::<bool, _>("is_connected"),
                            "disconnected_at": r.get::<Option<DateTime<Utc>>, _>("disconnected_at"),
                            "forfeit_deadline": r.get::<Option<DateTime<Utc>>, _>("forfeit_deadline"),
                        }
                    }))
                    .into_response()
                }
                Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response(),
            }
        }
        Some("left") => {
            let row = sqlx::query(
                r#"
                UPDATE pvp_match_participants
                SET is_connected = FALSE,
                    disconnected_at = COALESCE(disconnected_at, NOW()),
                    forfeit_deadline = COALESCE(
                        forfeit_deadline,
                        NOW() + make_interval(secs => $3)
                    )
                WHERE match_id = $1 AND user_id = $2
                RETURNING is_connected, disconnected_at, forfeit_deadline
                "#,
            )
            .bind(match_id)
            .bind(uid)
            .bind(grace_secs)
            .fetch_one(&pool)
            .await;

            match row {
                Ok(r) => {
                    broadcast_pvp_match_snapshot(&pool, match_id, false).await;
                    Json(json!({
                        "status": "success",
                        "data": {
                            "state": "left",
                            "is_connected": r.get::<bool, _>("is_connected"),
                            "disconnected_at": r.get::<Option<DateTime<Utc>>, _>("disconnected_at"),
                            "forfeit_deadline": r.get::<Option<DateTime<Utc>>, _>("forfeit_deadline"),
                        }
                    }))
                    .into_response()
                }
                Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response(),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Presence state must be 'connected' or 'left'." })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct PvpMatchSubmitPayload {
    pub language: String,
    pub source_code: String,
    #[serde(default = "default_true", rename = "async")]
    pub async_mode: bool,
}

fn default_true() -> bool {
    true
}

/// `POST /api/v2/pvp/match/{id}/submit` — validates active match & submits caller's solution for full grading.
pub async fn submit_pvp_match(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(match_id): Path<Uuid>,
    crate::error::AppJson(payload): crate::error::AppJson<PvpMatchSubmitPayload>,
) -> impl IntoResponse {
    let uid = i64::from(user.id);
    let mrow = sqlx::query(
        r#"
        SELECT pm.status, pm.expires_at, p.code AS problem_code
        FROM pvp_matches pm
        JOIN pvp_match_participants pmp ON pmp.match_id = pm.id
        JOIN problems p ON p.id = pm.problem_id
        WHERE pm.id = $1 AND pmp.user_id = $2
        "#,
    )
    .bind(match_id)
    .bind(uid)
    .fetch_optional(&pool)
    .await;

    let Ok(Some(mr)) = mrow else {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Only active match participants can submit solutions.",
        )
        .into_response();
    };

    if mr.get::<String, _>("status") != "active" || Utc::now() >= mr.get::<DateTime<Utc>, _>("expires_at") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "This PvP match has already ended." })),
        )
            .into_response();
    }

    // Submitting clears any disconnected state on the participant
    let _ = sqlx::query(
        r#"
        UPDATE pvp_match_participants
        SET is_connected = TRUE,
            last_seen_at = NOW(),
            disconnected_at = NULL,
            forfeit_deadline = NULL
        WHERE match_id = $1 AND user_id = $2
        "#,
    )
    .bind(match_id)
    .bind(uid)
    .execute(&pool)
    .await;

    let problem_code: String = mr.get("problem_code");
    super::v2_routes::dispatch_pvp_submission(
        user,
        pool,
        problem_code,
        payload.language,
        payload.source_code,
        payload.async_mode,
        match_id,
    )
    .await
}

/// `POST /api/v2/pvp/match/{id}/surrender` — forfeits active match immediately in favor of opponent.
pub async fn surrender_pvp_match(
    user: AuthUser,
    State(pool): State<PgPool>,
    Path(match_id): Path<Uuid>,
) -> impl IntoResponse {
    let caller_uid = i64::from(user.id);
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let parts = sqlx::query(
        "SELECT user_id FROM pvp_match_participants WHERE match_id = $1 ORDER BY user_id ASC FOR UPDATE",
    )
    .bind(match_id)
    .fetch_all(&mut *tx)
    .await
    .unwrap_or_default();

    let uids: Vec<i64> = parts.iter().map(|r| r.get("user_id")).collect();
    if uids.len() != 2 || !uids.contains(&caller_uid) {
        return crate::error::sanitized_error(
            StatusCode::FORBIDDEN,
            "Only active participants may surrender this PvP match.",
        )
        .into_response();
    }

    let opponent_uid = if uids[0] == caller_uid { uids[1] } else { uids[0] };
    let _ = sqlx::query(
        "UPDATE pvp_match_participants SET surrendered = TRUE WHERE match_id = $1 AND user_id = $2",
    )
    .bind(match_id)
    .bind(caller_uid)
    .execute(&mut *tx)
    .await;

    match settle_pvp_match_tx(
        &mut tx,
        match_id,
        PvpTimeoutOutcome::Winner(opponent_uid),
        "surrender",
    )
    .await
    {
        Ok(true) => {
            if let Err(e) = tx.commit().await {
                return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                    .into_response();
            }
            broadcast_pvp_match_snapshot(&pool, match_id, true).await;
            let winner_snap = build_participant_snapshots(&pool, match_id).await;
            Json(json!({
                "status": "success",
                "data": {
                    "match_id": match_id,
                    "finish_reason": "surrender",
                    "winner_user_id": opponent_uid,
                    "participants": winner_snap.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
                }
            }))
            .into_response()
        }
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "Match is already finished." })),
        )
            .into_response(),
        Err(e) => crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct PvpPaginationQuery {
    pub page: Option<i64>,
    pub limit: Option<i64>,
    pub search: Option<String>,
}

/// `GET /api/v2/pvp/history` — paginated match history for authenticated caller.
pub async fn get_pvp_history(
    user: AuthUser,
    State(pool): State<PgPool>,
    Query(q): Query<PvpPaginationQuery>,
) -> impl IntoResponse {
    let (page, limit, offset) = pagination_bounds(q.page, q.limit, 20, 100);
    let fetch_limit = limit + 1;
    let uid = i64::from(user.id);

    let rows = sqlx::query(
        r#"
        SELECT
            pm.id AS match_id,
            pm.mode,
            pm.status,
            pm.started_at,
            pm.finished_at,
            pm.winner_user_id,
            pm.finish_reason,
            pm.stake_points,
            pm.draw_penalty_points,
            p.code AS problem_code,
            p.name AS problem_name,
            p.difficulty_rating AS problem_rating,
            me.best_score AS my_score,
            me.submission_count AS my_submissions,
            me.penalty_secs AS my_penalty_secs,
            me.points_delta AS my_points_delta,
            opp.user_id AS opponent_user_id,
            uopp.username AS opponent_username,
            COALESCE(prof.avatar_url, '') AS opponent_avatar_url,
            opp.best_score AS opponent_score,
            opp.submission_count AS opponent_submissions,
            opp.penalty_secs AS opponent_penalty_secs
        FROM pvp_match_participants me
        JOIN pvp_matches pm ON pm.id = me.match_id
        JOIN problems p ON p.id = pm.problem_id
        JOIN pvp_match_participants opp ON opp.match_id = pm.id AND opp.user_id <> me.user_id
        JOIN users uopp ON uopp.id = opp.user_id
        LEFT JOIN profiles prof ON prof.user_id = uopp.id
        WHERE me.user_id = $1
          AND pm.status IN ('finished', 'cancelled')
        ORDER BY COALESCE(pm.finished_at, pm.started_at) DESC
        LIMIT $2 OFFSET $3
        "#,
    )
    .bind(uid)
    .bind(fetch_limit)
    .bind(offset)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let has_next = (rows.len() as i64) > limit;
    let data = rows
        .into_iter()
        .take(limit as usize)
        .map(|r| {
            let status: String = r.get("status");
            let winner_uid: Option<i64> = r.get("winner_user_id");
            let outcome = if status == "cancelled" {
                "cancelled"
            } else {
                match winner_uid {
                    Some(w) if w == uid => "win",
                    Some(_) => "loss",
                    None => "draw",
                }
            };
            json!({
                "match_id": r.get::<Uuid, _>("match_id"),
                "mode": r.get::<String, _>("mode"),
                "status": status,
                "outcome": outcome,
                "winner_user_id": winner_uid,
                "finish_reason": r.get::<Option<String>, _>("finish_reason"),
                "started_at": r.get::<DateTime<Utc>, _>("started_at"),
                "finished_at": r.get::<Option<DateTime<Utc>>, _>("finished_at"),
                "stake_points": r.get::<i32, _>("stake_points"),
                "draw_penalty_points": r.get::<i32, _>("draw_penalty_points"),
                "problem_code": r.get::<String, _>("problem_code"),
                "problem_name": r.get::<String, _>("problem_name"),
                "problem_rating": super::problem_meta::normalize_db_difficulty_rating(r.get("problem_rating")),
                "my_score": r.get::<f64, _>("my_score"),
                "my_submissions": r.get::<i32, _>("my_submissions"),
                "my_penalty_secs": r.get::<i32, _>("my_penalty_secs"),
                "points_delta": r.get::<i32, _>("my_points_delta"),
                "opponent_user_id": r.get::<i64, _>("opponent_user_id"),
                "opponent_username": r.get::<String, _>("opponent_username"),
                "opponent_avatar_url": r.get::<String, _>("opponent_avatar_url"),
                "opponent_score": r.get::<f64, _>("opponent_score"),
                "opponent_submissions": r.get::<i32, _>("opponent_submissions"),
                "opponent_penalty_secs": r.get::<i32, _>("opponent_penalty_secs"),
            })
        })
        .collect::<Vec<_>>();

    Json(json!({
        "status": "success",
        "data": data,
        "page": page,
        "limit": limit,
        "has_next": has_next,
    }))
}

pub(crate) struct LeaderboardPageResult {
    pub items: Vec<Value>,
    pub total: i64,
    pub has_next: bool,
}

pub(crate) async fn fetch_pvp_leaderboard_payload(
    pool: &PgPool,
    limit: i64,
    offset: i64,
    search: &str,
) -> LeaderboardPageResult {
    let (today_vn, _) = vn_today_and_reset_utc();
    let trimmed = search.trim();
    let pattern = if trimmed.is_empty() {
        String::new()
    } else {
        format!("%{}%", escape_like_str(trimmed))
    };

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM users u
        WHERE u.is_active = TRUE
          AND u.is_banned = FALSE
          AND ($1 = '' OR u.username ILIKE $2 ESCAPE '\')
        "#,
    )
    .bind(trimmed)
    .bind(&pattern)
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let rows = sqlx::query(
        r#"
        SELECT
            u.id,
            u.username,
            u.is_verified,
            COALESCE(pr.avatar_url, '') AS avatar_url,
            COALESCE(pr.rating, 0) AS rating,
            u.pvp_points,
            u.pvp_wins,
            u.pvp_losses,
            u.pvp_draws,
            CASE
                WHEN u.last_checkin_date IS NOT NULL AND u.last_checkin_date >= ($1::date - 1)
                THEN u.checkin_streak
                ELSE 0
            END AS live_checkin_streak,
            u.checkin_best_streak
        FROM users u
        LEFT JOIN profiles pr ON pr.user_id = u.id
        WHERE u.is_active = TRUE
          AND u.is_banned = FALSE
          AND ($2 = '' OR u.username ILIKE $3 ESCAPE '\')
        ORDER BY u.pvp_points DESC, u.pvp_wins DESC, u.id ASC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(today_vn)
    .bind(trimmed)
    .bind(&pattern)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let items = rows
        .into_iter()
        .enumerate()
        .map(|(idx, r)| {
            let wins = r.get::<i32, _>("pvp_wins");
            let losses = r.get::<i32, _>("pvp_losses");
            let draws = r.get::<i32, _>("pvp_draws");
            json!({
                "rank": offset + (idx as i64) + 1,
                "user_id": r.get::<i32, _>("id"),
                "username": r.get::<String, _>("username"),
                "is_verified": r.get::<bool, _>("is_verified"),
                "avatar_url": r.get::<String, _>("avatar_url"),
                "rating": r.get::<i32, _>("rating"),
                "pvp_points": r.get::<i32, _>("pvp_points"),
                "pvp_wins": wins,
                "pvp_losses": losses,
                "pvp_draws": draws,
                "matches_played": wins + losses + draws,
                "win_rate": calc_win_rate_pct(wins, losses, draws),
                "checkin_streak": r.get::<i32, _>("live_checkin_streak"),
                "checkin_best_streak": r.get::<i32, _>("checkin_best_streak"),
            })
        })
        .collect::<Vec<_>>();

    LeaderboardPageResult {
        has_next: offset + (items.len() as i64) < total,
        items,
        total,
    }
}

pub(crate) async fn fetch_streak_leaderboard_payload(
    pool: &PgPool,
    limit: i64,
    offset: i64,
    search: &str,
) -> LeaderboardPageResult {
    let (today_vn, _) = vn_today_and_reset_utc();
    let trimmed = search.trim();
    let pattern = if trimmed.is_empty() {
        String::new()
    } else {
        format!("%{}%", escape_like_str(trimmed))
    };

    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM users u
        WHERE u.is_active = TRUE
          AND u.is_banned = FALSE
          AND ($1 = '' OR u.username ILIKE $2 ESCAPE '\')
        "#,
    )
    .bind(trimmed)
    .bind(&pattern)
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let rows = sqlx::query(
        r#"
        SELECT
            u.id,
            u.username,
            u.is_verified,
            COALESCE(pr.avatar_url, '') AS avatar_url,
            COALESCE(pr.rating, 0) AS rating,
            u.pvp_points,
            CASE
                WHEN u.last_checkin_date IS NOT NULL AND u.last_checkin_date >= ($1::date - 1)
                THEN u.checkin_streak
                ELSE 0
            END AS live_checkin_streak,
            u.checkin_best_streak,
            u.last_checkin_date,
            COALESCE(u.last_checkin_date = $1::date, FALSE) AS checked_in_today
        FROM users u
        LEFT JOIN profiles pr ON pr.user_id = u.id
        WHERE u.is_active = TRUE
          AND u.is_banned = FALSE
          AND ($2 = '' OR u.username ILIKE $3 ESCAPE '\')
        ORDER BY live_checkin_streak DESC, u.checkin_best_streak DESC, u.pvp_points DESC, u.id ASC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(today_vn)
    .bind(trimmed)
    .bind(&pattern)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let items = rows
        .into_iter()
        .enumerate()
        .map(|(idx, r)| {
            json!({
                "rank": offset + (idx as i64) + 1,
                "user_id": r.get::<i32, _>("id"),
                "username": r.get::<String, _>("username"),
                "is_verified": r.get::<bool, _>("is_verified"),
                "avatar_url": r.get::<String, _>("avatar_url"),
                "rating": r.get::<i32, _>("rating"),
                "pvp_points": r.get::<i32, _>("pvp_points"),
                "checkin_streak": r.get::<i32, _>("live_checkin_streak"),
                "checkin_best_streak": r.get::<i32, _>("checkin_best_streak"),
                "last_checkin_date": r.get::<Option<NaiveDate>, _>("last_checkin_date").map(|d| d.format("%Y-%m-%d").to_string()),
                "checked_in_today": r.try_get::<Option<bool>, _>("checked_in_today").ok().flatten().unwrap_or(false),
            })
        })
        .collect::<Vec<_>>();

    LeaderboardPageResult {
        has_next: offset + (items.len() as i64) < total,
        items,
        total,
    }
}

/// `GET /api/v2/pvp/leaderboard` — public paginated PvP rankings (`pvp_points DESC, pvp_wins DESC`).
pub async fn get_pvp_leaderboard(
    State(pool): State<PgPool>,
    Query(q): Query<PvpPaginationQuery>,
) -> impl IntoResponse {
    let (page, limit, offset) = pagination_bounds(q.page, q.limit, 30, 100);
    let res =
        fetch_pvp_leaderboard_payload(&pool, limit, offset, q.search.as_deref().unwrap_or("")).await;

    Json(json!({
        "status": "success",
        "data": res.items,
        "page": page,
        "limit": limit,
        "total": res.total,
        "has_next": res.has_next,
    }))
}

/// `GET /api/v2/leaderboard/streaks` — public paginated Daily Check-In streak rankings.
pub async fn get_streak_leaderboard(
    State(pool): State<PgPool>,
    Query(q): Query<PvpPaginationQuery>,
) -> impl IntoResponse {
    let (page, limit, offset) = pagination_bounds(q.page, q.limit, 30, 100);
    let res =
        fetch_streak_leaderboard_payload(&pool, limit, offset, q.search.as_deref().unwrap_or(""))
            .await;

    Json(json!({
        "status": "success",
        "data": res.items,
        "page": page,
        "limit": limit,
        "total": res.total,
        "has_next": res.has_next,
    }))
}

/// Computes `(pvp_stats, checkin_stats)` for public user profiles (`/api/v2/user/:username`).
pub(crate) async fn fetch_profile_pvp_and_checkin_stats(
    pool: &PgPool,
    user_id: i32,
) -> (Value, Value) {
    let (today_vn, _) = vn_today_and_reset_utc();
    let uid64 = i64::from(user_id);

    let urow = sqlx::query(
        r#"
        SELECT pvp_points, pvp_wins, pvp_losses, pvp_draws,
               checkin_streak, checkin_best_streak, last_checkin_date
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let (pvp_points, wins, losses, draws, stored_streak, best_streak, last_date) = match urow {
        Some(r) => (
            r.get::<i32, _>("pvp_points"),
            r.get::<i32, _>("pvp_wins"),
            r.get::<i32, _>("pvp_losses"),
            r.get::<i32, _>("pvp_draws"),
            r.get::<i32, _>("checkin_streak"),
            r.get::<i32, _>("checkin_best_streak"),
            r.get::<Option<NaiveDate>, _>("last_checkin_date"),
        ),
        None => (0, 0, 0, 0, 0, 0, None),
    };

    let days_since = last_date.map(|d| (today_vn - d).num_days());
    let current_streak = effective_checkin_display_streak(days_since, stored_streak);
    let checked_in_today = days_since == Some(0);
    let total_checkins: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_daily_checkins WHERE user_id = $1")
            .bind(uid64)
            .fetch_one(pool)
            .await
            .unwrap_or(0);

    let recent_rows = sqlx::query(
        r#"
        SELECT
            pm.id AS match_id,
            pm.mode,
            pm.status,
            pm.winner_user_id,
            pm.finish_reason,
            pm.started_at,
            pm.finished_at,
            p.code AS problem_code,
            p.name AS problem_name,
            me.best_score AS my_score,
            me.points_delta AS points_delta,
            opp.user_id AS opponent_user_id,
            uopp.username AS opponent_username,
            COALESCE(prof.avatar_url, '') AS opponent_avatar_url,
            opp.best_score AS opponent_score
        FROM pvp_match_participants me
        JOIN pvp_matches pm ON pm.id = me.match_id
        JOIN problems p ON p.id = pm.problem_id
        JOIN pvp_match_participants opp ON opp.match_id = pm.id AND opp.user_id <> me.user_id
        JOIN users uopp ON uopp.id = opp.user_id
        LEFT JOIN profiles prof ON prof.user_id = uopp.id
        WHERE me.user_id = $1
          AND pm.status IN ('finished', 'cancelled')
        ORDER BY COALESCE(pm.finished_at, pm.started_at) DESC
        LIMIT 5
        "#,
    )
    .bind(uid64)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let recent_matches = recent_rows
        .into_iter()
        .map(|r| {
            let status: String = r.get("status");
            let winner_uid: Option<i64> = r.get("winner_user_id");
            let outcome = if status == "cancelled" {
                "cancelled"
            } else {
                match winner_uid {
                    Some(w) if w == uid64 => "win",
                    Some(_) => "loss",
                    None => "draw",
                }
            };
            json!({
                "match_id": r.get::<Uuid, _>("match_id"),
                "mode": r.get::<String, _>("mode"),
                "status": status,
                "outcome": outcome,
                "finish_reason": r.get::<Option<String>, _>("finish_reason"),
                "problem_code": r.get::<String, _>("problem_code"),
                "problem_name": r.get::<String, _>("problem_name"),
                "my_score": r.get::<f64, _>("my_score"),
                "opponent_score": r.get::<f64, _>("opponent_score"),
                "points_delta": r.get::<i32, _>("points_delta"),
                "opponent_user_id": r.get::<i64, _>("opponent_user_id"),
                "opponent_username": r.get::<String, _>("opponent_username"),
                "opponent_avatar_url": r.get::<String, _>("opponent_avatar_url"),
                "started_at": r.get::<DateTime<Utc>, _>("started_at"),
                "finished_at": r.get::<Option<DateTime<Utc>>, _>("finished_at"),
            })
        })
        .collect::<Vec<_>>();

    let pvp_stats = json!({
        "pvp_points": pvp_points,
        "pvp_wins": wins,
        "pvp_losses": losses,
        "pvp_draws": draws,
        "matches_played": wins + losses + draws,
        "win_rate": calc_win_rate_pct(wins, losses, draws),
        "recent_matches": recent_matches,
    });
    let checkin_stats = json!({
        "current_streak": current_streak,
        "best_streak": best_streak,
        "last_checkin_date": last_date.map(|d| d.format("%Y-%m-%d").to_string()),
        "checked_in_today": checked_in_today,
        "total_checkins": total_checkins,
    });

    (pvp_stats, checkin_stats)
}

// ============================================================================
// Admin Daily Check-In & Admin PvP Arena Endpoints (Owner / Super Admin Only)
// ============================================================================

/// `GET /api/v2/admin/checkin/overview` — KPI summary, recent check-in logs, and top streak holders.
pub async fn get_admin_checkin_overview(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Query(q): Query<PvpPaginationQuery>,
) -> impl IntoResponse {
    let settings = load_pvp_settings(&pool).await;
    let (today_vn, next_reset_at_utc) = vn_today_and_reset_utc();
    let (_, limit, offset) = pagination_bounds(q.page, q.limit, 25, 100);
    let trimmed = q.search.as_deref().unwrap_or("").trim();
    let pattern = if trimmed.is_empty() {
        String::new()
    } else {
        format!("%{}%", escape_like_str(trimmed))
    };

    let stats_row = sqlx::query(
        r#"
        SELECT
            (SELECT COUNT(*) FROM user_daily_checkins)::bigint AS total_checkins,
            (SELECT COUNT(*) FROM user_daily_checkins WHERE checkin_date = $1)::bigint AS today_checkins,
            (SELECT COALESCE(SUM(points_awarded), 0) FROM user_daily_checkins)::bigint AS total_points_distributed,
            (SELECT COUNT(*) FROM users WHERE is_active = TRUE AND is_banned = FALSE AND last_checkin_date IS NOT NULL AND last_checkin_date >= ($1::date - 1) AND checkin_streak > 0)::bigint AS active_streaks_count,
            (SELECT COALESCE(MAX(checkin_streak), 0) FROM users WHERE last_checkin_date IS NOT NULL AND last_checkin_date >= ($1::date - 1))::int AS max_current_streak,
            (SELECT COALESCE(MAX(checkin_best_streak), 0) FROM users)::int AS max_best_streak
        "#,
    )
    .bind(today_vn)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let stats = match stats_row {
        Some(r) => json!({
            "total_checkins": r.get::<i64, _>("total_checkins"),
            "today_checkins": r.get::<i64, _>("today_checkins"),
            "total_points_distributed": r.get::<i64, _>("total_points_distributed"),
            "active_streaks_count": r.get::<i64, _>("active_streaks_count"),
            "max_current_streak": r.get::<i32, _>("max_current_streak"),
            "max_best_streak": r.get::<i32, _>("max_best_streak"),
        }),
        None => json!({
            "total_checkins": 0,
            "today_checkins": 0,
            "total_points_distributed": 0,
            "active_streaks_count": 0,
            "max_current_streak": 0,
            "max_best_streak": 0,
        }),
    };

    let recent_rows = sqlx::query(
        r#"
        SELECT
            udc.id, udc.user_id, u.username, udc.checkin_date,
            udc.streak_day, udc.cycle_day, udc.points_awarded, udc.created_at
        FROM user_daily_checkins udc
        JOIN users u ON u.id = udc.user_id
        WHERE ($1 = '' OR u.username ILIKE $2 ESCAPE '\')
        ORDER BY udc.created_at DESC
        LIMIT $3 OFFSET $4
        "#,
    )
    .bind(trimmed)
    .bind(&pattern)
    .bind(limit)
    .bind(offset)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let recent_checkins = recent_rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "user_id": r.get::<i64, _>("user_id"),
                "username": r.get::<String, _>("username"),
                "checkin_date": r.get::<NaiveDate, _>("checkin_date").format("%Y-%m-%d").to_string(),
                "streak_day": r.get::<i32, _>("streak_day"),
                "cycle_day": r.get::<i32, _>("cycle_day"),
                "points_awarded": r.get::<i32, _>("points_awarded"),
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
            })
        })
        .collect::<Vec<_>>();

    let top_streakers = fetch_streak_leaderboard_payload(&pool, 20, 0, trimmed).await;

    Json(json!({
        "status": "success",
        "data": {
            "settings": {
                "checkin_enabled": settings.checkin_enabled,
                "daily_checkin_rewards": settings.daily_checkin_rewards,
            },
            "today_vn": today_vn.format("%Y-%m-%d").to_string(),
            "next_reset_at_utc": next_reset_at_utc,
            "stats": stats,
            "recent_checkins": recent_checkins,
            "top_streakers": top_streakers.items,
            "top_streakers_total": top_streakers.total,
        }
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateAdminCheckinSettingsPayload {
    pub checkin_enabled: Option<bool>,
    pub daily_checkin_rewards: Option<Vec<i32>>,
}

/// `PUT /api/v2/admin/checkin/settings` — updates Daily Check-In toggle & 7-day rewards with audit logging.
pub async fn update_admin_checkin_settings(
    RequireGlobalAdmin(admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<UpdateAdminCheckinSettingsPayload>,
) -> impl IntoResponse {
    let mut next = load_pvp_settings(&pool).await;
    if let Some(en) = payload.checkin_enabled {
        next.checkin_enabled = en;
    }
    if let Some(vec) = payload.daily_checkin_rewards {
        if vec.len() != 7 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "daily_checkin_rewards must contain exactly 7 daily reward integers." })),
            )
                .into_response();
        }
        next.daily_checkin_rewards = [vec[0], vec[1], vec[2], vec[3], vec[4], vec[5], vec[6]];
    }
    if let Err(err) = next.validate() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response();
    }

    let before_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };
    if let Err(e) = persist_pvp_settings_tx(&mut tx, &next).await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }
    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    let after_snap = super::audit_logs::snapshot_site_settings(&pool).await;
    let actor_role = actor_role_label(&admin);
    let client_ip = extract_client_ip(&headers).unwrap_or_default();
    let _ = record_admin_audit(
        &pool,
        AuditLogInput {
            actor_user_id: Some(i64::from(admin.id)),
            actor_username: admin.username,
            actor_role,
            client_ip,
            action: "update",
            entity_type: "site_settings".to_string(),
            entity_id: "global".to_string(),
            entity_label: "Daily Check-In Settings".to_string(),
            summary: format!(
                "Updated Daily Check-In settings (enabled={})",
                next.checkin_enabled
            ),
            before_snapshot: Some(before_snap),
            after_snapshot: Some(after_snap),
            revertible: true,
            reverted_from_audit_id: None,
            metadata: Some(json!({
                "scope": "daily_checkin",
                "checkin_enabled": next.checkin_enabled,
                "daily_checkin_rewards": next.daily_checkin_rewards,
            })),
        },
    )
    .await;

    Json(json!({
        "status": "success",
        "data": {
            "checkin_enabled": next.checkin_enabled,
            "daily_checkin_rewards": next.daily_checkin_rewards,
        }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct AdjustUserCheckinPayload {
    pub checkin_streak: Option<i32>,
    pub checkin_best_streak: Option<i32>,
    pub reset_today: Option<bool>,
    pub reason: Option<String>,
}

/// `POST /api/v2/admin/checkin/users/{user_id}/adjust` — adjusts streak or resets today's check-in.
pub async fn adjust_admin_user_checkin(
    RequireGlobalAdmin(admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Path(target_user_id): Path<i32>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<AdjustUserCheckinPayload>,
) -> impl IntoResponse {
    if payload.checkin_streak.is_some_and(|v| v < 0)
        || payload.checkin_best_streak.is_some_and(|v| v < 0)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Streak values cannot be negative." })),
        )
            .into_response();
    }

    let Some(before_snap) = super::audit_logs::snapshot_user_by_id(&pool, target_user_id).await else {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
            .into_response();
    };
    let (today_vn, _) = vn_today_and_reset_utc();

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let row = match sqlx::query(
        "SELECT username, checkin_streak, checkin_best_streak, last_checkin_date FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(target_user_id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
                .into_response()
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let username: String = row.get("username");
    let new_streak = payload
        .checkin_streak
        .unwrap_or_else(|| row.get("checkin_streak"));
    let mut new_best = payload
        .checkin_best_streak
        .unwrap_or_else(|| row.get("checkin_best_streak"));
    if new_best < new_streak {
        new_best = new_streak;
    }

    let mut new_last_date: Option<NaiveDate> = row.get("last_checkin_date");
    if payload.reset_today == Some(true) {
        let _ = sqlx::query(
            "DELETE FROM user_daily_checkins WHERE user_id = $1 AND checkin_date = $2",
        )
        .bind(i64::from(target_user_id))
        .bind(today_vn)
        .execute(&mut *tx)
        .await;

        new_last_date = sqlx::query_scalar::<_, Option<NaiveDate>>(
            "SELECT MAX(checkin_date) FROM user_daily_checkins WHERE user_id = $1",
        )
        .bind(i64::from(target_user_id))
        .fetch_one(&mut *tx)
        .await
        .ok()
        .flatten();
    } else if payload.checkin_streak.is_some() && new_streak > 0 && new_last_date.is_none() {
        new_last_date = Some(today_vn);
    }

    if let Err(e) = sqlx::query(
        r#"
        UPDATE users
        SET checkin_streak = $2,
            checkin_best_streak = $3,
            last_checkin_date = $4
        WHERE id = $1
        "#,
    )
    .bind(target_user_id)
    .bind(new_streak)
    .bind(new_best)
    .bind(new_last_date)
    .execute(&mut *tx)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    let after_snap = super::audit_logs::snapshot_user_by_id(&pool, target_user_id).await;
    let actor_role = actor_role_label(&admin);
    let client_ip = extract_client_ip(&headers).unwrap_or_default();
    let _ = record_admin_audit(
        &pool,
        AuditLogInput {
            actor_user_id: Some(i64::from(admin.id)),
            actor_username: admin.username,
            actor_role,
            client_ip,
            action: "update",
            entity_type: "user".to_string(),
            entity_id: target_user_id.to_string(),
            entity_label: username.clone(),
            summary: format!(
                "Adjusted check-in for '{}': streak={}, best={}, reset_today={}",
                username,
                new_streak,
                new_best,
                payload.reset_today.unwrap_or(false)
            ),
            before_snapshot: Some(before_snap),
            after_snapshot: after_snap,
            revertible: true,
            reverted_from_audit_id: None,
            metadata: Some(json!({
                "reason": payload.reason.unwrap_or_default(),
                "reset_today": payload.reset_today.unwrap_or(false),
            })),
        },
    )
    .await;

    Json(json!({
        "status": "success",
        "data": {
            "user_id": target_user_id,
            "username": username,
            "checkin_streak": new_streak,
            "checkin_best_streak": new_best,
            "last_checkin_date": new_last_date.map(|d| d.format("%Y-%m-%d").to_string()),
        }
    }))
    .into_response()
}

/// `GET /api/v2/admin/pvp/overview` — comprehensive Admin PvP dashboard (settings, live queue,
/// pending ready checks, active/recent matches, and active dodge bans).
pub async fn get_admin_pvp_overview(
    RequireGlobalAdmin(_admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Query(q): Query<PvpPaginationQuery>,
) -> impl IntoResponse {
    let settings = load_pvp_settings(&pool).await;
    let _ = resolve_expired_ready_checks(&pool, &settings).await;
    let (today_vn, _) = vn_today_and_reset_utc();
    let trimmed = q.search.as_deref().unwrap_or("").trim();
    let pattern = if trimmed.is_empty() {
        String::new()
    } else {
        format!("%{}%", escape_like_str(trimmed))
    };

    let stats_row = sqlx::query(
        r#"
        SELECT
            (SELECT COUNT(*) FROM pvp_matches WHERE status = 'active')::bigint AS active_matches_count,
            (SELECT COUNT(*) FROM pvp_queue_entries WHERE mode = '1v1')::bigint AS queue_size,
            (SELECT COUNT(*) FROM pvp_ready_checks WHERE status = 'pending')::bigint AS pending_ready_checks_count,
            (SELECT COUNT(*) FROM users WHERE pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW())::bigint AS active_bans_count,
            (SELECT COUNT(*) FROM pvp_matches WHERE status = 'finished')::bigint AS total_finished_matches,
            (SELECT COUNT(*) FROM pvp_matches WHERE (started_at AT TIME ZONE 'Asia/Ho_Chi_Minh')::date = $1)::bigint AS matches_today_vn
        "#,
    )
    .bind(today_vn)
    .fetch_optional(&pool)
    .await
    .ok()
    .flatten();

    let stats = match stats_row {
        Some(r) => json!({
            "active_matches_count": r.get::<i64, _>("active_matches_count"),
            "queue_size": r.get::<i64, _>("queue_size"),
            "pending_ready_checks_count": r.get::<i64, _>("pending_ready_checks_count"),
            "active_bans_count": r.get::<i64, _>("active_bans_count"),
            "total_finished_matches": r.get::<i64, _>("total_finished_matches"),
            "matches_today_vn": r.get::<i64, _>("matches_today_vn"),
        }),
        None => json!({}),
    };

    let queue_rows = sqlx::query(
        r#"
        SELECT qe.user_id, u.username, qe.effective_rating, qe.priority_boost,
               qe.queued_at, qe.last_heartbeat_at
        FROM pvp_queue_entries qe
        JOIN users u ON u.id = qe.user_id
        WHERE qe.mode = '1v1'
          AND ($1 = '' OR u.username ILIKE $2 ESCAPE '\')
        ORDER BY qe.priority_boost DESC, qe.queued_at ASC
        LIMIT 50
        "#,
    )
    .bind(trimmed)
    .bind(&pattern)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let queue = queue_rows
        .into_iter()
        .map(|r| {
            json!({
                "user_id": r.get::<i64, _>("user_id"),
                "username": r.get::<String, _>("username"),
                "effective_rating": r.get::<i32, _>("effective_rating"),
                "priority_boost": r.get::<i32, _>("priority_boost"),
                "queued_at": r.get::<DateTime<Utc>, _>("queued_at"),
                "last_heartbeat_at": r.get::<DateTime<Utc>, _>("last_heartbeat_at"),
            })
        })
        .collect::<Vec<_>>();

    let rc_rows = sqlx::query(
        r#"
        SELECT rc.id, rc.mode, rc.user1_id, u1.username AS user1_username, rc.user1_status,
               rc.user2_id, u2.username AS user2_username, rc.user2_status,
               rc.created_at, rc.expires_at
        FROM pvp_ready_checks rc
        JOIN users u1 ON u1.id = rc.user1_id
        JOIN users u2 ON u2.id = rc.user2_id
        WHERE rc.status = 'pending'
        ORDER BY rc.created_at DESC
        LIMIT 25
        "#,
    )
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let pending_ready_checks = rc_rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<Uuid, _>("id"),
                "mode": r.get::<String, _>("mode"),
                "user1_id": r.get::<i64, _>("user1_id"),
                "user1_username": r.get::<String, _>("user1_username"),
                "user1_status": r.get::<String, _>("user1_status"),
                "user2_id": r.get::<i64, _>("user2_id"),
                "user2_username": r.get::<String, _>("user2_username"),
                "user2_status": r.get::<String, _>("user2_status"),
                "created_at": r.get::<DateTime<Utc>, _>("created_at"),
                "expires_at": r.get::<DateTime<Utc>, _>("expires_at"),
            })
        })
        .collect::<Vec<_>>();

    let match_rows = sqlx::query(
        r#"
        SELECT
            pm.id, pm.mode, pm.status, pm.started_at, pm.expires_at, pm.finished_at,
            pm.winner_user_id, pm.finish_reason, pm.stake_points,
            p.code AS problem_code, p.name AS problem_name,
            p1.user_id AS p1_id, u1.username AS p1_username, p1.best_score AS p1_score,
            p1.points_delta AS p1_delta,
            p2.user_id AS p2_id, u2.username AS p2_username, p2.best_score AS p2_score,
            p2.points_delta AS p2_delta
        FROM pvp_matches pm
        JOIN problems p ON p.id = pm.problem_id
        JOIN pvp_match_participants p1 ON p1.match_id = pm.id AND p1.slot = 1
        JOIN users u1 ON u1.id = p1.user_id
        JOIN pvp_match_participants p2 ON p2.match_id = pm.id AND p2.slot = 2
        JOIN users u2 ON u2.id = p2.user_id
        WHERE (
            $1 = ''
            OR u1.username ILIKE $2 ESCAPE '\'
            OR u2.username ILIKE $2 ESCAPE '\'
            OR p.code ILIKE $2 ESCAPE '\'
        )
        ORDER BY (pm.status = 'active') DESC, COALESCE(pm.finished_at, pm.started_at) DESC
        LIMIT 30
        "#,
    )
    .bind(trimmed)
    .bind(&pattern)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let mut active_matches = Vec::new();
    let mut recent_matches = Vec::new();
    for r in match_rows {
        let status: String = r.get("status");
        let item = json!({
            "match_id": r.get::<Uuid, _>("id"),
            "mode": r.get::<String, _>("mode"),
            "status": status,
            "started_at": r.get::<DateTime<Utc>, _>("started_at"),
            "expires_at": r.get::<DateTime<Utc>, _>("expires_at"),
            "finished_at": r.get::<Option<DateTime<Utc>>, _>("finished_at"),
            "winner_user_id": r.get::<Option<i64>, _>("winner_user_id"),
            "finish_reason": r.get::<Option<String>, _>("finish_reason"),
            "stake_points": r.get::<i32, _>("stake_points"),
            "problem_code": r.get::<String, _>("problem_code"),
            "problem_name": r.get::<String, _>("problem_name"),
            "p1": {
                "user_id": r.get::<i64, _>("p1_id"),
                "username": r.get::<String, _>("p1_username"),
                "best_score": r.get::<f64, _>("p1_score"),
                "points_delta": r.get::<i32, _>("p1_delta"),
            },
            "p2": {
                "user_id": r.get::<i64, _>("p2_id"),
                "username": r.get::<String, _>("p2_username"),
                "best_score": r.get::<f64, _>("p2_score"),
                "points_delta": r.get::<i32, _>("p2_delta"),
            },
        });
        if status == "active" {
            active_matches.push(item);
        } else {
            recent_matches.push(item);
        }
    }

    let ban_rows = sqlx::query(
        r#"
        SELECT
            id, username, pvp_points, pvp_ready_miss_count, pvp_ready_miss_date,
            pvp_queue_ban_until,
            CASE
                WHEN pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW()
                THEN GREATEST(0::bigint, CEIL(EXTRACT(EPOCH FROM (pvp_queue_ban_until - NOW())))::bigint)
                ELSE 0::bigint
            END AS remaining_secs
        FROM users
        WHERE (
            (pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW())
            OR (pvp_ready_miss_date = $1 AND pvp_ready_miss_count > 0)
        )
        AND ($2 = '' OR username ILIKE $3 ESCAPE '\')
        ORDER BY (pvp_queue_ban_until IS NOT NULL AND pvp_queue_ban_until > NOW()) DESC,
                 pvp_ready_miss_count DESC,
                 id ASC
        LIMIT 40
        "#,
    )
    .bind(today_vn)
    .bind(trimmed)
    .bind(&pattern)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let penalized_users = ban_rows
        .into_iter()
        .map(|r| {
            json!({
                "user_id": r.get::<i32, _>("id"),
                "username": r.get::<String, _>("username"),
                "pvp_points": r.get::<i32, _>("pvp_points"),
                "pvp_ready_miss_count": r.get::<i32, _>("pvp_ready_miss_count"),
                "pvp_ready_miss_date": r.get::<Option<NaiveDate>, _>("pvp_ready_miss_date").map(|d| d.format("%Y-%m-%d").to_string()),
                "pvp_queue_ban_until": r.get::<Option<DateTime<Utc>>, _>("pvp_queue_ban_until"),
                "remaining_secs": r.get::<i64, _>("remaining_secs"),
            })
        })
        .collect::<Vec<_>>();

    Json(json!({
        "status": "success",
        "data": {
            "settings": settings,
            "stats": stats,
            "queue": queue,
            "pending_ready_checks": pending_ready_checks,
            "active_matches": active_matches,
            "recent_matches": recent_matches,
            "penalized_users": penalized_users,
        }
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct CancelAdminMatchPayload {
    pub reason: Option<String>,
}

/// `POST /api/v2/admin/pvp/matches/{match_id}/cancel` — safely cancels an active PvP match with 0 point transfer.
pub async fn cancel_admin_pvp_match(
    RequireGlobalAdmin(admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Path(match_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let payload: CancelAdminMatchPayload = if body.is_empty() {
        CancelAdminMatchPayload::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let cancel_reason = payload.reason.unwrap_or_default();

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let mrow = match sqlx::query("SELECT id, status, mode FROM pvp_matches WHERE id = $1 FOR UPDATE")
        .bind(match_id)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "PvP match not found")
                .into_response()
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let status: String = mrow.get("status");
    if status != "active" {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "Only active PvP matches can be cancelled." })),
        )
            .into_response();
    }

    let settlement = json!({
        "finish_reason": "admin_cancelled",
        "winner_user_id": Value::Null,
        "cancelled_by_admin": admin.username,
        "reason": cancel_reason,
    });

    if let Err(e) = sqlx::query(
        r#"
        UPDATE pvp_matches
        SET status = 'cancelled',
            finish_reason = 'admin_cancelled',
            winner_user_id = NULL,
            finished_at = NOW(),
            settlement_json = $2
        WHERE id = $1
        "#,
    )
    .bind(match_id)
    .bind(&settlement)
    .execute(&mut *tx)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    broadcast_pvp_match_snapshot(&pool, match_id, true).await;

    let actor_role = actor_role_label(&admin);
    let client_ip = extract_client_ip(&headers).unwrap_or_default();
    let _ = record_admin_audit(
        &pool,
        AuditLogInput {
            actor_user_id: Some(i64::from(admin.id)),
            actor_username: admin.username,
            actor_role,
            client_ip,
            action: "update",
            entity_type: "pvp_match".to_string(),
            entity_id: match_id.to_string(),
            entity_label: format!("PvP Match {}", match_id),
            summary: format!("Admin cancelled active PvP match {}", match_id),
            before_snapshot: Some(json!({ "status": "active" })),
            after_snapshot: Some(json!({ "status": "cancelled", "finish_reason": "admin_cancelled" })),
            revertible: false,
            reverted_from_audit_id: None,
            metadata: Some(settlement),
        },
    )
    .await;

    Json(json!({
        "status": "success",
        "data": {
            "match_id": match_id,
            "status": "cancelled",
            "finish_reason": "admin_cancelled",
        }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct AdjustUserPvpPayload {
    pub delta_points: Option<i32>,
    pub set_points: Option<i32>,
    pub clear_queue_ban: Option<bool>,
    pub reset_ready_misses: Option<bool>,
    pub reason: Option<String>,
}

/// `POST /api/v2/admin/pvp/users/{user_id}/adjust` — adjusts PvP points (with ledger entry)
/// and/or clears active ready-check queue dodge ban/misses with audit logging.
pub async fn adjust_admin_user_pvp(
    RequireGlobalAdmin(admin): RequireGlobalAdmin,
    State(pool): State<PgPool>,
    Path(target_user_id): Path<i32>,
    headers: HeaderMap,
    crate::error::AppJson(payload): crate::error::AppJson<AdjustUserPvpPayload>,
) -> impl IntoResponse {
    if payload.set_points.is_some_and(|v| v < 0) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "pvp_points cannot be negative." })),
        )
            .into_response();
    }

    let Some(before_snap) = super::audit_logs::snapshot_user_by_id(&pool, target_user_id).await else {
        return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
            .into_response();
    };

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let row = match sqlx::query(
        r#"
        SELECT username, pvp_points, pvp_ready_miss_count, pvp_ready_miss_date, pvp_queue_ban_until
        FROM users
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(target_user_id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return crate::error::sanitized_error(StatusCode::NOT_FOUND, "User not found")
                .into_response()
        }
        Err(e) => {
            return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
                .into_response()
        }
    };

    let username: String = row.get("username");
    let current_points: i32 = row.get("pvp_points");
    let new_points = if let Some(exact) = payload.set_points {
        exact.max(0)
    } else if let Some(delta) = payload.delta_points {
        current_points.saturating_add(delta).max(0)
    } else {
        current_points
    };
    let applied_delta = new_points - current_points;

    let clear_ban = payload.clear_queue_ban.unwrap_or(false);
    let reset_misses = payload.reset_ready_misses.unwrap_or(false);

    let next_ban: Option<DateTime<Utc>> = if clear_ban {
        None
    } else {
        row.get("pvp_queue_ban_until")
    };
    let next_misses: i32 = if reset_misses {
        0
    } else {
        row.get("pvp_ready_miss_count")
    };
    let next_miss_date: Option<NaiveDate> = if reset_misses {
        None
    } else {
        row.get("pvp_ready_miss_date")
    };

    if let Err(e) = sqlx::query(
        r#"
        UPDATE users
        SET pvp_points = $2,
            pvp_ready_miss_count = $3,
            pvp_ready_miss_date = $4,
            pvp_queue_ban_until = $5
        WHERE id = $1
        "#,
    )
    .bind(target_user_id)
    .bind(new_points)
    .bind(next_misses)
    .bind(next_miss_date)
    .bind(next_ban)
    .execute(&mut *tx)
    .await
    {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    let reason_str = payload.reason.clone().unwrap_or_default();
    if applied_delta != 0 {
        let _ = sqlx::query(
            r#"
            INSERT INTO pvp_point_ledger (user_id, delta, balance_after, reason, match_id, metadata_json)
            VALUES ($1, $2, $3, 'admin_adjust', NULL, $4)
            "#,
        )
        .bind(i64::from(target_user_id))
        .bind(applied_delta)
        .bind(new_points)
        .bind(json!({
            "admin_username": admin.username,
            "reason": reason_str,
        }))
        .execute(&mut *tx)
        .await;
    }

    if let Err(e) = tx.commit().await {
        return crate::error::sanitized_error(StatusCode::INTERNAL_SERVER_ERROR, e)
            .into_response();
    }

    let after_snap = super::audit_logs::snapshot_user_by_id(&pool, target_user_id).await;
    let actor_role = actor_role_label(&admin);
    let client_ip = extract_client_ip(&headers).unwrap_or_default();
    let _ = record_admin_audit(
        &pool,
        AuditLogInput {
            actor_user_id: Some(i64::from(admin.id)),
            actor_username: admin.username,
            actor_role,
            client_ip,
            action: "update",
            entity_type: "user".to_string(),
            entity_id: target_user_id.to_string(),
            entity_label: username.clone(),
            summary: format!(
                "Adjusted PvP for '{}': points {} -> {}, clear_ban={}, reset_misses={}",
                username, current_points, new_points, clear_ban, reset_misses
            ),
            before_snapshot: Some(before_snap),
            after_snapshot: after_snap,
            revertible: true,
            reverted_from_audit_id: None,
            metadata: Some(json!({
                "delta_points": applied_delta,
                "clear_queue_ban": clear_ban,
                "reset_ready_misses": reset_misses,
                "reason": payload.reason.unwrap_or_default(),
            })),
        },
    )
    .await;

    Json(json!({
        "status": "success",
        "data": {
            "user_id": target_user_id,
            "username": username,
            "pvp_points": new_points,
            "delta": applied_delta,
            "pvp_ready_miss_count": next_misses,
            "pvp_queue_ban_until": next_ban,
        }
    }))
    .into_response()
}
