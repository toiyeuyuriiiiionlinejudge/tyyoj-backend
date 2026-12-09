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
    compute_average_target_rating, compute_checkin_claim, effective_checkin_display_streak,
    is_queue_pair_compatible, preview_checkin_reward, resolve_pvp_timeout_winner, PvpSettings,
    PvpTiebreakParticipant, PvpTimeoutOutcome, DEFAULT_DAILY_CHECKIN_REWARDS,
    DEFAULT_PVP_1V1_DRAW_PENALTY_POINTS, DEFAULT_PVP_1V1_DURATION_SECS,
    DEFAULT_PVP_1V1_STAKE_POINTS, DEFAULT_PVP_DISCONNECT_GRACE_SECS, DEFAULT_PVP_ENABLED,
    DEFAULT_PVP_WRONG_SUB_PENALTY_SECS,
};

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
            'pvp_1v1_stake_points',
            'pvp_1v1_draw_penalty_points',
            'pvp_1v1_duration_secs',
            'pvp_disconnect_grace_secs',
            'pvp_wrong_sub_penalty_secs',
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
    let stake_s = cfg.stake_points.to_string();
    let draw_s = cfg.draw_penalty_points.to_string();
    let dur_s = cfg.duration_secs.to_string();
    let grace_s = cfg.disconnect_grace_secs.to_string();
    let wrong_s = cfg.wrong_sub_penalty_secs.to_string();

    for (key, val) in [
        ("pvp_enabled", enabled_s),
        ("pvp_1v1_stake_points", stake_s.as_str()),
        ("pvp_1v1_draw_penalty_points", draw_s.as_str()),
        ("pvp_1v1_duration_secs", dur_s.as_str()),
        ("pvp_disconnect_grace_secs", grace_s.as_str()),
        ("pvp_wrong_sub_penalty_secs", wrong_s.as_str()),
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

/// Attempts one atomic `1v1` matchmaking pass over queued players using `FOR UPDATE SKIP LOCKED`.
pub(crate) async fn try_matchmaking_pass(
    pool: &PgPool,
    settings: &PvpSettings,
) -> Vec<Uuid> {
    if !settings.enabled {
        return Vec::new();
    }

    let mut matched_ids = Vec::new();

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
                EXTRACT(EPOCH FROM (NOW() - qe.queued_at))::bigint AS wait_secs,
                u.pvp_points,
                EXISTS (
                    SELECT 1
                    FROM pvp_match_participants pmp
                    JOIN pvp_matches pm ON pm.id = pmp.match_id
                    WHERE pmp.user_id = qe.user_id AND pm.status = 'active'
                ) AS in_active_match
            FROM pvp_queue_entries qe
            JOIN users u ON u.id = qe.user_id
            WHERE qe.mode = '1v1'
              AND u.is_active = TRUE
              AND u.is_banned = FALSE
            ORDER BY qe.queued_at ASC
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
            wait_secs: i64,
        }

        let mut invalid_uids = Vec::new();
        let mut valid: Vec<QueueCand> = Vec::new();
        for r in queue_rows {
            let uid: i64 = r.get("user_id");
            let pts: i32 = r.get("pvp_points");
            let in_active: bool = r.get("in_active_match");
            if in_active || pts < settings.stake_points {
                invalid_uids.push(uid);
                continue;
            }
            valid.push(QueueCand {
                user_id: uid,
                rating: r.get("effective_rating"),
                wait_secs: r.get("wait_secs"),
            });
        }

        if !invalid_uids.is_empty() {
            let _ = sqlx::query("DELETE FROM pvp_queue_entries WHERE user_id = ANY($1)")
                .bind(&invalid_uids)
                .execute(&mut *tx)
                .await;
        }

        let mut best_pair: Option<(usize, usize, i32)> = None;
        for i in 0..valid.len() {
            for j in (i + 1)..valid.len() {
                if is_queue_pair_compatible(
                    valid[i].rating,
                    valid[i].wait_secs,
                    valid[j].rating,
                    valid[j].wait_secs,
                ) {
                    let diff = (valid[i].rating - valid[j].rating).abs();
                    if best_pair.is_none_or(|(_, _, bd)| diff < bd) {
                        best_pair = Some((i, j, diff));
                    }
                }
            }
        }

        let Some((idx_a, idx_b, _)) = best_pair else {
            let _ = tx.commit().await;
            break;
        };

        let cand_a = valid[idx_a];
        let cand_b = valid[idx_b];

        // Lock both users in deterministic ID order and re-verify balance
        let (low_id, high_id) = if cand_a.user_id < cand_b.user_id {
            (cand_a.user_id, cand_b.user_id)
        } else {
            (cand_b.user_id, cand_a.user_id)
        };
        let bal_rows = sqlx::query(
            "SELECT id, pvp_points FROM users WHERE id IN ($1, $2) ORDER BY id ASC FOR UPDATE",
        )
        .bind(low_id as i32)
        .bind(high_id as i32)
        .fetch_all(&mut *tx)
        .await
        .unwrap_or_default();

        if bal_rows.len() != 2
            || bal_rows
                .iter()
                .any(|r| r.get::<i32, _>("pvp_points") < settings.stake_points)
        {
            let _ = tx.rollback().await;
            break;
        }

        let Ok((prob_id, target_rating, prof_r1, prof_r2)) =
            select_pvp_1v1_problem_tx(&mut tx, cand_a.user_id, cand_b.user_id).await
        else {
            let _ = tx.rollback().await;
            break;
        };

        let eff_r1 = if prof_r1 > 0 { prof_r1 } else { cand_a.rating };
        let eff_r2 = if prof_r2 > 0 { prof_r2 } else { cand_b.rating };

        let match_row = sqlx::query(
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
        .fetch_one(&mut *tx)
        .await;

        let Ok(mr) = match_row else {
            let _ = tx.rollback().await;
            break;
        };
        let match_id: Uuid = mr.get("id");
        let started_at: DateTime<Utc> = mr.get("started_at");
        let expires_at: DateTime<Utc> = mr.get("expires_at");

        if sqlx::query(
            r#"
            INSERT INTO pvp_match_participants (match_id, user_id, slot, effective_rating)
            VALUES ($1, $2, 1, $3), ($1, $4, 2, $5)
            "#,
        )
        .bind(match_id)
        .bind(cand_a.user_id)
        .bind(eff_r1)
        .bind(cand_b.user_id)
        .bind(eff_r2)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            let _ = tx.rollback().await;
            break;
        }

        let _ = sqlx::query("DELETE FROM pvp_queue_entries WHERE user_id IN ($1, $2)")
            .bind(cand_a.user_id)
            .bind(cand_b.user_id)
            .execute(&mut *tx)
            .await;

        if tx.commit().await.is_err() {
            break;
        }

        matched_ids.push(match_id);

        let rooms = pvp_user_rooms(cand_a.user_id, cand_b.user_id);
        crate::realtime::spawn_emit(
            "pvp_match_found",
            rooms,
            json!({
                "match_id": match_id,
                "mode": "1v1",
                "started_at": started_at,
                "expires_at": expires_at,
                "participants": [cand_a.user_id, cand_b.user_id],
            }),
        );
    }

    matched_ids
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

/// Runs one full cycle of the PvP Arena watchdog (useful both in loop & unit/E2E triggers).
pub(crate) async fn run_pvp_watchdog_tick(pool: &PgPool) {
    let settings = load_pvp_settings(pool).await;

    // 1. Prune stale queue entries (> 30s without heartbeat) & expand queue matches
    let _ = sqlx::query(
        "DELETE FROM pvp_queue_entries WHERE last_heartbeat_at < NOW() - make_interval(secs => $1)",
    )
    .bind(PVP_QUEUE_HEARTBEAT_STALE_SECS)
    .execute(pool)
    .await;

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

/// Spawns the background PvP Arena watchdog polling every 3 seconds.
pub fn spawn_pvp_watchdog(pool: PgPool) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3));
        loop {
            interval.tick().await;
            run_pvp_watchdog_tick(&pool).await;
        }
    });
}

// ============================================================================
// Public / Authenticated PvP API Handlers
// ============================================================================

/// `GET /api/v2/pvp/overview` — returns caller PvP stats, active match, queue status, and rules.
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
    let qrow = sqlx::query(
        "SELECT mode, effective_rating, queued_at FROM pvp_queue_entries WHERE user_id = $1",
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

    Json(json!({
        "status": "success",
        "data": {
            "user": {
                "id": user.id,
                "username": user.username,
                "pvp_points": ur.get::<i32, _>("pvp_points"),
                "pvp_wins": ur.get::<i32, _>("pvp_wins"),
                "pvp_losses": ur.get::<i32, _>("pvp_losses"),
                "pvp_draws": ur.get::<i32, _>("pvp_draws"),
                "checkin_streak": ur.get::<i32, _>("checkin_streak"),
                "checkin_best_streak": ur.get::<i32, _>("checkin_best_streak"),
            },
            "in_queue": qrow.is_some(),
            "queue_entry": qrow.map(|qr| json!({
                "mode": qr.get::<String, _>("mode"),
                "effective_rating": qr.get::<i32, _>("effective_rating"),
                "queued_at": qr.get::<DateTime<Utc>, _>("queued_at"),
            })),
            "queue_size": queue_size,
            "active_match": active_match,
            "settings": settings,
        }
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct QueueJoinPayload {
    pub mode: Option<String>,
}

/// `POST /api/v2/pvp/queue/join` — validates PvP points >= stake_points, queues caller, and tries immediate match.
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
    if let Some(active) = fetch_active_match_summary(&pool, uid).await {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "You already have an active PvP match.",
                "active_match_id": active.get("match_id").cloned().unwrap_or(Value::Null),
                "active_match": active,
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
                "pvp_points": pvp_points,
                "required_points": settings.stake_points,
            })),
        )
            .into_response();
    }

    let eff_rating = resolve_user_effective_rating(&pool, uid).await;

    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO pvp_queue_entries (user_id, mode, effective_rating, queued_at, last_heartbeat_at)
        VALUES ($1, '1v1', $2, NOW(), NOW())
        ON CONFLICT (user_id) DO UPDATE
        SET mode = '1v1',
            effective_rating = EXCLUDED.effective_rating,
            last_heartbeat_at = NOW()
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

/// `GET /api/v2/pvp/active` — lightweight active-match check powering global floating Rejoin/Surrender card.
pub async fn get_active_pvp_match(
    user: AuthUser,
    State(pool): State<PgPool>,
) -> impl IntoResponse {
    let active_match = fetch_active_match_summary(&pool, i64::from(user.id)).await;
    Json(json!({
        "status": "success",
        "data": {
            "active_match": active_match,
        }
    }))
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
          AND pm.status = 'finished'
        ORDER BY pm.finished_at DESC NULLS LAST, pm.started_at DESC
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
            let winner_uid: Option<i64> = r.get("winner_user_id");
            let outcome = match winner_uid {
                Some(w) if w == uid => "win",
                Some(_) => "loss",
                None => "draw",
            };
            json!({
                "match_id": r.get::<Uuid, _>("match_id"),
                "mode": r.get::<String, _>("mode"),
                "status": r.get::<String, _>("status"),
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

/// `GET /api/v2/pvp/leaderboard` — public paginated PvP rankings (`pvp_points DESC, pvp_wins DESC, id ASC`).
pub async fn get_pvp_leaderboard(
    State(pool): State<PgPool>,
    Query(q): Query<PvpPaginationQuery>,
) -> impl IntoResponse {
    let (page, limit, offset) = pagination_bounds(q.page, q.limit, 30, 100);
    let fetch_limit = limit + 1;

    let rows = sqlx::query(
        r#"
        SELECT
            u.id,
            u.username,
            COALESCE(pr.avatar_url, '') AS avatar_url,
            COALESCE(pr.rating, 0) AS rating,
            u.pvp_points,
            u.pvp_wins,
            u.pvp_losses,
            u.pvp_draws,
            u.checkin_streak
        FROM users u
        LEFT JOIN profiles pr ON pr.user_id = u.id
        WHERE u.is_active = TRUE AND u.is_banned = FALSE
        ORDER BY u.pvp_points DESC, u.pvp_wins DESC, u.id ASC
        LIMIT $1 OFFSET $2
        "#,
    )
    .bind(fetch_limit)
    .bind(offset)
    .fetch_all(&pool)
    .await
    .unwrap_or_default();

    let has_next = (rows.len() as i64) > limit;
    let data = rows
        .into_iter()
        .take(limit as usize)
        .enumerate()
        .map(|(idx, r)| {
            let wins = r.get::<i32, _>("pvp_wins");
            let losses = r.get::<i32, _>("pvp_losses");
            let draws = r.get::<i32, _>("pvp_draws");
            json!({
                "rank": offset + (idx as i64) + 1,
                "user_id": r.get::<i32, _>("id"),
                "username": r.get::<String, _>("username"),
                "avatar_url": r.get::<String, _>("avatar_url"),
                "rating": r.get::<i32, _>("rating"),
                "pvp_points": r.get::<i32, _>("pvp_points"),
                "pvp_wins": wins,
                "pvp_losses": losses,
                "pvp_draws": draws,
                "matches_played": wins + losses + draws,
                "checkin_streak": r.get::<i32, _>("checkin_streak"),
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
